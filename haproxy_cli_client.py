"""HAProxy runtime-API (CLI socket) client: the ONE place this repo talks to
the CLI socket for runtime commands (maps, stick tables, show/get). Standard
library only and free of side effects on import, so haproxy_manager.py (the
Flask app) and scripts/hapctl.py (the operator tool behind clear-ip.sh and
manage-blocked-ips.sh) share the exact same code path. `reload` is NOT sent
from here: that is master_reload() in haproxy_manager.py, which verifies the
reload with `show proc`.

Why this talks to the socket itself instead of running socat (2026-12):
socat's exit status says nothing about what HAProxy answered, and socat's
timeouts are silent. With the default `-t 0.5` an answer slower than half a
second comes back EMPTY with exit 0; with a larger `-t` (wait after stdin EOF)
or `-T` (inactivity) socat still exits 0 with whatever it had read when the
timer fired (measured on socat 1.8.0.0: for every combination of -t/-T, a
peer that never answers, answers late, or answers half and stalls gives rc 0).
For a MUTATING command (`add map`, `del map`, `set table`, ...) HAProxy
answers NOTHING on success, so "empty because done" and "empty because socat
gave up" were the same bytes: a slow worker turned every map mutation into a
silent false success. The only reliable end-of-answer signal is HAProxy
closing the connection (it does, after every command in non-interactive
mode). So: connect, send one line, half-close, read to EOF under a deadline.
EOF = complete answer. Deadline first = HaproxyCliTimeout, never an empty
success.

Rules (unchanged from the stick-table / runtime-map incidents):
  * judge the BODY, never a transport status;
  * on the master CLI (/tmp/haproxy-cli) worker commands need `@1`;
    haproxy_cli(worker=True) tries `@1 <cmd>` then `<cmd>` and raises when
    both are rejected;
  * expect_empty=True (mutations): only a COMPLETE empty answer is success;
    any text is a rejection; a timeout raises.
"""

import errno
import math
import os
import socket
import time

__all__ = (
    'HaproxyCliError', 'HaproxyCliTimeout', 'CLI_ERROR_MARKERS',
    'DEFAULT_CLI_TIMEOUT', 'response_is_error', 'cli_send', 'haproxy_cli',
    'default_master_socket', 'default_reload_lock_path',
)


def _env_positive_float(name, default):
    try:
        value = float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return float(default)
    # inf/nan would turn the deadline into "wait forever" or a crash.
    return value if math.isfinite(value) and value > 0 else float(default)


# Whole-exchange deadline for one runtime command when the caller passes no
# timeout (connect + send + read to EOF). Map/table commands answer in
# milliseconds; a `show table` of a full 200k-entry table takes a few seconds.
DEFAULT_CLI_TIMEOUT = _env_positive_float('HAPROXY_CLI_TIMEOUT', 30)

# HAProxy answers a rejected runtime command in the response body. These are
# the prefixes it uses.
CLI_ERROR_MARKERS = (
    'Unknown command',
    'No such table',
    # `add map #0 ...` / `get map /etc/haproxy/nope.map ...` -- captured
    # verbatim from HAProxy 3.0.11 on the live edge.
    'Unknown map identifier',
    'Key not found',
    'Permission denied',
    "Can't find the specified process",
    # `@1 <cmd>` while the worker is still loading (3.2: `show proc` already
    # lists it): "Can't find the target PID matching the prefix '@1'".
    "Can't find the target PID",
    'unknown process',
    'Missing ',
    # `set table web key K data.gpc(13) 1` on a table that does not store it,
    # and an IPv6 key for a `type ip` table (captured from HAProxy 3.2.26).
    'Unknown data type',
    'Invalid key',
)


class HaproxyCliError(RuntimeError):
    """A runtime-API command was rejected, timed out, or answered nothing.

    Exists so a rejected command cannot be mistaken for an empty result. That
    distinction is the whole point of this module.

    `.responses` holds the raw, stripped response body of every attempt, so a
    caller can tell one rejection apart from another (`del map` answering
    "Key not found." is a no-op, not a failure) without regex-matching the
    formatted message. It is EMPTY for a timeout or a transport failure: no
    answer was received, so nothing may be read into it.
    """

    responses = ()


class HaproxyCliTimeout(HaproxyCliError):
    """HAProxy did not finish its answer (close the connection) in time.

    `.partial` is whatever arrived before the deadline. It is NOT an answer:
    for a mutation it says nothing about whether the command was applied.
    """

    partial = ''


def default_master_socket():
    """The master CLI socket (`-S` of the supervisor / spawn_haproxy_master)."""
    return os.environ.get('HAPROXY_MASTER_SOCKET') or '/tmp/haproxy-cli'


def default_reload_lock_path():
    """HAPROXY_RELOAD_LOCK, else /run when writable (not world-writable like
    /tmp), else /tmp. Shared by master_reload() in haproxy_manager.py, the
    operator tool and (same rule) haproxy_master_reload() in
    scripts/cert-publish-lib.sh."""
    return os.environ.get('HAPROXY_RELOAD_LOCK') or (
        '/run/haproxy-reload.lock' if os.access('/run', os.W_OK)
        else '/tmp/haproxy-reload.lock')


def response_is_error(text):
    if text is None:
        return True
    head = text.lstrip()
    return any(head.startswith(marker) for marker in CLI_ERROR_MARKERS)


def cli_send(command, socket_path, timeout):
    """Send ONE command line and return HAProxy's complete answer (str).

    Raises HaproxyCliTimeout if HAProxy has not closed the connection within
    `timeout` seconds (the whole exchange), HaproxyCliError if the socket
    cannot be reached or the connection breaks. Never returns a partial
    answer. A command containing a line break or NUL is refused before
    anything is sent: one call is one command line.
    """
    if any(c in command for c in ('\n', '\r', '\0')):
        raise HaproxyCliError('refusing to send a command containing a line break '
                              'or NUL: %r' % command)
    timeout = float(timeout)
    deadline = time.monotonic() + timeout
    chunks = []

    def timed_out(stage):
        err = HaproxyCliTimeout(
            'no complete answer from %s within %gs (%s) for %r -- HAProxy did not '
            'close the connection, so the answer is incomplete and, for a '
            'mutation, says nothing about whether it was applied; received so '
            'far: %r' % (socket_path, timeout, stage, command,
                         b''.join(chunks)[:200].decode('utf-8', 'replace')))
        err.partial = b''.join(chunks).decode('utf-8', 'replace')
        return err

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(max(timeout, 0.001))
        while True:
            try:
                sock.connect(socket_path)
                break
            except socket.timeout:
                raise timed_out('connect')
            except OSError as e:
                # EAGAIN: the listener's accept backlog is full (a burst of
                # clients, or HAProxy busy). Transient: retry until the deadline.
                if e.errno == errno.EAGAIN and time.monotonic() < deadline:
                    sock.close()
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(max(deadline - time.monotonic(), 0.001))
                    continue
                if e.errno == errno.EAGAIN:
                    raise timed_out('connect (accept backlog full)')
                raise HaproxyCliError('cannot connect to HAProxy CLI socket %s: %s'
                                      % (socket_path, e))
        try:
            sock.sendall((command + '\n').encode('utf-8'))
            # Half-close like socat does: the request is complete.
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise timed_out('reading the answer')
                sock.settimeout(remaining)
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    raise timed_out('reading the answer')
                if not data:
                    break  # EOF: HAProxy finished the answer.
                chunks.append(data)
        except socket.timeout:
            raise timed_out('sending the command')
        except HaproxyCliError:
            raise
        except OSError as e:
            raise HaproxyCliError('connection to %s broke during %r (answer incomplete): %s'
                                  % (socket_path, command, e))
    finally:
        sock.close()
    return b''.join(chunks).decode('utf-8', 'replace')


def haproxy_cli(command, *, socket_path, worker=False, timeout=None,
                expect_empty=False, send=None):
    """Send one runtime-API command and return its response, or raise.

    `worker=True` marks a command that only the WORKER answers (show table,
    show map, add map, ...). On the MASTER CLI those need an `@1` prefix; on a
    plain stats socket they must NOT have one. Rather than guessing from
    configuration that can change under us, try the prefixed form and fall
    back -- and raise if BOTH are rejected, instead of returning HAProxy's help
    text as if it were data.

    `expect_empty=True` is for MUTATING commands (add/del/clear map, set map,
    set/clear table). HAProxy answers those with nothing at all on success, so
    the rule inverts: a COMPLETE empty body is the success, and ANY non-empty
    body is a rejection (stricter than CLI_ERROR_MARKERS, which only knows the
    rejections someone has already seen). A timeout always raises (and is not
    retried on the bare form: the first attempt may still be applied).

    `send(command, socket_path, timeout)` is the transport (default
    cli_send); haproxy_manager passes its own module-level `_cli_send` so
    the offline contract tests can replace it.
    """
    send = send or cli_send
    timeout = timeout if timeout is not None else DEFAULT_CLI_TIMEOUT
    attempts = (['@1 ' + command, command] if worker else [command])
    failures = []
    bodies = []
    for attempt in attempts:
        out = send(attempt, socket_path, timeout)
        body = out.strip()
        if expect_empty:
            if not body:
                return out
        elif body and not response_is_error(out):
            return out
        bodies.append(body)
        failures.append('%r -> %r' % (attempt, body[:200] or '<empty response>'))
    error = HaproxyCliError(
        'HAProxy rejected %r on %s (the rejection is in the response body -- the '
        'transport succeeded, which is exactly why the body is checked): %s'
        % (command, socket_path, '; '.join(failures)))
    error.responses = tuple(bodies)
    raise error
