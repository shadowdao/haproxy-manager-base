#!/usr/bin/env python3
"""hapctl.py -- operator tool for HAProxy runtime state (blocked-IP map, the
`web` stick table, raw CLI commands).

clear-ip.sh and manage-blocked-ips.sh are thin shims that exec this tool with
the same arguments; their usage text, stdout and exit codes are kept (except
where the old script reported success for something HAProxy had rejected --
those now fail with exit 1, see below). show-edge-ip-rates.sh keeps its own
parsing/formatting and uses `hapctl.py raw` for the socket exchange.

Everything goes through haproxy_cli_client (the same client
haproxy_manager.py uses): the answer is read until HAProxy closes the
connection, under a deadline, and judged by its BODY. The old scripts piped
into `socat stdio`, whose exit status is 0 for a rejected command and whose
default 0.5 s timeout returns an EMPTY answer -- the success answer of every
mutation -- when the worker is slow.

Usage:
  hapctl.py [--prog NAME] [--socket PATH] clear-ip <IP>
  hapctl.py [--prog NAME] [--socket PATH] blocked-ips {block|unblock|list|clear|
            blacklist|unblacklist|auto-blacklist|threat-score|stats} [IP]
  hapctl.py [--socket PATH] raw [--worker] [--expect-empty] [--timeout S] COMMAND

  --prog NAME   program name shown in usage text (the shims pass "$0")
  --socket PATH CLI socket (default: $HAPROXY_MASTER_SOCKET, else /tmp/haproxy-cli)

  raw: prints HAProxy's complete answer verbatim. Without flags the body is
  NOT judged (exit 0 for any complete answer, like `socat` minus the silent
  truncation); --worker tries `@1 COMMAND` then `COMMAND` and fails if both are
  rejected; --expect-empty treats any text as a rejection (mutations).

  Note: HAProxy treats `;` as a command separator, so `raw --worker 'a; b'`
  sends `@1 a; b`: only `a` goes to the worker (`b` runs on the MASTER), and
  --expect-empty judges the combined answer. Send one command per call.

Exit codes: 0 success, 1 failure (rejected command, timeout, unreachable
socket, invalid argument, unreadable map file) or a subcommand's usage error
-- the old scripts' codes; 2 = unknown hapctl.py subcommand (no subcommand
at all prints this help and exits 1).

Environment (all optional):
  HAPROXY_MASTER_SOCKET   default socket (test seam; must match haproxy -S)
  HAPROXY_CLI_TIMEOUT     whole-exchange deadline per command (default 30 s)
  HAPROXY_BLOCKED_IPS_MAP map file for blocked-ips (default /etc/haproxy/blocked_ips.map)
  HAPCTL_LOCK_WAIT        seconds block/unblock/clear wait for an in-flight
                          reload (default 30); see _map_change_lock()
"""

import errno
import fcntl
import ipaddress
import math
import os
import re
import stat
import sys
import tempfile
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
# The client next to this script (repo checkout or /haproxy in the image)
# wins; /haproxy is only a fallback for a copied-out script.
for _p in ('/haproxy', os.path.dirname(_HERE)):
    while _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

import haproxy_cli_client as hcc  # noqa: E402

DEFAULT_MAP_FILE = '/etc/haproxy/blocked_ips.map'
MAP_HEADER = '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n'
# haproxy.cfg matches `map_ip(...,0) -m int gt 0`: an entry without the value
# 1 is NOT blocked once the file is re-read on reload.
MAP_VALUE = '1'
TABLE = 'web'


def out(text=''):
    sys.stdout.write(text + '\n')
    sys.stdout.flush()


def err(text):
    sys.stdout.flush()
    sys.stderr.write(text + '\n')
    sys.stderr.flush()


def raw_write(text):
    """Echo an answer exactly as `socat stdio` would have."""
    sys.stdout.write(text)
    sys.stdout.flush()


# ------------------------------------------------------------- validation
# The IP is interpolated into a CLI command line, where whitespace separates
# arguments, `;` separates commands and a newline ends the request. Only a
# bare IPv4/IPv6 address (or, for map entries, a CIDR network) may pass.
_IP_CHARS_RE = re.compile(r'\A[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?\Z')


def canonical_ip(value, allow_cidr):
    """The canonical text form (ipaddress) of a bare IPv4/IPv6 address or,
    with allow_cidr, a network; None if invalid. So 2001:0db8::1 and
    2001:db8::1 are one map entry. Networks must not have host bits set
    (10.0.0.1/8 is refused, not silently widened) and /0 is refused: blocking
    the whole address family is never what an operator meant."""
    if not isinstance(value, str) or not _IP_CHARS_RE.match(value):
        return None
    try:
        if '/' in value:
            if not allow_cidr:
                return None
            net = ipaddress.ip_network(value, strict=True)
            if net.prefixlen == 0:
                return None
            return str(net)
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def valid_ip_arg(value, allow_cidr):
    return canonical_ip(value, allow_cidr) is not None


def require_ip(value, allow_cidr):
    """Canonical form of `value`, or None after printing why it is refused."""
    canon = canonical_ip(value, allow_cidr)
    if canon is not None:
        return canon
    what = 'IP address or CIDR network' if allow_cidr else 'IP address'
    err('Error: invalid %s: %r (expected a bare IPv4/IPv6 %s%s; nothing else is '
        'sent to HAProxy)' % (what, value, 'address or network' if allow_cidr else 'address',
                              ' without host bits, not /0' if allow_cidr else ''))
    return None


# ------------------------------------------------------------------ socket
class Ctx:
    def __init__(self, prog, socket_path):
        self.prog = prog
        self.socket = socket_path or hcc.default_master_socket()

    def cli(self, command, worker=True, expect_empty=False, timeout=None):
        return hcc.haproxy_cli(command, socket_path=self.socket, worker=worker,
                               expect_empty=expect_empty, timeout=timeout)


def socket_present(path):
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


# ---------------------------------------------------------------- clear-ip
_SHOW_PROC_WORKER_RE = re.compile(r'^[0-9]+.*worker', re.M)


def show_table_key(ctx, ip):
    """Raw answer of `show table web key <ip>`. HAProxy answers a lone blank
    line (no header) when the key is absent, which haproxy_cli() reports as a
    rejection with an empty body: that, and only that, is "absent"."""
    try:
        return ctx.cli('show table %s key %s' % (TABLE, ip))
    except hcc.HaproxyCliError as e:
        if '' in e.responses:
            return '\n'
        raise


def table_has_key(ctx, ip):
    body = show_table_key(ctx, ip)
    if not body.strip():
        return False
    if not body.lstrip().startswith('# table:'):
        raise hcc.HaproxyCliError('unexpected answer to `show table %s key %s`: %r'
                                  % (TABLE, ip, body.strip()[:200]))
    return any('key=' in line for line in body.splitlines()[1:])


def cmd_clear_ip(ctx, args):
    if len(args) != 1:
        out('Usage: %s <IP_ADDRESS>' % ctx.prog)
        out('Example: %s 192.168.1.100' % ctx.prog)
        return 1
    ip = args[0]
    if not socket_present(ctx.socket):
        out('Error: HAProxy socket not found at %s' % ctx.socket)
        return 1
    ip = require_ip(ip, allow_cidr=False)
    if ip is None:
        return 1
    try:
        proc = ctx.cli('show proc', worker=False)
    except hcc.HaproxyCliError as e:
        err('  (%s)' % e)
        proc = ''
    if not _SHOW_PROC_WORKER_RE.search(proc):
        out('Error: Could not find HAProxy worker process')
        return 1

    out('Clearing IP %s from stick-table...' % ip)
    # `clear table <t> key <k>` removes one entry. (The old script sent
    # `del table`, which HAProxy does not have: it printed "Unknown command",
    # then "Successfully cleared", and exited 0 with the IP still there.) An
    # absent key is not an error (HAProxy answers nothing): the requested end
    # state. The read-back below decides the exit code either way.
    try:
        raw_write(ctx.cli('clear table %s key %s' % (TABLE, ip), expect_empty=True))
        out('Successfully cleared %s from the stick-table' % ip)
    except hcc.HaproxyCliError as e:
        out('Failed to clear %s (may not exist in table)' % ip)
        err('  HAProxy: %s' % e)
    out()
    out('Checking if IP is still in table...')
    try:
        present = table_has_key(ctx, ip)
    except hcc.HaproxyCliError as e:
        out('Error: could not read table %s to confirm: %s' % (TABLE, e))
        return 1
    if present:
        out('Warning: IP %s is still in the table' % ip)
        return 1
    out('Confirmed: IP %s has been removed' % ip)
    return 0


# ------------------------------------------------------------- blocked-ips
def _lock_wait():
    try:
        value = float(os.environ.get('HAPCTL_LOCK_WAIT', '30'))
    except ValueError:
        return 30.0
    return value if math.isfinite(value) and value >= 0 else 30.0


class _map_change_lock:
    """Hold the reload lock (the flock master_reload() and the shell
    haproxy_master_reload() take) while the map FILE is changed; the RUNTIME
    command is sent after releasing it. Without the lock a reload in flight
    can parse the file before our write while our runtime `add map` still
    lands in the outgoing worker: the new worker then serves without the entry
    until the next reload. With it, any reload either finished before our
    write or starts after it (and reads the new file). The runtime call is
    made AFTER releasing the lock (holding it would let a hung worker block
    every reload for up to HAPROXY_CLI_TIMEOUT). That leaves a small window:
    a reload that starts between our release and our runtime command can
    still route `@1` to the outgoing worker, so the runtime change can be
    lost and the runtime map disagrees with the file until the NEXT reload
    (which reads the file and fixes it). The file is always right. Bounded: if a
    reload holds the lock longer than HAPCTL_LOCK_WAIT, warn and go on (the
    file is still written, so any later reload enforces it) -- the old script
    never waited at all. Never writes to the lock file (it holds
    master_reload()'s stamp)."""

    def __enter__(self):
        self.fd = None
        path = hcc.default_reload_lock_path()
        try:
            self.fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        except OSError as e:
            err('Warning: reload lock %s unavailable (%s); not serialized with reloads'
                % (path, e))
            return self
        deadline = time.monotonic() + _lock_wait()
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError as e:
                if e.errno not in (errno.EAGAIN, errno.EACCES):
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
        err('Warning: a HAProxy reload held %s for more than %gs; going on without it '
            '(the map file is updated either way)' % (path, _lock_wait()))
        os.close(self.fd)
        self.fd = None
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
        return False


def _line_key(line):
    """Canonical key of a map-file line (first field), or the raw field."""
    fields = line.split()
    if not fields or fields[0].startswith('#'):
        return None
    try:
        if '/' in fields[0]:
            return str(ipaddress.ip_network(fields[0], strict=False))
        return str(ipaddress.ip_address(fields[0]))
    except ValueError:
        return fields[0]


def _map_line_matches(line, ip):
    # The old `grep -qE "^${re}([[:space:]]|$)"` (the key, then whitespace or
    # EOL), compared in canonical form so 2001:0db8::1 matches 2001:db8::1.
    return _line_key(line) == ip


class MapFileError(Exception):
    pass


def _read_lines(path):
    try:
        with open(path, encoding='utf-8') as fh:
            return fh.read().splitlines(True)
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as e:
        raise MapFileError('cannot read map file %s: %s' % (path, e))


def _write_file(path, text):
    """Replace `path` atomically (temp file in the same directory, fsync,
    rename) keeping its mode and owner, like the old `sed -i`. A reader (or a
    reload parsing the map) never sees a half-written file."""
    directory = os.path.dirname(os.path.abspath(path))
    try:
        st = os.stat(path)
        mode, owner = stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
    except FileNotFoundError:
        umask = os.umask(0)
        os.umask(umask)
        mode, owner = 0o666 & ~umask, None
    except OSError as e:
        raise MapFileError('cannot stat map file %s: %s' % (path, e))
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix='.%s.' % os.path.basename(path))
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        if owner is not None:
            try:
                os.chown(tmp, *owner)
            except PermissionError:
                pass
        os.replace(tmp, path)
        tmp = None
    except OSError as e:
        raise MapFileError('cannot write map file %s: %s' % (path, e))
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _runtime_failed(action, e, map_file):
    err('ERROR: %s in the RUNTIME map failed: %s' % (action, e))
    err('       %s is updated; HAProxy applies it on the next reload.' % map_file)
    return 1


USAGE_LINES = (
    'Usage: {prog} {{block|unblock|list|clear|blacklist|unblacklist|auto-blacklist|threat-score|stats}} [IP_ADDRESS]',
    '',
    'HAProxy 3.0.11 Enhanced Security Commands:',
    '  block IP         - Block IP via map file (immediate + persisted)',
    '  unblock IP       - Unblock IP from map file',
    '  blacklist IP     - Manual blacklist via GPC(13) array',
    '  unblacklist IP   - Remove manual blacklist flag',
    '  auto-blacklist IP - Auto-blacklist via GPC(14) array',
    '  threat-score IP  - Show detailed threat analysis for IP',
    '  list             - List all blocked IPs (map file)',
    '  clear            - Clear all blocked IPs (map file)',
    '  stats            - Show threat intelligence dashboard',
    '',
    'Array-Based GPC Threat Matrix:',
    '  gpc(0):  Authentication failures (401s)     × 10',
    '  gpc(1):  Authorization failures (403s)      × 8',
    '  gpc(3):  Scanner/Bot detection              × 12',
    '  gpc(12): Repeat offender flag               × 25',
    '  gpc(13): Manual blacklist flag              × 100',
    '  gpc(14): Auto-blacklist candidate           × 50',
)

_NEEDS_IP = ('block', 'unblock', 'blacklist', 'unblacklist', 'auto-blacklist', 'threat-score')
_GPC_RE = {n: re.compile(r'gpc\(%d\)=([0-9]+)' % n) for n in (0, 1, 3, 12, 13)}


def _threat_scores(table_body):
    """The old script's (gawk-only) score over gpc(N) fields. The web table
    stores no gpc counters (STICK_TABLE_FIELD_CONTRACT), so on this image
    this yields nothing -- exactly what the old awk printed (mawk: nothing,
    with a syntax error on stderr). Kept so the command's output is unchanged
    if a table ever does store them."""
    rows = []
    for line in table_body.splitlines()[1:]:
        if not line.strip():
            continue
        v = {n: int(m.group(1)) if m else 0
             for n, m in ((n, r.search(line)) for n, r in _GPC_RE.items())}
        score = v[0] * 10 + v[1] * 8 + v[3] * 12 + v[12] * 25 + v[13] * 100
        if score > 0:
            ip = line.split()[0]
            rows.append((score, '%-15s Score:%-3d (Auth:%d Authz:%d Scanner:%d Repeat:%d Manual:%d)'
                         % (ip, score, v[0], v[1], v[3], v[12], v[13])))
    rows.sort(key=lambda r: -r[0])
    return [text for _, text in rows[:10]]


def _delete_duplicates(ctx, map_file, key):
    """HAProxy 3.3+ deletes one entry per `del map`: repeat until not found."""
    for _ in range(100):
        try:
            ctx.cli('del map %s %s' % (map_file, key), expect_empty=True)
        except hcc.HaproxyCliError as e:
            if any(b.startswith('Key not found') for b in e.responses):
                return
            raise


def cmd_blocked_ips(ctx, args):
    map_file = os.environ.get('HAPROXY_BLOCKED_IPS_MAP') or DEFAULT_MAP_FILE
    sub = args[0] if args else ''
    ip = args[1] if len(args) > 1 else ''

    # The old script created the map file on every run, usage included.
    if not os.path.isfile(map_file):
        try:
            _write_file(map_file, MAP_HEADER)
        except MapFileError as e:
            err('Warning: %s' % e)

    if sub in _NEEDS_IP:
        if not ip:
            out('Usage: %s %s IP_ADDRESS' % (ctx.prog, sub))
            return 1
        ip = require_ip(ip, allow_cidr=sub in ('block', 'unblock'))
        if ip is None:
            return 1

    try:
        if sub == 'block':
            # File under the reload lock, runtime call after releasing it:
            # see _map_change_lock().
            with _map_change_lock():
                lines = _read_lines(map_file)
                if not any(_map_line_matches(l, ip) for l in lines):
                    # (the old `echo >>` glued the entry onto a last line
                    # that had no newline)
                    if lines and not lines[-1].endswith('\n'):
                        lines[-1] += '\n'
                    _write_file(map_file, ''.join(lines) + '%s %s\n' % (ip, MAP_VALUE))
            try:
                raw_write(ctx.cli('add map %s %s %s' % (map_file, ip, MAP_VALUE),
                                  expect_empty=True))
            except hcc.HaproxyCliError as e:
                return _runtime_failed('Adding %s' % ip, e, map_file)
            out('Blocked IP: %s' % ip)
            return 0

        if sub == 'unblock':
            with _map_change_lock():
                lines = _read_lines(map_file)
                kept = [l for l in lines if not _map_line_matches(l, ip)]
                # The exact text of every matching line: HAProxy's `del map`
                # matches the key TEXT byte for byte (verified on 3.2.28: an
                # entry loaded as `2001:0db8::2` is 'Key not found.' for
                # `2001:db8::2`), and the runtime map holds what the file said.
                raw_keys = []
                for l in lines:
                    if _map_line_matches(l, ip) and l.split()[0] not in raw_keys:
                        raw_keys.append(l.split()[0])
                if kept != lines:
                    _write_file(map_file, ''.join(kept))
            keys = [ip] + [k for k in raw_keys if k != ip]
            if keys == [ip]:
                # Plain canonical case: the old script's behaviour.
                try:
                    raw_write(ctx.cli('del map %s %s' % (map_file, ip), expect_empty=True))
                    _delete_duplicates(ctx, map_file, ip)
                except hcc.HaproxyCliError as e:
                    # "Key not found." = the runtime map already lacks it: the
                    # requested end state. Printed as the old script did (on a
                    # stats socket it is the bare form's answer, not the first).
                    found = [b for b in e.responses if b.startswith('Key not found')]
                    if found:
                        out(found[0] + '\n')
                    else:
                        return _runtime_failed('Removing %s' % ip, e, map_file)
                out('Unblocked IP: %s' % ip)
                return 0
            # The file held other spellings: delete every one. Success if any
            # delete took; 'Key not found' under EVERY spelling means the
            # entry the file promised is not there by any of these names.
            removed, not_found = [], []
            for key in keys:
                try:
                    ctx.cli('del map %s %s' % (map_file, key), expect_empty=True)
                    _delete_duplicates(ctx, map_file, key)
                    removed.append(key)
                except hcc.HaproxyCliError as e:
                    if any(b.startswith('Key not found') for b in e.responses):
                        not_found.append(key)
                    else:
                        return _runtime_failed('Removing %s' % key, e, map_file)
            if not removed:
                err('ERROR: the runtime map has no entry under any spelling the map file '
                    'used (%s); it may be stored under another one.' % ', '.join(keys))
                err('       %s is updated; HAProxy applies it on the next reload.' % map_file)
                return 1
            raw_write('\n')
            out('Unblocked IP: %s' % ip)
            return 0

        if sub == 'list':
            out('Currently blocked IPs:')
            try:
                body = ctx.cli('show map %s' % map_file)
            except hcc.HaproxyCliError as e:
                # An empty map answers nothing at all: a real, empty list.
                # (Empty @1 answer on the master socket, empty bare answer on
                # a stats socket; a timeout has no responses at all.)
                if '' not in e.responses:
                    raise
                body = ''
            for line in body.splitlines():
                fields = line.split()
                if len(fields) >= 2:
                    out(fields[1])
            return 0

        if sub == 'clear':
            out('Clearing all blocked IPs...')
            with _map_change_lock():
                _write_file(map_file, MAP_HEADER)
            try:
                raw_write(ctx.cli('clear map %s' % map_file, expect_empty=True))
                failure = None
            except hcc.HaproxyCliError as e:
                failure = e
            if failure is not None:
                return _runtime_failed('Clearing', failure, map_file)
            out('All IPs unblocked')
            return 0

        if sub == 'stats':
            out('=== HAProxy 3.0.11 Threat Intelligence Dashboard ===')
            body = ctx.cli('show table %s' % TABLE)
            for line in body.splitlines(True)[:21]:
                raw_write(line)
            out('')
            out('=== Top Threat Scores ===')
            for line in _threat_scores(body):
                out(line)
            return 0

        if sub in ('blacklist', 'unblacklist', 'auto-blacklist'):
            gpc, val, msg = {
                'blacklist': (13, 1, 'Manually blacklisted IP: %s (GPC(13) = 1)'),
                'unblacklist': (13, 0, 'Removed manual blacklist for IP: %s'),
                'auto-blacklist': (14, 1, 'Auto-blacklisted IP: %s (GPC(14) = 1)'),
            }[sub]
            raw_write(ctx.cli('set table %s key %s data.gpc(%d) %d' % (TABLE, ip, gpc, val),
                              expect_empty=True))
            out(msg % ip)
            return 0

        if sub == 'threat-score':
            out('Threat analysis for %s:' % ip)
            raw_write(show_table_key(ctx, ip))
            return 0
    except hcc.HaproxyCliError as e:
        err('ERROR: %s' % e)
        return 1
    except MapFileError as e:
        err('Error: %s' % e)
        return 1

    for line in USAGE_LINES:
        out(line.format(prog=ctx.prog))
    return 1


# --------------------------------------------------------------------- raw
def cmd_raw(ctx, args):
    worker = expect_empty = False
    timeout = None
    rest = list(args)
    while rest and rest[0].startswith('--'):
        opt = rest.pop(0)
        if opt == '--worker':
            worker = True
        elif opt == '--expect-empty':
            expect_empty = True
        elif opt == '--timeout' and rest:
            try:
                timeout = float(rest.pop(0))
            except ValueError:
                timeout = -1
            if not timeout > 0:
                err('hapctl raw: --timeout needs a positive number of seconds')
                return 1
        elif opt == '--':
            break
        else:
            err('hapctl raw: unknown option %s' % opt)
            return 1
    if len(rest) != 1:
        err('Usage: hapctl.py [--socket PATH] raw [--worker] [--expect-empty] '
            '[--timeout S] COMMAND')
        return 1
    try:
        if worker or expect_empty:
            raw_write(ctx.cli(rest[0], worker=worker, expect_empty=expect_empty,
                              timeout=timeout))
        else:
            raw_write(hcc.cli_send(rest[0], ctx.socket,
                                   timeout if timeout is not None else hcc.DEFAULT_CLI_TIMEOUT))
    except hcc.HaproxyCliError as e:
        err('ERROR: %s' % e)
        return 1
    return 0


COMMANDS = {'clear-ip': cmd_clear_ip, 'blocked-ips': cmd_blocked_ips, 'raw': cmd_raw}


def main(argv):
    prog = 'hapctl.py'
    socket_path = None
    args = list(argv)
    while args and args[0] in ('--prog', '--socket'):
        if len(args) < 2:
            break
        opt, val = args.pop(0), args.pop(0)
        if opt == '--prog':
            prog = val
        else:
            socket_path = val
    if not args or args[0] not in COMMANDS:
        err(__doc__.split('\n\n', 2)[2].split('\nExit codes')[0].rstrip())
        return 2 if args else 1
    return COMMANDS[args[0]](Ctx(prog, socket_path), args[1:])


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
