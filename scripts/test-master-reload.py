#!/usr/bin/env python3
"""Contract tests for VERIFIED HAProxy reloads (master_reload()).

Why this file exists
--------------------
On a production edge the manager logged "HAProxy reloaded successfully" three
times in ~9 s (a new site's config regen + certificate publish) while HAProxy's
master reported NO new worker: its only worker was 7 h old, the new
certificate was never loaded and the edge served the default cert. A manual
`echo reload | socat stdio /tmp/haproxy-cli` shortly after worked at once.

Every reload site treated socat's exit status 0 as success. The master CLI
answers a rejected reload in the response BODY and socat still exits 0, and
with socat's default `-t 0.5` a reload slower than half a second answers
NOTHING with exit 0. (Why the reloads at that time did not take is not proven;
back-to-back reloads are the likeliest candidate.)

What is pinned here
-------------------
master_reload() is the only way haproxy_manager sends `reload`. It serializes
reloads (threads + processes, flock), needs "Loading success." in the answer
AND `show proc` showing the master reload counter up and a new worker pid,
retries a rejected/unverified reload once, reports an explicit config refusal
as load_failed (no retry, the caller rolls back), falls back to the answer
only when `show proc` is unreadable (loudly), and never raises. The call sites
(reload_haproxy_safely(), GET /api/reload) and the shell twin
haproxy_master_reload() in scripts/cert-publish-lib.sh are driven against the
same fake master.

No HAProxy is needed: FakeMaster is a UNIX-socket server speaking the master
CLI (`show proc`, `reload`) with answers captured from a real HAProxy 3.2.28
master. Real `socat` is used (the code under test runs it). A small `socat`
wrapper on PATH redirects the hard-coded `/tmp/haproxy-cli` to the fake socket,
so the same tests can be run against an older haproxy_manager.py to show they
fail there:

    python3 scripts/test-master-reload.py
    HAPROXY_MANAGER_DIR=/some/other/tree python3 scripts/test-master-reload.py

Exit 77 (skip) when Flask/psutil or socat are not installed.
"""

import os
import re
import sys
import json
import time
import shutil
import logging
import tempfile
import textwrap
import threading
import subprocess
import socketserver
import unittest

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
SCRIPTS_DIR = os.path.join(MODULE_DIR, 'scripts')
LIB = os.path.join(SCRIPTS_DIR, 'cert-publish-lib.sh')

REAL_SOCAT = shutil.which('socat')
if not REAL_SOCAT:
    sys.stderr.write('SKIP: socat is not installed\n')
    raise SystemExit(77)

os.chdir(MODULE_DIR)
sys.path.insert(0, MODULE_DIR)
_LOG_DIR = tempfile.mkdtemp(prefix='haproxy-reload-test-logs-')
os.environ.setdefault('HAPROXY_STDERR_LOG', os.path.join(_LOG_DIR, 'haproxy-stderr.log'))
os.environ.pop('HAPROXY_API_KEY', None)
_real_file_handler = logging.FileHandler
logging.FileHandler = (
    lambda fn, *a, **kw: _real_file_handler(
        os.path.join(_LOG_DIR, os.path.basename(fn)), *a, **kw))
try:
    import haproxy_manager as hm
except ImportError as exc:  # pragma: no cover - environment problem
    sys.stderr.write(f'SKIP: cannot import haproxy_manager ({exc}); '
                     'pip install -r requirements.txt\n')
    raise SystemExit(77)
finally:
    logging.FileHandler = _real_file_handler

logging.getLogger('haproxy_manager').setLevel(logging.CRITICAL)

# --- answers captured from a real HAProxy 3.2.28 master (-W -db -S ...) -----
SHOW_PROC_HEADER = ('#<PID>          <type>          <reloads>       <uptime>        '
                    '<version>      \n')
SUCCESS_BODY = ('Success=1\n--\n'
                '[NOTICE]   (1) : Initializing new worker ({pid})\n'
                '[NOTICE]   (1) : Loading success.\n'
                '[NOTICE]   (1) : haproxy version is 3.2.28-4a1fa39\n'
                '[NOTICE]   (1) : path to executable is /usr/local/sbin/haproxy\n'
                '[WARNING]  (1) : Former worker ({old}) exited with code 0 (Exit)\n\n')
FAILURE_BODY = ('Success=0\n--\n'
                '[NOTICE]   (1) : Initializing new worker ({pid})\n'
                "[ALERT]    ({pid}) : config : parsing [/etc/haproxy/haproxy.cfg:11] : "
                "unknown keyword 'bogus_keyword' in 'frontend' section\n"
                '[ALERT]    ({pid}) : config : Fatal errors found in configuration.\n'
                '[WARNING]  (1) : Failed to load worker ({pid}) exited with code 1 (Exit)\n\n')
BUSY_BODY = 'Another reload is still in progress.\n'
# Verbatim from a real 3.2.31 master asked to reload while still loading.
BUSY_BODY_32 = 'Success=0\n--\nAnother reload is still in progress.\n\n'

# (socat rc, answer, verdict) -- shared by the Python and shell authority tests.
_STALE = SUCCESS_BODY.format(pid=7, old=6).replace(
    '--\n', '--\n[ALERT]    (6) : config : Fatal errors found in configuration.\n', 1)
AUTHORITY_CASES = (
    (0, SUCCESS_BODY.format(pid=7, old=6), 'ok'),
    (0, _STALE, 'ok'),                               # stale marker under Success=1
    (0, FAILURE_BODY.format(pid=7), 'load_failed'),
    (0, 'Success=0\n--\nSuccess=1\n[NOTICE] (1) : Loading success.\n', 'load_failed'),
    (0, BUSY_BODY_32, 'rejected'),
    (0, 'Success=1\n--\n', 'rejected'),
    (1, 'Success=1\n--\n[ALERT] x\n', 'rejected'),  # rc!=0: retry, never roll back
    (1, SUCCESS_BODY.format(pid=7, old=6), 'rejected'),
    (0, BUSY_BODY, 'rejected'),
    (0, '', 'rejected'),
    (0, '[ALERT] x\nFatal errors found in configuration.\n', 'load_failed'),
)


class FakeMaster:
    """A fake HAProxy master CLI on a UNIX socket.

    modes: a list consumed one per `reload`; the last one repeats.
      success       answer SUCCESS_BODY; counter +1, new worker (after worker_delay)
      load_failure  answer FAILURE_BODY; counter +1, failed +1, no new worker
      busy          answer BUSY_BODY (clean close -> socat exits 0)
      empty         close without answering (socat exits 0, empty body)
      no_increment  answer SUCCESS_BODY but never reload (the production case)
    show_proc: 'normal' or 'garbled'.
    """

    def __init__(self, path, modes=('success',), worker_delay=0.0,
                 answer_delay=0.0, show_proc='normal', hold=0.0, show_proc_delay=0.0):
        self.path = path
        self.modes = list(modes)
        self.worker_delay = worker_delay
        self.answer_delay = answer_delay
        self.hold = hold                  # time a reload is "in flight"
        self.show_proc_mode = show_proc
        self.show_proc_delay = show_proc_delay
        self.lock = threading.Lock()
        self.master_pid = 4242
        self.reloads = 15
        self.failed = 0
        self.workers = [5000]
        self.old_workers = []
        self.next_pid = 6000
        self.reloads_received = 0
        self.inflight = 0
        self.max_inflight = 0
        self.commands = []
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline().decode().strip()
                with fake.lock:
                    fake.commands.append(line)
                if line == 'show proc':
                    self.wfile.write(fake.render_show_proc().encode())
                elif line == 'reload':
                    self.wfile.write(fake.do_reload().encode())
                else:
                    self.wfile.write(b"Unknown command: '%s'\n" % line.encode())

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        self.server = Server(path, Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def render_show_proc(self):
        time.sleep(self.show_proc_delay)
        if self.show_proc_mode == 'garbled':
            return 'garbage that is not a show proc table\n'
        with self.lock:
            out = [SHOW_PROC_HEADER,
                   '%-15d master          %d [failed: %d]   3d12h00m00s     3.2.28-4a1fa39 \n'
                   % (self.master_pid, self.reloads, self.failed),
                   '# workers\n']
            out += ['%-15d worker          0               0d00h00m03s     3.2.28-4a1fa39 \n' % p
                    for p in self.workers]
            if self.old_workers:
                out.append('# old workers\n')
                out += ['%-15d worker          1               0d07h00m00s     3.2.28-4a1fa39 \n' % p
                        for p in self.old_workers]
            return ''.join(out) + '\n'

    def _spawn_worker(self, pid):
        with self.lock:
            self.reloads += 1
            self.old_workers = self.workers + self.old_workers
            self.workers = [pid]

    def do_reload(self):
        with self.lock:
            self.reloads_received += 1
            mode = self.modes.pop(0) if len(self.modes) > 1 else self.modes[0]
            self.inflight += 1
            self.max_inflight = max(self.max_inflight, self.inflight)
            pid = self.next_pid
            self.next_pid += 1
            old = self.workers[0] if self.workers else 0
        try:
            time.sleep(self.hold)
            time.sleep(self.answer_delay)
            if mode == 'success':
                if self.worker_delay:
                    threading.Timer(self.worker_delay, self._spawn_worker, (pid,)).start()
                else:
                    self._spawn_worker(pid)
                return SUCCESS_BODY.format(pid=pid, old=old)
            if mode == 'load_failure':
                with self.lock:
                    self.reloads += 1
                    self.failed += 1
                    self.old_workers = self.workers + self.old_workers
                    self.workers = []
                return FAILURE_BODY.format(pid=pid)
            if mode == 'busy':
                return BUSY_BODY
            if mode == 'empty':
                return ''
            if mode == 'no_increment':
                return SUCCESS_BODY.format(pid=pid, old=old)
            raise AssertionError('unknown mode %r' % mode)
        finally:
            with self.lock:
                self.inflight -= 1


SOCAT_WRAPPER = textwrap.dedent('''\
    #!/bin/sh
    # Test wrapper: redirect the hard-coded master socket to the fake one, then
    # run the REAL socat by absolute path (never via PATH: no recursion).
    i=0
    for a in "$@"; do
      [ "$a" = "/tmp/haproxy-cli" ] && a="$FAKE_MASTER_SOCKET"
      [ "$a" = "/var/run/haproxy.sock" ] && a="$FAKE_MASTER_SOCKET"
      set -- "$@" "$a"; i=$((i + 1))
    done
    shift "$i"
    exec {real} "$@"
''').format(real=REAL_SOCAT)


class MasterFixture(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='haproxy-reload-test-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock = os.path.join(self.tmp, 'master.sock')
        self.lock = os.path.join(self.tmp, 'reload.lock')
        bindir = os.path.join(self.tmp, 'bin')
        os.makedirs(bindir)
        with open(os.path.join(bindir, 'socat'), 'w') as fh:
            fh.write(SOCAT_WRAPPER)
        os.chmod(os.path.join(bindir, 'socat'), 0o755)
        self.env = {
            'PATH': bindir + os.pathsep + os.environ['PATH'],
            'FAKE_MASTER_SOCKET': self.sock,
            'HAPROXY_MASTER_SOCKET': self.sock,
            'HAPROXY_RELOAD_LOCK': self.lock,
            'HAPROXY_RELOAD_RETRY_WAIT': '0.2',
            'HAPROXY_RELOAD_VERIFY_SECONDS': '2',
            'HAPROXY_RELOAD_TIMEOUT': '10',
        }
        saved_env = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)

        def restore_env():
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore_env)

        patches = {
            'HAPROXY_MASTER_SOCKET': self.sock,
            'HAPROXY_RELOAD_LOCK_PATH': self.lock,
            'HAPROXY_RELOAD_RETRY_WAIT': 0.2,
            'HAPROXY_RELOAD_VERIFY_SECONDS': 2,
            'HAPROXY_RELOAD_TIMEOUT': 10,
            # The old code preferred this path when it existed: make sure it
            # does not, so it falls through to /tmp/haproxy-cli (-> wrapper).
            'HAPROXY_SOCKET_PATH': os.path.join(self.tmp, 'no-stats.sock'),
            'is_process_running': lambda name: True,
        }
        for name, value in patches.items():
            missing = object()
            old = getattr(hm, name, missing)
            setattr(hm, name, value)
            self.addCleanup(
                (lambda n, o: (lambda: hm.__dict__.pop(n, None) if o is missing
                               else setattr(hm, n, o)))(name, old))
        if hasattr(hm, '_last_verified_reload_sent_at'):
            hm._last_verified_reload_sent_at = 0.0

        real_open = open

        def redirecting_open(path, *a, **kw):
            if isinstance(path, str) and path.startswith('/var/log/'):
                path = os.path.join(self.tmp, os.path.basename(path))
            return real_open(path, *a, **kw)
        hm.open = redirecting_open
        self.addCleanup(lambda: hm.__dict__.pop('open', None))
        self.master = None

    def start_master(self, **kw):
        self.master = FakeMaster(self.sock, **kw)
        self.addCleanup(self.master.close)
        return self.master

    def reload(self, **kw):
        self.assertTrue(hasattr(hm, 'master_reload'),
                        'haproxy_manager has no master_reload(): every reload is '
                        'still judged by socat\'s exit status')
        kw.setdefault('lock_wait', 30)
        return hm.master_reload(**kw)


# ---------------------------------------------------------------------------
class TestShowProcParser(unittest.TestCase):

    def parse(self, text):
        self.assertTrue(hasattr(hm, 'parse_master_show_proc'), 'no show proc parser')
        return hm.parse_master_show_proc(text)

    def test_haproxy_32_format(self):
        p = self.parse(SHOW_PROC_HEADER
                       + '226300          master          16 [failed: 2]  3d12h00m00s  3.2.28\n'
                       + '# workers\n'
                       + '231877          worker          0               0d00h00m03s  3.2.28\n'
                       + '# old workers\n'
                       + '231001          worker          1               0d07h00m00s  3.2.28\n')
        self.assertEqual((p.master_pid, p.reloads, p.failed), (226300, 16, 2))
        self.assertEqual(p.workers, (231877,))
        self.assertEqual(p.old_workers, (231001,))

    def test_reload_column_found_from_the_header(self):
        """Older releases had a <relative PID> column before <reloads>."""
        p = self.parse('#<PID>  <type>  <relative PID>  <reloads>  <uptime>  <version>\n'
                       '33  master  0  7  0d00h00m10s  2.4.0\n'
                       '# workers\n'
                       '34  worker  1  0  0d00h00m05s  2.4.0\n')
        self.assertEqual((p.master_pid, p.reloads), (33, 7))
        self.assertEqual(p.workers, (34,))

    def test_failed_reload_leaves_no_current_worker(self):
        """MEASURED on 3.2.28: after a refused reload the serving worker is
        listed under `# old workers` and `# workers` is empty."""
        p = self.parse(SHOW_PROC_HEADER
                       + '1   master  2 [failed: 1]   0d00h00m07s  3.2.28\n# workers\n'
                       + '# old workers\n84  worker  1  0d00h00m06s  3.2.28\n')
        self.assertEqual((p.reloads, p.failed, p.workers, p.old_workers), (2, 1, (), (84,)))

    def test_unparsable_is_none_never_a_guess(self):
        for text in ('', None, 'garbage\n', "Unknown command: 'show'\n",
                     SHOW_PROC_HEADER + '1 master x [failed: 0]\n',
                     SHOW_PROC_HEADER + '# workers\n5000 worker 0 0d 3.2\n'):
            self.assertIsNone(self.parse(text), repr(text))


# ---------------------------------------------------------------------------
class TestMasterReload(MasterFixture):

    def test_success_is_verified_from_show_proc(self):
        m = self.start_master()
        r = self.reload()
        self.assertTrue(r.ok, r.message)
        self.assertEqual(r.verified, 'show-proc')
        self.assertEqual(m.reloads_received, 1)
        self.assertIn('15 -> 16', r.message)

    def test_load_failure_in_the_body_is_a_failure_and_not_retried(self):
        m = self.start_master(modes=['load_failure'])
        r = self.reload()
        self.assertFalse(r.ok)
        self.assertTrue(r.load_failed)
        self.assertEqual(m.reloads_received, 1, 'a refused config must not be retried')
        self.assertIn('Fatal errors', r.message)

    def test_busy_answer_with_clean_exit_is_a_failure(self):
        """THE false-success case: rejected in the body, socat exits 0."""
        m = self.start_master(modes=['busy'])
        r = self.reload()
        self.assertFalse(r.ok, 'busy/rejected reload reported as success')
        self.assertFalse(r.load_failed, 'busy is not a config problem')
        self.assertEqual(m.reloads_received, 2, 'expected exactly one retry')
        self.assertIn('still in progress', r.message)

    def test_empty_answer_is_a_failure(self):
        m = self.start_master(modes=['empty'])
        r = self.reload()
        self.assertFalse(r.ok)
        self.assertEqual(m.reloads_received, 2)

    def test_busy_then_success_is_retried_once_and_succeeds(self):
        m = self.start_master(modes=['busy', 'success'])
        r = self.reload()
        self.assertTrue(r.ok, r.message)
        self.assertEqual((r.attempts, m.reloads_received), (2, 2))

    def test_success_answer_but_counter_never_moves_is_a_failure(self):
        """THE production case: HAProxy said nothing wrong, nothing reloaded."""
        m = self.start_master(modes=['no_increment'])
        r = self.reload(verify_seconds=0.6)
        self.assertFalse(r.ok, 'a reload that produced no new worker was reported ok')
        self.assertFalse(r.load_failed)
        self.assertEqual(m.reloads_received, 2)
        self.assertIn('no new worker', r.message)

    def test_slow_worker_start_is_waited_for(self):
        m = self.start_master(worker_delay=1.0)
        r = self.reload(verify_seconds=4)
        self.assertTrue(r.ok, r.message)
        self.assertEqual((r.verified, m.reloads_received), ('show-proc', 1))

    def test_slow_answer_is_read_in_full(self):
        """socat's default -t 0.5 returns an empty body for a reload slower than
        0.5 s (measured on 3.2.28); the answer must be waited for."""
        m = self.start_master(answer_delay=1.2)
        r = self.reload()
        self.assertTrue(r.ok, r.message)
        self.assertEqual(m.reloads_received, 1)

    def test_unparsable_show_proc_falls_back_to_the_body_loudly(self):
        self.start_master(show_proc='garbled')
        with self.assertLogs('haproxy_manager', level='ERROR') as logs:
            r = self.reload()
        self.assertTrue(r.ok, r.message)
        self.assertEqual(r.verified, 'body-only')
        self.assertTrue(any('could NOT be verified' in line for line in logs.output))

    def test_unparsable_show_proc_does_not_rescue_a_rejected_reload(self):
        self.start_master(show_proc='garbled', modes=['busy'])
        self.assertFalse(self.reload().ok)

    def test_missing_socket_never_raises(self):
        r = self.reload()   # no master started
        self.assertFalse(r.ok)
        self.assertFalse(r.load_failed)

    def test_concurrent_threads_are_serialized(self):
        m = self.start_master(hold=0.3)
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.reload()))
                   for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(len(results), 5)
        self.assertTrue(all(r.ok for r in results), results)
        self.assertEqual(m.max_inflight, 1, 'two reloads were in flight at once')
        self.assertLessEqual(m.reloads_received, 5)
        self.assertTrue(any(r.verified == 'show-proc' for r in results))

    def test_concurrent_processes_are_serialized(self):
        """Two gunicorn workers / the :8080 app / the cert scripts are separate
        processes: the flock must serialize them too (Python and shell)."""
        m = self.start_master(hold=0.5)
        runner = textwrap.dedent('''\
            import os, sys, json, logging
            os.chdir(sys.argv[1]); sys.path.insert(0, sys.argv[1])
            fh = logging.FileHandler
            logging.FileHandler = lambda fn, *a, **k: fh(os.path.join(sys.argv[2], os.path.basename(fn)), *a, **k)
            import haproxy_manager as hm
            r = hm.master_reload(lock_wait=60)
            print(json.dumps({"ok": r.ok, "verified": r.verified}))
        ''')
        procs = [subprocess.Popen([sys.executable, '-c', runner, MODULE_DIR, self.tmp],
                                  env=dict(os.environ), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
                 for _ in range(2)]
        procs.append(subprocess.Popen(
            ['bash', '-c', '. "$1"; haproxy_master_reload', '_', LIB],
            env=dict(os.environ, LOG_FILE=os.devnull), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True))
        outs = [p.communicate(timeout=120) for p in procs]
        for p, (out, err) in zip(procs[:2], outs[:2]):
            self.assertEqual(p.returncode, 0, err)
            self.assertTrue(json.loads(out.strip().splitlines()[-1])['ok'], out + err)
        self.assertEqual(procs[2].returncode, 0, outs[2])
        self.assertEqual(m.max_inflight, 1, 'reloads from different processes overlapped')

    def test_a_waiter_is_coalesced_onto_a_later_verified_reload(self):
        """The first caller takes the lock and is still reading `show proc`
        (0.4 s) when the second asks, so the first caller's reload is SENT
        after the second asked: the second must ride on it, not reload again."""
        m = self.start_master(show_proc_delay=0.4)
        first_result = []
        first = threading.Thread(target=lambda: first_result.append(self.reload()))
        first.start()
        time.sleep(0.1)          # first now holds the lock, reload not yet sent
        r = self.reload()
        first.join(30)
        self.assertTrue(first_result and first_result[0].ok)
        self.assertEqual(first_result[0].verified, 'show-proc')
        self.assertTrue(r.ok, r.message)
        self.assertEqual(r.verified, 'coalesced')
        self.assertEqual(m.reloads_received, 1)

    def test_a_reload_sent_before_the_request_is_not_coalesced(self):
        m = self.start_master()
        self.assertEqual(self.reload().verified, 'show-proc')
        self.assertEqual(self.reload().verified, 'show-proc')
        self.assertEqual(m.reloads_received, 2)

    def test_success_header_is_authoritative(self):
        """The `Success=N` header (first line of a real answer) decides; a
        stale marker logged under `Success=1` is not a refusal, and an
        unconfirmed Success=1 is 'rejected' (retry), never 'load_failed'
        (rollback). Same table as the shell test."""
        c = hm.classify_reload_answer
        for rc, body, want in AUTHORITY_CASES:
            self.assertEqual(c(rc, body)[0], want, (rc, body))

    def test_lock_wait_is_required(self):
        with self.assertRaises(TypeError):
            hm.master_reload()
        with self.assertRaises(TypeError):
            hm.master_reload(30)

    def test_invalid_lock_wait_env_means_holder_worst_case(self):
        for value in ('abc', '', '0', '-3'):
            os.environ['HAPROXY_RELOAD_LOCK_WAIT'] = value
            self.assertIsNone(hm._env_optional_seconds('HAPROXY_RELOAD_LOCK_WAIT'), value)
        os.environ['HAPROXY_RELOAD_LOCK_WAIT'] = '.5'
        self.assertEqual(hm._env_optional_seconds('HAPROXY_RELOAD_LOCK_WAIT'), 0.5)
        os.environ.pop('HAPROXY_RELOAD_LOCK_WAIT')

    def test_lock_wait_is_bounded_and_reported(self):
        """A caller that cannot get the lock gives up after lock_wait and says
        the reload was NOT sent (API handlers must not pile up on a hung
        master)."""
        m = self.start_master()
        holder = subprocess.Popen(['flock', self.lock, 'sleep', '5'])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        t0 = time.monotonic()
        r = self.reload(lock_wait=0.5)
        self.assertLess(time.monotonic() - t0, 3)
        self.assertFalse(r.ok)
        self.assertIn('NOT sent', r.message)
        self.assertEqual(m.reloads_received, 0)

    def test_default_lock_wait_covers_the_holder_worst_case(self):
        """Unset HAPROXY_RELOAD_LOCK_WAIT = wait as long as a holder can take,
        so a default waiter never gives up on a legitimately working holder."""
        self.assertGreater(hm._reload_holder_worst_case(60, 10, 2, 2), 2 * (60 + 10))
        if not os.environ.get('HAPROXY_RELOAD_LOCK_WAIT'):
            self.assertIsNone(hm.HAPROXY_RELOAD_LOCK_WAIT)

    def test_python_and_shell_pick_the_same_default_lock(self):
        env = dict(os.environ)
        env.pop('HAPROXY_RELOAD_LOCK', None)
        out = subprocess.run(['bash', '-c', '. "$1"; _hmr_lock_path', '_', LIB],
                             env=env, capture_output=True, text=True).stdout.strip()
        self.assertEqual(out, hm._default_reload_lock_path())

    def test_api_handlers_use_a_bounded_lock_wait(self):
        """Static: every master_reload() call in an API path passes a bound."""
        with open(os.path.join(MODULE_DIR, 'haproxy_manager.py')) as fh:
            src = fh.read()
        code = '\n'.join(l for l in src.split('# Initialize template engine', 1)[1].splitlines()
                         if not l.lstrip().startswith('#'))
        calls = re.findall(r'master_reload\(([^)]*)\)', code)
        self.assertTrue(calls)
        for args in calls:
            self.assertRegex(args, r'lock_wait=(?!None\b)\S',
                             'unbounded master_reload(%s) in an API path' % args)
        # No aliasing (`f = master_reload` / functools.partial(master_reload))
        # that would hide a call from the check above.
        self.assertEqual(re.findall(r'(?<!\w)master_reload\b(?!\()', code), [],
                         'master_reload referenced other than as a direct call')
        self.assertEqual(len(re.findall(r'master_reload\(attempts=1, lock_wait=10\)', src)), 2,
                         'IP block/unblock must try once with a short lock wait')


# ---------------------------------------------------------------------------
class TestReloadCallSites(MasterFixture):
    """reload_haproxy_safely() and GET /api/reload, old and new."""

    def setUp(self):
        super().setUp()
        etc = os.path.join(self.tmp, 'etc')
        os.makedirs(etc)
        paths = {}
        for name in ('HAPROXY_CONFIG_PATH', 'HAPROXY_BACKUP_PATH', 'BLOCKED_IPS_MAP_PATH',
                     'BLOCKED_IPS_MAP_BACKUP_PATH', 'CORAZA_SPOE_CONFIG_PATH',
                     'CORAZA_SPOE_BACKUP_PATH', 'ROUTED_HOSTS_PATH',
                     'ROUTED_HOSTS_BACKUP_PATH', 'ROUTED_WILDCARDS_PATH',
                     'ROUTED_WILDCARDS_BACKUP_PATH'):
            paths[name] = os.path.join(etc, name.lower())
        for name, value in paths.items():
            if hasattr(hm, name):
                old = getattr(hm, name)
                setattr(hm, name, value)
                self.addCleanup(setattr, hm, name, old)
        self.write(hm.HAPROXY_BACKUP_PATH, 'OLD KNOWN-GOOD\n')
        self.write(hm.HAPROXY_CONFIG_PATH, 'NEW VALIDATED CONFIG\n')
        old_validate = hm.validate_haproxy_config
        hm.validate_haproxy_config = lambda: (True, None)
        self.addCleanup(setattr, hm, 'validate_haproxy_config', old_validate)

    def write(self, path, text):
        with open(path, 'w') as fh:
            fh.write(text)

    def read(self, path):
        with open(path) as fh:
            return fh.read()

    def test_safely_success_promotes_the_backup(self):
        self.start_master()
        ok, msg = hm.reload_haproxy_safely(backup_status='created')
        self.assertTrue(ok, msg)
        self.assertEqual(self.read(hm.HAPROXY_BACKUP_PATH), 'NEW VALIDATED CONFIG\n')

    def test_safely_body_only_succeeds_but_is_not_promoted(self):
        self.start_master(show_proc='garbled')
        ok, msg = hm.reload_haproxy_safely(backup_status='created')
        self.assertTrue(ok, msg)
        self.assertEqual(self.read(hm.HAPROXY_BACKUP_PATH), 'OLD KNOWN-GOOD\n',
                         'a reload show proc could not confirm was promoted to known-good')

    def test_safely_busy_is_a_failure_without_rollback_or_promotion(self):
        m = self.start_master(modes=['busy'])
        ok, msg = hm.reload_haproxy_safely(backup_status='created')
        self.assertFalse(ok, 'reload_haproxy_safely() reported a rejected reload as '
                             'success: %s' % msg)
        self.assertEqual(self.read(hm.HAPROXY_CONFIG_PATH), 'NEW VALIDATED CONFIG\n',
                         'a validated config was rolled back for a busy master')
        self.assertEqual(self.read(hm.HAPROXY_BACKUP_PATH), 'OLD KNOWN-GOOD\n',
                         'an unverified config was promoted to known-good')
        self.assertEqual(m.reloads_received, 2)

    def test_safely_counter_never_moves_is_a_failure(self):
        """The production case through the real caller (generate_config())."""
        self.start_master(modes=['no_increment'])
        ok, msg = hm.reload_haproxy_safely(backup_status='created')
        self.assertFalse(ok, 'reload with no new worker reported as success: %s' % msg)
        self.assertNotIn('reloaded successfully', msg)
        self.assertEqual(self.read(hm.HAPROXY_BACKUP_PATH), 'OLD KNOWN-GOOD\n')
        self.assertEqual(self.read(hm.HAPROXY_CONFIG_PATH), 'NEW VALIDATED CONFIG\n')

    def test_safely_load_failure_rolls_back_and_reloads_the_old_config(self):
        m = self.start_master(modes=['load_failure', 'success'])
        ok, msg = hm.reload_haproxy_safely(backup_status='created')
        self.assertFalse(ok, 'a reload HAProxy refused was reported as success: %s' % msg)
        self.assertEqual(self.read(hm.HAPROXY_CONFIG_PATH), 'OLD KNOWN-GOOD\n',
                         'refused config was not rolled back')
        self.assertEqual(m.reloads_received, 2, 'restored config was not reloaded')
        self.assertNotIn('not verified', msg)

    def test_api_reload_reports_a_rejected_reload_as_failed(self):
        self.start_master(modes=['busy'])
        resp = hm.app.test_client().get('/api/reload')
        self.assertEqual(resp.status_code, 500, resp.get_data(as_text=True))
        self.assertEqual(resp.get_json()['status'], 'failed')

    def test_api_reload_success_shape_unchanged(self):
        self.start_master()
        resp = hm.app.test_client().get('/api/reload')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json(), {'status': 'success'})


# ---------------------------------------------------------------------------
class TestShellReloadHelper(MasterFixture):
    """haproxy_master_reload() in scripts/cert-publish-lib.sh."""

    def run_helper(self, **env):
        log = os.path.join(self.tmp, 'shell.log')
        p = subprocess.run(
            ['bash', '-c', '. "$1"; haproxy_master_reload', '_', LIB],
            env=dict(os.environ, LOG_FILE=log, **env), capture_output=True, text=True,
            timeout=120)
        return p.returncode, p.stdout + p.stderr

    def test_success(self):
        m = self.start_master()
        rc, out = self.run_helper()
        self.assertEqual(rc, 0, out)
        self.assertIn('verified', out)
        self.assertEqual(m.reloads_received, 1)

    def test_busy_is_a_failure(self):
        m = self.start_master(modes=['busy'])
        rc, out = self.run_helper()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(m.reloads_received, 2)

    def test_load_failure_is_not_retried(self):
        m = self.start_master(modes=['load_failure'])
        rc, out = self.run_helper()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(m.reloads_received, 1)

    def test_no_new_worker_is_a_failure(self):
        self.start_master(modes=['no_increment'])
        rc, out = self.run_helper()
        self.assertNotEqual(rc, 0, out)
        self.assertIn('no new worker', out)

    def test_slow_worker_and_slow_answer(self):
        self.start_master(worker_delay=0.8, answer_delay=1.0)
        rc, out = self.run_helper()
        self.assertEqual(rc, 0, out)

    def test_numeric_env_is_validated(self):
        script = ('. "$1"; for v in .5 0.5 2 "" abc -1 0 1e3 " 3"; do '
                  'printf "%s|" "$(_hmr_seconds "$v" 9)"; done')
        out = subprocess.run(['bash', '-c', script, '_', LIB], capture_output=True,
                             text=True).stdout
        self.assertEqual(out, '0.5|0.5|2|9|9|9|9|9|9|')

    def test_fractional_verify_window_is_honoured(self):
        self.start_master(modes=['no_increment'])
        t0 = time.monotonic()
        rc, out = self.run_helper(HAPROXY_RELOAD_VERIFY_SECONDS='.5')
        self.assertNotEqual(rc, 0, out)
        self.assertLess(time.monotonic() - t0, 6, 'sub-second verify window rounded up/ignored')

    def test_success_header_is_authoritative(self):
        script = '. "$1"; _haproxy_reload_verdict "$2" "$3"'
        for rc, body, want in AUTHORITY_CASES:
            out = subprocess.run(['bash', '-c', script, '_', LIB, body, str(rc)],
                                 capture_output=True, text=True).stdout.strip()
            self.assertEqual(out, want, (rc, body))

    def test_killed_script_does_not_leave_socat_holding_the_lock(self):
        self.start_master(hold=3)
        p = subprocess.Popen(['bash', '-c', '. "$1"; haproxy_master_reload', '_', LIB],
                             env=dict(os.environ, LOG_FILE=os.devnull),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.master.reloads_received == 0:
            time.sleep(0.05)
        self.assertEqual(self.master.reloads_received, 1, 'reload never sent')
        p.kill()                      # socat is still waiting on the 3 s answer
        p.wait()
        free = subprocess.run(['flock', '-n', self.lock, 'true'])
        self.assertEqual(free.returncode, 0,
                         'the reload lock is still held after the script was killed')

    def test_killed_during_pre_reload_show_proc_releases_the_lock(self):
        """Two levels: `pre=$(_haproxy_show_proc_summary)` is a subshell that
        runs its own `$(... socat)`; neither may keep the lock fd."""
        self.start_master(show_proc_delay=3)
        p = subprocess.Popen(['bash', '-c', '. "$1"; haproxy_master_reload', '_', LIB],
                             env=dict(os.environ, LOG_FILE=os.devnull),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and 'show proc' not in self.master.commands:
            time.sleep(0.05)
        self.assertIn('show proc', self.master.commands, 'show proc never sent')
        p.kill()                      # socat is still waiting on the 3 s answer
        p.wait()
        free = subprocess.run(['flock', '-n', self.lock, 'true'])
        self.assertEqual(free.returncode, 0,
                         'a subshell of the killed script still holds the reload lock')
        self.assertEqual(self.master.reloads_received, 0)

    def test_symlinked_lock_is_not_followed(self):
        target = os.path.join(self.tmp, 'victim')
        os.symlink(target, self.lock)
        self.start_master()
        rc, out = self.run_helper()
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(target), 'the lock symlink was followed')
        self.assertIn('symlink', out)

    def test_unparsable_show_proc_is_body_only_with_a_warning(self):
        self.start_master(show_proc='garbled')
        rc, out = self.run_helper()
        self.assertEqual(rc, 0, out)
        self.assertIn('could NOT be verified', out)


# ---------------------------------------------------------------------------
class TestNoUncheckedReloads(unittest.TestCase):
    """Static contract: nothing sends `reload` except the two helpers."""

    def test_python_sends_reload_only_through_master_reload(self):
        with open(os.path.join(MODULE_DIR, 'haproxy_manager.py')) as fh:
            src = fh.read()
        hits = [m.group(0) for m in re.finditer(r'.*reload.*\|\s*socat.*', src)]
        self.assertEqual(hits, [], 'unchecked `reload | socat` left in haproxy_manager.py')
        self.assertEqual(len(re.findall(r"_master_cli_send\('reload'", src)), 1)

    def test_scripts_send_reload_only_through_the_lib_helper(self):
        offenders = []
        for name in sorted(os.listdir(SCRIPTS_DIR)):
            if not name.endswith('.sh') or name == 'cert-publish-lib.sh':
                continue
            with open(os.path.join(SCRIPTS_DIR, name)) as fh:
                for n, line in enumerate(fh, 1):
                    code = line.split('#', 1)[0]
                    if re.search(r'reload.*\|\s*socat', code):
                        offenders.append('%s:%d: %s' % (name, n, line.strip()))
        self.assertEqual(offenders, [])


# ---------------------------------------------------------------------------
HAPROXY = shutil.which('haproxy')


class TestRealMaster(MasterFixture):
    """The same contract against a REAL `haproxy -W -db -S` master, so a
    HAProxy bump that changes the `show proc` / reload answer format fails the
    image build instead of silently degrading every reload to body-only."""

    def setUp(self):
        if not HAPROXY:
            # The image build sets REQUIRE_REAL_HAPROXY=1: there a missing or
            # PATH-hidden haproxy must FAIL, or this guard silently vanishes.
            if os.environ.get('REQUIRE_REAL_HAPROXY') == '1':
                self.fail('REQUIRE_REAL_HAPROXY=1 but no haproxy binary on PATH')
            self.skipTest('haproxy binary not installed (runs in the image build)')
        super().setUp()
        import socket as _socket
        s = _socket.socket()
        s.bind(('127.0.0.1', 0))
        self.port = s.getsockname()[1]
        s.close()
        self.cfg = os.path.join(self.tmp, 'haproxy.cfg')
        self.write_cfg(valid=True)
        self.stderr_log = open(os.path.join(self.tmp, 'haproxy.log'), 'ab')
        self.proc = subprocess.Popen(
            [HAPROXY, '-W', '-db', '-S', self.sock + ',level,admin', '-f', self.cfg],
            stdin=subprocess.DEVNULL, stdout=self.stderr_log, stderr=self.stderr_log,
            start_new_session=True)
        self.addCleanup(self._stop)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # `show proc` lists the worker before it is ready: a reload sent
            # then is answered "Another reload is still in progress".
            p = hm.master_show_proc()
            if p is not None and p.workers and \
                    hm._master_cli_send('@1 show info', 3)[1].startswith('Name:'):
                break
            time.sleep(0.1)
        else:
            self.fail('real haproxy worker never became ready')

    def _stop(self):
        import signal
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except OSError:
            pass
        self.proc.wait(10)
        self.stderr_log.close()

    def write_cfg(self, valid):
        body = ('global\n    maxconn 100\n\n'
                'defaults\n    mode http\n    timeout connect 1s\n'
                '    timeout client 5s\n    timeout server 5s\n\n'
                'frontend fe\n    bind 127.0.0.1:%d\n'
                '    http-request return status 200 content-type text/plain string ok\n'
                % self.port)
        if not valid:
            body += '\nthis-is-not-a-haproxy-keyword 1\n'
        with open(self.cfg, 'w') as fh:
            fh.write(body)

    def test_show_proc_parses(self):
        p = hm.master_show_proc()
        self.assertIsNotNone(p)
        self.assertEqual(p.master_pid, self.proc.pid)
        self.assertEqual(len(p.workers), 1)

    def test_good_reload_is_verified_by_show_proc(self):
        before = hm.master_show_proc()
        r = self.reload()
        self.assertTrue(r.ok, r.message)
        self.assertEqual(r.verified, 'show-proc', r.message)
        after = hm.master_show_proc()
        self.assertEqual(after.reloads, before.reloads + 1)
        self.assertNotIn(after.workers[0], before.all_worker_pids)

    def test_broken_config_is_load_failed_and_not_retried(self):
        before = hm.master_show_proc()
        self.write_cfg(valid=False)
        r = self.reload()
        self.assertFalse(r.ok, r.message)
        self.assertTrue(r.load_failed, r.message)
        after = hm.master_show_proc()
        self.assertEqual(after.reloads, before.reloads + 1, 'retried a refused config')
        self.write_cfg(valid=True)
        r = self.reload()
        self.assertEqual(r.verified, 'show-proc', r.message)

    def test_shell_helper_against_the_real_master(self):
        env = dict(os.environ, LOG_FILE=os.devnull)
        run = lambda: subprocess.run(['bash', '-c', '. "$1"; haproxy_master_reload', '_', LIB],
                                     env=env, capture_output=True, text=True, timeout=120)
        p = run()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('verified', p.stdout + p.stderr)
        self.write_cfg(valid=False)
        p = run()
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('config refused', p.stdout + p.stderr)


if __name__ == '__main__':
    print('testing haproxy_manager from: %s' % MODULE_DIR)
    unittest.main(verbosity=2)
