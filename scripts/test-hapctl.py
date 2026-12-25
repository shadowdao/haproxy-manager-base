#!/usr/bin/env python3
"""Tests for the runtime-API client (haproxy_cli_client.py, used by
haproxy_manager.haproxy_cli()) and the operator tool scripts/hapctl.py behind
clear-ip.sh, manage-blocked-ips.sh and show-edge-ip-rates.sh.

The defect (2026-12, same root cause as the verified-reload fix):
`_cli_send()` and the operator scripts ran `socat stdio <socket>`. socat's exit
status is 0 whatever HAProxy answered, and its default `-t 0.5` gives up half
a second after sending: a slower answer comes back EMPTY (or cut off) with
exit 0. HAProxy answers a successful MUTATION (`add map`, `del map`, `set
table`, ...) with nothing, so a slow worker turned every map mutation into a
silent false success. Larger -t/-T do not help: socat exits 0 on its own
timeout too (measured, socat 1.8.0.0). The client now reads to EOF (HAProxy
closes after each command) under a deadline and raises on the deadline.

Layout:
  * FakeCli: a fake MASTER CLI on a UNIX socket that routes `@1 <cmd>` /
    `@!<pid> <cmd>` to a fake worker (maps + `web` stick table), rejects bare
    worker commands like the real master, and can answer slowly, hang, or cut
    the answer off. Answers are byte-for-byte what HAProxy 3.2.26 sent.
  * TestOldCliSendWasBlind: RED proof -- the old socat `_cli_send` reports a
    slow/unanswered mutation as success and a cut-off `show map` as data; the
    new one raises.
  * TestTool*: hapctl.py through the shims (prefixing, error bodies, 'no such
    key', IPv4/IPv6 validation and command injection, lock, show-edge rates).
  * TestShimEquivalence: outputs/exit codes captured from the OLD scripts
    (git 8d9a4b8) against a real HAProxy 3.2.26 master, compared with the shims.
  * TestRealMasterTool: the shims against a real `haproxy -W -S` master
    (FAILS without haproxy when REQUIRE_REAL_HAPROXY=1, as in the image build).
"""

import fcntl
import logging
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
SCRIPTS = os.path.join(MODULE_DIR, 'scripts')
sys.path.insert(0, MODULE_DIR)

import haproxy_cli_client as hcc  # noqa: E402

_LOG_DIR = tempfile.mkdtemp(prefix='hapctl-test-logs-')
os.environ.setdefault('HAPROXY_STDERR_LOG', os.path.join(_LOG_DIR, 'haproxy-stderr.log'))
os.environ.pop('HAPROXY_API_KEY', None)
_real_fh = logging.FileHandler
logging.FileHandler = (lambda fn, *a, **kw: _real_fh(
    os.path.join(_LOG_DIR, os.path.basename(fn)), *a, **kw))
try:
    import haproxy_manager as hm  # noqa: E402
except ImportError as exc:  # pragma: no cover
    sys.stderr.write('SKIP: cannot import haproxy_manager (%s)\n' % exc)
    raise SystemExit(77)
finally:
    logging.FileHandler = _real_fh
logging.getLogger('haproxy_manager').setLevel(logging.CRITICAL)

REAL_SOCAT = shutil.which('socat')
HAPROXY = shutil.which('haproxy')

# `show proc` exactly as HAProxy 3.2.26 prints it.
SHOW_PROC = ('#<PID>          <type>          <reloads>       <uptime>        <version>      \n'
             '15              master          0 [failed: 0]   0d00h00m25s     3.2.26-1~bpo13+1\n'
             '# workers\n'
             '18              worker          0               0d00h00m25s     3.2.26-1~bpo13+1\n\n')
TABLE_HEADER = '# table: web, type: ip, size:100, used:%d\n'
TABLE_ROW = ('0x7f62fd686928: key=%s use=0 exp=599998 shard=0 conn_rate(10000)=0 '
             'conn_cur=0 http_req_rate(10000)=%d http_err_rate(30000)=0\n')
WEB_FIELDS = ('conn_rate', 'conn_cur', 'http_req_rate', 'http_err_rate')


def master_rejection(word):
    return ("Unknown command: '%s', but maybe one of the following ones is a better match:\n"
            "  show proc                               : show processes status\n"
            "  help [<command>]                        : list matching or all commands\n"
            "  quit                                    : disconnect\n\n" % word)


class FakeCli:
    """Fake HAProxy CLI. mode='master' (default; /tmp/haproxy-cli) or 'stats'
    (a plain stats socket: no `show proc`, `@1` rejected, worker commands bare).

    slow: {substring: seconds} delay before answering matching commands.
    hang: substrings whose command is never answered (connection held open).
    cutoff: substrings answered with only the first half, then held open.
    ignore_clear: `clear table` answers success but removes nothing.
    """

    def __init__(self, path, map_path, mode='master', slow=None, hang=(), cutoff=(),
                 ignore_clear=False):
        self.path, self.map_path, self.mode = path, map_path, mode
        self.slow, self.hang, self.cutoff = dict(slow or {}), tuple(hang), tuple(cutoff)
        self.ignore_clear = ignore_clear
        self.map = []                    # [(key, value)]
        self.table = {}                  # key -> http_req_rate
        self.commands = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        fake = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                line = self.rfile.readline().decode().rstrip('\n')
                with fake.lock:
                    fake.commands.append(line)
                if any(n in line for n in fake.hang):
                    fake.stop.wait(30)      # never answered, never applied
                    return
                answer = fake.answer(line)
                for needle, secs in fake.slow.items():
                    if needle in line:
                        time.sleep(secs)
                if any(n in line for n in fake.cutoff):
                    self.wfile.write(answer[:max(1, len(answer) // 2)].encode())
                    self.wfile.flush()
                    fake.stop.wait(30)
                    return
                try:
                    self.wfile.write(answer.encode())
                except BrokenPipeError:
                    pass                    # the client gave up (old socat -t 0.5)

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        self.server = Server(path, Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.stop.set()
        self.server.shutdown()
        self.server.server_close()

    # -- routing ---------------------------------------------------------
    def answer(self, line):
        m = re.match(r'^@!?(\d+) (.*)$', line)
        if self.mode == 'master':
            if line == 'show proc':
                return SHOW_PROC
            if m:
                return self.worker(m.group(2))
            return master_rejection(line.split(' ', 1)[0])
        if m or line.startswith('@'):
            return "Unknown command: '%s', but maybe ...\n\n" % line.split(' ', 1)[0]
        return self.worker(line)

    def worker(self, cmd):
        a = cmd.split()
        with self.lock:
            if a[:2] in (['add', 'map'], ['del', 'map'], ['clear', 'map'], ['show', 'map']):
                if len(a) < 3 or a[2] != self.map_path:
                    return 'Unknown map identifier. Please use #<id> or <file>.\n\n'
                if a[0] == 'add':
                    self.map.append((a[3], a[4]))
                    return '\n'
                if a[0] == 'del':
                    if not any(k == a[3] for k, _ in self.map):
                        return 'Key not found.\n\n'
                    self.map = [(k, v) for k, v in self.map if k != a[3]]
                    return '\n'
                if a[0] == 'clear':
                    self.map = []
                    return '\n'
                return ''.join('0x7f62fc4462%02x %s %s\n' % (i, k, v)
                               for i, (k, v) in enumerate(self.map)) + '\n'
            if a[1:3] == ['table', 'web']:
                key = a[4] if len(a) > 4 and a[3] == 'key' else None
                if key is not None and ':' in key:
                    return 'Invalid key\n\n'
                if a[0] == 'show':
                    if key is None:
                        return (TABLE_HEADER % len(self.table)
                                + ''.join(TABLE_ROW % (k, v) for k, v in self.table.items()) + '\n')
                    if key not in self.table:
                        return '\n'
                    return TABLE_HEADER % len(self.table) + TABLE_ROW % (key, self.table[key]) + '\n'
                if a[0] == 'clear' and key is not None:
                    if not self.ignore_clear:
                        self.table.pop(key, None)
                    return '\n'
                if a[0] == 'set' and key is not None:
                    field = a[5].split('.', 1)[1] if len(a) > 5 else ''
                    if field not in WEB_FIELDS:
                        return 'Unknown data type\n\n'
                    self.table[key] = int(a[6]) if field == 'http_req_rate' else 0
                    return '\n'
            return "Unknown command: '%s', but maybe ...\n\n" % a[0]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='hapctl-test-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.sock = os.path.join(self.tmp, 'master.sock')
        self.map = os.path.join(self.tmp, 'blocked_ips.map')
        self.lockfile = os.path.join(self.tmp, 'reload.lock')
        self.env = dict(os.environ, HAPROXY_MASTER_SOCKET=self.sock,
                        HAPROXY_BLOCKED_IPS_MAP=self.map,
                        HAPROXY_RELOAD_LOCK=self.lockfile, HAPROXY_SOCKET=self.sock,
                        HAPROXY_CLI_TIMEOUT='5', LC_ALL='C.UTF-8')
        self.fake = None

    def start(self, **kw):
        self.fake = FakeCli(self.sock, self.map, **kw)
        self.addCleanup(self.fake.close)
        return self.fake

    def run_script(self, name, *args, env=None, timeout=60):
        path = os.path.join(SCRIPTS, name)
        e = dict(self.env, **(env or {}))
        p = subprocess.run([path] + list(args), env=e, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def map_file(self):
        with open(self.map) as fh:
            return fh.read()


# ===========================================================================
# The transport: old socat _cli_send vs the new client
# ===========================================================================
def OLD_cli_send(command, socket_path, timeout):
    """haproxy_manager._cli_send() as it was at 8d9a4b8, verbatim."""
    proc = subprocess.run(
        ['socat', 'stdio', socket_path],
        input=command + '\n', capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise hm.HaproxyCliError(
            'socat failed talking to %s (exit %d): %s'
            % (socket_path, proc.returncode, (proc.stderr or '').strip()))
    return proc.stdout


class TestRegularFileAtStatsSocketPath(Fixture):

    def setUp(self):
        super().setUp()
        self.stray = os.path.join(self.tmp, 'haproxy.sock')
        with open(self.stray, 'w') as fh:
            fh.write('show servers state\nreload\n')
        for name, value in (('HAPROXY_SOCKET_PATH', self.stray),
                            ('HAPROXY_MASTER_SOCKET', self.sock)):
            self.addCleanup(setattr, hm, name, getattr(hm, name))
            setattr(hm, name, value)

    def test_runtime_commands_go_to_the_master_socket(self):
        self.start()
        hm.haproxy_cli('add map %s 192.0.2.10 1' % self.map, worker=True,
                       expect_empty=True)
        self.assertEqual(self.fake.map, [('192.0.2.10', '1')])
        with open(self.stray) as fh:
            self.assertEqual(fh.read(), 'show servers state\nreload\n')


class TestOldCliSendWasBlind(Fixture):
    """Drive hm.haproxy_cli() -- the function every runtime-map call site uses
    -- with the old and the new transport against the same slow fake."""

    def setUp(self):
        super().setUp()
        for name, value in (('HAPROXY_SOCKET_PATH', self.sock),):
            old = getattr(hm, name)
            setattr(hm, name, value)
            self.addCleanup(setattr, hm, name, old)
        real = hm._cli_send
        self.addCleanup(setattr, hm, '_cli_send', real)

    def use(self, send):
        hm._cli_send = send

    def add(self, timeout=None):
        return hm.haproxy_cli('add map %s 192.0.2.10 1' % self.map, worker=True,
                              expect_empty=True, timeout=timeout)

    @unittest.skipUnless(REAL_SOCAT, 'socat not installed')
    def test_OLD_slow_rejection_reads_as_success(self):
        """Worker answers 'Unknown map identifier' after 1.5 s: the old code
        got an empty body after socat's 0.5 s and called the mutation done."""
        self.start(slow={'add map': 1.5})
        self.fake.map_path = '/nope.map'          # the add WILL be rejected
        self.use(OLD_cli_send)
        self.assertEqual(self.add().strip(), '', 'old transport no longer blind?')

    def test_NEW_slow_rejection_is_an_error(self):
        self.start(slow={'add map': 1.5})
        self.fake.map_path = '/nope.map'
        self.use(hcc.cli_send)
        with self.assertRaises(hm.HaproxyCliError) as cm:
            self.add()
        self.assertIn('Unknown map identifier', str(cm.exception))
        self.assertNotIsInstance(cm.exception, hm.HaproxyCliTimeout)

    def test_NEW_slow_success_is_a_success(self):
        self.start(slow={'add map': 1.5})
        self.use(hcc.cli_send)
        self.assertEqual(self.add().strip(), '')
        self.assertEqual(self.fake.map, [('192.0.2.10', '1')])

    @unittest.skipUnless(REAL_SOCAT, 'socat not installed')
    def test_OLD_unanswered_mutation_reads_as_success(self):
        self.start(hang=('add map',))
        self.use(OLD_cli_send)
        self.assertEqual(self.add().strip(), '')

    def test_NEW_unanswered_mutation_raises_timeout_and_is_not_retried_bare(self):
        self.start(hang=('add map',))
        self.use(hcc.cli_send)
        t0 = time.monotonic()
        with self.assertRaises(hm.HaproxyCliTimeout) as cm:
            self.add(timeout=1)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(cm.exception.responses, (),
                         'a timeout must not look like an answer (e.g. "Key not found")')
        self.assertEqual([c for c in self.fake.commands if 'add map' in c],
                         ['@1 add map %s 192.0.2.10 1' % self.map])

    @unittest.skipUnless(REAL_SOCAT, 'socat not installed')
    def test_OLD_cut_off_show_map_reads_as_data(self):
        self.start(slow={'show map': 0.1}, cutoff=('show map',))
        self.fake.map = [('192.0.2.%d' % i, '1') for i in range(1, 50)]
        self.use(OLD_cli_send)
        out = hm.haproxy_cli('show map %s' % self.map, worker=True)
        self.assertLess(len(out.splitlines()), 49, 'old transport returned a cut-off answer')

    def test_NEW_cut_off_answer_raises_with_the_partial_text(self):
        self.start(cutoff=('show map',))
        self.fake.map = [('192.0.2.%d' % i, '1') for i in range(1, 50)]
        self.use(hcc.cli_send)
        with self.assertRaises(hm.HaproxyCliTimeout) as cm:
            hm.haproxy_cli('show map %s' % self.map, worker=True, timeout=1)
        self.assertTrue(cm.exception.partial.startswith('0x'))

    def test_runtime_map_helpers_report_a_timeout_as_failure(self):
        """add_ip_to_runtime_map() returns False (file+reload path enforces)."""
        self.start(hang=('add map',))
        self.use(hcc.cli_send)
        saved = hcc.DEFAULT_CLI_TIMEOUT
        hcc.DEFAULT_CLI_TIMEOUT = 1
        self.addCleanup(setattr, hcc, 'DEFAULT_CLI_TIMEOUT', saved)
        self.assertFalse(hm.add_ip_to_runtime_map('192.0.2.10'))

    def test_remove_ip_timeout_is_not_key_not_found(self):
        self.start(hang=('del map',))
        self.use(hcc.cli_send)
        saved = hcc.DEFAULT_CLI_TIMEOUT
        hcc.DEFAULT_CLI_TIMEOUT = 1
        self.addCleanup(setattr, hcc, 'DEFAULT_CLI_TIMEOUT', saved)
        self.assertFalse(hm.remove_ip_from_runtime_map('192.0.2.10'))

    def test_manager_names_still_point_at_the_shared_client(self):
        self.assertIs(hm.HaproxyCliError, hcc.HaproxyCliError)
        self.assertTrue(issubclass(hm.HaproxyCliTimeout, hm.HaproxyCliError))
        self.assertIs(hm._HAPROXY_CLI_ERROR_MARKERS, hcc.CLI_ERROR_MARKERS)


class TestCliSend(Fixture):
    def test_missing_socket_is_an_error_not_empty(self):
        with self.assertRaises(hcc.HaproxyCliError):
            hcc.cli_send('show proc', self.sock, 1)

    def test_line_breaks_are_refused_before_sending(self):
        self.start()
        for bad in ('show proc\nreload', 'show proc\r', 'a\0b'):
            with self.assertRaises(hcc.HaproxyCliError):
                hcc.cli_send(bad, self.sock, 1)
        self.assertEqual(self.fake.commands, [])

    def test_complete_answer_is_returned_verbatim(self):
        self.start()
        self.assertEqual(hcc.cli_send('show proc', self.sock, 5), SHOW_PROC)

    def test_stats_socket_falls_back_to_the_bare_command(self):
        self.start(mode='stats')
        out = hcc.haproxy_cli('show table web', socket_path=self.sock, worker=True)
        self.assertTrue(out.startswith('# table: web'))
        self.assertEqual(self.fake.commands, ['@1 show table web', 'show table web'])

    def test_master_socket_uses_the_at1_prefix_once(self):
        self.start()
        hcc.haproxy_cli('show table web', socket_path=self.sock, worker=True)
        self.assertEqual(self.fake.commands, ['@1 show table web'])

    def test_both_forms_rejected_raises_with_both_bodies(self):
        self.start()
        with self.assertRaises(hcc.HaproxyCliError) as cm:
            hcc.haproxy_cli('set table web key 192.0.2.1 data.gpc(13) 1',
                            socket_path=self.sock, worker=True, expect_empty=True)
        self.assertEqual(cm.exception.responses[0], 'Unknown data type')


# ===========================================================================
# The operator tool through its shims
# ===========================================================================
INJECTIONS = ('192.0.2.1;clear map %s', '192.0.2.1 1', '192.0.2.1\nclear table web',
              '192.0.2.1\r', ' 192.0.2.1', '192.0.2.1 ', '', '-h', '$(id)', '192.0.2.256',
              '192.0.2.1/33', '::1%eth0', '192.0.2.1;', 'key', '1.2.3', '0x7f.0.0.1',
              '192.0.2.1/24/1', '١.2.3.4')


class TestToolBlockedIps(Fixture):

    def test_block_persists_then_adds_with_at1(self):
        self.start()
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual((rc, out), (0, '\nBlocked IP: 192.0.2.10\n'), err)
        self.assertEqual(self.map_file(),
                         '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n192.0.2.10 1\n')
        self.assertEqual(self.fake.commands, ['@1 add map %s 192.0.2.10 1' % self.map])

    def test_block_is_idempotent_in_the_file_and_anchored(self):
        self.start()
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.100')
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual(self.map_file().count('192.0.2.10 1\n'), 1)
        self.assertIn('192.0.2.100 1\n', self.map_file())

    def test_block_after_a_line_without_newline_does_not_glue(self):
        self.start()
        with open(self.map, 'w') as fh:
            fh.write('# x\n198.51.100.1 1')
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual(self.map_file(), '# x\n198.51.100.1 1\n192.0.2.10 1\n')

    def test_block_cidr_and_ipv6(self):
        self.start()
        for ip in ('10.0.0.0/8', '2001:db8::1', '2001:db8::/32', '::ffff:192.0.2.1'):
            rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', ip)
            self.assertEqual(rc, 0, err)
        import ipaddress
        self.assertEqual([k for k, _ in self.fake.map],
                         ['10.0.0.0/8', '2001:db8::1', '2001:db8::/32',
                          str(ipaddress.ip_address('::ffff:192.0.2.1'))])

    def test_block_rejected_by_haproxy_fails_but_keeps_the_file(self):
        """Old: printed 'Unknown map identifier...' then 'Blocked IP', exit 0."""
        self.start()
        self.fake.map_path = '/etc/haproxy/other.map'
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual(rc, 1)
        self.assertNotIn('Blocked IP', out)
        self.assertIn('Unknown map identifier', err)
        self.assertIn('192.0.2.10 1', self.map_file())

    def test_block_slow_worker_succeeds_when_the_answer_comes(self):
        self.start(slow={'add map': 1.2})
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual((rc, out), (0, '\nBlocked IP: 192.0.2.10\n'), err)

    def test_block_unanswered_is_a_failure_not_a_success(self):
        self.start(hang=('add map',))
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10',
                                       env={'HAPROXY_CLI_TIMEOUT': '1'})
        self.assertEqual(rc, 1)
        self.assertNotIn('Blocked IP', out)
        self.assertIn('no complete answer', err)

    def test_unblock_missing_key_is_the_requested_end_state(self):
        self.start()
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '192.0.2.99')
        self.assertEqual((rc, out), (0, 'Key not found.\n\nUnblocked IP: 192.0.2.99\n'), err)

    def test_unblock_removes_file_line_and_runtime_entry(self):
        self.start()
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.100')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '192.0.2.10')
        self.assertEqual((rc, out), (0, '\nUnblocked IP: 192.0.2.10\n'), err)
        self.assertNotIn('192.0.2.10 1\n', self.map_file().replace('192.0.2.100 1\n', ''))
        self.assertEqual(self.fake.map, [('192.0.2.100', '1')])

    def test_unblock_other_rejection_fails(self):
        self.start()
        self.fake.map_path = '/etc/haproxy/other.map'
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '192.0.2.10')
        self.assertEqual(rc, 1)
        self.assertNotIn('Unblocked', out)

    def test_list_and_empty_list(self):
        self.start()
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'list')
        self.assertEqual((rc, out), (0, 'Currently blocked IPs:\n'))
        self.fake.map = [('192.0.2.10', '1'), ('10.0.0.0/8', '1')]
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'list')
        self.assertEqual((rc, out), (0, 'Currently blocked IPs:\n192.0.2.10\n10.0.0.0/8\n'))

    def test_list_rejection_is_an_error_not_help_text_as_ips(self):
        """Old: awk printed the 2nd word of every help line as an 'IP'."""
        self.start()
        self.fake.map_path = '/etc/haproxy/other.map'
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'list')
        self.assertEqual((rc, out), (1, 'Currently blocked IPs:\n'))
        self.assertIn('Unknown map identifier', err)

    def test_list_cut_off_is_an_error(self):
        self.start(cutoff=('show map',))
        self.fake.map = [('192.0.2.%d' % i, '1') for i in range(1, 30)]
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'list',
                                       env={'HAPROXY_CLI_TIMEOUT': '1'})
        self.assertEqual((rc, out), (1, 'Currently blocked IPs:\n'))

    def test_clear(self):
        self.start()
        self.fake.map = [('192.0.2.10', '1')]
        with open(self.map, 'w') as fh:
            fh.write('192.0.2.10 1\n')
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'clear')
        self.assertEqual((rc, out), (0, 'Clearing all blocked IPs...\n\nAll IPs unblocked\n'))
        self.assertEqual(self.fake.map, [])
        self.assertEqual(self.map_file(), '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n')

    def test_clear_rejected_still_clears_file_and_fails(self):
        self.start()
        self.fake.map_path = '/etc/haproxy/other.map'
        with open(self.map, 'w') as fh:
            fh.write('192.0.2.10 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'clear')
        self.assertEqual(rc, 1)
        self.assertNotIn('All IPs unblocked', out)
        self.assertNotIn('192.0.2.10', self.map_file())

    def test_blacklist_on_a_table_without_gpc_fails(self):
        """The web table stores no gpc: HAProxy answers 'Unknown data type'.
        Old: printed it, then 'Manually blacklisted', exit 0."""
        self.start()
        for sub in ('blacklist', 'unblacklist', 'auto-blacklist'):
            rc, out, err = self.run_script('manage-blocked-ips.sh', sub, '192.0.2.10')
            self.assertEqual((rc, out), (1, ''), sub)
            self.assertIn('Unknown data type', err)

    def test_threat_score_present_and_absent(self):
        self.start()
        self.fake.table['192.0.2.5'] = 3
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'threat-score', '192.0.2.5')
        self.assertEqual((rc, out), (0, 'Threat analysis for 192.0.2.5:\n'
                                        + TABLE_HEADER % 1 + TABLE_ROW % ('192.0.2.5', 3) + '\n'))
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'threat-score', '192.0.2.77')
        self.assertEqual((rc, out), (0, 'Threat analysis for 192.0.2.77:\n\n'))

    def test_stats_prints_no_fabricated_scores(self):
        self.start()
        self.fake.table['192.0.2.5'] = 3
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'stats')
        self.assertEqual((rc, out), (0, '=== HAProxy 3.0.11 Threat Intelligence Dashboard ===\n'
                                        + TABLE_HEADER % 1 + TABLE_ROW % ('192.0.2.5', 3)
                                        + '\n\n=== Top Threat Scores ===\n'))

    def test_invalid_ips_are_rejected_before_anything_is_sent(self):
        self.start()
        for sub in ('block', 'unblock', 'blacklist', 'unblacklist', 'auto-blacklist',
                    'threat-score'):
            for bad in INJECTIONS:
                if bad == '':
                    continue            # empty = the usage message, tested below
                bad = bad.replace('%s', self.map) if '%s' in bad else bad
                rc, out, err = self.run_script('manage-blocked-ips.sh', sub, bad)
                self.assertEqual(rc, 1, (sub, bad, out))
                self.assertIn('invalid IP', err, (sub, bad))
        self.assertEqual(self.fake.commands, [])
        self.assertNotIn('clear', self.map_file())

    def test_cidr_only_for_map_entries(self):
        self.start()
        rc, _, err = self.run_script('manage-blocked-ips.sh', 'threat-score', '10.0.0.0/8')
        self.assertEqual(rc, 1)
        self.assertIn('invalid IP', err)

    def test_stats_socket_fallback(self):
        self.start(mode='stats')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual((rc, out), (0, '\nBlocked IP: 192.0.2.10\n'), err)
        self.assertEqual(self.fake.commands,
                         ['@1 add map %s 192.0.2.10 1' % self.map,
                          'add map %s 192.0.2.10 1' % self.map])

    def test_block_waits_for_an_in_flight_reload(self):
        """The map change waits while master_reload() holds the reload lock."""
        self.start()
        fd = os.open(self.lockfile, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        released = []

        def release():
            time.sleep(1.0)
            released.append(time.monotonic())
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        threading.Thread(target=release).start()
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual(rc, 0, err)
        self.assertTrue(released, 'block did not wait for the reload lock')
        self.assertEqual(err, '')

    def test_lock_wait_is_bounded(self):
        self.start()
        fd = os.open(self.lockfile, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.addCleanup(os.close, fd)
        t0 = time.monotonic()
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10',
                                       env={'HAPCTL_LOCK_WAIT': '0.5'})
        self.assertLess(time.monotonic() - t0, 10)
        self.assertEqual(rc, 0, err)
        self.assertIn('going on without it', err)
        self.assertEqual(self.fake.map, [('192.0.2.10', '1')])

    def test_lock_file_is_not_written(self):
        self.start()
        with open(self.lockfile, 'w') as fh:
            fh.write('1700000000.000000\n')
        self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        with open(self.lockfile) as fh:
            self.assertEqual(fh.read(), '1700000000.000000\n')


class TestToolClearIp(Fixture):

    def test_present_key_is_cleared_with_clear_table(self):
        self.start()
        self.fake.table['192.0.2.5'] = 7
        rc, out, err = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual((rc, out), (0, 'Clearing IP 192.0.2.5 from stick-table...\n\n'
                                        'Successfully cleared 192.0.2.5 from the stick-table\n\n'
                                        'Checking if IP is still in table...\n'
                                        'Confirmed: IP 192.0.2.5 has been removed\n'), err)
        self.assertNotIn('192.0.2.5', self.fake.table)
        self.assertIn('@1 clear table web key 192.0.2.5', self.fake.commands)
        self.assertFalse(any(c.split()[1:2] == ['del'] for c in self.fake.commands))

    def test_no_such_key_is_success(self):
        self.start()
        rc, out, err = self.run_script('clear-ip.sh', '192.0.2.99')
        self.assertEqual(rc, 0, out + err)
        self.assertIn('Confirmed: IP 192.0.2.99 has been removed', out)

    def test_key_still_present_exits_1(self):
        """Old: 'Warning: ... still in the table' and exit 0."""
        self.start(ignore_clear=True)
        self.fake.table['192.0.2.5'] = 7
        rc, out, _ = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual(rc, 1)
        self.assertIn('Warning: IP 192.0.2.5 is still in the table', out)

    def test_ipv6_key_in_an_ip_table_is_reported_not_confirmed(self):
        self.start()
        rc, out, err = self.run_script('clear-ip.sh', '2001:db8::1')
        self.assertEqual(rc, 1)
        self.assertIn('Failed to clear 2001:db8::1', out)
        self.assertNotIn('Confirmed', out)
        self.assertIn('Invalid key', out + err)

    def test_substring_ip_does_not_count_as_present(self):
        """Old grep 'key=192.0.2.5' also matched key=192.0.2.55."""
        self.start()
        self.fake.table['192.0.2.55'] = 1
        rc, out, _ = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual(rc, 0, out)
        self.assertIn('192.0.2.55', self.fake.table)

    def test_slow_worker(self):
        self.start(slow={'clear table': 1.0, 'show table': 1.0})
        self.fake.table['192.0.2.5'] = 7
        rc, out, _ = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual(rc, 0, out)

    def test_unanswered_clear_is_not_success(self):
        self.start(hang=('clear table',))
        self.fake.table['192.0.2.5'] = 7
        rc, out, err = self.run_script('clear-ip.sh', '192.0.2.5',
                                       env={'HAPROXY_CLI_TIMEOUT': '1'})
        self.assertEqual(rc, 1)
        self.assertNotIn('Successfully', out)
        self.assertIn('no complete answer', err)

    def test_invalid_ip_and_injection(self):
        self.start()
        for bad in INJECTIONS + ('10.0.0.0/8',):
            if bad == '':
                continue
            rc, out, err = self.run_script('clear-ip.sh', bad)
            self.assertEqual(rc, 1, (bad, out))
            self.assertIn('invalid IP', err, bad)
        self.assertEqual(self.fake.commands, [])

    def test_no_worker_in_show_proc(self):
        self.start(mode='stats')
        rc, out, _ = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual((rc, out), (1, 'Error: Could not find HAProxy worker process\n'))


class TestToolRaw(Fixture):

    def test_raw_prints_any_complete_answer(self):
        self.start()
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, 'hapctl.py'), '--socket',
                            self.sock, 'raw', 'show table web'], capture_output=True,
                           text=True, env=self.env)
        self.assertEqual((p.returncode, p.stdout), (0, master_rejection('show')))

    def test_raw_expect_empty_and_timeout(self):
        self.start(hang=('clear table web key',))
        base = [sys.executable, os.path.join(SCRIPTS, 'hapctl.py'), 'raw']
        p = subprocess.run(base + ['--worker', '--expect-empty', '--timeout', '1',
                                   'clear table web key 192.0.2.1'],
                           capture_output=True, text=True, env=self.env)
        self.assertEqual(p.returncode, 1)
        self.assertIn('no complete answer', p.stderr)
        p = subprocess.run(base + ['--worker', '--expect-empty', 'set table web key 192.0.2.1 '
                                   'data.http_req_rate 0'], capture_output=True, text=True,
                           env=self.env)
        self.assertEqual((p.returncode, p.stdout), (0, '\n'), p.stderr)


class TestShowEdgeIpRates(Fixture):

    def test_rates_from_the_fake_master(self):
        self.start()
        self.fake.table['192.0.2.5'] = 9
        rc, out, err = self.run_script('show-edge-ip-rates.sh')
        self.assertEqual(rc, 0, err)
        self.assertRegex(out, r'192\.0\.2\.5\s+0\s+0\s+9\s+0')
        self.assertIn('(@1 show table web)', out)
        self.assertNotIn('socat', out)

    def test_slow_answer_is_read_in_full(self):
        self.start(slow={'show table': 1.2})
        self.fake.table['192.0.2.5'] = 9
        rc, out, err = self.run_script('show-edge-ip-rates.sh')
        self.assertEqual(rc, 0, err)
        self.assertIn('192.0.2.5', out)

    def test_cut_off_answer_fails_loudly(self):
        self.start(cutoff=('show table',))
        for i in range(40):
            self.fake.table['192.0.2.%d' % i] = i + 1
        rc, out, err = self.run_script('show-edge-ip-rates.sh', env={'HAPROXY_CLI_TIMEOUT': '1'})
        self.assertEqual(rc, 1)
        self.assertIn('no complete answer', err)
        self.assertNotIn('192.0.2.1 ', out)

    def test_stats_socket_fallback(self):
        self.start(mode='stats')
        self.fake.table['192.0.2.5'] = 9
        rc, out, err = self.run_script('show-edge-ip-rates.sh')
        self.assertEqual(rc, 0, err)
        self.assertIn('(show table web)', out)



# ===========================================================================
# Review round (db7bbd6): bounded API loops, lock scope, transport edges
# ===========================================================================
class ApiFixture(Fixture):
    """haproxy_manager endpoints against the fake, with a temp DB."""

    def setUp(self):
        super().setUp()
        import sqlite3
        self.db = os.path.join(self.tmp, 'cfg.db')
        with sqlite3.connect(self.db) as c:
            c.execute('CREATE TABLE blocked_ips (id INTEGER PRIMARY KEY, ip_address TEXT '
                      'UNIQUE NOT NULL, reason TEXT, blocked_at TIMESTAMP, blocked_by TEXT, '
                      'expiry_time TEXT)')
        patches = {'DB_FILE': self.db, 'HAPROXY_SOCKET_PATH': self.sock, 'API_KEY': None,
                   'BLOCKED_IPS_MAP_PATH': self.map,
                   'update_blocked_ips_map': lambda *a, **k: True,
                   'HAPROXY_CLI_API_TIMEOUT': 1}
        for name, value in patches.items():
            missing = object()
            old = getattr(hm, name, missing)
            setattr(hm, name, value)
            self.addCleanup((lambda n, o: (lambda: hm.__dict__.pop(n, None) if o is missing
                                           else setattr(hm, n, o)))(name, old))
        # Keep the red run (old code, no API budget) bounded too.
        saved = hcc.DEFAULT_CLI_TIMEOUT
        hcc.DEFAULT_CLI_TIMEOUT = 1
        self.addCleanup(setattr, hcc, 'DEFAULT_CLI_TIMEOUT', saved)
        real_open = open

        def redirecting_open(path, *a, **kw):
            if isinstance(path, str) and path.startswith('/var/log/'):
                path = os.path.join(self.tmp, os.path.basename(path))
            return real_open(path, *a, **kw)
        hm.open = redirecting_open
        self.addCleanup(lambda: hm.__dict__.pop('open', None))
        self.client = hm.app.test_client()

    def add_rows(self, ips, expired=False):
        import sqlite3
        with sqlite3.connect(self.db) as c:
            for ip in ips:
                c.execute('INSERT INTO blocked_ips (ip_address, expiry_time) VALUES (?, ?)',
                          (ip, '2000-01-01T00:00:00' if expired else None))


class TestApiLoopsStopOnFirstTimeout(ApiFixture):

    def test_sync_stops_after_the_first_timeout(self):
        self.start(hang=('add map',))
        ips = ['192.0.2.%d' % i for i in range(1, 7)]
        self.add_rows(ips)
        t0 = time.monotonic()
        r = self.client.post('/api/blocked-ips/sync')
        elapsed = time.monotonic() - t0
        adds = [c for c in self.fake.commands if 'add map' in c]
        self.assertEqual(len(adds), 1, 'kept sending after a timeout: %r' % adds)
        self.assertLess(elapsed, 4)
        self.assertEqual(r.status_code, 207, r.get_json())
        body = r.get_json()
        self.assertFalse(body['runtime_map_synced'])
        self.assertTrue(body.get('runtime_timeout'))

    def test_api_calls_use_the_short_budget(self):
        self.start(hang=('add map',))
        saved = hcc.DEFAULT_CLI_TIMEOUT
        hcc.DEFAULT_CLI_TIMEOUT = 30          # the operator-tool default
        self.addCleanup(setattr, hcc, 'DEFAULT_CLI_TIMEOUT', saved)
        t0 = time.monotonic()
        self.assertFalse(hm.add_ip_to_runtime_map('192.0.2.1'))
        self.assertLess(time.monotonic() - t0, 5)

    def test_clear_expired_stops_after_the_first_timeout(self):
        self.start(hang=('del map',))
        ips = ['192.0.2.%d' % i for i in range(1, 7)]
        self.add_rows(ips, expired=True)
        t0 = time.monotonic()
        r = self.client.post('/api/security/clear-expired')
        self.assertLess(time.monotonic() - t0, 4)
        dels = [c for c in self.fake.commands if 'del map' in c]
        self.assertEqual(len(dels), 1, dels)
        body = r.get_json()
        self.assertEqual(body['status'], 'partial', body)
        self.assertEqual(sorted(body['runtime_map_failures']), sorted(ips))
        self.assertEqual(sorted(body['cleared_ips']), sorted(ips))

    def test_clear_expired_runtime_calls_run_after_the_commit(self):
        import sqlite3
        self.start()
        self.add_rows(['192.0.2.1', '192.0.2.2'], expired=True)
        seen = []

        def probe(ip, *a, **kw):
            with sqlite3.connect(self.db, timeout=0) as c:
                try:
                    c.execute("INSERT INTO blocked_ips (ip_address) VALUES ('198.51.100.9')")
                    c.execute("DELETE FROM blocked_ips WHERE ip_address = '198.51.100.9'")
                    left = c.execute('SELECT COUNT(*) FROM blocked_ips WHERE ip_address IN '
                                     "('192.0.2.1','192.0.2.2')").fetchone()[0]
                    seen.append(('ok', left))
                except sqlite3.OperationalError as e:
                    seen.append(('locked', str(e)))
            return True
        old = hm.remove_ip_from_runtime_map
        hm.remove_ip_from_runtime_map = probe
        self.addCleanup(setattr, hm, 'remove_ip_from_runtime_map', old)
        r = self.client.post('/api/security/clear-expired')
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(seen, [('ok', 0), ('ok', 0)],
                         'runtime call ran inside the open SQLite write transaction')


class TestToolReviewFixes(Fixture):

    def test_lock_is_not_held_across_the_runtime_call(self):
        self.start(hang=('add map',))
        env = dict(self.env, HAPROXY_CLI_TIMEOUT='4')
        p = subprocess.Popen([os.path.join(SCRIPTS, 'manage-blocked-ips.sh'), 'block',
                              '192.0.2.10'], env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
        self.addCleanup(p.wait)
        deadline = time.monotonic() + 5
        while not any('add map' in c for c in self.fake.commands):
            self.assertLess(time.monotonic(), deadline, 'add map never sent')
            time.sleep(0.05)
        fd = os.open(self.lockfile, os.O_RDWR)
        self.addCleanup(os.close, fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fail('the reload lock is held while waiting for the runtime answer')
        fcntl.flock(fd, fcntl.LOCK_UN)
        self.assertIn('192.0.2.10 1', self.map_file())

    def test_adjacent_client_module_wins_over_haproxy_dir(self):
        src = open(os.path.join(SCRIPTS, 'hapctl.py')).read()
        head = src.split('import haproxy_cli_client as hcc')[0]
        code = ('import sys\n__file__ = %r\n' % os.path.join(SCRIPTS, 'hapctl.py')) + head + \
            '\nprint(sys.path[0])\n'
        p = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)
        self.assertEqual(p.stdout.strip(), MODULE_DIR, p.stderr)

    def test_connect_retries_while_the_backlog_is_full(self):
        srv = socket.socket(socket.AF_UNIX)
        srv.bind(self.sock)
        srv.listen(0)
        self.addCleanup(srv.close)
        fillers = []
        while True:                      # fill the accept backlog
            c = socket.socket(socket.AF_UNIX)
            c.setblocking(False)
            try:
                c.connect(self.sock)
                fillers.append(c)
            except BlockingIOError:
                c.close()
                break
            if len(fillers) > 64:
                self.skipTest('could not fill the AF_UNIX backlog')

        def drain():
            time.sleep(0.5)
            for f in fillers:
                f.close()
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                with conn:
                    data = conn.recv(100)
                    if data.startswith(b'show proc'):
                        conn.sendall(b'ok\n')
                        return
        threading.Thread(target=drain, daemon=True).start()
        self.assertEqual(hcc.cli_send('show proc', self.sock, 5), 'ok\n')

    def test_non_finite_timeout_env_is_ignored(self):
        for bad in ('inf', 'nan', '-inf', '1e999'):
            os.environ['HAPCTL_TEST_T'] = bad
            try:
                self.assertEqual(hcc._env_positive_float('HAPCTL_TEST_T', 30), 30.0, bad)
            finally:
                del os.environ['HAPCTL_TEST_T']

    def test_unblock_key_not_found_on_a_stats_socket(self):
        self.start(mode='stats')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '192.0.2.99')
        self.assertEqual((rc, out), (0, 'Key not found.\n\nUnblocked IP: 192.0.2.99\n'), err)

    def test_ips_are_canonicalised(self):
        self.start()
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '2001:0db8:0::1')
        self.assertEqual((rc, out), (0, '\nBlocked IP: 2001:db8::1\n'), err)
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '2001:db8::1')
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.map_file().count('2001:db8::1 1\n'), 1, self.map_file())
        self.assertNotIn('0db8', self.map_file())
        self.assertEqual({k for k, _ in self.fake.map}, {'2001:db8::1'})

    def test_unblock_matches_a_non_canonical_file_entry(self):
        self.start()
        self.fake.map = [('2001:0db8::1', '1')]   # what HAProxy loaded from the file
        with open(self.map, 'w') as fh:
            fh.write('# x\n2001:0db8::1 1\n192.0.2.7 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::1')
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.map_file(), '# x\n192.0.2.7 1\n')

    def test_zero_prefix_and_host_bits_are_refused(self):
        self.start()
        for bad in ('0.0.0.0/0', '::/0', '10.0.0.1/8', '2001:db8::1/32'):
            rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', bad)
            self.assertEqual(rc, 1, bad)
            self.assertIn('invalid IP', err, bad)
        self.assertEqual(self.fake.commands, [])

    def test_map_file_is_replaced_atomically_keeping_its_mode(self):
        self.start()
        with open(self.map, 'w') as fh:
            fh.write('# x\n192.0.2.7 1\n')
        os.chmod(self.map, 0o640)
        ino = os.stat(self.map).st_ino
        rc, _, err = self.run_script('manage-blocked-ips.sh', 'unblock', '192.0.2.7')
        self.assertEqual(rc, 0, err)
        st = os.stat(self.map)
        self.assertEqual(st.st_mode & 0o777, 0o640)
        self.assertNotEqual(st.st_ino, ino, 'rewritten in place, not replaced')
        self.assertEqual([f for f in os.listdir(self.tmp) if f.startswith('.blocked')], [])

    def test_bad_map_file_is_a_clean_error(self):
        self.start()
        with open(self.map, 'wb') as fh:
            fh.write(b'# \xff\xfe broken\n')
        for sub in ('block', 'unblock'):
            rc, out, err = self.run_script('manage-blocked-ips.sh', sub, '192.0.2.10')
            self.assertEqual(rc, 1, (sub, out, err))
            self.assertNotIn('Traceback', err)
            self.assertIn('Error:', err)
        os.remove(self.map)
        os.mkdir(self.map)
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'block', '192.0.2.10')
        self.assertEqual(rc, 1)
        self.assertNotIn('Traceback', err)
        self.assertEqual(self.fake.commands, [])

    def test_show_edge_honours_master_socket_env(self):
        self.start()
        self.fake.table['192.0.2.5'] = 9
        env = dict(self.env)
        env.pop('HAPROXY_SOCKET')
        p = subprocess.run([os.path.join(SCRIPTS, 'show-edge-ip-rates.sh')], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn('192.0.2.5', p.stdout)


class TestUnblockByteExactKeys(Fixture):
    """HAProxy 3.2.28 `del map` matches the key TEXT byte for byte (verified on
    a real ip map: file-loaded `2001:0db8::2` -> `del map ... 2001:db8::2` =
    'Key not found.'). FakeCli's del map compares text exactly, too."""

    def test_non_canonical_entry_is_removed_from_the_runtime_map(self):
        self.start()
        self.fake.map = [('2001:0db8::2', '1'), ('192.0.2.7', '1')]
        with open(self.map, 'w') as fh:
            fh.write('# x\n2001:0db8::2 1\n192.0.2.7 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::2')
        self.assertEqual((rc, out), (0, '\nUnblocked IP: 2001:db8::2\n'), err)
        self.assertEqual(self.fake.map, [('192.0.2.7', '1')], 'still blocked at runtime')
        self.assertEqual(self.map_file(), '# x\n192.0.2.7 1\n')

    def test_non_canonical_cidr_line(self):
        self.start()
        self.fake.map = [('10.0.0.1/8', '1')]
        with open(self.map, 'w') as fh:
            fh.write('10.0.0.1/8 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '10.0.0.0/8')
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.fake.map, [])

    def test_both_spellings_at_runtime_are_both_removed(self):
        self.start()
        self.fake.map = [('2001:0db8::2', '1'), ('2001:db8::2', '1')]
        with open(self.map, 'w') as fh:
            fh.write('2001:0db8::2 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::2')
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.fake.map, [])

    def test_expected_entry_missing_under_every_spelling_fails(self):
        self.start()
        with open(self.map, 'w') as fh:
            fh.write('2001:0db8::2 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::2')
        self.assertEqual(rc, 1, out)
        self.assertNotIn('Unblocked', out)
        self.assertIn('2001:0db8::2', err)
        self.assertEqual(self.map_file(), '')

    def test_plain_canonical_not_found_keeps_old_behaviour(self):
        self.start()
        with open(self.map, 'w') as fh:
            fh.write('2001:db8::2 1\n')
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::2')
        self.assertEqual((rc, out), (0, 'Key not found.\n\nUnblocked IP: 2001:db8::2\n'), err)

    def test_lock_wait_rejects_non_finite_values(self):
        sys.path.insert(0, SCRIPTS)
        import importlib
        hapctl = importlib.import_module('hapctl')
        for bad in ('inf', 'nan', '-1', 'x'):
            os.environ['HAPCTL_LOCK_WAIT'] = bad
            try:
                self.assertEqual(hapctl._lock_wait(), 30.0, bad)
            finally:
                del os.environ['HAPCTL_LOCK_WAIT']


class TestNoBareSocat(unittest.TestCase):
    def test_operator_scripts_and_cli_send_do_not_use_socat(self):
        for name in ('clear-ip.sh', 'manage-blocked-ips.sh', 'show-edge-ip-rates.sh'):
            with open(os.path.join(SCRIPTS, name)) as fh:
                code = [l for l in fh if not l.lstrip().startswith('#')]
            self.assertFalse([l for l in code if re.search(r'\|\s*socat\b', l)], name)
        import inspect
        self.assertNotIn('subprocess', inspect.getsource(hcc))
        self.assertIs(hm._cli_send, hcc.cli_send)


# ===========================================================================
# Shim equivalence: what the OLD scripts printed (git 8d9a4b8, run against a
# real HAProxy 3.2.26 master with SOCKET/MAP_FILE pointed at it, 2026-12-17),
# for every case where the old script was correct. Cases where the old script
# was WRONG (clear-ip's `del table`, rejected/slow mutations, blacklist on a
# table without gpc, stats' gawk-only awk under mawk) are pinned as failures
# in the tests above instead.
# ===========================================================================
OLD_USAGE = '''Usage: {prog} {{block|unblock|list|clear|blacklist|unblacklist|auto-blacklist|threat-score|stats}} [IP_ADDRESS]

HAProxy 3.0.11 Enhanced Security Commands:
  block IP         - Block IP via map file (immediate + persisted)
  unblock IP       - Unblock IP from map file
  blacklist IP     - Manual blacklist via GPC(13) array
  unblacklist IP   - Remove manual blacklist flag
  auto-blacklist IP - Auto-blacklist via GPC(14) array
  threat-score IP  - Show detailed threat analysis for IP
  list             - List all blocked IPs (map file)
  clear            - Clear all blocked IPs (map file)
  stats            - Show threat intelligence dashboard

Array-Based GPC Threat Matrix:
  gpc(0):  Authentication failures (401s)     × 10
  gpc(1):  Authorization failures (403s)      × 8
  gpc(3):  Scanner/Bot detection              × 12
  gpc(12): Repeat offender flag               × 25
  gpc(13): Manual blacklist flag              × 100
  gpc(14): Auto-blacklist candidate           × 50
'''

# (script, args, expected rc, expected stdout, expected map file or None)
OLD_GOLDEN = (
    ('manage-blocked-ips.sh', (), 1, OLD_USAGE, None),
    ('manage-blocked-ips.sh', ('bogus',), 1, OLD_USAGE, None),
    ('manage-blocked-ips.sh', ('block',), 1, 'Usage: {prog} block IP_ADDRESS\n', None),
    ('manage-blocked-ips.sh', ('unblock',), 1, 'Usage: {prog} unblock IP_ADDRESS\n', None),
    ('manage-blocked-ips.sh', ('threat-score',), 1, 'Usage: {prog} threat-score IP_ADDRESS\n', None),
    ('manage-blocked-ips.sh', ('block', '192.0.2.10'), 0, '\nBlocked IP: 192.0.2.10\n',
     '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n192.0.2.10 1\n'),
    ('manage-blocked-ips.sh', ('block', '192.0.2.10'), 0, '\nBlocked IP: 192.0.2.10\n',
     '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n192.0.2.10 1\n'),
    ('manage-blocked-ips.sh', ('list',), 0, 'Currently blocked IPs:\n192.0.2.10\n192.0.2.10\n', None),
    ('manage-blocked-ips.sh', ('unblock', '192.0.2.99'), 0,
     'Key not found.\n\nUnblocked IP: 192.0.2.99\n', None),
    ('manage-blocked-ips.sh', ('unblock', '192.0.2.10'), 0, '\nUnblocked IP: 192.0.2.10\n',
     '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n'),
    ('manage-blocked-ips.sh', ('list',), 0, 'Currently blocked IPs:\n', None),
    ('manage-blocked-ips.sh', ('clear',), 0, 'Clearing all blocked IPs...\n\nAll IPs unblocked\n',
     '# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n'),
    ('manage-blocked-ips.sh', ('threat-score', '192.0.2.77'), 0,
     'Threat analysis for 192.0.2.77:\n\n', None),
    ('clear-ip.sh', (), 1, 'Usage: {prog} <IP_ADDRESS>\nExample: {prog} 192.168.1.100\n', None),
    ('clear-ip.sh', ('a', 'b'), 1, 'Usage: {prog} <IP_ADDRESS>\nExample: {prog} 192.168.1.100\n', None),
)


def _norm(text):
    return re.sub(r'0x[0-9a-f]+', '0xPTR', re.sub(r'exp=\d+', 'exp=N', text))


class TestShimEquivalence(Fixture):
    """The golden sequence runs in order against ONE fake (state carries)."""

    def run_golden(self):
        for script, args, rc, stdout, mapfile in OLD_GOLDEN:
            prog = os.path.join(SCRIPTS, script)
            got_rc, got_out, err = self.run_script(script, *args)
            self.assertEqual((got_rc, got_out), (rc, stdout.format(prog=prog)),
                             '%s %s: %s' % (script, args, err))
            if mapfile is not None:
                self.assertEqual(self.map_file(), mapfile, (script, args))

    def test_golden_sequence_against_the_fake(self):
        self.start()
        self.run_golden()

    def test_threat_score_present_matches_old_format(self):
        self.start()
        self.fake.table['192.0.2.5'] = 0
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'threat-score', '192.0.2.5')
        old = ('Threat analysis for 192.0.2.5:\n'
               '# table: web, type: ip, size:100, used:2\n'
               '0x7f62fd686928: key=192.0.2.5 use=0 exp=599998 shard=0 conn_rate(10000)=0 '
               'conn_cur=0 http_req_rate(10000)=0 http_err_rate(30000)=0\n\n')
        self.assertEqual(rc, 0)
        self.assertEqual(_norm(out).replace('used:1', 'used:2'), _norm(old))

    def test_clear_ip_without_socket_matches_old(self):
        rc, out, _ = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual((rc, out), (1, 'Error: HAProxy socket not found at %s\n' % self.sock))


# ===========================================================================
# Real master
# ===========================================================================
class TestWorkerNotReady(unittest.TestCase):
    """A real 3.2 master answers this to `@1` commands while its worker loads."""

    def test_not_ready_answer_is_a_rejection_not_data(self):
        def send(command, socket_path, timeout):
            if command.startswith('@1 '):
                return "Can't find the target PID matching the prefix '@1'\n"
            return "Unknown command: 'show', but maybe one of the following ones is a better match:\n"
        with self.assertRaises(hcc.HaproxyCliError):
            hcc.haproxy_cli('show table web', socket_path='unused', worker=True, send=send)


class TestRealMasterTool(TestShimEquivalence):
    """The golden sequence and clear-ip against a REAL `haproxy -W -S` master."""

    def setUp(self):
        if not HAPROXY:
            if os.environ.get('REQUIRE_REAL_HAPROXY') == '1':
                self.fail('REQUIRE_REAL_HAPROXY=1 but no haproxy binary on PATH')
            self.skipTest('haproxy binary not installed (runs in the image build)')
        super().setUp()
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        with open(self.map, 'w') as fh:
            fh.write('# Blocked IPs - Format: <ip_or_cidr> 1 (one per line)\n')
        cfg = os.path.join(self.tmp, 'haproxy.cfg')
        with open(cfg, 'w') as fh:
            fh.write('global\n    maxconn 100\n\n'
                     'defaults\n    mode http\n    timeout connect 1s\n'
                     '    timeout client 5s\n    timeout server 5s\n\n'
                     'frontend fe\n    bind 127.0.0.1:%d\n'
                     '    http-request track-sc0 src table web\n'
                     '    http-request deny if { src,map_ip(%s,0) -m int gt 0 }\n'
                     '    http-request return status 200 content-type text/plain string ok\n\n'
                     'backend web\n'
                     '    stick-table type ip size 100 expire 10m store '
                     'conn_cur,conn_rate(10s),http_req_rate(10s),http_err_rate(30s)\n'
                     % (port, self.map))
        self.log = open(os.path.join(self.tmp, 'haproxy.log'), 'ab')
        self.proc = subprocess.Popen(
            [HAPROXY, '-W', '-db', '-S', self.sock + ',level,admin', '-f', cfg],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log,
            start_new_session=True)
        self.addCleanup(self._stop)
        # Send nothing to `@1` before the worker is ready: the master answers
        # "Can't find the target PID" and sometimes never closes that connection,
        # which used up the whole wait (seen natively 1 in 100 starts, and in
        # most starts under arm64 emulation). `show proc` lists a worker too early.
        deadline = time.monotonic() + 30
        while True:
            with open(self.log.name, errors='replace') as fh:
                text = fh.read()
            if 'Loading success.' in text:
                break
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.fail('real haproxy master never came up (exit status %r)\n%s'
                          % (self.proc.poll(), text[-2000:]))
            time.sleep(0.05)
        self.assertIn('# table: web', hcc.haproxy_cli('show table web', socket_path=self.sock, worker=True))

    def _stop(self):
        import signal
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except OSError:
            pass
        self.proc.wait(10)
        self.log.close()

    def test_golden_sequence_against_the_fake(self):
        self.run_golden()

    def test_threat_score_present_matches_old_format(self):
        hcc.haproxy_cli('set table web key 192.0.2.5 data.http_req_rate 0',
                        socket_path=self.sock, worker=True, expect_empty=True)
        hcc.haproxy_cli('set table web key 192.0.2.6 data.http_req_rate 0',
                        socket_path=self.sock, worker=True, expect_empty=True)
        rc, out, _ = self.run_script('manage-blocked-ips.sh', 'threat-score', '192.0.2.5')
        self.assertEqual(rc, 0)
        self.assertEqual(_norm(out), _norm(
            'Threat analysis for 192.0.2.5:\n'
            '# table: web, type: ip, size:100, used:2\n'
            '0x7f62fd686928: key=192.0.2.5 use=0 exp=599998 shard=0 conn_rate(10000)=0 '
            'conn_cur=0 http_req_rate(10000)=0 http_err_rate(30000)=0\n\n'))

    def test_clear_ip_against_the_real_master(self):
        hcc.haproxy_cli('set table web key 192.0.2.5 data.http_req_rate 4',
                        socket_path=self.sock, worker=True, expect_empty=True)
        rc, out, err = self.run_script('clear-ip.sh', '192.0.2.5')
        self.assertEqual(rc, 0, out + err)
        self.assertIn('Confirmed: IP 192.0.2.5 has been removed', out)
        rc, out, err = self.run_script('clear-ip.sh', '192.0.2.5')   # no such key
        self.assertEqual(rc, 0, out + err)
        rc, out, err = self.run_script('clear-ip.sh', '2001:db8::1')  # ip table
        self.assertEqual(rc, 1, out + err)
        self.assertIn('Invalid key', out + err)

    def test_blacklist_rejected_by_the_real_master(self):
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'blacklist', '192.0.2.5')
        self.assertEqual((rc, out), (1, ''))
        self.assertIn('Unknown data type', err)

    def test_show_edge_ip_rates_against_the_real_master(self):
        hcc.haproxy_cli('set table web key 192.0.2.5 data.http_req_rate 4',
                        socket_path=self.sock, worker=True, expect_empty=True)
        rc, out, err = self.run_script('show-edge-ip-rates.sh', '--all')
        self.assertEqual(rc, 0, err)
        self.assertIn('192.0.2.5', out)

    def test_clear_ip_without_socket_matches_old(self):
        pass  # covered offline

    def test_unblock_removes_a_non_canonical_runtime_entry(self):
        with open(self.map, 'a') as fh:
            fh.write('2001:0db8::2 1\n')
        hcc.haproxy_cli('add map %s 2001:0db8::2 1' % self.map, socket_path=self.sock,
                        worker=True, expect_empty=True)
        rc, out, err = self.run_script('manage-blocked-ips.sh', 'unblock', '2001:db8::2')
        self.assertEqual(rc, 0, out + err)
        body = hcc.cli_send('@1 show map %s' % self.map, self.sock, 5)
        self.assertNotIn('0db8', body, 'still blocked at runtime')


if __name__ == '__main__':
    print('testing hapctl from: %s' % MODULE_DIR)
    unittest.main(verbosity=2)
