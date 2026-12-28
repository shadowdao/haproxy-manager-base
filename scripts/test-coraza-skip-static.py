#!/usr/bin/env python3
"""HAPROXY_CORAZA_SKIP_STATIC: which requests are not sent to Coraza.

Off (the default) renders the same config as before. On, only a plain static
file request skips the SPOE call; every other request is inspected. The
behaviour table runs on the real haproxy binary, using the normalisation and
skip lines verbatim from the rendered listener.

    python3 scripts/test-coraza-skip-static.py
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
sys.path.insert(0, MODULE_DIR)
import haproxy_manager as hm  # noqa: E402

HAPROXY = shutil.which('haproxy')


def render(**kw):
    args = dict(crt_path='/certs', coraza_spoe_backend='127.0.0.1:9000')
    args.update(kw)
    return hm.template_env.get_template('hap_listener.tpl').render(**args)


def live_lines(cfg):
    return [l.strip() for l in cfg.splitlines()
            if l.strip() and not l.lstrip().startswith('#')]


class Template(unittest.TestCase):

    def test_off_is_the_unchanged_config(self):
        off = render(coraza_skip_static=False)
        self.assertEqual(off, render())
        self.assertNotIn('waf_static', off)
        self.assertNotIn('str(skip)', off)
        self.assertIn('http-request send-spoe-group coraza coraza-req', live_lines(off))

    def test_without_the_waf_the_switch_renders_nothing(self):
        self.assertEqual(render(coraza_spoe_backend=None, coraza_skip_static=True),
                         render(coraza_spoe_backend=None))

    def test_on_only_adds_the_skip_and_guards_the_spoe_call(self):
        off, on = live_lines(render()), live_lines(render(coraza_skip_static=True))
        send = 'http-request send-spoe-group coraza coraza-req'
        guarded = send + ' if !{ var(txn.waf_static) -m found }'
        self.assertIn(guarded, on)
        self.assertNotIn(send, on)
        added = [l for l in on if l not in off and l != guarded]
        self.assertTrue(added)
        for line in added:
            self.assertRegex(line, r'waf_static|str\(skip\)')

    def test_head_is_measured_as_received(self):
        lines = live_lines(render(coraza_skip_static=True))
        measured = next(i for i, l in enumerate(lines)
                        if 'set-var(txn.waf_head_len)' in l)
        for needle in ('http-request normalize-uri', 'http-request del-header',
                       'http-request set-path'):
            self.assertLess(measured, next(i for i, l in enumerate(lines)
                                           if l.startswith(needle)), needle)

    def test_edge_blocks_and_limits_run_before_the_skip(self):
        lines = live_lines(render(coraza_skip_static=True, suspension_enabled=True))
        first = next(i for i, l in enumerate(lines) if 'set-var(txn.waf_static) ' in l)
        for needle in ('is_blocked', 'deny_status 429', 'multipart-without-content-length'):
            self.assertLess(next(i for i, l in enumerate(lines) if needle in l), first, needle)


class EnvVar(unittest.TestCase):

    def generate(self, value):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: os.path.join(tmp, name.lower()) for name in (
                'DB_FILE', 'HAPROXY_CONFIG_PATH', 'HAPROXY_BACKUP_PATH',
                'CLUSTER_SECRET_PATH', 'HAPROXY_SOCKET_PATH',
                'BLOCKED_IPS_MAP_PATH', 'BLOCKED_IPS_MAP_BACKUP_PATH',
                'ROUTED_HOSTS_PATH', 'ROUTED_HOSTS_BACKUP_PATH',
                'ROUTED_WILDCARDS_PATH', 'ROUTED_WILDCARDS_BACKUP_PATH',
                'CORAZA_SPOE_CONFIG_PATH', 'CORAZA_SPOE_BACKUP_PATH')}
            with mock.patch.multiple(hm, SSL_CERTS_DIR='/certs',
                                     create_backup=lambda *a, **kw: (True, 'unavailable'),
                                     reload_haproxy_safely=lambda *a, **kw: (True, 'stubbed'),
                                     **paths), \
                    mock.patch.dict(os.environ):
                os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = '127.0.0.1:9000'
                os.environ.pop('HAPROXY_CORAZA_SKIP_STATIC', None)
                if value is not None:
                    os.environ['HAPROXY_CORAZA_SKIP_STATIC'] = value
                hm.init_db()
                hm.generate_config()
                with open(paths['HAPROXY_CONFIG_PATH']) as fh:
                    return fh.read()

    def test_off_by_default(self):
        for value in (None, '', '0', 'off', 'no', 'nonsense'):
            self.assertNotIn('waf_static', self.generate(value), value)

    def test_on(self):
        for value in ('1', 'true', 'YES', 'on'):
            self.assertIn('waf_static', self.generate(value), value)


# (request target, method, extra headers, body)
SKIPPED = [
    ('/wp-content/themes/a/style.css', 'GET', [], b''),
    ('/wp-content/themes/a/style.css?ver=6.5.2', 'GET', [], b''),
    ('/wp-content/themes/a/style.css?ver=', 'HEAD', [], b''),
    ('/wp-includes/js/jquery/jquery.min.js', 'GET', [], b''),
    ('/wp-content/uploads/2026/01/photo-300x200@2x.JPG', 'GET', [], b''),
    ('/wp-content/uploads/a.webp', 'GET', [('Cookie', 'a=b'), ('Range', 'bytes=0-1')], b''),
    ('/wp-content/fonts/x.woff2', 'GET', [], b''),
    # normalised before the check; the backend receives the normalised form
    ('//wp-content//a.css', 'GET', [], b''),
    ('/wp-content/%61.css', 'GET', [], b''),
    ('/wp-content/a.css', 'GET', [('X-Pad%d' % i, 'a' * 2000) for i in range(4)], b''),
]

INSPECTED = [(t, 'GET', [], b'') for t in (
    '/', '/index.php', '/wp-login.php', '/wp-content/a.php', '/wp-content/a.html',
    '/wp-content/a.json', '/wp-content/a.pdf', '/wp-content/a', '/wp-content/',
    '/blog/wp-content/a.css', '/WP-CONTENT/a.css', '/wp-content/a.CSS',
    '/wp-content/x.php/y.css', '/wp-content/x.PhP/y.css', '/wp-content/a.b/y.css',
    '/wp-content/x.php.css', '/wp-content/x.pHp5.jpg', '/wp-content/x.phar.png',
    '/wp-content/a.css/', '/wp-content/a.css.', '/wp-content/a..css',
    '/wp-content/.a.css', '/wp-content/.well/a.css', '/wp-content/a.css;x=1',
    '/wp-content/a.php;.css', '/wp-content/a%20b.css', '/wp-content/a%00.css',
    '/wp-content/a.php%00.css', '/wp-content/x.php%2Fy.css', '/wp-content/x.php%3F.css',
    '/wp-content/%252e%252e/a.css', '/wp-content/..%2f..%2fa.css', '/wp-content\\a.css',
    '/wp-content/..\\a.css', '/wp-content/../index.css', '/wp-content/%2e%2e/a.css',
    '/a.css?x=/wp-content/b.css', '/wp-content/a.css?x=1', '/wp-content/a.css?ver=1&x=1',
    '/wp-content/a.css?ver=1&ver=2', '/wp-content/a.css?ver=%27', '/wp-content/a.css?ver=1%20',
    "/wp-content/a.css?ver=1'", '/wp-content/a.css?VER=1', '/wp-content/a.css?ver=' + 'a' * 65,
    '/wp-content/a.css??ver=1', '/wp-content/a.php?ver=1', '/wp-content/a.css?')] + [
    ('/wp-content/a.css', 'POST', [('Content-Length', '0')], b''),
    ('/wp-content/a.css', 'OPTIONS', [], b''),
    ('/wp-content/a.css', 'PUT', [('Content-Length', '3')], b'a=1'),
    ('/wp-content/a.css', 'GET', [('Content-Length', '3')], b'a=1'),
    ('/wp-content/a.css', 'GET', [('Content-Length', '0')], b''),
    ('/wp-content/a.css', 'GET', [('Transfer-Encoding', 'chunked')], b'3\r\na=1\r\n0\r\n\r\n'),
    ('/wp-content/a.css', 'GET', [('Connection', 'upgrade'), ('Upgrade', 'websocket')], b''),
    # Too large a head to know that no body follows: headers, then path.
    ('/wp-content/a.css', 'GET', [('X-Pad%d' % i, 'a' * 2500) for i in range(5)], b''),
    ('/wp-content/' + 'a/' * 6200 + 'a.css', 'GET', [], b''),
    ('/wp-content/' + 'a/' * 3000 + 'a.css', 'GET', [('X-Pad%d' % i, 'a' * 2100) for i in range(3)], b''),
    # Bytes that are gone by the time the skip is decided still count:
    # merged slashes, and a header this edge strips.
    ('/' * 13000 + 'wp-content/a.css', 'GET', [], b''),
    ('/wp-content/a.css', 'GET', [('X-Forwarded-For', 'a' * 2600)] * 5, b''),
]


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAPROXY or os.environ.get('REQUIRE_REAL_HAPROXY'), 'no haproxy binary')
class Behaviour(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        assert HAPROXY, 'REQUIRE_REAL_HAPROXY set but no haproxy binary'
        rules = [l for l in live_lines(render(coraza_skip_static=True))
                 if l.startswith('http-request normalize-uri ')
                 or l.startswith('http-request del-header X-Forwarded-For ')
                 or l.startswith(('http-request set-var(txn.waf_url_len)',
                                  'http-request set-var(txn.waf_meth_len)',
                                  'http-request set-var(txn.waf_head_len)'))
                 or ('waf_static' in l and 'send-spoe-group' not in l)]
        cls.port = _free_port()
        cls.tmp = tempfile.TemporaryDirectory()
        cfg = os.path.join(cls.tmp.name, 'haproxy.cfg')
        with open(cfg, 'w') as fh:
            fh.write('global\n    expose-experimental-directives\n'
                     'defaults\n    mode http\n    timeout connect 2s\n'
                     '    timeout client 5s\n    timeout server 5s\n'
                     '    timeout http-request 3s\n'
                     'frontend t\n    bind 127.0.0.1:%d\n    option http-buffer-request\n'
                     '    acl from_trusted_proxy src 192.0.2.1\n    %s\n'
                     '    http-request return status 200 hdr x-waf skip if { var(txn.waf_static) -m found }\n'
                     '    http-request return status 200 hdr x-waf inspect\n'
                     % (cls.port, '\n    '.join(rules)))
        cls.proc = subprocess.Popen([HAPROXY, '-db', '-f', cfg],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', cls.port), timeout=1).close()
                return
            except OSError:
                if cls.proc.poll() is not None:
                    break
                time.sleep(0.05)
        raise AssertionError('haproxy did not start: %r' % cls.proc.stderr.read(4000))

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=10)
        cls.proc.stderr.close()
        cls.tmp.cleanup()

    def verdict(self, target, method, headers, body):
        head = '%s %s HTTP/1.1\r\nHost: site.example.com\r\n' % (method, target)
        head += ''.join('%s: %s\r\n' % h for h in headers)
        if not any(k == 'Connection' for k, _ in headers):
            head += 'Connection: close\r\n'
        with socket.create_connection(('127.0.0.1', self.port), timeout=5) as s:
            s.sendall(head.encode() + b'\r\n' + body)
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        low = data.lower()
        if b'x-waf: skip' in low:
            return 'skip'
        if b'x-waf: inspect' in low:
            return 'inspect'
        # Refused by HAProxy itself: the request reaches neither WAF nor site.
        return data.split(b'\r\n', 1)[0].decode()

    def test_skipped(self):
        for case in SKIPPED:
            with self.subTest(case=case):
                self.assertEqual(self.verdict(*case), 'skip')

    def test_never_skipped(self):
        for case in INSPECTED:
            with self.subTest(case=case):
                got = self.verdict(*case)
                self.assertNotEqual(got, 'skip')
                if got != 'inspect':
                    self.assertRegex(got, r'^HTTP/1\.1 (400|403) ')


if __name__ == '__main__':
    unittest.main()
