#!/usr/bin/env python3
"""Regression tests for the secret-authenticated upstream proxy gate (proxy_auth.map).

Why this file exists
--------------------
Some upstream proxies cannot be trusted by address: a shared hosting server
that forwards one migrated site's visitors to this edge sends from the same
address as every other customer's scripts on that server. Listing it in
trusted_proxies.list would let any of them forge visitor IPs (rate limits,
IP blocks, the WAF and the wp-login protections all key on txn.real_ip).

proxy_auth.map lists "<source> <sha256 of a shared secret>". Such a source may
set X-Real-IP only with exactly one matching X-WHP-Proxy-Auth header, may never
set CF-Connecting-IP or X-Forwarded-For, and the secret header never travels
past the gate.

Running
-------
    python3 scripts/test-proxy-auth-gate.py
The end-to-end class needs the haproxy binary (always present in the image build).
"""

import hashlib
import http.client
import http.server
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
)
os.chdir(MODULE_DIR)
sys.path.insert(0, MODULE_DIR)

_LOG_DIR = tempfile.mkdtemp(prefix='haproxy-mgr-test-logs-')
_real_file_handler = logging.FileHandler
logging.FileHandler = (
    lambda filename, *a, **kw: _real_file_handler(
        os.path.join(_LOG_DIR, os.path.basename(filename)), *a, **kw)
)

import haproxy_manager as hm  # noqa: E402

SECRET = 'a' * 16 + 'test-secret-not-real' + 'b' * 28
SECRET_SHA = hashlib.sha256(SECRET.encode()).hexdigest()


def render_listener():
    return hm.template_env.get_template('hap_listener.tpl').render(
        crt_path='/etc/haproxy/certs', suspension_enabled=False,
        coraza_spoe_backend=None,
    )


class ProxyAuthStatic(unittest.TestCase):

    def setUp(self):
        self.cfg = render_listener()

    def idx(self, needle):
        self.assertIn(needle, self.cfg)
        return self.cfg.index(needle)

    def test_gate_present(self):
        self.assertIn('src,map_ip(/etc/haproxy/proxy_auth.map)', self.cfg)
        self.assertRegex(self.cfg, r'req\.fhdr_cnt\(X-WHP-Proxy-Auth\) eq 1')
        self.assertRegex(self.cfg, r'var\(txn\.pxauth_want\) -m len 64')

    def test_secret_header_removed_unconditionally_before_everything_else(self):
        line = re.search(r'^\s*http-request del-header X-WHP-Proxy-Auth\s*$', self.cfg, re.M)
        self.assertIsNotNone(line, 'X-WHP-Proxy-Auth must be deleted without any condition')
        pos = line.start()
        self.assertLess(pos, self.idx('set-var(txn.real_ip)'))
        for later in ('filter spoe', 'send-spoe-group', 'use_backend'):
            if later in self.cfg:
                self.assertLess(pos, self.cfg.index(later), later)
        # nothing may read the header except the one hashing rule above it
        uses = [m.start() for m in re.finditer(r'X-WHP-Proxy-Auth', self.cfg)]
        code_uses = [u for u in uses
                     if not self.cfg[self.cfg.rfind('\n', 0, u) + 1:u].lstrip().startswith('#')]
        self.assertTrue(all(u <= line.end() for u in code_uses), 'header used after its removal')

    def test_only_x_real_ip_is_unlocked(self):
        self.assertRegex(self.cfg, r'del-header X-Real-IP\s+if !from_trusted_proxy !pxauth_ok')
        for h in ('CF-Connecting-IP', 'X-Forwarded-For'):
            m = re.search(r'del-header %s\s+if ([^\n]*)' % re.escape(h), self.cfg)
            self.assertIsNotNone(m, h)
            self.assertNotIn('pxauth', m.group(1), '%s must never be unlocked by the secret' % h)

    def test_x_real_ip_from_secret_must_be_single_parseable_public(self):
        for cond in ('!pxauth_xri_single', '!pxauth_xri_parses', 'pxauth_xri_private'):
            self.assertRegex(self.cfg, r'del-header X-Real-IP\s+if !from_trusted_proxy %s\n' % cond)
        self.assertRegex(self.cfg, r'acl pxauth_xri_private req\.hdr_ip\(X-Real-IP\)[^\n]* 127\.0\.0\.0/8 ')

    def test_unparseable_header_falls_back_to_src(self):
        fb = self.idx('set-var(txn.real_ip) src if !{ var(txn.real_ip) -m found }')
        self.assertLess(self.idx('set-var(txn.real_ip) src if !has_cf_connecting_ip'), fb)
        self.assertLess(fb, self.idx('http-request track-sc0 var(txn.real_ip)'))

    def test_gate_precedes_strips_and_real_ip(self):
        self.assertLess(self.idx('acl pxauth_ok'), self.idx('del-header X-Real-IP'))
        self.assertLess(self.idx('del-header X-Real-IP'), self.idx('set-var(txn.real_ip)'))

    def test_startup_seeds_an_empty_root_only_map(self):
        with open('scripts/start-up.sh') as fh:
            s = fh.read()
        self.assertIn('/etc/haproxy/proxy_auth.map', s)
        self.assertIn('chmod 0600 /etc/haproxy/proxy_auth.map', s)
        self.assertNotRegex(s, r'cp [^\n]*proxy_auth\.map', 'never overwrite operator data')


class _Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = json.dumps({
            'real_ip': self.headers.get('X-Test-Real-IP'),
            'auth_header': self.headers.get_all('X-WHP-Proxy-Auth') or [],
        }).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _gate(listener, trusted_list, auth_map):
    keep = []
    for line in listener.splitlines():
        s = line.strip()
        if (s.startswith('acl from_trusted_proxy ') or 'pxauth' in s
                or s == 'http-request del-header X-WHP-Proxy-Auth'
                or (s.startswith('http-request del-header ') and 'from_trusted_proxy' in s)
                or re.match(r'acl has_(cf_connecting_ip|x_real_ip|x_forwarded_for) ', s)
                or s.startswith('http-request set-var(txn.real_ip) ')):
            keep.append('    ' + s)
    text = '\n'.join(keep)
    text = re.sub(r'(acl from_trusted_proxy src)(?: -f \S+)+', r'\1 -f ' + trusted_list, text)
    return text.replace('/etc/haproxy/proxy_auth.map', auth_map)


@unittest.skipUnless(shutil.which('haproxy'),
                     'no haproxy binary on PATH (runs in the image build)')
class ProxyAuthEndToEnd(unittest.TestCase):
    VISITOR = '203.0.113.50'
    FORGED = '203.0.113.99'

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='proxy-auth-e2e-')
        cls.echo = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Echo)
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        echo_port = cls.echo.server_address[1]

        def write(name, text):
            p = os.path.join(cls.tmp, name)
            with open(p, 'w') as fh:
                fh.write(text)
            return p
        not_trusted = write('trusted.list', '192.0.2.1\n')   # the client is NOT an IP-trusted proxy
        listed = write('auth-listed.map', '# comment\n127.0.0.1/32 %s\n' % SECRET_SHA)
        other = write('auth-other.map', '192.0.2.200/32 %s\n' % SECRET_SHA)
        empty = write('auth-empty.map', '')

        listener = render_listener()
        cls.ports = {}
        fes = []
        for name, amap in (('listed', listed), ('other', other), ('empty', empty)):
            port = _free_port()
            cls.ports[name] = port
            fes.append('frontend fe_%s\n    bind 127.0.0.1:%d\n%s\n'
                       '    http-request set-header X-Test-Real-IP %%[var(txn.real_ip)]\n'
                       '    default_backend be\n' % (name, port, _gate(listener, not_trusted, amap)))
        cfg = ('global\n    maxconn 100\n\ndefaults\n    mode http\n    timeout connect 5s\n'
               '    timeout client 10s\n    timeout server 10s\n\n' + '\n'.join(fes) +
               '\nbackend be\n    server echo 127.0.0.1:%d\n' % echo_port)
        cls.cfg_path = write('haproxy.cfg', cfg)
        check = subprocess.run(['haproxy', '-c', '-f', cls.cfg_path], capture_output=True, text=True)
        if check.returncode != 0:
            raise AssertionError('haproxy -c rejected:\n%s\n%s' % (check.stdout + check.stderr, cfg))
        cls.proc = subprocess.Popen(['haproxy', '-db', '-f', cls.cfg_path],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                for port in cls.ports.values():
                    socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
                break
            except OSError:
                if cls.proc.poll() is not None:
                    break
                time.sleep(0.1)
        if cls.proc.poll() is not None:
            out = cls.proc.stdout.read().decode(errors='replace')
            cls.tearDownClass()
            raise AssertionError('haproxy exited:\n' + out)

    @classmethod
    def tearDownClass(cls):
        proc = getattr(cls, 'proc', None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        cls.echo.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fetch(self, fe, headers):
        conn = http.client.HTTPConnection('127.0.0.1', self.ports[fe], timeout=5)
        try:
            conn.putrequest('GET', '/', skip_host=True)
            conn.putheader('Host', 'site.example.com')
            for k, v in headers:                      # list: allows repeated headers
                conn.putheader(k, v)
            conn.endheaders()
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 200, body)
            got = json.loads(body)
            self.assertEqual(got['auth_header'], [], 'the secret header reached the backend')
            return got['real_ip']
        finally:
            conn.close()

    def test_correct_secret_sets_real_ip(self):
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('X-Real-IP', self.VISITOR)]), self.VISITOR)

    def test_no_secret_is_an_ordinary_client(self):
        self.assertEqual(self.fetch('listed', [('X-Real-IP', self.FORGED)]), '127.0.0.1')

    def test_wrong_secret_is_an_ordinary_client(self):
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET + 'x'),
                                               ('X-Real-IP', self.FORGED)]), '127.0.0.1')
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET_SHA),
                                               ('X-Real-IP', self.FORGED)]), '127.0.0.1')

    def test_two_secret_headers_are_refused(self):
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('X-WHP-Proxy-Auth', SECRET),
                                               ('X-Real-IP', self.FORGED)]), '127.0.0.1')

    def test_secret_never_unlocks_cf_connecting_ip_or_xff(self):
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('CF-Connecting-IP', self.FORGED),
                                               ('X-Real-IP', self.VISITOR)]), self.VISITOR)
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('X-Forwarded-For', self.FORGED)]), '127.0.0.1')

    def test_duplicate_or_joined_x_real_ip_is_refused(self):
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('X-Real-IP', self.VISITOR),
                                               ('X-Real-IP', self.FORGED)]), '127.0.0.1')
        self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                               ('X-Real-IP', '%s, %s' % (self.VISITOR, self.FORGED))]),
                         '127.0.0.1')

    def test_private_or_loopback_x_real_ip_is_refused(self):
        for ip in ('127.0.0.1', '10.1.2.3', '192.168.1.5', '172.20.0.1', '::1'):
            self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                                   ('X-Real-IP', ip)]), '127.0.0.1', ip)

    def test_unparseable_x_real_ip_falls_back_to_src(self):
        for v in ('garbage', '(null)', ''):
            self.assertEqual(self.fetch('listed', [('X-WHP-Proxy-Auth', SECRET),
                                                   ('X-Real-IP', v)]), '127.0.0.1', repr(v))

    def test_secret_from_an_unlisted_source_is_ignored(self):
        self.assertEqual(self.fetch('other', [('X-WHP-Proxy-Auth', SECRET),
                                              ('X-Real-IP', self.FORGED)]), '127.0.0.1')

    def test_empty_map_authenticates_nobody(self):
        self.assertEqual(self.fetch('empty', [('X-WHP-Proxy-Auth', SECRET),
                                              ('X-Real-IP', self.FORGED)]), '127.0.0.1')


if __name__ == '__main__':
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(_LOG_DIR, ignore_errors=True)
