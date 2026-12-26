#!/usr/bin/env python3
"""Tests for the opt-in panel app route (AI apps on 443).

The route forwards a fixed set of MCP/OAuth paths for ONE host to the control
panel on :8443, when /etc/haproxy/panel-app-route.json exists. Pinned here:
  - no file (or a bad one) renders the same config as before
  - route table, header rewrite, client address, blocked-IP precedence,
    own rate limit, nothing sent to the WAF (SPOE)

The live tests run a real haproxy with a fake panel (TLS) and a fake SPOE
agent; they are skipped without haproxy unless REQUIRE_REAL_HAPROXY=1.

    python3 scripts/test-panel-app-route.py
"""

import http.client
import http.server
import json
import logging
import os
import re
import shutil
import socket
import sqlite3
import ssl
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
try:
    import haproxy_manager as hm  # noqa: E402
finally:
    logging.FileHandler = _real_file_handler
logging.getLogger('haproxy_manager').setLevel(logging.CRITICAL)

HOST = 'panel.example.net'
SECRET = 'ab' * 32
UID = os.geteuid()


def doc(**kw):
    d = {'version': 1, 'host': HOST, 'upstream': '192.0.2.1:8443', 'secret': SECRET}
    d.update(kw)
    return d


def write_route(path, content, mode=0o600):
    if os.path.lexists(path):
        os.unlink(path)
    with open(path, 'w') as fh:
        fh.write(content if isinstance(content, str) else json.dumps(content))
    os.chmod(path, mode)


class Settings(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='panel-app-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, 'panel-app-route.json')

    def read(self, content, mode=0o600, owner=UID):
        write_route(self.path, content, mode)
        return hm.panel_app_route(self.path, owner_uid=owner)

    def test_good_file(self):
        self.assertEqual(self.read(doc(host='Panel.Example.NET')),
                         {'host': HOST, 'upstream': '192.0.2.1:8443', 'secret': SECRET})

    def test_absent(self):
        self.assertIsNone(hm.panel_app_route(self.path, owner_uid=UID))

    def test_wrong_owner_mode_or_type(self):
        self.assertIsNone(self.read(doc(), owner=UID + 1))
        for mode in (0o640, 0o604, 0o660, 0o622):
            self.assertIsNone(self.read(doc(), mode=mode), oct(mode))
        write_route(self.path + '.real', doc())
        os.unlink(self.path)
        os.symlink(self.path + '.real', self.path)
        self.assertIsNone(hm.panel_app_route(self.path, owner_uid=UID))
        os.unlink(self.path)
        os.mkdir(self.path)
        self.assertIsNone(hm.panel_app_route(self.path, owner_uid=UID))

    def test_bad_content(self):
        missing = doc()
        del missing['secret']
        bad = ['', '{', '[]', 'null', '"x"', missing, doc(extra=1),
               doc(version=2), doc(version='1'), doc(version=True),
               '{"a":' * 5000, 'x' * 9000]
        bad += [doc(host=h) for h in (
            '', 'localhost', 'panel', '192.0.2.1', 'panel.example.net:443',
            'panel.example.net.', 'a b.example.net', 'a.example.net\nx',
            '*.example.net', '-a.example.net', 'x' * 64 + '.example.net', 5, None)]
        bad += [doc(upstream=u) for u in (
            '', '192.0.2.1', '192.0.2.1:443', 'panel.example.net:8443',
            '[2001:db8::1]:8443', '0.0.0.0:8443', '224.0.0.1:8443', '8.8.8.8:8443',
            '169.254.1.1:8443', '255.255.255.255:8443', '192.0.2.1:8443 check',
            '192.0.2.01:8443', 8443)]
        bad += [doc(secret=s) for s in (
            '', 'ab' * 31, 'ab' * 33, 'AB' * 32, 'zz' * 32, SECRET + '\n', None)]
        for content in bad:
            self.assertIsNone(self.read(content), repr(content)[:80])

    def test_secret_never_logged(self):
        with self.assertLogs(hm.logger, level='ERROR') as cm:
            self.read(doc(upstream='nope'))
            self.read('{"secret": "%s",' % SECRET)
        self.assertNotIn(SECRET, '\n'.join(cm.output))


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Rendered(unittest.TestCase):
    """The real generate_config() with paths redirected and reload stubbed."""

    PATHS = {
        'DB_FILE': 'db.sqlite', 'HAPROXY_CONFIG_PATH': 'haproxy.cfg',
        'HAPROXY_BACKUP_PATH': 'haproxy.cfg.backup', 'CLUSTER_SECRET_PATH': 'cluster-secret',
        'HAPROXY_SOCKET_PATH': 'haproxy.sock', 'SSL_CERTS_DIR': 'certs',
        'BLOCKED_IPS_MAP_PATH': 'blocked_ips.map',
        'BLOCKED_IPS_MAP_BACKUP_PATH': 'blocked_ips.map.backup',
        'CORAZA_SPOE_CONFIG_PATH': 'coraza-spoe.cfg',
        'CORAZA_SPOE_BACKUP_PATH': 'coraza-spoe.cfg.backup',
        'ROUTED_HOSTS_PATH': 'routed_hosts.list',
        'ROUTED_HOSTS_BACKUP_PATH': 'routed_hosts.list.backup',
        'ROUTED_WILDCARDS_PATH': 'routed_wildcards.list',
        'ROUTED_WILDCARDS_BACKUP_PATH': 'routed_wildcards.list.backup',
        'PANEL_APP_ROUTE_PATH': 'panel-app-route.json',
    }
    ENV = ('HAPROXY_DEFAULT_SPLASH', 'HAPROXY_SUSPENSION_ENABLED', 'HAPROXY_HTTP3',
           'HAPROXY_CORAZA_SPOE_BACKEND', 'HAPROXY_LOCAL_LOOPBACK_ONLY')

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='panel-app-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        saved = {k: getattr(hm, k) for k in
                 list(self.PATHS) + ['reload_haproxy_safely', 'create_backup',
                                     'PANEL_APP_ROUTE_OWNER']}
        self.addCleanup(lambda: [setattr(hm, k, v) for k, v in saved.items()])
        for k, v in self.PATHS.items():
            setattr(hm, k, self.path(v))
        hm.reload_haproxy_safely = lambda *a, **kw: (True, 'stubbed')
        hm.create_backup = lambda *a, **kw: (True, 'unavailable')
        hm.PANEL_APP_ROUTE_OWNER = UID
        env = {k: os.environ.pop(k, None) for k in self.ENV}

        def restore():
            for k, v in env.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
        self.addCleanup(restore)
        hm.init_db()

    def path(self, name):
        return os.path.join(self.tmp, name)

    def add_domain(self, domain, backend, port=80, wildcard=0, template=None):
        with sqlite3.connect(hm.DB_FILE) as conn:
            cur = conn.cursor()
            cur.execute('INSERT INTO domains (domain, ssl_enabled, ssl_cert_path, '
                        'template_override, is_wildcard) VALUES (?, 1, NULL, ?, ?)',
                        (domain, template, wildcard))
            if backend:
                cur.execute('INSERT INTO backends (name, domain_id, settings) '
                            'VALUES (?, ?, NULL)', (backend, cur.lastrowid))
                cur.execute('INSERT INTO backend_servers (backend_id, server_name, '
                            'server_address, server_port, server_options) '
                            'VALUES (?, ?, ?, ?, ?)',
                            (cur.lastrowid, 's1', '127.0.0.1', port, ''))

    def render(self):
        hm.generate_config()
        with open(hm.HAPROXY_CONFIG_PATH) as fh:
            return fh.read()


class Render(Rendered):

    def test_absent_and_invalid_render_the_same(self):
        for env in ({}, {'HAPROXY_CORAZA_SPOE_BACKEND': '127.0.0.1:9000',
                         'HAPROXY_SUSPENSION_ENABLED': '1'},
                    {'HAPROXY_DEFAULT_SPLASH': 'off'}):
            os.environ.update(env)
            if os.path.exists(hm.PANEL_APP_ROUTE_PATH):
                os.unlink(hm.PANEL_APP_ROUTE_PATH)
            plain = self.render()
            self.assertNotIn('panel_app', plain)
            self.assertNotIn('edge-panel-app', plain)
            write_route(hm.PANEL_APP_ROUTE_PATH, doc(secret='nope'))
            self.assertEqual(self.render(), plain)
            write_route(hm.PANEL_APP_ROUTE_PATH, doc())
            self.assertNotEqual(self.render(), plain)

    def test_config_private_while_it_holds_the_secret(self):
        self.render()
        os.chmod(hm.HAPROXY_CONFIG_PATH, 0o644)
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        self.assertIn(SECRET, self.render())
        self.assertEqual(os.stat(hm.HAPROXY_CONFIG_PATH).st_mode & 0o777, 0o600)

    def test_host_that_is_a_site_is_not_rendered(self):
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        self.add_domain('Panel.Example.net', 'site')
        with self.assertLogs(hm.logger, level='ERROR') as cm:
            cfg = self.render()
        self.assertNotIn(SECRET, cfg)
        self.assertIn(HOST, '\n'.join(cm.output))

    def test_host_that_is_an_unbuilt_site_is_not_rendered(self):
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        self.add_domain(HOST, 'site', template='no_such_template')
        self.assertNotIn(SECRET, self.render())

    def test_cert_only_panel_hostname_is_rendered(self):
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        self.add_domain(HOST, None)
        self.assertIn('verifyhost ' + HOST, self.render())

    def test_capability(self):
        self.assertIn('panel-app-route', hm.EDGE_CAPABILITIES)


HAPROXY = shutil.which('haproxy')
REQUIRE = os.environ.get('REQUIRE_REAL_HAPROXY') == '1'

PROXIED = ['/mcp', '/.well-known/oauth-protected-resource',
           '/.well-known/oauth-protected-resource/mcp',
           '/.well-known/oauth-authorization-server', '/oauth/register',
           '/oauth/token', '/oauth/revoke']


def serve(handler_cls, port=0, context=None):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', port), handler_cls)
    server.daemon_threads = True
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def recorder(seen, name):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def _any(self):
            length = int(self.headers.get('content-length') or 0)
            seen.append({'method': self.command, 'path': self.path,
                         'headers': self.headers, 'body': self.rfile.read(length)})
            body = name.encode()
            self.send_response(401 if self.path == '/mcp' else 200)
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = do_DELETE = do_PUT = do_OPTIONS = _any

        def log_message(self, *a):
            pass
    return Handler


def openssl(*args):
    subprocess.run(['openssl', *args], check=True, capture_output=True, timeout=60)


@unittest.skipUnless(HAPROXY or REQUIRE, 'no haproxy binary')
class Live(Rendered):

    def setUp(self):
        super().setUp()
        self.assertTrue(HAPROXY, 'REQUIRE_REAL_HAPROXY=1 but no haproxy')
        self.proc = None
        self.addCleanup(self.stop)
        # Throwaway CA + server certificate for HOST.
        os.mkdir(self.path('ca'))
        os.mkdir(hm.SSL_CERTS_DIR)
        p = self.path
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN=test-ca', '-keyout', p('ca.key'), '-out', p('ca/ca.pem'))
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + HOST,
                '-keyout', p('srv.key'), '-out', p('srv.csr'))
        with open(p('ext'), 'w') as fh:
            fh.write('subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n' % HOST)
        openssl('x509', '-req', '-in', p('srv.csr'), '-CA', p('ca/ca.pem'),
                '-CAkey', p('ca.key'), '-CAcreateserial', '-days', '1',
                '-extfile', p('ext'), '-out', p('srv.pem'))
        with open(os.path.join(hm.SSL_CERTS_DIR, 'srv.pem'), 'w') as out:
            for name in ('srv.pem', 'srv.key'):
                with open(p(name)) as fh:
                    out.write(fh.read())

        self.seen, self.site_seen = [], []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(p('srv.pem'), p('srv.key'))
        self.sni = []
        context.sni_callback = lambda sock, name, ctx: self.sni.append(name)
        self.panel = serve(recorder(self.seen, 'PANEL'), 8443, context)
        self.site = serve(recorder(self.site_seen, 'SITE'))
        for server in (self.panel, self.site):
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

        # Fake SPOE agent: only counts connections. haproxy connects to it the
        # first time a request is sent to the WAF.
        self.spoe_hits = []
        agent = socket.socket()
        agent.bind(('127.0.0.1', 0))
        agent.listen(16)
        self.addCleanup(agent.close)

        def accept():
            while True:
                try:
                    conn, _ = agent.accept()
                except OSError:
                    return
                self.spoe_hits.append(1)
                conn.close()
        threading.Thread(target=accept, daemon=True).start()
        os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = '127.0.0.1:%d' % agent.getsockname()[1]
        os.environ['HAPROXY_HTTP3'] = 'off'
        os.environ['HAPROXY_LOCAL_LOOPBACK_ONLY'] = '1'
        self.add_domain('site.example.com', 'site', port=self.site.server_port)
        self.add_domain('*.example.net', 'wild', port=self.site.server_port, wildcard=1)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)
            self.proc = None

    def start(self, route=True, blocked=(), upstream='127.0.0.1:8443', host=HOST,
              cloudflare=(), env=None, suspended=()):
        """Render, adapt to an unprivileged test instance, run haproxy."""
        os.environ.update(env or {})
        if route:
            write_route(hm.PANEL_APP_ROUTE_PATH, doc(upstream=upstream, host=host))
        with sqlite3.connect(hm.DB_FILE) as conn:
            for ip in blocked:
                conn.execute('INSERT INTO blocked_ips (ip_address) VALUES (?)', (ip,))
        cfg = self.render()
        self.http_port, self.https_port = free_port(), free_port()
        lists = {'cloudflare_ips.list': '\n'.join(cloudflare),
                 'trusted_proxies.list': '127.0.0.3', 'trusted_ips.list': '',
                 'trusted_ips.map': '', 'wpadmin_gate_exempt.list': '',
                 'suspended_domains.list': '\n'.join(suspended), 'proxy_auth.map': '',
                 'routed_hosts.list': None, 'routed_wildcards.list': None,
                 'blocked_ips.map': None, 'coraza-spoe.cfg': None}
        for name, content in lists.items():
            if content is not None:
                with open(self.path(name), 'w') as fh:
                    fh.write(content + '\n' if content else '')
            cfg = cfg.replace('/etc/haproxy/' + name, self.path(name))
        cfg = cfg.replace('0.0.0.0:80\n', '0.0.0.0:%d\n' % self.http_port)
        cfg = cfg.replace('0.0.0.0:443 ', '0.0.0.0:%d ' % self.https_port)
        cfg = cfg.replace('127.0.0.1:8404', '127.0.0.1:%d' % free_port())
        cfg = cfg.replace('/haproxy/errors', os.path.join(MODULE_DIR, 'errors'))
        cfg = re.sub(r'(?m)^\s*(chroot|user|group|daemon|pidfile|stats-file|log )\b.*\n', '', cfg)
        cfg = re.sub(r'(?m)^\s*(option spop-check)\n', '', cfg)
        cfg = re.sub(r'(server coraza-spoa \S+).*', r'\1', cfg)
        # Test clients are on loopback, which is_local would exempt from every limit.
        cfg = re.sub(r'(?m)^(\s*acl is_local src) .*$', r'\1 192.0.2.250', cfg)
        # Production trusts the system CA store; the test CA is not in it.
        self.assertIn(' ssl verify required ca-file @system-ca ', cfg)
        cfg = cfg.replace('@system-ca', self.path('ca/ca.pem'))
        with open(self.path('run.cfg'), 'w') as fh:
            fh.write(cfg)
        check = subprocess.run([HAPROXY, '-c', '-f', self.path('run.cfg')],
                               capture_output=True, text=True, timeout=30)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.log = open(self.path('haproxy.log'), 'w')
        self.addCleanup(self.log.close)
        self.proc = subprocess.Popen([HAPROXY, '-db', '-f', self.path('run.cfg')],
                                     stdout=self.log, stderr=self.log)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(('127.0.0.1', self.https_port), 1).close()
                return cfg
            except OSError:
                time.sleep(0.05)
        self.fail('haproxy did not start')

    def req(self, path, method='GET', host=HOST, headers=None, body=None,
            source='127.0.0.2', tls=True):
        if tls:
            ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
            ctx.check_hostname = False
            conn = http.client.HTTPSConnection(
                '127.0.0.1', self.https_port, context=ctx, timeout=8,
                source_address=(source, 0))
        else:
            conn = http.client.HTTPConnection('127.0.0.1', self.http_port, timeout=8,
                                              source_address=(source, 0))
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader('Host', host)
            for k, v in (headers or []):
                conn.putheader(k, v)
            if body is not None:
                conn.putheader('Content-Length', str(len(body)))
            conn.endheaders(body)
            r = conn.getresponse()
            return r.status, r.headers, r.read().decode('utf-8', 'replace')
        finally:
            conn.close()

    def client_ip(self):
        return self.seen[-1]['headers'].get_all('X-WHP-Edge-Client-IP')

    def test_route_table(self):
        self.start()
        for path in PROXIED:
            status, _, body = self.req(path + '?a=1')
            # the fake panel answers 401 only for a bare /mcp
            self.assertEqual((body, status), ('PANEL', 200), path)
            self.assertEqual(self.seen[-1]['path'], path + '?a=1')
        status, _, body = self.req('/oauth/token', 'POST', body=b'code=abc')
        self.assertEqual((status, body, self.seen[-1]['body']), (200, 'PANEL', b'code=abc'))
        self.assertEqual(self.req('/mcp', host='PANEL.Example.NET:443')[2], 'PANEL')
        self.assertEqual(self.seen[-1]['headers']['Host'], HOST)
        self.assertEqual(set(self.sni), {HOST})

        n = len(self.seen)
        for path in ('/oauth/authorize', '/oauth/code'):
            status, headers, _ = self.req(path + '?client_id=x&redirect_uri=https%3A%2F%2Fa.example%2Fcb')
            self.assertEqual(status, 302, path)
            self.assertEqual(headers['location'], 'https://%s:8443%s?client_id=x&redirect_uri='
                             'https%%3A%%2F%%2Fa.example%%2Fcb' % (HOST, path))
            self.assertEqual(self.req(path)[1]['location'], 'https://%s:8443%s' % (HOST, path))
        self.assertEqual(len(self.seen), n)
        self.assertEqual(self.spoe_hits, [])

    def test_everything_else_is_unchanged(self):
        self.start()
        # The panel host is covered by the *.example.net wildcard: other paths
        # still go to that site, and only the listed paths are taken.
        for path in ('/', '/login', '/mcp/', '/mcpx', '/MCP', '/oauth', '/oauth/authorize/x'):
            self.assertEqual(self.req(path)[2], 'SITE', path)
        for host in ('site.example.com', 'other.example.net'):
            self.assertEqual(self.req('/mcp', host=host)[2], 'SITE', host)
        self.assertEqual(self.req('/oauth/authorize', 'POST', body=b'')[2], 'SITE')
        self.assertEqual(self.seen, [])
        self.assertTrue(self.spoe_hits, 'control: site traffic reaches the WAF')

    def test_plain_http_is_answered_by_the_edge(self):
        # Never proxied, and never handed to the covering wildcard site or the WAF.
        self.start()
        for path in PROXIED + ['/oauth/authorize', '/oauth/code']:
            status, _, body = self.req(path, tls=False)
            self.assertEqual(status, 404, path)
            self.assertNotIn(body, ('PANEL', 'SITE'))
        self.assertEqual((self.seen, self.site_seen, self.spoe_hits), ([], [], []))

    def test_splash_unaffected(self):
        os.environ['HAPROXY_DEFAULT_SPLASH'] = ''
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute("DELETE FROM domains WHERE is_wildcard = 1")
        self.start()
        for kw in (dict(path='/'), dict(path='/login'), dict(path='/mcp', host='x.example.org'),
                   dict(path='/oauth/authorize', method='POST', body=b''),
                   dict(path='/mcp', tls=False), dict(path='/oauth/authorize', tls=False)):
            status, _, body = self.req(**kw)
            self.assertEqual(status, 404, kw)
            self.assertNotIn(body, ('PANEL', 'SITE'))
        self.assertEqual((self.seen, self.spoe_hits), ([], []))
        self.assertEqual(self.req('/mcp')[2], 'PANEL')

    def test_splash_off_still_keeps_these_paths_from_the_waf(self):
        self.start(env={'HAPROXY_DEFAULT_SPLASH': 'off'})
        for kw in (dict(path='/mcp', tls=False), dict(path='/oauth/authorize', tls=False)):
            self.assertEqual(self.req(**kw)[0], 404)
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def test_headers_deleted_and_set(self):
        self.start()
        self.req('/mcp', 'POST', body=b'{}', headers=[
            ('Cookie', 'PHPSESSID=abc'), ('Cookie', 'b=2'),
            ('X-WHP-Edge-Auth', 'forged'), ('x-whp-edge-auth', 'forged2'),
            ('X-WHP-Edge-Client-IP', '198.51.100.9'), ('X-WHP-Edge-Other', '1'),
            ('X-Forwarded-For', '198.51.100.9'), ('X-Real-IP', '198.51.100.9'),
            ('CF-Connecting-IP', '198.51.100.9'), ('Forwarded', 'for=198.51.100.9'),
            ('X-Forwarded-Host', 'evil.example.org'),
            ('Connection', 'close, X-WHP-Edge-Client-IP'),
            ('Authorization', 'Bearer tok'), ('Origin', 'https://claude.example')])
        h = self.seen[-1]['headers']
        self.assertEqual(h.get_all('X-WHP-Edge-Auth'), [SECRET])
        self.assertEqual(self.client_ip(), ['127.0.0.2'])
        for name in ('Cookie', 'X-WHP-Edge-Other', 'X-Forwarded-For', 'X-Real-IP',
                     'CF-Connecting-IP', 'Forwarded', 'X-Forwarded-Host', 'X-WHP-WAF-Body'):
            self.assertIsNone(h.get(name), name)
        self.assertEqual((h['Authorization'], h['Origin']), ('Bearer tok', 'https://claude.example'))

    def test_trusted_proxy_headers_are_not_the_client(self):
        self.start()
        self.req('/mcp', source='127.0.0.3', headers=[
            ('X-Real-IP', '198.51.100.9'), ('X-Forwarded-For', '198.51.100.9'),
            ('CF-Connecting-IP', '198.51.100.9')])
        self.assertEqual(self.client_ip(), ['127.0.0.3'])

    def test_cloudflare_peer(self):
        self.start(cloudflare=['127.0.0.4'])
        cases = [([('CF-Connecting-IP', '198.51.100.9')], '198.51.100.9'),
                 ([('CF-Connecting-IP', '2001:db8::7')], '2001:db8::7'),
                 ([('X-Forwarded-For', '198.51.100.9')], '127.0.0.4'),
                 ([('CF-Connecting-IP', 'junk')], '127.0.0.4'),
                 ([('CF-Connecting-IP', '198.51.100.9'), ('CF-Connecting-IP', '198.51.100.8')],
                  '127.0.0.4')]
        for headers, want in cases:
            self.req('/mcp', source='127.0.0.4', headers=headers)
            self.assertEqual(self.client_ip(), [want], headers)

    def test_blocked_address_keeps_precedence(self):
        self.start(blocked=['127.0.0.5', '198.51.100.66'], cloudflare=['127.0.0.4'])
        cases = [dict(source='127.0.0.5'),
                 dict(source='127.0.0.4', headers=[('CF-Connecting-IP', '198.51.100.66')]),
                 # blocked by the address a trusted proxy reports, or by the peer itself
                 dict(source='127.0.0.3', headers=[('X-Real-IP', '198.51.100.66')])]
        for kw in cases:
            for path in ('/mcp', '/oauth/authorize'):
                status, _, body = self.req(path, **kw)
                self.assertNotEqual(status, 302, kw)
                self.assertNotIn(body, ('PANEL', 'SITE'), kw)
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def test_suspended_host_keeps_precedence(self):
        self.start(env={'HAPROXY_SUSPENSION_ENABLED': '1'}, suspended=[HOST])
        for path in ('/mcp', '/oauth/authorize'):
            status, _, body = self.req(path)
            self.assertNotEqual(status, 302)
            self.assertNotIn(body, ('PANEL', 'SITE'))
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def test_impostor_certificate_gets_nothing(self):
        # The certificate is for HOST; a route for another name must not send
        # the secret to it.
        self.start(host='other.example.org')
        self.assertEqual(self.req('/mcp', host='other.example.org')[0], 503)
        self.assertEqual(self.seen, [])

    def test_global_counters_not_fed(self):
        self.start()
        # More errors than the global 30s error-rate limit (100) allows.
        for _ in range(120):
            self.assertEqual(self.req('/mcp')[0], 401)
        self.assertEqual(self.req('/mcp')[0], 401)
        self.assertEqual(self.req('/', host='site.example.com')[2], 'SITE')

    def test_own_limit_answers_429(self):
        real = hm.PANEL_APP_RATE_LIMIT
        hm.PANEL_APP_RATE_LIMIT = 5
        self.addCleanup(setattr, hm, 'PANEL_APP_RATE_LIMIT', real)
        self.start()
        statuses = [self.req('/mcp')[0] for _ in range(8)]
        self.assertEqual(statuses, [401] * 5 + [429] * 3)
        self.assertEqual(self.req('/mcp', source='127.0.0.6')[0], 401)
        self.assertEqual(self.req('/mcp', tls=False)[0], 429)

    @unittest.skipUnless(shutil.which('curl'), 'no curl')
    def test_http2(self):
        self.start()
        base = 'https://%s:%d' % (HOST, self.https_port)

        def curl(path):
            return subprocess.run(
                ['curl', '-s', '--http2', '--max-time', '8', '--cacert', self.path('ca/ca.pem'),
                 '--resolve', '%s:%d:127.0.0.1' % (HOST, self.https_port),
                 '-H', 'Cookie: a=1', '-w', '|%{http_version}|%{http_code}|%{redirect_url}',
                 base + path], capture_output=True, text=True, timeout=20).stdout
        self.assertEqual(curl('/mcp'), 'PANEL|2|401|')
        self.assertIsNone(self.seen[-1]['headers'].get('Cookie'))
        self.assertEqual(curl('/oauth/authorize?state=1'),
                         '|2|302|https://%s:8443/oauth/authorize?state=1' % HOST)


if __name__ == '__main__':
    unittest.main(verbosity=2)
