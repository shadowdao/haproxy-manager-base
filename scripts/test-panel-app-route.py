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
            '192.0.2.01:8443', '0.0.0.1:8443', '0.255.0.1:8443', 8443)]
        bad += [doc(secret=s) for s in (
            '', 'ab' * 31, 'ab' * 33, 'AB' * 32, 'zz' * 32, SECRET + '\n', None)]
        for content in bad:
            self.assertIsNone(self.read(content), repr(content)[:80])

    def test_directory_does_not_leak_a_descriptor(self):
        os.mkdir(self.path)
        before = len(os.listdir('/proc/self/fd'))
        for _ in range(5):
            self.assertIsNone(hm.panel_app_route(self.path, owner_uid=UID))
        self.assertEqual(len(os.listdir('/proc/self/fd')), before)

    def test_secret_never_logged(self):
        with self.assertLogs(hm.logger, level='ERROR') as cm:
            self.read(doc(upstream='nope'))
            self.read('{"secret": "%s",' % SECRET)
        self.assertNotIn(SECRET, '\n'.join(cm.output))


def free_port():
    with socket.socket() as s:
        s.bind(('0.0.0.0', 0))  # haproxy binds every address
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

    def mode(self, path):
        return os.stat(path).st_mode & 0o777

    def good_reload(self):
        def reload(*a, **kw):
            hm.promote_current_config_to_backup()
            return True, 'ok'
        hm.reload_haproxy_safely = reload
        self.patch_attr('HAPROXY_BACKUP_PATH', self.path('haproxy.cfg.backup'))

    def patch_attr(self, name, value):
        self.addCleanup(setattr, hm, name, getattr(hm, name))
        setattr(hm, name, value)

    def test_mode_comes_back_when_the_route_is_off(self):
        self.good_reload()
        for previous in (0o644, 0o640):
            self.render()
            os.chmod(hm.HAPROXY_CONFIG_PATH, previous)
            write_route(hm.PANEL_APP_ROUTE_PATH, doc())
            self.render()
            self.render()
            for path in (hm.HAPROXY_CONFIG_PATH, hm.HAPROXY_BACKUP_PATH):
                self.assertEqual(self.mode(path), 0o600, path)
            os.unlink(hm.PANEL_APP_ROUTE_PATH)
            self.assertNotIn(SECRET, self.render())
            for path in (hm.HAPROXY_CONFIG_PATH, hm.HAPROXY_BACKUP_PATH):
                with open(path) as fh:
                    self.assertNotIn(SECRET, fh.read())
                self.assertEqual(self.mode(path), previous, path)

    def test_mode_stays_private_while_any_copy_has_the_secret(self):
        self.good_reload()
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        self.render()
        os.unlink(hm.PANEL_APP_ROUTE_PATH)
        # The new config is refused: the known-good copy still has the secret.
        hm.reload_haproxy_safely = lambda *a, **kw: (False, 'refused')
        with self.assertRaises(Exception):
            hm.generate_config()
        self.assertEqual(self.mode(hm.HAPROXY_CONFIG_PATH), 0o600)
        self.assertEqual(self.mode(hm.HAPROXY_BACKUP_PATH), 0o600)
        # Reload accepted but the copy was not replaced: still private.
        hm.reload_haproxy_safely = lambda *a, **kw: (True, 'ok')
        self.render()
        self.assertEqual(self.mode(hm.HAPROXY_CONFIG_PATH), 0o600)

    def test_mode_untouched_where_the_route_was_never_on(self):
        self.good_reload()
        self.render()
        os.chmod(hm.HAPROXY_CONFIG_PATH, 0o600)
        self.render()
        self.assertEqual(self.mode(hm.HAPROXY_CONFIG_PATH), 0o600)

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


def recorder(seen, name, held=None, release=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def _any(self):
            if held is not None and self.headers.get('x-hold'):
                held.append(self.path)
                release.wait(20)
                self.close_connection = True
                return
            length = int(self.headers.get('content-length') or 0)
            # Recorded as soon as the headers are in: a request forwarded with
            # a body that never completes must still show in `seen`.
            entry = {'method': self.command, 'path': self.path,
                     'headers': self.headers, 'body': None}
            seen.append(entry)
            entry['body'] = self.rfile.read(length)
            body = name.encode()
            self.send_response(401 if self.path == '/mcp' else 200)
            # Like the panel: the turn-on probe is answered only with the proof.
            if self.headers.get('x-whp-route-probe'):
                self.send_header('X-WHP-Route-Proof',
                                 'proof-of-' + self.headers['x-whp-route-probe'])
            self.send_header('content-length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def __getattr__(self, name):
            # Every method is received, so "nothing reached the panel" means it.
            if name.startswith("do_"):
                return self._any
            raise AttributeError(name)

        def log_message(self, *a):
            pass
    return Handler


class H2:
    """Just enough HTTP/2 to open many streams on ONE connection and stall
    their request bodies, which no stock client will do."""

    def __init__(self, port, cafile, source):
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = False
        ctx.set_alpn_protocols(['h2'])
        raw = socket.create_connection(('127.0.0.1', port), 8, source_address=(source, 0))
        self.sock = ctx.wrap_socket(raw, server_hostname=HOST)
        self.window, self.buf, self.status = 65535, b'', {}
        self.sock.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
        self.frame(4, 0, 0)

    def frame(self, kind, flags, stream, payload=b''):
        self.sock.sendall(len(payload).to_bytes(3, 'big') + bytes([kind, flags])
                          + stream.to_bytes(4, 'big') + payload)

    @staticmethod
    def string(text):
        size, out = len(text), []
        if size < 127:
            out = [size]
        else:
            out, size = [127], size - 127
            while size >= 128:
                out.append(size % 128 | 128)
                size //= 128
            out.append(size)
        return bytes(out) + text.encode()

    def stall(self, stream, path, sent, length=None, method='POST', extra=(),
              scheme='https', authority=HOST):
        """POST with `sent` bytes of body and never an end of stream."""
        fields = [(':method', method), (':scheme', scheme), (':path', path),
                  (':authority', authority), ('x-hold', '1')] + list(extra)
        if length is not None:
            fields.append(('content-length', str(length)))
        block = b''.join(b'\x00' + self.string(n) + self.string(v) for n, v in fields)
        self.frame(1, 4, stream, block)
        deadline = time.time() + 2
        while sent and stream not in self.status and time.time() < deadline:
            size = min(sent, 4000, self.window)
            if size:
                self.frame(0, 0, stream, b'a' * size)
                sent -= size
                self.window -= size
            self.pump(0 if size else 0.05)

    def pump(self, wait):
        self.sock.settimeout(wait or 0.001)
        try:
            data = self.sock.recv(65536)
        except OSError:
            return
        self.buf += data
        while len(self.buf) >= 9:
            size = int.from_bytes(self.buf[:3], 'big')
            if len(self.buf) < 9 + size:
                return
            kind, flags = self.buf[3], self.buf[4]
            stream = int.from_bytes(self.buf[5:9], 'big')
            payload, self.buf = self.buf[9:9 + size], self.buf[9 + size:]
            if kind == 4 and not flags & 1:
                self.frame(4, 1, 0)
            elif kind == 8 and stream == 0:
                self.window += int.from_bytes(payload, 'big')
            elif kind == 1:
                while payload[0] & 0xe0 == 0x20:  # table size update
                    payload = payload[1:]
                indexed = {0x88: 200, 0x8c: 400, 0x8d: 404, 0x8e: 500}
                self.status[stream] = indexed.get(payload[0]) or int(
                    payload[2:2 + payload[1]])

    def wait(self, count, limit):
        deadline = time.time() + limit
        while len(self.status) < count and time.time() < deadline:
            self.pump(0.1)
        return sorted(self.status.values())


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
        self.held, self.release, self.socks = [], threading.Event(), []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(p('srv.pem'), p('srv.key'))
        self.sni = []
        context.sni_callback = lambda sock, name, ctx: self.sni.append(name)
        self.panel = serve(recorder(self.seen, 'PANEL', self.held, self.release),
                           8443, context)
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
        for sock in getattr(self, 'socks', []):
            sock.close()
        if getattr(self, 'release', None):
            self.release.set()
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
        rendered = self.render()
        # A port can be taken between choosing and binding it; choose again.
        for _ in range(3):
            cfg = rendered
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
            cfg = re.sub(r'(?m)^\s*(chroot|user|group|daemon|pidfile|stats-file)\b.*\n', '', cfg)
            cfg = re.sub(r'(?m)^(\s*)log\s+/log\.sock .*$', r'\1log stdout format raw local2 info', cfg)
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
            deadline = time.time() + 20
            while time.time() < deadline and self.proc.poll() is None:
                try:
                    socket.create_connection(('127.0.0.1', self.https_port), 1).close()
                    return cfg
                except OSError:
                    time.sleep(0.05)
            self.proc.kill()
            self.proc.wait(10)
        with open(self.path('haproxy.log')) as fh:
            self.fail('haproxy did not start: ' + fh.read()[-2000:])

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

    def patch(self, **constants):
        for name, value in constants.items():
            self.addCleanup(setattr, hm, name, getattr(hm, name))
            setattr(hm, name, value)

    def hold(self, source, host=HOST, path='/oauth/register'):
        """A complete request the panel takes its time over."""
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        raw = socket.create_connection(('127.0.0.1', self.https_port), 8,
                                       source_address=(source, 0))
        sock = ctx.wrap_socket(raw, server_hostname=HOST)
        sock.sendall(('POST %s HTTP/1.1\r\nHost: %s\r\nX-Hold: 1\r\n'
                      'Content-Length: 2\r\n\r\n{}' % (path, host)).encode())
        self.socks.append(sock)
        return sock

    def answers(self, socks, want, limit=30):
        """Status codes of held uploads once `want` of them were answered
        (a sleep-free wait: the image build also runs this under emulation)."""
        got, deadline = {}, time.time() + limit
        while len(got) < want and time.time() < deadline:
            for i, sock in enumerate(socks):
                if i not in got:
                    sock.settimeout(0.02)
                    try:
                        got[i] = int(sock.recv(64).split()[1])
                    except (OSError, IndexError):
                        pass
        return sorted(got.values())

    def wait_held(self, count):
        deadline = time.time() + 20
        while len(self.held) < count and time.time() < deadline:
            time.sleep(0.05)
        time.sleep(0.5)  # and no more than that
        self.assertEqual(len(self.held), count)

    def test_concurrency_per_address(self):
        self.start()
        socks = [self.hold('127.0.0.2') for _ in range(40)]
        self.assertEqual(self.answers(socks, 24), [429] * 24)
        self.wait_held(16)
        self.assertEqual(self.req('/mcp', source='127.0.0.6')[2], 'PANEL')

    @unittest.skipUnless(shutil.which('curl'), 'no curl')
    def test_concurrency_counts_http2_streams(self):
        self.start()
        url = 'https://%s:%d/mcp?n=[1-30]' % (HOST, self.https_port)
        out = subprocess.run(
            ['curl', '-s', '--http2', '-Z', '--parallel-max', '30',
             '--max-time', '6', '--cacert', self.path('ca/ca.pem'), '--resolve',
             '%s:%d:127.0.0.1' % (HOST, self.https_port), '-H', 'X-Hold: 1',
             '-o', os.devnull, '-w', '%{http_version}:%{http_code}\\n', url],
            capture_output=True, text=True, timeout=60).stdout.split()
        self.assertEqual(out.count('2:429'), 14, out)
        self.assertEqual(len(self.held), 16)

    def test_total_cap_on_the_panel(self):
        self.patch(PANEL_APP_SERVER_MAXCONN=3, PANEL_APP_SERVER_MAXQUEUE=2)
        self.start()
        socks = [self.hold('127.0.0.%d' % (10 + i)) for i in range(10)]
        self.wait_held(3)
        # Waiting ones give up after the queue timeout instead of piling up.
        self.assertEqual(self.answers(socks, 7), [503] * 7)
        self.assertEqual(len(self.held), 3)
        self.assertEqual(self.req('/', host='site.example.com')[2], 'SITE')

    def attack(self, sent, length, streams=90):
        conn = H2(self.https_port, self.path('ca/ca.pem'), '127.0.0.2')
        self.socks.append(conn.sock)
        for i in range(streams):
            conn.stall(2 * i + 1, '/oauth/register', sent, length)
        return conn

    def others_still_served(self):
        self.assertEqual(self.req('/oauth/token', 'POST', body=b'a=1',
                                  source='127.0.0.6')[2], 'PANEL')
        self.assertEqual(self.held, [], 'a stalled upload reached the panel')

    def test_stalled_uploads_on_one_http2_connection(self):
        # Review 142: one client, one connection, many half-sent bodies.
        # No WAF here, so nothing but the route itself holds them back.
        self.patch(PANEL_APP_BODY_TIMEOUT='6s')
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        conn = self.attack(sent=100, length=8000)
        self.others_still_served()
        self.assertEqual(conn.wait(90, 20), [408] * 16 + [429] * 74)
        self.others_still_served()

    def test_stalled_uploads_without_a_length(self):
        self.patch(PANEL_APP_BODY_TIMEOUT='6s')
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        conn = self.attack(sent=100, length=None)
        self.others_still_served()
        self.assertEqual(conn.wait(90, 20), [408] * 16 + [429] * 74)

    def test_stalled_uploads_bigger_than_the_buffer(self):
        # The review's exact shape (20 KB of 100 KB), with and without a length.
        for length in (100000, None):
            for waf in (False, True):
                with self.subTest(length=length, waf=waf):
                    self.stop()
                    self.release.clear()
                    self.socks = []
                    env = {} if waf else {'HAPROXY_CORAZA_SPOE_BACKEND': ''}
                    keep = os.environ['HAPROXY_CORAZA_SPOE_BACKEND']
                    self.start(env=env)
                    os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = keep
                    conn = self.attack(sent=20000, length=length)
                    self.others_still_served()
                    answers = conn.wait(90, 20)
                    self.assertEqual(len(answers), 90)
                    self.assertLessEqual(set(answers), {413, 429})
                    self.others_still_served()

    # Review 145: whatever else fills the buffer (a long query, a long header,
    # even one that the edge later rewrites or deletes) must not make an
    # unfinished body without a length look complete.
    LONG = {
        'query': ('?x=' + 'a', 1, ()),
        'query that shrinks when normalised': ('?x=' + '%41', 3, ()),
        'path that shrinks when normalised': ('/.', 2, ()),
        'header': ('x-pad', 1, ()),
        'header the edge deletes': ('x-forwarded-for', 1, ()),
        'many headers': ('x-pad-', 1, ()),
        # Request line and pseudo-header parts (review 146).
        'method': ('A', 1, ()),
        'port in the authority': ('0', 1, ()),
        'scheme': ('a', 1, ()),
    }

    def long_request(self, kind, size):
        piece, width, _ = self.LONG[kind]
        path, extra = '/oauth/register', []
        line = {'method': 'POST', 'authority': HOST, 'scheme': 'https'}
        if kind == 'method':
            line['method'] = piece * size
        elif kind == 'port in the authority':
            line['authority'] = HOST + ':' + piece * size + '443'
        elif kind == 'scheme':
            line['scheme'] = piece * size
        elif kind == 'many headers':
            extra = [('%s%d' % (piece, i), 'a' * (size // 90)) for i in range(90)]
        elif kind.startswith('query'):
            path += '?x=' + piece[3:] * (size // width)
        elif kind.startswith('path'):
            path = '/oauth' + piece * (size // width) + '/register'
        else:
            extra = [(piece, 'a' * size)]
        return path, extra, line

    def unfinished(self, h2, kind, size, body):
        """One request whose body never ends; True if the panel saw it."""
        path, extra, line = self.long_request(kind, size)
        before = len(self.held)
        if h2:
            conn = H2(self.https_port, self.path('ca/ca.pem'), '127.0.0.2')
            sock = conn.sock
            conn.stall(1, path, body, extra=extra, **line)
            conn.wait(1, 0.25)
        else:
            ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
            ctx.check_hostname = False
            sock = ctx.wrap_socket(socket.create_connection(
                ('127.0.0.1', self.https_port), 8, source_address=('127.0.0.2', 0)),
                server_hostname=HOST)
            head = '%s %s HTTP/1.1\r\nHost: %s\r\nX-Hold: 1\r\n' % (
                line['method'], path, line['authority'])
            head += ''.join('%s: %s\r\n' % f for f in extra)
            head += 'Transfer-Encoding: chunked\r\n\r\n'
            chunk = '%x\r\n%s\r\n' % (body, 'a' * body) if body else ''
            sock.sendall((head + chunk).encode())
            self.answers([sock], 1, limit=0.25)
        sock.close()
        return len(self.held) > before

    def sweep(self, kind):
        for waf in (False, True):
            self.stop()
            self.release.clear()
            keep = os.environ['HAPROXY_CORAZA_SPOE_BACKEND']
            self.start(env={} if waf else {'HAPROXY_CORAZA_SPOE_BACKEND': ''})
            os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = keep
            forwarded = [(h2, size, body)
                         for h2 in ((True,) if kind == 'scheme' else (False, True))
                         # The authority is in the buffer twice (URL and Host).
                         for size in ((5000, 6000, 6500, 7000, 7400)
                                      if kind == 'port in the authority'
                                      else (9000, 11000, 12500, 13500, 14500))
                         for body in (0, 1000, 3000, 5000)
                         if self.unfinished(h2, kind, size, body)]
            self.assertEqual(forwarded, [], '%s waf=%s: (h2, size, body)' % (kind, waf))

    def test_long_query_does_not_hide_an_unfinished_body(self):
        self.sweep('query')

    def test_shrinking_query_does_not_hide_an_unfinished_body(self):
        self.sweep('query that shrinks when normalised')

    def test_shrinking_path_does_not_hide_an_unfinished_body(self):
        self.sweep('path that shrinks when normalised')

    def test_long_header_does_not_hide_an_unfinished_body(self):
        self.sweep('header')

    def test_deleted_header_does_not_hide_an_unfinished_body(self):
        self.sweep('header the edge deletes')

    def test_long_method_does_not_hide_an_unfinished_body(self):
        self.sweep('method')

    def test_long_authority_does_not_hide_an_unfinished_body(self):
        self.sweep('port in the authority')

    def test_long_scheme_does_not_hide_an_unfinished_body(self):
        self.sweep('scheme')

    def test_many_headers_do_not_hide_an_unfinished_body(self):
        self.sweep('many headers')

    def test_only_the_methods_the_panel_needs(self):
        self.start()
        for path in ('/mcp', '/oauth/register', '/oauth/token',
                     '/.well-known/oauth-authorization-server'):
            for method in ('PUT', 'PATCH', 'TRACE', 'PROPFIND', 'get', 'A' * 4000):
                before = len(self.seen)
                self.assertEqual(self.req(path, method=method)[0], 405, (method[:9], path))
                self.assertEqual(len(self.seen), before, (method[:9], path))
        for method in ('GET', 'HEAD', 'POST', 'DELETE', 'OPTIONS'):
            before = len(self.seen)
            self.req('/mcp', method=method)
            self.assertEqual(len(self.seen), before + 1, method)
            self.assertEqual(self.seen[-1]['method'], method)
        # Sites on the same edge keep every method.
        self.assertNotEqual(self.req('/mcp', method='PUT', host='site.example.com')[0], 405)

    def test_complete_requests_without_a_length_still_work(self):
        self.start()
        for body in (b'abc', b'x' * 8000):
            chunked = b'%x\r\n%s\r\n0\r\n\r\n' % (len(body), body)
            ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
            ctx.check_hostname = False
            sock = ctx.wrap_socket(socket.create_connection(
                ('127.0.0.1', self.https_port), 8), server_hostname=HOST)
            self.socks.append(sock)
            sock.sendall(('POST /mcp?q=%s HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: '
                          'chunked\r\n\r\n' % ('a' * 2000, HOST)).encode() + chunked)
            self.assertEqual(self.answers([sock], 1), [200], len(body))
            self.assertEqual(self.seen[-1]['path'][:5], '/mcp?')
        self.assertEqual(self.req('/mcp?q=' + 'a' * 4000)[0], 200)

    def test_stalled_uploads_with_the_waf_on(self):
        self.start()
        conn = self.attack(sent=100, length=8000)
        time.sleep(1)
        conn.pump(0.1)
        self.others_still_served()
        self.assertEqual(self.spoe_hits, [])

    def test_body_limit(self):
        self.start()
        post = lambda body, **kw: self.req('/mcp', 'POST', body=body, **kw)[0]  # noqa: E731
        # With a Content-Length: 64 KB, in a large buffer.
        for size in (12288, 12289, 30000, 65536):
            self.assertEqual(post(b'x' * size), 401, size)
            self.assertEqual(self.seen[-1]['body'], b'x' * size)
        self.assertEqual(post(b'x' * 65537), 413)
        self.assertEqual(post(b'x' * 100000), 413)
        # Request headers do not eat into it.
        self.assertEqual(post(b'x' * 65536, headers=[('Authorization', 'Bearer ' + 'a' * 5000)]), 401)
        self.assertEqual(len(self.seen), 5)

    def test_content_length_cannot_wrap(self):
        # req.hdr_val is signed 32-bit: 2^32+5 reads as 5. No WAF here, so
        # the route's rules answer as soon as the headers are in.
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        for length in ('4294967301', '0004294967301', '4294967296', '2147483648',
                       '18446744073709551615', '100000'):
            with self.subTest(length=length):
                sock = ctx.wrap_socket(socket.create_connection(
                    ('127.0.0.1', self.https_port), 8), server_hostname=HOST)
                self.socks.append(sock)
                sock.sendall(('POST /mcp HTTP/1.1\r\nHost: %s\r\nContent-Length: %s\r\n'
                              '\r\nhello' % (HOST, length)).encode())
                sock.settimeout(4)
                self.assertEqual(sock.recv(12), b'HTTP/1.1 413')
        self.assertEqual(self.seen, [])
        self.assertEqual(self.held, [])

    def test_content_length_cannot_wrap_on_http2(self):
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        conn = self.attack(sent=100, length=4294967301, streams=3)
        self.assertEqual(conn.wait(3, 4), [413] * 3)
        self.others_still_served()

    def test_unfinished_body_with_a_wrapped_length_stays_at_the_edge(self):
        # The full shape: exactly as much body in the first buffer as the
        # wrapped number says, so "all of it is here" was true. Which k
        # matches depends on the buffer, so try a range.
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        for k in range(10400, 9600, -1):
            sock = ctx.wrap_socket(socket.create_connection(
                ('127.0.0.1', self.https_port), 8), server_hostname=HOST)
            sock.sendall(('POST /oauth/register HTTP/1.1\r\nHost: %s\r\nX-Pad: %s\r\n'
                          'Content-Length: %d\r\n\r\n' % (HOST, 'p' * 5000, 2 ** 32 + k)
                          ).encode() + b'a' * 20000)
            sock.settimeout(0.2)
            try:
                answer = sock.recv(12)
            except OSError:
                answer = b''
            sock.close()
            self.assertEqual(self.held + self.seen, [], 'reached the panel, k=%d' % k)
            self.assertEqual(answer, b'HTTP/1.1 413', k)

    def test_large_bodies_in_flight_per_client(self):
        self.patch(PANEL_APP_LARGE_BODY_TIMEOUT='4s')
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        conn = self.attack(sent=20000, length=60000, streams=10)
        time.sleep(1)
        conn.pump(0.1)
        self.others_still_served()
        # another client still gets a large request through
        self.assertEqual(self.req('/mcp', 'POST', body=b'x' * 30000, source='127.0.0.6')[0], 401)
        self.assertEqual(sorted(conn.wait(10, 20)), [408] * 4 + [429] * 6)

    def test_large_bodies_in_flight_total(self):
        self.patch(PANEL_APP_LARGE_LIMIT=3, PANEL_APP_LARGE_BODY_TIMEOUT='4s')
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''})
        conn = self.attack(sent=20000, length=60000, streams=4)
        time.sleep(1)
        conn.pump(0.1)
        self.assertEqual(self.req('/mcp', 'POST', body=b'x' * 30000, source='127.0.0.6')[0], 503)
        self.others_still_served()   # small requests are not counted
        self.assertEqual(sorted(conn.wait(4, 20)), [408] * 3 + [503])

    def test_blocked_address_takes_no_large_buffer_slot(self):
        self.patch(PANEL_APP_LARGE_LIMIT=3, PANEL_APP_LARGE_BODY_TIMEOUT='4s')
        self.start(env={'HAPROXY_CORAZA_SPOE_BACKEND': ''}, blocked=['127.0.0.2'])
        self.attack(sent=20000, length=60000, streams=4)     # from 127.0.0.2
        time.sleep(1)
        self.assertEqual(self.req('/mcp', 'POST', body=b'x' * 30000,
                                  source='127.0.0.6')[0], 401)
        self.assertEqual(len(self.seen), 1)

    def test_body_and_large_headers_together(self):
        # Bodies just under one buffer, pushed over it by the headers.
        self.start()
        for size in (9000, 12000, 12288, 13000):
            for padding in (100, 3000, 5000, 9000):
                with self.subTest(body=size, headers=padding):
                    body = b'x' * size
                    self.assertEqual(self.req('/mcp', 'POST', body=body,
                                              headers=[('X-Pad', 'h' * padding)])[0], 401)
                    self.assertEqual(self.seen[-1]['body'], body)

    def test_no_large_buffer_means_refused_not_truncated(self):
        # As when a large buffer cannot be allocated: wait-for-body returns
        # with a full regular buffer, and only the length check is left.
        render = self.render
        self.render = lambda: render().replace(' use-large-buffer', '')
        self.start()
        self.assertEqual(self.req('/mcp', 'POST', body=b'x' * 40000)[0], 413)
        self.assertEqual(self.seen, [])

    def test_slow_but_complete_body_is_forwarded_whole(self):
        self.start()
        sock = self.hold('127.0.0.2')  # a complete one first, for comparison
        self.wait_held(1)
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        slow = ctx.wrap_socket(socket.create_connection(
            ('127.0.0.1', self.https_port), 8), server_hostname=HOST)
        self.socks += [slow]
        slow.sendall(('POST /mcp HTTP/1.1\r\nHost: %s\r\nContent-Length: 10\r\n'
                      '\r\nhello' % HOST).encode())
        time.sleep(1)
        self.assertEqual(self.seen, [])
        slow.sendall(b'world')
        self.assertEqual(self.answers([slow], 1), [401])
        self.assertEqual(self.seen[-1]['body'], b'helloworld')

    def test_shipped_caps(self):
        # The panel allows 64 connections from the edge's one address (WHP
        # pipeline.ConnPerIP): the total stays under it, one client far under.
        self.assertLess(hm.PANEL_APP_SERVER_MAXCONN, 64)
        self.assertLessEqual(hm.PANEL_APP_CONN_LIMIT * 3, hm.PANEL_APP_SERVER_MAXCONN)
        write_route(hm.PANEL_APP_ROUTE_PATH, doc())
        cfg = self.render()
        self.assertIn('{ sc_conn_cur(1) gt 16 }', cfg)
        self.assertRegex(cfg, r'server panel .* maxconn 56 maxqueue 64')
        self.assertIn('timeout queue 5s', cfg.split('\nbackend edge-panel-app')[1])
        self.assertIn('http-request wait-for-body time 10s ', cfg)
        self.assertIn('\n    tune.bufsize.large 98304\n', cfg)
        # the header is rendered again for the route: settings must survive
        self.assertIn('\n    mworker-max-reloads 30\n', cfg)
        # An unsized body must stay below ONE regular buffer (16 KB).
        self.assertLessEqual(hm.PANEL_APP_MAX_BODY_UNSIZED, 12288)

    def test_ipv6_is_limited_per_64(self):
        self.patch(PANEL_APP_RATE_LIMIT=5)
        self.start(cloudflare=['127.0.0.4'])

        def get(ip):
            return self.req('/mcp', source='127.0.0.4',
                            headers=[('CF-Connecting-IP', ip)])[0]
        self.assertEqual([get('2001:db8:1:2::%x' % i) for i in range(1, 9)],
                         [401] * 5 + [429] * 3)
        self.assertEqual(get('2001:db8:1:3::1'), 401)
        self.assertEqual(self.client_ip(), ['2001:db8:1:3::1'])
        # IPv4 stays per address.
        self.assertEqual([get('198.51.100.%d' % i) for i in range(1, 9)], [401] * 8)

    def test_suspended_host_with_a_port(self):
        self.start(env={'HAPROXY_SUSPENSION_ENABLED': '1'}, suspended=[HOST])
        for host in (HOST + ':443', 'PANEL.Example.net:8443'):
            for path in ('/mcp', '/oauth/authorize'):
                status, _, body = self.req(path, host=host)
                self.assertNotEqual(status, 302, host)
                self.assertNotIn(body, ('PANEL', 'SITE'), host)
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def test_multipart_is_refused(self):
        self.start()
        form = 'multipart/form-data; boundary=x'
        cases = [[('Content-Type', form)], [('Content-Type', 'Multipart/Mixed; boundary=x')],
                 [('Content-Type', 'application/json'), ('Content-Type', form)],
                 [('Content-Type', form), ('Content-Type', 'application/json')]]
        for path in ('/mcp', '/oauth/token', '/oauth/register'):
            for headers in cases:
                self.assertEqual(self.req(path, 'POST', body=b'--x--', headers=headers)[0],
                                 400, (path, headers))
        self.assertEqual((self.seen, self.spoe_hits), ([], []))
        self.assertEqual(self.req('/mcp', 'POST', body=b'{}',
                                  headers=[('Content-Type', 'application/json')])[2], 'PANEL')

    def test_blocked_addresses_are_rate_limited(self):
        self.patch(PANEL_APP_RATE_LIMIT=5)
        self.start(blocked=['127.0.0.5'])
        statuses = [self.req('/mcp', source='127.0.0.5')[0] for _ in range(8)]
        self.assertEqual(statuses[5:], [429] * 3)
        self.assertNotIn(429, statuses[:5])
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def test_suspended_host_is_rate_limited(self):
        self.patch(PANEL_APP_RATE_LIMIT=5)
        self.start(env={'HAPROXY_SUSPENSION_ENABLED': '1'}, suspended=[HOST])
        statuses = [self.req('/mcp')[0] for _ in range(8)]
        self.assertEqual(statuses[5:], [429] * 3)
        self.assertEqual((self.seen, self.spoe_hits), ([], []))

    def logged(self):
        time.sleep(0.5)
        with open(self.path('haproxy.log')) as fh:
            return fh.read()

    def test_browser_queries_are_not_logged(self):
        self.patch(PANEL_APP_RATE_LIMIT=8)
        self.start(blocked=['127.0.0.5'])
        for path in ('/oauth/authorize', '/oauth/code', '/oauth/%61uthorize'):
            self.assertEqual(self.req(path + '?code=SECRETQ')[0], 302)
        self.assertEqual(self.req('/oauth/code?code=SECRETQ', tls=False)[0], 404)
        self.req('/oauth/code?code=SECRETQ', source='127.0.0.5')
        self.assertEqual(self.req('/oauth/code?code=SECRETQ&rest_route=/batch/v1')[0], 403)
        statuses = [self.req('/oauth/code?code=SECRETQ')[0] for _ in range(8)]
        self.assertIn(429, statuses)
        # Everything else is logged as before, query included.
        self.req('/mcp?q=KEEP1', source='127.0.0.6')
        self.req('/oauth/code?q=KEEP2', host='site.example.com')
        self.req('/oauth/authorize?q=KEEP3', 'POST', body=b'', source='127.0.0.6')
        self.req('/oauth/authorize', source='127.0.0.6')
        log = self.logged()
        self.assertNotIn('SECRETQ', log)
        for line in ('GET /mcp?q=KEEP1 HTTP', 'GET /oauth/code?q=KEEP2 HTTP',
                     'POST /oauth/authorize?q=KEEP3 HTTP', 'GET /oauth/authorize HTTP'):
            self.assertIn(line, log)

    def test_turn_on_probe_passes_both_ways(self):
        # WHP panel (PR 926): nonce in on X-WHP-Route-Probe, proof back.
        self.start()
        status, headers, _ = self.req(
            '/.well-known/oauth-protected-resource',
            headers=[('X-WHP-Route-Probe', 'abc123'), ('X-WHP-Route-Proof', 'forged'),
                     ('X_WHP_Route_Probe', 'forged'), ('X-WHP_Route-Probe', 'forged'),
                     ('X_WHP-Route-Probe', 'forged'), ('X-WHP-Route-Probe-2', 'forged'),
                     ('X-WHP-Route-Other', 'forged')])
        self.assertEqual((status, headers['X-WHP-Route-Proof']), (200, 'proof-of-abc123'))
        h = self.seen[-1]['headers']
        self.assertEqual(h.get_all('X-WHP-Route-Probe'), ['abc123'])
        self.assertEqual([n for n, v in h.items() if v == 'forged'], [])

    def test_other_header_spellings_are_removed(self):
        self.start()
        names = ['X_WHP_Edge_Auth', 'x_whp-edge_client_ip', 'X-WHP_Edge-Auth', 'X_WHP_WAF_Body',
                 'X_Forwarded_For', 'X-Forwarded_Proto', 'x_forwarded-host', 'X_Real_IP',
                 'X-Real_IP', 'x_real-ip', 'CF_Connecting_IP', 'Cf-Connecting_Ip',
                 'cf_connecting-ip']
        self.req('/mcp', headers=[(n, 'forged') for n in names] + [('X-Keep_Me', '1')])
        h = self.seen[-1]['headers']
        self.assertEqual([n for n, v in h.items() if v == 'forged'], [])
        self.assertEqual(h['X-Keep_Me'], '1')
        self.assertEqual(h.get_all('X-WHP-Edge-Auth'), [SECRET])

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
