#!/usr/bin/env python3
"""What an operator's own backend templates rely on must survive an upgrade.

A real haproxy runs the real generated config plus a mounted CUSTOM backend
template (path deny rules, http-server-close, long tunnel timeouts, no
`balance`, TLS server options from the database, no sni). Pinned here:

  - path deny rules refuse the plain, encoded and dot-segment spellings
  - no automatic SNI to those TLS servers, neither for traffic nor checks
  - servers take turns (roundrobin)
  - a protocol upgrade tunnels through
  - old workers are bounded, and a session outlives exactly that many reloads

Skipped without haproxy unless REQUIRE_REAL_HAPROXY=1.

    python3 scripts/test-upgrade-compat.py
"""

import http.server
import importlib.util
import os
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

CUSTOM = tempfile.mkdtemp(prefix='custom-templates-')
os.environ['HAPROXY_CUSTOM_TEMPLATE_DIR'] = CUSTOM   # read when the manager loads
with open(os.path.join(CUSTOM, 'custom_restricted.tpl'), 'w') as _fh:
    for _suffix in ('backend', 'sse-backend'):   # the listener uses both
        _fh.write("""backend {{ name }}-%s
    option forwardfor
    option http-server-close
    timeout server 1h
    timeout tunnel 1h
    acl admin_path path_beg -i /reserved-admin
    acl encoded_separator path -i -m sub %%2f %%5c
    http-request deny if admin_path
    http-request deny if encoded_separator
    {%% for server in servers %%}
    server {{ server.server_name }} {{ server.server_address }}:{{ server.server_port }} {{ server.server_options }}
    {%% endfor %%}

""" % _suffix)

_spec = importlib.util.spec_from_file_location(
    'panel_app_harness', os.path.join(HERE, 'test-panel-app-route.py'))
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)

HOST = 'app.example.org'

DENIED = (
    '/reserved-admin', '/reserved-admin/x', '/RESERVED-ADMIN', '/Reserved-Admin/x',
    '/reserved%2Dadmin', '/%72eserved-admin', '/reserved-%61dmin/x',
    '//reserved-admin', '///reserved-admin', '/./reserved-admin',
    '/public/../reserved-admin', '/public/%2e%2e/reserved-admin',
    '/public/%2E%2E/reserved-admin', '/reserved-admin?x=1', '/reserved-adminx',
    '/a%2fb', '/a%2Fb', '/a%5cb', '/a%5Cb', '/reserved%2fadmin',
    '/public/..%2freserved-admin', '/public%5c..%5creserved-admin',
)


class Backend:
    """A TLS server that answers GET and records SNI, ALPN and who was asked."""

    def __init__(self, cert, key, label):
        self.sni, self.alpn, self.paths = [], [], []
        outer = self
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.set_alpn_protocols(['h2', 'http/1.1'])
        context.sni_callback = lambda sock, name, ctx: outer.sni.append(name)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self):
                outer.alpn.append(self.connection.selected_alpn_protocol())
                if self.headers.get('upgrade'):
                    self.send_response(101)
                    self.send_header('Upgrade', 'echo')
                    self.send_header('Connection', 'Upgrade')
                    self.end_headers()
                    self.wfile.write(self.rfile.read(4))
                    self.close_connection = True
                    return
                outer.paths.append(self.path)
                self.send_response(200)
                self.send_header('content-length', str(len(label)))
                self.end_headers()
                self.wfile.write(label.encode())

            def log_message(self, *a):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass        # a health check closes right after the handshake

        self.server = Server(('127.0.0.1', 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@unittest.skipUnless(harness.HAPROXY or harness.REQUIRE, 'no haproxy binary')
class CustomTemplate(harness.Live):

    def setUp(self):
        super().setUp()
        self.backends = [Backend(self.path('srv.pem'), self.path('srv.key'), label)
                         for label in ('one', 'two')]
        for backend in self.backends:
            self.addCleanup(backend.close)
        with sqlite3.connect(harness.hm.DB_FILE) as conn:
            cur = conn.execute(
                'INSERT INTO domains (domain, ssl_enabled, ssl_cert_path, is_wildcard, '
                'template_override) VALUES (?,1,?,0,?)',
                (HOST, os.path.join(harness.hm.SSL_CERTS_DIR, 'srv.pem'), 'custom_restricted'))
            cur = conn.execute('INSERT INTO backends (name, domain_id) VALUES (?,?)',
                               ('restricted', cur.lastrowid))
            for number, backend in enumerate(self.backends, 1):
                conn.execute(
                    'INSERT INTO backend_servers (backend_id, server_name, server_address, '
                    'server_port, server_options) VALUES (?,?,?,?,?)',
                    (cur.lastrowid, 'web%d' % number, '127.0.0.1', backend.port, 'check ssl verify none'))
        self.cfg = self.start()

    def get(self, path):
        return self.req(path, host=HOST)

    def test_the_custom_template_is_in_use(self):
        self.assertIn('acl encoded_separator', self.cfg)
        self.assertEqual(self.get('/public')[0], 200)

    def test_path_rules(self):
        for path in DENIED:
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 403)
        self.assertEqual([p for b in self.backends for p in b.paths], [])

    def test_no_automatic_sni_or_h2_to_tls_servers(self):
        for _ in range(4):
            self.assertEqual(self.get('/public')[0], 200)
        time.sleep(1)
        for backend in self.backends:
            self.assertGreater(len(backend.sni), 0)
            self.assertEqual(set(backend.sni), {None})
            self.assertNotIn('h2', backend.alpn)

    def test_servers_take_turns(self):
        answers = [self.get('/public')[2] for _ in range(8)]
        self.assertEqual((answers.count('one'), answers.count('two')), (4, 4), answers)
        self.assertTrue(all(a != b for a, b in zip(answers, answers[1:])), answers)

    def test_upgrade_tunnels(self):
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        sock = ctx.wrap_socket(socket.create_connection(('127.0.0.1', self.https_port), 8),
                               server_hostname=harness.HOST)
        self.socks.append(sock)
        sock.sendall(('GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\n'
                      'Upgrade: echo\r\n\r\n' % HOST).encode())
        sock.settimeout(8)
        self.assertEqual(sock.recv(12), b'HTTP/1.1 101')
        sock.sendall(b'ping')
        data = b''
        while b'ping' not in data:
            chunk = sock.recv(1024)
            self.assertTrue(chunk, data)
            data += chunk


@unittest.skipUnless(harness.HAPROXY or harness.REQUIRE, 'no haproxy binary')
class OldWorkers(unittest.TestCase):
    """The rendered `mworker-max-reloads`, run by a real master."""

    def rendered(self, **kw):
        out = harness.hm.template_env.get_template('hap_header.tpl').render(
            cluster_secret=None, syslog_target='/log.sock', coraza_spoe_backend=None, **kw)
        return [l.strip() for l in out.splitlines()
                if l.strip().startswith('mworker-max-reloads')]

    def test_global_defaults_pinned(self):
        # 3.3/3.4 changed these; nothing observable in a test container tells
        # whether the line is there, so the rendered text is pinned.
        out = harness.hm.template_env.get_template('hap_header.tpl').render(
            cluster_secret=None, syslog_target='/log.sock', coraza_spoe_backend=None)
        lines = [l.strip() for l in out.split('\ndefaults')[0].splitlines()]
        for line in ('dns-accept-family ipv4,ipv6', 'cpu-policy first-usable-node',
                     'max-threads-per-group 64'):
            self.assertIn(line, lines)

    def test_bounded_by_default_and_settable(self):
        self.assertEqual(self.rendered(), ['mworker-max-reloads 30'])
        self.assertEqual(self.rendered(max_reloads=None), ['mworker-max-reloads 30'])
        parse = harness.hm.parse_max_reloads
        self.assertEqual(self.rendered(max_reloads=parse('200')), ['mworker-max-reloads 200'])
        for bad in (None, '', '0', '-1', '1001', 'x', '5\nfoo'):
            self.assertIsNone(parse(bad), bad)

    def test_a_session_survives_the_limit_and_no_more(self):
        limit = 3
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cli = os.path.join(tmp.name, 'master.sock')
        echo = socket.create_server(('127.0.0.1', 0))
        self.addCleanup(echo.close)

        def serve():
            conn, _ = echo.accept()
            while True:
                data = conn.recv(100)
                if not data:
                    return
                conn.sendall(data)
        threading.Thread(target=serve, daemon=True).start()
        port = harness.free_port()
        cfg = os.path.join(tmp.name, 'haproxy.cfg')
        with open(cfg, 'w') as fh:
            fh.write('global\n    %s\ndefaults\n    mode tcp\n    timeout connect 5s\n'
                     '    timeout client 1h\n    timeout server 1h\n'
                     'listen tunnel\n    bind 127.0.0.1:%d\n    server s 127.0.0.1:%d\n'
                     % (self.rendered(max_reloads=limit)[0], port, echo.getsockname()[1]))
        proc = subprocess.Popen([harness.HAPROXY, '-W', '-db', '-S', cli, '-f', cfg],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait, 10)
        self.addCleanup(proc.terminate)

        def master(command):
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(10)
                s.connect(cli)
                s.sendall(command + b'\n')
                s.shutdown(socket.SHUT_WR)
                out = b''
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        return out
                    out += chunk

        def alive(sock):
            try:
                sock.sendall(b'x')
                return sock.recv(1) == b'x'
            except OSError:
                return False

        for _ in range(100):
            try:
                session = socket.create_connection(('127.0.0.1', port), 5)
                break
            except OSError:
                time.sleep(0.1)
        self.addCleanup(session.close)
        self.assertTrue(alive(session))
        for reload in range(1, limit + 1):
            self.assertIn(b'Success=1', master(b'reload'))
            time.sleep(0.5)
            self.assertTrue(alive(session), 'cut after %d reloads' % reload)
        self.assertIn(b'Success=1', master(b'reload'))
        time.sleep(1.5)
        self.assertFalse(alive(session), 'the old worker outlived the limit')


for _name in dir(harness.Live):
    if _name.startswith('test_') and _name not in vars(CustomTemplate):
        setattr(CustomTemplate, _name, None)


if __name__ == '__main__':
    unittest.main(verbosity=2)
