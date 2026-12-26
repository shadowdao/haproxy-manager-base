#!/usr/bin/env python3
"""A domain whose backend cannot be built.

It is answered as unrouted even under a routed wildcard (measured with the real
haproxy binary, using the routing rules generate_config() rendered), POST
/api/domain refuses it without touching the database, and every built-in
backend template defines the backends an exact domain's rules use. A server
without options renders no literal None.

    python3 scripts/test-unbuilt-backends.py
"""
import glob
import importlib.util
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'custom_template_tests', os.path.join(HERE, 'test-custom-templates.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
hm = base.hm

HAPROXY = shutil.which('haproxy')
if not HAPROXY and os.environ.get('REQUIRE_REAL_HAPROXY'):
    raise SystemExit('REQUIRE_REAL_HAPROXY is set but there is no haproxy on PATH')

UNROUTED = None

SITES = (
    ('ok.test', 'ok', None),
    ('*.ok.sub.wild.test', 'oksub', None),
    ('*.wild.test', 'wild', None),
    ('broken.wild.test', 'broken', 'gone'),
    ('empty.wild.test', 'empty', None, False),
    ('*.sub.wild.test', 'narrow', 'gone'),
    ('a.sub.wild.test', 'exactunder', None),
    ('broken.test', 'lone', 'gone'),
    ('*.dead.test', 'dead', 'gone'),
)

# (host, backend for a plain request, backend for an SSE request)
CASES = (
    ('ok.test', 'ok-backend', 'ok-sse-backend'),
    ('other.wild.test', 'wild-backend', 'wild-backend'),
    ('broken.wild.test', UNROUTED, UNROUTED),
    ('BROKEN.Wild.Test', UNROUTED, UNROUTED),
    ('empty.wild.test', UNROUTED, UNROUTED),
    ('x.sub.wild.test', UNROUTED, UNROUTED),
    ('a.sub.wild.test', 'exactunder-backend', 'exactunder-sse-backend'),
    ('x.ok.sub.wild.test', 'oksub-backend', 'oksub-backend'),
    ('broken.test', UNROUTED, UNROUTED),
    ('x.dead.test', UNROUTED, UNROUTED),
)

_KEEP = re.compile(
    r'^(?:http-request set-var\(txn\.unbuilt\) '
    r'|acl (?:unbuilt_host|splash_\w+|\S+-acl|\S+-is-sse|\S+-is-sse-url) '
    r'|http-request return .*(?:default-splash\.html|robots-unrouted\.txt)'
    r'|use_backend |default_backend )')


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAPROXY, 'SKIP: no haproxy binary on PATH (the image build has one)')
class Precedence(unittest.TestCase):

    def run_cases(self, splash):
        with mock.patch.dict(os.environ, {'HAPROXY_DEFAULT_SPLASH': splash}):
            cfg, hosts, wildcards = base.CustomTemplates.generate_sites(None, *SITES)
        frontend = re.split(r'(?m)^(?=backend |frontend stats)',
                            cfg[cfg.index('\nfrontend web') + 1:])[0]
        rules = [line.strip() for line in frontend.splitlines() if _KEEP.match(line.strip())]
        backends = sorted({r.split()[1] for r in rules
                           if r.startswith(('use_backend ', 'default_backend '))})
        with tempfile.TemporaryDirectory() as tmp:
            text = '\n'.join(rules)
            for name, body in (('routed_hosts.list', hosts),
                               ('routed_wildcards.list', wildcards)):
                with open(os.path.join(tmp, name), 'w') as fh:
                    fh.write(body)
                text = text.replace('/etc/haproxy/' + name, os.path.join(tmp, name))
            text = text.replace('/haproxy/errors/', os.path.join(base.MODULE_DIR, 'errors') + '/')
            pem = os.path.join(tmp, 'x.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-days', '1', '-subj', '/CN=x', '-keyout', pem + '.key',
                            '-out', pem], check=True, capture_output=True)
            with open(pem, 'a') as out, open(pem + '.key') as key:
                out.write(key.read())
            http, https = _free_port(), _free_port()
            conf = ['defaults', '    mode http', '    timeout connect 2s',
                    '    timeout client 5s', '    timeout server 5s', 'frontend web',
                    f'    bind 127.0.0.1:{http}', f'    bind 127.0.0.1:{https} ssl crt {pem}',
                    '    acl is_blocked_ip src 203.0.113.1', '    ' + text.replace('\n', '\n    ')]
            for name in backends:
                conf += [f'backend {name}',
                         f'    http-request return status 200 content-type text/plain string {name}']
            path = os.path.join(tmp, 'haproxy.cfg')
            with open(path, 'w') as fh:
                fh.write('\n'.join(conf) + '\n')
            check = subprocess.run([HAPROXY, '-c', '-f', path], capture_output=True, text=True)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            proc = subprocess.Popen([HAPROXY, '-db', '-f', path],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        socket.create_connection(('127.0.0.1', https), timeout=0.2).close()
                        break
                    except OSError:
                        time.sleep(0.1)
                for host, plain, sse in CASES:
                    for port, tls in ((http, False), (https, True)):
                        for target, extra, want in (
                                ('/', '', plain),
                                ('/', 'Accept: text/event-stream\r\n', sse),
                                ('/?action=stream', '', sse)):
                            with self.subTest(splash=splash, host=host, tls=tls,
                                              target=target, extra=extra):
                                status, body = self.get(port, tls, host, target, extra)
                                if want is not UNROUTED:
                                    self.assertEqual((status, body), (200, want))
                                elif splash == 'on':
                                    self.assertEqual(status, 404, body[:80])
                                else:
                                    self.assertEqual((status, body), (200, 'default-backend'))
                self.assertEqual(
                    self.get(http, False, 'broken.wild.test', '/.well-known/acme-challenge/t', ''),
                    (200, 'letsencrypt-backend'))
            finally:
                proc.terminate()
                proc.wait(timeout=5)

    def get(self, port, tls, host, target, extra):
        sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        if tls:
            context = ssl._create_unverified_context()
            sock = context.wrap_socket(sock, server_hostname=host)
        with sock:
            sock.sendall(f'GET {target} HTTP/1.1\r\nHost: {host}\r\n{extra}'
                         'Connection: close\r\n\r\n'.encode())
            data = b''
            while chunk := sock.recv(4096):
                data += chunk
        head, _, body = data.partition(b'\r\n\r\n')
        return int(head.split()[1]), body.decode()

    def test_splash_on(self):
        self.run_cases('on')

    def test_splash_off(self):
        self.run_cases('off')


class AddDomain(unittest.TestCase):

    def setUp(self):
        base.shutil.rmtree(base.CUSTOM, ignore_errors=True)
        hm.template_env.cache.clear()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.generate = mock.Mock()
        patcher = mock.patch.multiple(hm, DB_FILE=os.path.join(tmp.name, 'db'), API_KEY=None,
                                      generate_config=self.generate,
                                      check_candidate=lambda plan: (True, []),
                                      log_operation=mock.Mock())
        patcher.start()
        self.addCleanup(patcher.stop)
        hm.init_db()

    def post(self, override=None, servers=True):
        return hm.app.test_client().post('/api/domain', json={
            'domain': 'a.example.test', 'backend_name': 'site', 'template_override': override,
            'servers': [{'name': 'web1', 'address': '10.0.0.10', 'port': 80}] if servers else []})

    def rows(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            return [conn.execute(f'SELECT * FROM {t}').fetchall()
                    for t in ('domains', 'backends', 'backend_servers')]

    def assert_refused(self):
        before = self.rows()
        self.generate.reset_mock()
        for override, servers, needle in (('gone', True, 'gone.tpl'),
                                          (None, False, 'no servers')):
            response = self.post(override, servers)
            self.assertEqual(response.status_code, 400)
            self.assertIn(needle, response.get_json()['message'])
        self.assertEqual(self.rows(), before)
        self.generate.assert_not_called()

    def test_new_domain_leaves_no_row(self):
        self.assert_refused()

    def test_working_site_is_left_as_it_was(self):
        self.assertEqual(self.post('hap_backend_basic').status_code, 200)
        self.assert_refused()


class BuiltinTemplates(unittest.TestCase):

    def test_each_defines_both_backends(self):
        paths = glob.glob(os.path.join(base.MODULE_DIR, 'templates', 'hap_backend*.tpl'))
        self.assertGreaterEqual(len(paths), 5)
        for path in paths:
            override = os.path.basename(path)[:-len('.tpl')]
            with self.subTest(override=override):
                block = hm.render_backend('site', override, False, [
                    {'server_name': 'w1', 'server_address': '10.0.0.10',
                     'server_port': 80, 'server_options': None},
                    {'server_name': 'w2', 'server_address': '10.0.0.11',
                     'server_port': 80, 'server_options': 'None'}])
                self.assertNotIn('None', block)
                self.assertEqual(re.findall(r'(?m)^backend (\S+)', block),
                                 ['site-backend', 'site-sse-backend'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
