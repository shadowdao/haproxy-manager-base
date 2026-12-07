#!/usr/bin/env python3
"""Regression tests: the site backend must receive ONE X-Forwarded-For = real client IP.

Why this file exists
--------------------
hap_listener.tpl resolves var(txn.real_ip) (CF-Connecting-IP > X-Real-IP >
X-Forwarded-For first entry > src, headers honoured only from peers in
cloudflare_ips.list / trusted_proxies.list), and every site backend does
`http-request set-header X-Forwarded-For %[var(txn.real_ip)]`.

But a bare `option forwardfor` (in `defaults`, which the `web` frontend
inherits, and in each backend) then APPENDS the TCP source after the
http-request rules, so the site container got

    X-Forwarded-For: <visitor>, <proxy>

Apache mod_remoteip / OLS take the RIGHTMOST untrusted entry, so for every
Cloudflare-fronted site and every request via a trusted proxy the customer's
application saw the PROXY's address as REMOTE_ADDR instead of the visitor's.

Fixing only the backend line is not enough: per the HAProxy docs, when both
the frontend and the backend enable forwardfor and only one says `if-none`,
"the addition is mandatory" and the header is still appended. So the
`defaults` line AND every backend line must carry `if-none`.

With `if-none` HAProxy adds X-Forwarded-For only when the request has none.
Backends that set it themselves therefore send exactly the value they set.
Backends that do not set it (hap_backend_basic, letsencrypt) pass through an
X-Forwarded-For sent by a TRUSTED proxy unchanged; an untrusted peer's
X-Forwarded-For is deleted in the listener, so those still get `src` added.

What is tested
--------------
  * static: no template renders a bare `option forwardfor` (any section);
    defaults + every rendered hap_backend*.tpl carry `if-none`;
  * static: the site backends still set X-Forwarded-For from txn.real_ip;
  * end-to-end (needs the real `haproxy` binary; always present in the image
    build, skipped elsewhere): the real defaults section, the real
    trusted-proxy gate + real-IP lines from hap_listener.tpl and the real
    hap_backend.tpl / hap_backend_basic.tpl in front of a tiny echo server,
    asserting the exact X-Forwarded-For the backend receives for trusted-proxy
    and direct (incl. spoofing) requests.

Running
-------
    python3 scripts/test-forwardfor-real-ip.py
"""

import glob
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
try:
    import haproxy_manager as hm  # noqa: E402
finally:
    logging.FileHandler = _real_file_handler

TEMPLATES_DIR = os.path.join(MODULE_DIR, 'templates')
BACKEND_TEMPLATES = sorted(
    os.path.basename(p) for p in glob.glob(os.path.join(TEMPLATES_DIR, 'hap_backend*.tpl')))
# Site backends that pin X-Forwarded-For to the resolved real client IP.
SETS_XFF = ('hap_backend.tpl', 'hap_backend_http_check.tpl',
            'hap_backend_longlived.tpl', 'hap_backend_websocket.tpl')

FORWARDFOR_RE = re.compile(r'^\s*option\s+forwardfor\b(?P<args>[^#\n]*)', re.M)


def render_header():
    return hm.template_env.get_template('hap_header.tpl').render(
        cluster_secret='s', syslog_target='/log.sock', nbthread=None,
        coraza_spoe_backend=None)


def render_listener():
    return hm.template_env.get_template('hap_listener.tpl').render(
        crt_path='/etc/haproxy/certs', suspension_enabled=False,
        coraza_spoe_backend=None, default_splash=True)


def render_backend(template, name, port):
    return hm.template_env.get_template(template).render(
        name=name, ssl_enabled=True,
        servers=[{'server_name': 'web1', 'server_address': '127.0.0.1',
                  'server_port': port, 'server_options': ''}])


def section(text, header):
    """Return one top-level section (header line up to the next one)."""
    match = re.search(r'^%s\n(?:(?:[ \t].*|#.*|)\n)*' % re.escape(header), text, re.M)
    if not match:
        raise AssertionError('section %r not found in rendered config' % header)
    return match.group(0)


class ForwardforStatic(unittest.TestCase):

    def test_backend_templates_discovered(self):
        for name in SETS_XFF + ('hap_backend_basic.tpl',):
            self.assertIn(name, BACKEND_TEMPLATES)

    def test_no_bare_forwardfor_in_any_template(self):
        for path in sorted(glob.glob(os.path.join(TEMPLATES_DIR, '*.tpl'))):
            with open(path) as fh:
                text = fh.read()
            for m in FORWARDFOR_RE.finditer(text):
                with self.subTest(template=os.path.basename(path), line=m.group(0).strip()):
                    self.assertIn('if-none', m.group('args').split())

    def test_defaults_forwardfor_is_if_none(self):
        defaults = section(render_header(), 'defaults')
        found = FORWARDFOR_RE.findall(defaults)
        self.assertEqual(len(found), 1, defaults)
        self.assertIn('if-none', found[0].split())

    def test_every_rendered_backend_forwardfor_is_if_none(self):
        for template in BACKEND_TEMPLATES:
            rendered = render_backend(template, 'site', 8080)
            found = FORWARDFOR_RE.findall(rendered)
            with self.subTest(template=template):
                self.assertTrue(found, 'no option forwardfor rendered')
                for args in found:
                    self.assertIn('if-none', args.split())

    def test_site_backends_set_xff_from_real_ip(self):
        for template in SETS_XFF:
            rendered = render_backend(template, 'site', 8080)
            with self.subTest(template=template):
                # Every backend section in the template sets it (main + -sse).
                n_backends = len(re.findall(r'^backend ', rendered, re.M))
                n_set = len(re.findall(
                    r'^\s*http-request set-header X-Forwarded-For %\[var\(txn\.real_ip\)\]',
                    rendered, re.M))
                self.assertGreater(n_backends, 0)
                self.assertEqual(n_set, n_backends)


# ---------------------------------------------------------------------------
# End-to-end against the real haproxy binary.
# ---------------------------------------------------------------------------

class _Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = json.dumps({
            'xff': self.headers.get_all('X-Forwarded-For') or [],
            'x_real_ip': self.headers.get_all('X-Real-IP') or [],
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


def _gate_lines(listener, trusted_list_path):
    """The trusted-proxy gate and real-IP resolution, verbatim from the listener."""
    keep = []
    for line in listener.splitlines():
        s = line.strip()
        if (s.startswith('acl from_trusted_proxy ')
                or 'pxauth' in s or s == 'http-request del-header X-WHP-Proxy-Auth'
                or (s.startswith('http-request del-header ') and 'from_trusted_proxy' in s)
                or re.match(r'acl has_(cf_connecting_ip|x_real_ip|x_forwarded_for) ', s)
                or s.startswith('http-request set-var(txn.real_ip) ')):
            keep.append('    ' + s)
    text = '\n'.join(keep)
    # One list file per test frontend, in place of the two real list files.
    text = re.sub(r'(acl from_trusted_proxy src)(?: -f \S+)+',
                  r'\1 -f ' + trusted_list_path, text)
    # the proxy-auth map: an empty one here (no source authenticates)
    empty_map = os.path.join(os.path.dirname(trusted_list_path), 'empty-proxy-auth.map')
    open(empty_map, 'a').close()
    text = text.replace('/etc/haproxy/proxy_auth.map', empty_map)
    return text


@unittest.skipUnless(shutil.which('haproxy'),
                     'no haproxy binary on PATH (runs in the image build)')
class ForwardforEndToEnd(unittest.TestCase):
    VISITOR = '203.0.113.50'
    PROXY_CHAIN_HOP = '192.0.2.44'
    SPOOF = '203.0.113.99'

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='forwardfor-e2e-')
        cls.echo = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Echo)
        threading.Thread(target=cls.echo.serve_forever, daemon=True).start()
        echo_port = cls.echo.server_address[1]

        trusted = os.path.join(cls.tmp, 'trusted.list')
        untrusted = os.path.join(cls.tmp, 'untrusted.list')
        with open(trusted, 'w') as fh:
            fh.write('127.0.0.1\n')       # the test client IS a trusted proxy
        with open(untrusted, 'w') as fh:
            fh.write('192.0.2.1\n')       # the test client is a direct visitor

        listener = render_listener()
        gate_trusted = _gate_lines(listener, trusted)
        gate_direct = _gate_lines(listener, untrusted)
        assert gate_trusted.count('set-var(txn.real_ip)') == 5, gate_trusted
        assert gate_trusted.count('del-header') == 7, gate_trusted  # 3 gated headers (X-Real-IP 4x) + X-WHP-Proxy-Auth

        cls.port_trusted = _free_port()
        cls.port_direct = _free_port()
        routing = ('    use_backend basic-backend if { path_beg /basic }\n'
                   '    default_backend site-backend\n')
        cfg = '\n'.join([
            'global\n    maxconn 200\n',
            section(render_header(), 'defaults'),
            # Same name the real templates use for `server ... resolvers`.
            'resolvers docker_dns\n    nameserver ns1 127.0.0.1:53\n',
            'frontend fe_trusted\n    bind 127.0.0.1:%d\n%s\n%s'
            % (cls.port_trusted, gate_trusted, routing),
            'frontend fe_direct\n    bind 127.0.0.1:%d\n%s\n%s'
            % (cls.port_direct, gate_direct, routing),
            render_backend('hap_backend.tpl', 'site', echo_port),
            render_backend('hap_backend_basic.tpl', 'basic', echo_port),
        ]) + '\n'
        cls.cfg_path = os.path.join(cls.tmp, 'haproxy.cfg')
        with open(cls.cfg_path, 'w') as fh:
            fh.write(cfg)

        check = subprocess.run(['haproxy', '-c', '-f', cls.cfg_path],
                               capture_output=True, text=True)
        if check.returncode != 0:
            raise AssertionError('haproxy -c rejected the e2e config:\n%s\n%s'
                                 % (check.stdout + check.stderr, cfg))
        cls.proc = subprocess.Popen(['haproxy', '-db', '-f', cls.cfg_path],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                for port in (cls.port_trusted, cls.port_direct):
                    socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
                break
            except OSError:
                if cls.proc.poll() is not None:
                    break
                time.sleep(0.1)
        else:
            cls.tearDownClass()
            raise AssertionError('haproxy did not start listening')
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

    def fetch(self, port, path='/', headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
        try:
            conn.request('GET', path, headers=dict(headers or {}, Host='site.example.com'))
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 200, body)
            return json.loads(body)
        finally:
            conn.close()

    # --- site backend (hap_backend.tpl): XFF pinned to txn.real_ip ---------

    def test_trusted_proxy_xff_reaches_backend_as_single_real_ip(self):
        """THE bug: was ['203.0.113.50', '127.0.0.1'] -> app saw the proxy."""
        got = self.fetch(self.port_trusted, headers={'X-Forwarded-For': self.VISITOR})
        self.assertEqual(got['xff'], [self.VISITOR])
        self.assertEqual(got['x_real_ip'], [self.VISITOR])

    def test_cloudflare_shape_reaches_backend_as_single_real_ip(self):
        got = self.fetch(self.port_trusted, headers={
            'CF-Connecting-IP': self.VISITOR,
            'X-Forwarded-For': '%s, %s' % (self.VISITOR, self.PROXY_CHAIN_HOP)})
        self.assertEqual(got['xff'], [self.VISITOR])

    def test_direct_visitor_gets_src(self):
        got = self.fetch(self.port_direct)
        self.assertEqual(got['xff'], ['127.0.0.1'])
        self.assertEqual(got['x_real_ip'], ['127.0.0.1'])

    def test_direct_visitor_cannot_spoof(self):
        got = self.fetch(self.port_direct, headers={
            'X-Forwarded-For': self.SPOOF, 'X-Real-IP': self.SPOOF,
            'CF-Connecting-IP': self.SPOOF})
        self.assertEqual(got['xff'], ['127.0.0.1'])
        self.assertEqual(got['x_real_ip'], ['127.0.0.1'])

    # --- hap_backend_basic.tpl: does not set XFF itself --------------------

    def test_basic_backend_passes_trusted_proxy_xff_through(self):
        chain = '%s, %s' % (self.VISITOR, self.PROXY_CHAIN_HOP)
        got = self.fetch(self.port_trusted, '/basic', headers={'X-Forwarded-For': chain})
        self.assertEqual(got['xff'], [chain])

    def test_basic_backend_direct_visitor_gets_src_not_spoof(self):
        got = self.fetch(self.port_direct, '/basic', headers={'X-Forwarded-For': self.SPOOF})
        self.assertEqual(got['xff'], ['127.0.0.1'])


if __name__ == '__main__':
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(_LOG_DIR, ignore_errors=True)
