#!/usr/bin/env python3
"""WAF learn sessions: the page that enrols a browser, the access log field, and
the whole chain from the API to a request that passes.

A real haproxy with a master socket, the real :8080 app and the real API code; a
fake Coraza agent, or the real coraza-spoa with WAF_LEARN_CORAZA=<host:port> (see
test-waf-learn-rules.py). Skipped without haproxy unless REQUIRE_REAL_HAPROXY=1.

    python3 scripts/test-waf-learn-enrol.py
"""
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from werkzeug.serving import WSGIRequestHandler, make_server

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('waf_learn_rules', os.path.join(HERE, 'test-waf-learn-rules.py'))
rules = importlib.util.module_from_spec(spec)
sys.modules['waf_learn_rules'] = rules
spec.loader.exec_module(rules)
harness, hm = rules.harness, rules.hm
SITE, OTHER, ME, PROXY, NAME, SID = (rules.SITE, rules.OTHER, rules.ME, rules.PROXY, rules.NAME, rules.SID)

PAGE = '/.well-known/whp-learn'
TOKEN = 'T' * 43
KEY = 'test-api-key'
FIXTURE = os.path.join(HERE, 'test-fixtures', 'waf-learn-access-log.txt')
SQLI = b'q=1%27%20OR%201=1%20UNION%20SELECT%20a,b%20FROM%20users--%20'


class Quiet(WSGIRequestHandler):
    def log(self, *a):
        pass


@unittest.skipUnless(harness.HAPROXY or harness.REQUIRE, 'no haproxy binary')
class Enrol(rules.Edge):

    def setUp(self):
        super().setUp()
        names = ('HAPROXY_MASTER_SOCKET', 'HAPROXY_SOCKET_PATH', 'API_KEY', 'HAPROXY_RELOAD_LOCK_PATH',
                 'CONFIG_LOCK_PATH')
        saved = {k: getattr(hm, k) for k in names}
        self.addCleanup(lambda: [setattr(hm, k, v) for k, v in saved.items()])
        hm.HAPROXY_MASTER_SOCKET, hm.HAPROXY_SOCKET_PATH = self.path('m'), self.path('none')
        hm.HAPROXY_RELOAD_LOCK_PATH, hm.CONFIG_LOCK_PATH = self.path('reload.lock'), self.path('config.lock')
        hm.API_KEY = KEY
        self.app = make_server('127.0.0.1', 0, hm.default_app, threaded=True, request_handler=Quiet)
        threading.Thread(target=self.app.serve_forever, daemon=True).start()
        self.addCleanup(self.app.server_close)
        self.addCleanup(self.app.shutdown)
        self.edits = [('server default-page 127.0.0.1:8080', 'server default-page 127.0.0.1:%d' % self.app.server_port)]

    def start(self, **kw):
        """As in Edge, but with a master, whose socket the API code talks to."""
        popen = subprocess.Popen
        master = ['-W', '-S', hm.HAPROXY_MASTER_SOCKET]
        harness.subprocess.Popen = lambda cmd, **k: popen(cmd[:1] + master + cmd[1:], **k)
        try:
            cfg = super().start(**dict({'rows': []}, **kw))
        finally:
            harness.subprocess.Popen = popen
        self.addCleanup(self.stop)
        return cfg

    # --- the API and the page ---------------------------------------------

    def api(self, method, path, body=None):
        r = hm.app.test_client().open('/api/waf-learn/' + path, method=method, json=body,
                                      headers={'Authorization': 'Bearer ' + KEY})
        return r.status_code, r.get_json()

    def create(self, sid=SID, host=SITE, token=TOKEN, left=1800, link=300):
        now = int(time.time())
        status, got = self.api('POST', 'sessions', {
            'id': sid, 'host': host, 'link_hash': rules.sha(token),
            'link_expires': now + link, 'expires': now + left})
        self.assertEqual(status, 201, got)
        return got

    def session(self, sid=SID):
        return self.api('GET', 'sessions/' + sid)[1]

    def post(self, token=TOKEN, host=SITE, origin=None, headers=(), body=None, path=PAGE, **kw):
        if body is None:
            body = json.dumps({'token': token}).encode()
        if origin is None:
            origin = 'https://' + host
        headers = [('Content-Type', 'application/json')] + ([('Origin', origin)] if origin else []) + list(headers)
        status, headers, text = self.req(path, 'POST', host=host, headers=headers, body=body, **kw)
        return status, headers, text

    def enrol(self, **kw):
        status, headers, text = self.post(**kw)
        self.assertEqual(status, 200, text)
        return re.match(NAME + r'=([A-Za-z0-9_-]{43});', headers['Set-Cookie']).group(1)

    def refused(self, answer=None, **kw):
        status, headers, text = self.post(**kw)
        self.assertEqual((status, headers['Set-Cookie']), (403, None), kw)
        if answer:
            self.assertEqual(json.loads(text)['status'], answer, kw)
        return status, sorted((k, v) for k, v in headers.items() if k.lower() not in ('date', 'content-security-policy')), text

    # --- tests ------------------------------------------------------------

    def test_get_uses_nothing(self):
        self.start()
        self.create()
        for _ in range(5):
            status, _, page = self.req(PAGE, host=SITE)
            self.assertEqual(status, 200)
        self.assertEqual(self.req(PAGE, 'HEAD', host=SITE)[0::2], (200, ''))
        for needle in ('<strong>%s</strong>' % SITE, 'one hour', 'firewall'):
            self.assertIn(needle, page)
        self.assertEqual(self.session()['state'], 'pending')
        self.assertEqual(self.site_seen, [])
        self.assertEqual(self.agent.seen, [], 'the page does not go through the WAF')
        self.enrol()

    def test_page_headers(self):
        self.start()
        self.create()
        nonces = set()
        for got in (self.req(PAGE, host=SITE), self.req(PAGE, host=SITE), self.post(token='x'), self.post(),
                    self.req(PAGE, 'PUT', host=SITE)):
            headers = got[1]
            self.assertEqual(headers['Cache-Control'], 'no-store')
            self.assertIn('noindex', headers['X-Robots-Tag'])
            self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
            self.assertEqual(headers['X-Frame-Options'], 'DENY')
            self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
            csp = headers['Content-Security-Policy']
            nonce = re.search(r"script-src 'nonce-([A-Za-z0-9_-]{20,})'", csp).group(1)
            self.assertEqual(csp, "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; connect-src 'self'; "
                                  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'" % (nonce, nonce))
            nonces.add(nonce)
        self.assertEqual(len(nonces), 5)
        page = self.req(PAGE, host=SITE)[2]
        self.assertEqual(len(re.findall(r'<(?:script|style) nonce="[\w-]+">', page)),
                         len(re.findall(r'<(?:script|style)\b', page)))
        self.assertEqual(re.findall(r'(?:src|href)\s*=\s*(\S+?)>', page), ['"/"'])
        self.assertIsNone(re.search(r'@import|url\(|\son\w+=|\sstyle=|//', page))
        self.assertIn("history.replaceState(null, '', location.pathname)", page)

    def test_host_is_escaped(self):
        self.start()
        for host in ('<b>x</b>.example.com', 'a b.example.com', '%s, %s' % (SITE, OTHER)):
            self.assertEqual(hm.default_app.test_client().get(
                PAGE, headers={'Host': host, 'X-WHP-Learn-Addr': ME}).status_code, 404)

    def test_post_enrols_once(self):
        self.start()
        made = self.create()
        now = time.time()
        status, headers, text = self.post()
        self.assertEqual((status, json.loads(text)), (200, {'status': 'enrolled', 'expires': made['expires']}))
        cookies = headers.get_all('Set-Cookie')
        self.assertEqual(len(cookies), 1)
        match = re.fullmatch(NAME + r'=([A-Za-z0-9_-]{43}); Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=(\d+)',
                             cookies[0])
        self.assertAlmostEqual(int(match.group(2)), made['expires'] - now, delta=2)
        self.assertEqual((self.session()['state'], self.session()['address']), ('enrolled', ME))
        again = self.refused('invalid')
        for kw in (dict(host=OTHER), dict(token='U' * 43), dict(token=''), dict(token=None), dict(token=5),
                   dict(body=b'{'), dict(body=b'[]'), dict(body=b'"x"'), dict(body=b'\xff'),
                   dict(body=b'{"token": "%s"}' % (b'x' * 500)), dict(path=PAGE + '?a=1')):
            self.assertEqual(self.refused(**kw), again, kw)
        self.create('wl_' + 'b' * 26, OTHER, 'V' * 43, link=1)
        time.sleep(2.1)
        self.assertEqual(self.refused(host=OTHER, token='V' * 43), again, 'expired link')
        self.assertTrue(self.passes(cookie=match.group(1)))

    def test_origin(self):
        self.start()
        self.create()
        want = self.refused(token='U' * 43)
        for origin in (False, 'null', 'http://' + SITE, 'https://' + OTHER, 'https://' + SITE + '.evil.example',
                       'https://' + SITE + ':8443', 'https://' + SITE + '/'):
            self.assertEqual(self.refused(origin=origin), want, origin)
        self.assertEqual(self.session()['state'], 'pending')
        self.enrol()

    def raw(self, head, chunks=()):
        """Status of a hand-made HTTP/1.1 request."""
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        plain = socket.create_connection(('127.0.0.1', self.https_port), 8, (ME, 0))
        with ctx.wrap_socket(plain) as sock:
            sock.sendall(('POST %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nContent-Type: application/json\r\n%s\r\n'
                          % (PAGE, SITE, SITE, head)).encode() + b''.join(chunks))
            return int(sock.recv(4096).split()[1])

    def test_body_without_a_small_length_is_refused_at_the_edge(self):
        self.start()
        self.create()
        good = json.dumps({'token': TOKEN}).encode()
        calls = []
        real = hm.waf_learn_host     # called first by the page's handler
        with mock.patch.object(hm, 'waf_learn_host', lambda h: calls.append(h) or real(h)):
            self.assertEqual(self.raw('Transfer-Encoding: chunked\r\n', [b'%x\r\n%s\r\n0\r\n\r\n' % (len(good), good)]), 413)
            self.assertEqual(self.raw('Transfer-Encoding: chunked\r\n', [b'4000\r\n' + b'x' * 0x4000 + b'\r\n']), 413)
            self.assertEqual(self.raw(''), 413)
            for length in (0, 1025, 10240, 20000):
                self.assertEqual(self.raw('Content-Length: %d\r\n' % length, [b' ' * length]), 413, length)
            curl = shutil.which('curl')
            self.assertTrue(curl or not harness.REQUIRE)
            if curl:
                # An upload from stdin: HTTP/2 without a content-length.
                r = subprocess.run(
                    [curl, '-sk', '--http2', '--max-time', '15', '-o', os.devnull, '-w', '%{http_code} %{http_version}',
                     '-H', 'Host: ' + SITE, '-H', 'Origin: https://' + SITE, '-T', '-', '-X', 'POST',
                     'https://127.0.0.1:%d%s' % (self.https_port, PAGE)], input=good, capture_output=True, timeout=30)
                self.assertEqual(r.stdout.decode(), '413 2', r.stderr)
            self.assertEqual(calls, [], 'the app was not reached')
        self.assertEqual(self.session()['state'], 'pending')
        # The largest size that is let through, and the page still works.
        self.refused('invalid', body=b'{"token": "x"}' + b' ' * 1010)
        self.enrol()

    def test_unfinished_body_never_reaches_the_app(self):
        """Large headers fill the buffer, so HAProxy goes on before the body is
        in. The :8080 app has four threads: none may wait for a client."""
        self.start()
        self.create()
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        calls, socks = [], []
        real = hm.waf_learn_enrol
        with mock.patch.object(hm, 'waf_learn_enrol', lambda *a: calls.append(a) or real(*a)):
            for method, pad in [('POST', n) for n in range(14300, 15101, 100)] + [('GET', 14900), ('PUT', 14900)]:
                plain = socket.create_connection(('127.0.0.1', self.https_port), 8, (ME, 0))
                sock = ctx.wrap_socket(plain)
                socks.append(sock)
                self.addCleanup(sock.close)
                sock.sendall(('%s %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nX-Pad: %s\r\nContent-Length: 1024\r\n\r\n'
                              % (method, PAGE, SITE, SITE, 'p' * pad)).encode() + b' ' * 1023)
                with self.subTest(method=method, pad=pad):
                    # An answer while the last byte is still missing.
                    status = int(sock.recv(65536).split()[1])
                    self.assertEqual(status, {'POST': 413, 'GET': 200, 'PUT': 405}[method])
            self.assertEqual(calls, [])
            # All of them are still open, and the page is there for others.
            self.assertEqual(self.req(PAGE, host=SITE)[0], 200)
        self.assertEqual(self.session()['state'], 'pending')
        # Large headers with a body that fits are fine.
        self.enrol(headers=[('X-Pad', 'p' * 13000)])

    def test_app_reads_no_body_without_a_small_length(self):
        """Its own limits, should a request ever get past HAProxy's."""
        self.create()

        class Body:
            taken = 0

            def read(self, size=-1):
                self.taken += size if size >= 0 else 10 ** 9
                return b'x' * min(max(size, 0), 65536)
            readline = read
        for length in (None, '0', '1025', '99999999999', '-1', 'x'):
            for terminated in (True, False):
                body = Body()
                env = {'REMOTE_ADDR': '127.0.0.1', 'wsgi.input': body, 'wsgi.input_terminated': terminated}
                if length is not None:
                    env['CONTENT_LENGTH'] = length
                r = hm.default_app.test_client().open(
                    PAGE, method='POST', environ_overrides=env,
                    headers={'Host': SITE, 'X-WHP-Learn-Addr': ME, 'Origin': 'https://' + SITE})
                self.assertEqual((r.status_code, r.get_json()), (403, {'status': 'invalid'}), length)
                self.assertEqual(body.taken, 0, (length, terminated))
        self.assertEqual(hm.default_app.config['MAX_CONTENT_LENGTH'], 1024)

    def test_address_comes_from_haproxy(self):
        self.start()
        forged = [('X-WHP-Learn-Addr', '198.51.100.9'), ('X_WHP_Learn_Addr', '198.51.100.9'),
                  ('X-WHP-Learn-CDN', 'Via;'), ('X_WHP_Learn_CDN', 'Via;'), ('X-WHP_Learn-Addr', '198.51.100.9')]
        self.create()
        self.enrol(headers=forged * 2)
        self.assertEqual(self.session()['address'], ME)
        # An IPv6 visitor through a proxy this edge trusts.
        other = 'wl_' + 'b' * 26
        self.create(other, OTHER)
        cookie = self.enrol(host=OTHER, source=PROXY, headers=[('X-Real-IP', '2001:db8:1:2:3::9')])
        self.assertEqual(self.session(other)['address'], '2001:db8:1:2::')
        self.assertTrue(self.passes(host=OTHER, cookie=cookie, source=PROXY,
                                    headers=[('X-Real-IP', '2001:db8:1:2:4::1')]))
        self.assertFalse(self.passes(host=OTHER, cookie=cookie, source=PROXY,
                                     headers=[('X-Real-IP', '2001:db8:1:3::9')]))

    def test_addresses_haproxy_writes_as_ipv4(self):
        self.start()
        for n, ip in enumerate(('2002:c633:6407:1::1', '::ffff:198.51.100.7')):
            sid = 'wl_' + 'cd'[n] * 26
            self.create(sid, token='W' * 42 + str(n))
            via = dict(source=PROXY, headers=[('X-Real-IP', ip)])
            self.assertTrue(self.passes(cookie=self.enrol(token='W' * 42 + str(n), **via), **via), ip)
            self.api('DELETE', 'sessions/' + sid)

    def test_only_from_haproxy(self):
        self.start()
        self.create()
        client = hm.default_app.test_client()
        headers = {'Host': SITE, 'X-WHP-Learn-Addr': ME, 'Origin': 'https://' + SITE}
        for method in ('GET', 'POST'):
            for peer in ('172.18.0.5', '127.0.0.2', '::1', '192.0.2.1', None):
                r = client.open(PAGE, method=method, headers=dict(headers, **{'X-Forwarded-For': '127.0.0.1'}),
                                json={'token': TOKEN} if method == 'POST' else None,
                                environ_overrides={'REMOTE_ADDR': peer})
                self.assertEqual(r.status_code, 404, peer)
        # Requests that reach this app by any other way carry no address.
        del headers['X-WHP-Learn-Addr']
        self.assertEqual(client.post(PAGE, headers=headers, json={'token': TOKEN}).status_code, 404)
        self.assertEqual(self.session()['state'], 'pending')

    def test_plain_http_and_other_paths(self):
        self.start()
        self.create()
        for kw in (dict(tls=False), dict(path=PAGE + '/'), dict(path='/x' + PAGE)):
            self.agent.verdict = rules.CLEAN
            self.assertEqual(self.post(**kw)[2], 'SITE', kw)
            for name in self.site_seen[-1]['headers']:
                self.assertNotIn('learn', name.lower())
        self.assertEqual(self.session()['state'], 'pending')
        # A host without a site, default splash off: :8080 itself, no address.
        self.stop()
        self.start(env={'HAPROXY_DEFAULT_SPLASH': 'off'})
        for path in (PAGE, '/.well-known/%77hp-learn'):
            status = self.post(host='nosite.example.com', tls=False, path=path,
                               headers=[('X-WHP-Learn-Addr', ME), ('X_WHP_Learn_Addr', ME)])[0]
            self.assertEqual(status, 404)

    def test_off(self):
        os.environ['HAPROXY_WAF_LEARN'] = ''
        self.start()
        self.agent.verdict = rules.CLEAN
        self.assertEqual(self.req(PAGE, host=SITE)[2], 'SITE')
        self.assertEqual(hm.default_app.test_client().get(
            PAGE, headers={'Host': SITE, 'X-WHP-Learn-Addr': ME}).status_code, 404)

    def test_untrusted_cdn_refused(self):
        self.start()
        for n, header in enumerate(('CF-Connecting-IP', 'X-Forwarded-For', 'X-Real-IP', 'Forwarded', 'Via', 'CDN-Loop',
                                    'True-Client-IP')):
            sid = 'wl_' + 'abcdefg'[n] * 26
            self.create(sid, token='W' * 42 + str(n))
            cdn = [(header, '203.0.113.9')]
            self.refused('cdn', token='U' * 43, headers=cdn)
            self.assertEqual(self.session(sid)['state'], 'pending')
            text = self.refused('cdn', token='W' * 42 + str(n), headers=cdn)[2]
            got = self.session(sid)
            self.assertEqual((got['state'], got['end_reason'], got['cdn_headers']), ('ended', 'cdn', [header]))
            self.assertNotIn('203.0.113.9', text + json.dumps(got))
        self.assertIn('CDN', self.req(PAGE, host=SITE)[2], 'the page can explain it')

    def test_trusted_cdn(self):
        self.start(cloudflare=['127.0.0.4'])
        self.create()
        via = [('CF-Connecting-IP', '203.0.113.9'), ('X-Forwarded-For', '203.0.113.9'), ('CDN-Loop', 'x')]
        cookie = self.enrol(source='127.0.0.4', headers=via)
        self.assertEqual(self.session()['address'], '203.0.113.9')
        self.assertTrue(self.passes(cookie=cookie, source='127.0.0.4', headers=via))
        self.assertFalse(self.passes(cookie=cookie, source='127.0.0.4', headers=[('CF-Connecting-IP', '203.0.113.8')]))

    def test_haproxy_not_answering(self):
        self.start()
        self.create()
        hm.HAPROXY_MASTER_SOCKET = self.path('gone')
        status, headers, text = self.post()
        self.assertEqual((status, headers['Set-Cookie'], json.loads(text)['status']), (503, None, 'retry'))
        hm.HAPROXY_MASTER_SOCKET = self.path('m')
        self.enrol()

    def test_blocked_suspended_and_rate_limited_first(self):
        self.edits.append(('sc_http_req_rate(0) gt 5000', 'sc_http_req_rate(0) gt 12'))
        self.agent.verdict = rules.CLEAN
        self.start(blocked=['127.0.0.5'], env={'HAPROXY_SUSPENSION_ENABLED': '1'}, suspended=[OTHER])
        self.create()
        self.create('wl_' + 'b' * 26, OTHER)
        self.assertIn('Access Denied', self.post(source='127.0.0.5')[2])
        self.assertEqual(self.post(host=OTHER)[0], 503)
        self.assertEqual([self.post(token='x')[0] for _ in range(16)][-1], 429)
        self.assertEqual({s['state'] for s in self.api('GET', 'sessions')[1]}, {'pending'})

    # --- the access log ---------------------------------------------------

    def line(self, path):
        """The access log line of the one request for `path`."""
        deadline = time.time() + 5
        while time.time() < deadline:
            with open(self.path('haproxy.log')) as fh:
                found = [l.rstrip('\n') for l in fh if ' %s HTTP/' % path in l]
            if found:
                self.assertEqual(len(found), 1, path)
                return found[0]
            time.sleep(0.05)
        self.fail('no log line for ' + path)

    @staticmethod
    def shape(line):
        return re.findall(r' (\w+)=', line[line.index('" cip='):])

    CASES = [   # path, verdict, enrolled, learn=
        ('/log/visitor-blocked', rules.SCORE, False, '-'),
        ('/log/passed', rules.SCORE, True, SID + ':pass'),
        ('/log/passed-933180', {'action': 'deny', 'ruleid': 933180, 'rule_ids': '933180'}, True, SID + ':pass'),
        ('/log/not-blocked', rules.CLEAN, True, SID + ':none'),
        ('/log/matched-not-blocked', {'rule_ids': '942100', 'rules_hit': 1, 'anomaly_score': 3}, True, SID + ':none'),
        ('/log/blocked-209610', {'action': 'deny', 'ruleid': 209610, 'rule_ids': ''}, True, SID + ':none'),
        ('/log/blocked-beside-copy', {'action': 'deny', 'ruleid': 949110, 'rule_ids': '199610,942100,949110'},
         True, SID + ':none'),
    ]

    def test_log_field(self):
        cfg = self.start()
        self.assertIn('wscore=%[var(txn.coraza.anomaly_score)] learn=%[var(txn.learn_log)]"\n', cfg)
        self.create()
        cookie = self.enrol()
        lines = []
        for path, verdict, enrolled, want in self.CASES:
            self.agent.verdict = dict({'rules_hit': 3, 'anomaly_score': 8, 'id': 'Cd%s' % len(lines)}, **verdict)
            self.ask(path=path, cookie=cookie if enrolled else None)
            lines.append(self.line(path))
            self.assertRegex(lines[-1], r' wscore=\S+ learn=%s$' % re.escape(want))
        with open(self.path('haproxy.log')) as fh:
            log = fh.read()
        for secret in (TOKEN, cookie, rules.sha(TOKEN), rules.sha(cookie)):
            self.assertNotIn(secret, log)
        # WHP's parser tests use these lines; WRITE_FIXTURES=1 renews them.
        if os.environ.get('WRITE_FIXTURES'):
            with open(FIXTURE, 'w') as fh:
                fh.write('\n'.join(lines) + '\n')
        with open(FIXTURE) as fh:
            saved = fh.read().splitlines()
        self.assertEqual([self.shape(l) for l in saved], [self.shape(l) for l in lines])
        self.assertEqual([l.split(' learn=')[1] for l in saved], [c[3] for c in self.CASES])

        self.stop()
        os.environ['HAPROXY_WAF_LEARN'] = ''
        cfg = self.start()
        self.assertIn('wscore=%[var(txn.coraza.anomaly_score)]"\n', cfg)
        self.agent.verdict = rules.SCORE
        self.ask(path='/log/off')
        self.assertRegex(self.line('/log/off'), r' wscore=-$')

    # --- everything together ----------------------------------------------

    def test_full_chain(self):
        real = os.environ.get('WAF_LEARN_CORAZA')
        if real:
            os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = real
        self.start()
        form = [('Content-Type', 'application/x-www-form-urlencoded'), ('User-Agent', 'Mozilla/5.0'), ('Accept', '*/*')]
        attack = dict(body=SQLI, headers=form)
        self.assertEqual(self.api('GET', 'status')[1]['rendered'], True)
        self.assertFalse(self.passes(cookie=None, **attack))
        self.create()
        self.assertFalse(self.passes(cookie=None, **attack), 'a session alone lets nobody pass')
        cookie = self.enrol()
        self.assertTrue(self.passes(cookie=cookie, **attack))
        self.assertEqual(self.site_seen[-1]['body'], SQLI)
        self.assertFalse(self.passes(cookie=None, **attack), 'another browser at the same address')
        self.assertEqual(self.api('DELETE', 'sessions/' + SID), (200, {'ended': True}))
        self.assertFalse(self.passes(cookie=cookie, **attack))


if __name__ == '__main__':
    unittest.main()
