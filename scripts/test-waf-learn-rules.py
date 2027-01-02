#!/usr/bin/env python3
"""WAF learn sessions in HAProxy: who matches, and what may pass.

A real haproxy runs the real generated config against a fake Coraza agent that
answers what each test asks for. The tests write the map themselves: no API and
no manager process is involved, so nothing here depends on one.

Skipped without haproxy unless REQUIRE_REAL_HAPROXY=1. With
WAF_LEARN_CORAZA=<host:port> (the real coraza-spoa image, 949110 enforced)
test_copies_reach_haproxy runs too.

    python3 scripts/test-waf-learn-rules.py
"""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


abort = load('waf_client_abort', 'test-waf-client-abort.py')
harness = abort.harness
hm = harness.hm

SITE = 'site.example.com'
OTHER = 'other.example.com'
COOKIE = 'C' * 43
NAME = '__Host-whp-learn'
SID = 'wl_' + 'a' * 26
ME = '127.0.0.2'
PROXY = '127.0.0.3'         # in trusted_proxies.list of the harness
SCORE = {'action': 'deny', 'ruleid': 949110, 'rule_ids': '942100,949110'}
CLEAN = {'rule_ids': ''}
with open(os.path.join(HERE, 'test-fixtures', 'waf-learn-cases.json')) as _fh:
    CASES = json.load(_fh)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Agent(abort.DenyingAgent):
    """Answers every request at once with `verdict`; keeps what it was sent."""

    def __init__(self):
        self.verdict, self.seen = SCORE, []
        super().__init__()

    def actions(self):
        out = b''
        for name, value in self.verdict.items():
            if value is None:
                continue
            out += b'\x01\x03\x02' + abort.string(name)     # set-var, 3 args, txn
            out += (b'\x04' + abort.varint(value) if isinstance(value, int)
                    else b'\x08' + abort.string(value))
        return out

    def serve(self, conn):
        stream = conn.makefile('rb')
        try:
            while True:
                head = stream.read(4)
                if len(head) < 4:
                    return
                data = stream.read(int.from_bytes(head, 'big'))
                kind, pos = data[0], 5
                stream_id, pos = abort.read_varint(data, pos)
                frame_id, pos = abort.read_varint(data, pos)
                if kind == 1:
                    conn.sendall(abort.frame(
                        101, 0, 0, abort.string('version') + b'\x08' + abort.string('2.0')
                        + abort.string('max-frame-size') + b'\x03' + abort.varint(16380)
                        + abort.string('capabilities') + b'\x08' + abort.string('pipelining')))
                elif kind == 3:
                    self.seen.append(data[pos:])
                    conn.sendall(abort.frame(103, stream_id, frame_id, self.actions()))
                elif kind == 2:
                    return
        except OSError:
            return
        finally:
            conn.close()


class Edge(harness.Live):
    """One site, a fake agent, and a map the tests write."""

    def setUp(self):
        super().setUp()
        saved = {k: getattr(hm, k) for k in ('WAF_LEARN_MAP_PATH', 'WAF_LEARN_SESSIONS_PATH')}
        self.addCleanup(lambda: [setattr(hm, k, v) for k, v in saved.items()])
        hm.WAF_LEARN_MAP_PATH = self.path('waf_learn.map')
        hm.WAF_LEARN_SESSIONS_PATH = self.path('waf_learn_sessions.json')
        self.agent = Agent()
        self.addCleanup(self.agent.sock.close)
        os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = '127.0.0.1:%d' % self.agent.sock.getsockname()[1]
        self.addCleanup(os.environ.pop, 'HAPROXY_WAF_LEARN', None)
        os.environ['HAPROXY_WAF_LEARN'] = '1'
        self.add_domain(OTHER, 'other', port=self.site.server_port)
        self.edits = []

    def render(self):
        cfg = super().render()
        path = hm.CORAZA_SPOE_CONFIG_PATH
        with open(path) as fh:
            engine = fh.read()
        with open(path, 'w') as fh:     # a slow test box must not fail open
            fh.write(engine.replace('processing  500ms', 'processing  5s'))
        for old, new in self.edits:
            self.assertIn(old, cfg)
            cfg = cfg.replace(old, new)
        return cfg

    def start(self, rows=None, **kw):
        if rows is None:
            rows = [self.row()]
        if rows:
            with open(hm.WAF_LEARN_MAP_PATH, 'w') as fh:
                fh.write(''.join(r + '\n' for r in rows))
        return super().start(**kw)

    def row(self, host=SITE, address=ME, cookie=COOKIE, left=1800, session=SID):
        return '%s|%s|%s %d:%s' % (host, address, sha(cookie), int(time.time()) + left, session)

    def ask(self, cookie=COOKIE, headers=(), host=SITE, path='/edit', method='POST', body=b'a=1', **kw):
        headers = list(headers)
        if cookie:
            headers.append(('Cookie', '%s=%s' % (NAME, cookie)))
        return self.req(path, method, host=host, headers=headers, body=body, **kw)

    def passes(self, **kw):
        """True if the site answered, False if the WAF page did."""
        before = len(self.site_seen)
        status, _, body = self.ask(**kw)
        reached = len(self.site_seen) > before
        self.assertEqual((status, reached), (200, True) if body == 'SITE' else (403, False))
        return reached

    def sent_to_waf(self):
        return self.agent.seen[-1].lower()


# The harness's own tests run from their own script.
for _name in dir(harness.Live):
    if _name.startswith('test_'):
        setattr(Edge, _name, None)


@unittest.skipUnless(harness.HAPROXY or harness.REQUIRE, 'no haproxy binary')
class Rules(Edge):

    # --- rendering --------------------------------------------------------

    def files(self):
        return {n for n in os.listdir(self.tmp) if 'learn' in n}

    def test_off_is_byte_identical(self):
        os.environ.pop('HAPROXY_WAF_LEARN')
        plain = self.render()
        self.assertNotIn('learn', plain.lower())
        for value in ('', '0', 'off', 'no', 'false', 'nonsense'):
            os.environ['HAPROXY_WAF_LEARN'] = value
            self.assertEqual(self.render(), plain, value)
        # Nor does it do anything without the WAF.
        os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = ''
        os.environ.pop('HAPROXY_WAF_LEARN')
        nowaf = harness.Rendered.render(self)
        os.environ['HAPROXY_WAF_LEARN'] = '1'
        self.assertEqual(harness.Rendered.render(self), nowaf)
        self.assertEqual(self.files(), set())

    def test_on_values(self):
        for value in ('1', 'true', 'YES', 'on'):
            os.environ['HAPROXY_WAF_LEARN'] = value
            self.assertIn('waf_learn_pass', self.render(), value)
        self.assertEqual(self.files(), {'waf_learn.map'})
        self.assertEqual(os.stat(hm.WAF_LEARN_MAP_PATH).st_mode & 0o777, 0o600)

    def test_a_map_that_cannot_be_created_leaves_the_rules_out(self):
        os.environ['HAPROXY_WAF_LEARN'] = ''
        plain = self.render()
        os.environ['HAPROXY_WAF_LEARN'] = '1'
        hm.WAF_LEARN_MAP_PATH = self.path('missing/waf_learn.map')
        self.assertEqual(self.render(), plain)

    def test_only_plain_denials_are_guarded(self):
        cfg = self.render()
        guard = ' !{ var(txn.waf_learn_pass) -m bool }'
        acting = [l for l in cfg.splitlines() if 'var(txn.coraza.action) -m str' in l and 'waf_learn_pass) bool' not in l]
        self.assertEqual(len(acting), 6)
        for line in acting:
            self.assertEqual(line.endswith(guard), '-m str deny }' in line, line)

    # --- what may pass ----------------------------------------------------

    def test_pass_table(self):
        self.start()
        self.assertGreater(len([c for c in CASES if c['pass']]), 10)
        for case in CASES:
            with self.subTest(case['name']):
                self.agent.verdict = {k: case[k] for k in ('action', 'ruleid', 'rule_ids')}
                before = len(self.site_seen)
                try:
                    status = self.ask()[0]
                except (OSError, harness.http.client.HTTPException):
                    status = None
                reached = len(self.site_seen) > before
                if case['action'] in ('deny', 'drop', 'redirect'):
                    self.assertEqual(reached, case['pass'])
                    self.assertEqual(status, 200 if case['pass'] else
                                     {'deny': 403, 'drop': None, 'redirect': 302}[case['action']])
                else:       # Coraza did not stop it: nothing to pass
                    self.assertEqual(status, 200)

    def test_pass_reaches_backend(self):
        self.start()
        status, headers, body = self.ask()
        self.assertEqual((status, body), (200, 'SITE'))
        self.assertNotIn('waf-block', headers)
        self.assertEqual(self.site_seen[-1]['body'], b'a=1')
        for name in ('X-WHP-WAF-Learn', 'X-WHP-WAF-Body', 'Cookie'):
            self.assertIsNone(self.site_seen[-1]['headers'].get(name), name)
        self.assertIn(b'x-whp-waf-learn: ' + SID.encode(), self.sent_to_waf())

    # --- who matches ------------------------------------------------------

    def test_visitor_without_link_is_blocked(self):
        spoof = [[], [('X-WHP-WAF-Learn', SID)], [('x-whp-waf-learn', SID)] * 2,
                 [('X-Forwarded-For', ME)], [('CF-Connecting-IP', ME)],
                 [('X-Real-IP', ME), ('X-Real-IP', ME)], [('X-WHP-Learn-Addr', ME)]]
        good = '%s=%s' % (NAME, COOKIE)
        who = [dict(cookie=None), dict(cookie='D' * 43), dict(cookie=sha(COOKIE)), dict(cookie=''),
               dict(source='127.0.0.9'), dict(host=OTHER), dict(tls=False),
               dict(cookie=None, headers=[('Cookie', good.lower())]),
               dict(cookie=None, headers=[('Cookie', good + 'C')]),
               dict(cookie=None, headers=[('Cookie', good[:-1])]),
               dict(cookie=None, headers=[('Cookie', NAME + '="' + COOKIE + '"')]),
               dict(cookie=None, headers=[('X-Cookie', good)]),
               dict(cookie=None, headers=[('Cookie', '%s; %s=%s' % (good, NAME, 'D' * 43))]),
               dict(cookie=None, headers=[('Cookie', '%s=%s; %s' % (NAME, 'D' * 43, good))]),
               dict(cookie='D' * 43, headers=[('Cookie', good)]),
               dict(cookie=COOKIE, headers=[('Cookie', '%s=%s' % (NAME, 'D' * 43))])]
        probes = [dict(w, headers=w.get('headers', []) + s) for w in who for s in spoof]
        # From a stranger's address, every header that could claim the right one.
        probes += [dict(source='127.0.0.9', headers=s) for s in spoof]

        def answers():
            got = []
            for probe in probes:
                before = len(self.site_seen)
                status, headers, body = self.ask(**probe)
                unique = headers['x-request-reference']
                self.assertEqual((status, len(self.site_seen)), (403, before), probe)
                got.append((status, [(k, v.replace(unique, 'ID')) for k, v in headers.items()],
                            body.replace(unique, 'ID')))
            return got
        self.start()
        on = answers()
        for seen in self.agent.seen:
            self.assertNotIn(b'x-whp-waf-learn', seen.lower())
        self.assertTrue(self.passes(), 'control: the enrolled browser')
        self.stop()
        os.environ['HAPROXY_WAF_LEARN'] = ''
        self.start(rows=[])
        for probe, a, b in zip(probes, on, answers()):
            self.assertEqual(a, b, probe)

    def test_enrolled_browser_with_forged_headers(self):
        """They neither help nor change the session id Coraza is told."""
        self.start()
        self.assertTrue(self.passes(headers=[('X-WHP-WAF-Learn', 'wl_forged')] * 2))
        self.assertEqual(re.findall(rb'x-whp-waf-learn: \S+', self.sent_to_waf()),
                         [b'x-whp-waf-learn: ' + SID.encode()])

    def test_host_spellings(self):
        self.start()
        # The port is not part of the key; the routing ACLs want the bare name.
        self.assertTrue(self.passes(host='SITE.Example.com'))
        for host in ('%s, %s' % (OTHER, SITE), '%s,%s' % (SITE, OTHER), OTHER):
            before = len(self.site_seen)
            self.ask(host=host)
            self.assertEqual(len(self.site_seen), before, host)

    def test_bad_map_lines_match_nothing(self):
        now = int(time.time())
        key = self.row().split()[0]
        values = ['', ' ', ' %d' % (now + 60), ' :' + SID, ' %d:' % (now + 60), ' x%d:%s' % (now + 60, SID),
                  ' %dx:%s' % (now + 60, SID), ' -5:' + SID, ' 0:' + SID, ' %d:%s' % (now - 1, SID),
                  ' %d:%s' % (now + 3700, SID), ' 99999999999999999999:' + SID, ' %d:wl_x' % (now + 60),
                  ' %d:%s:x' % (now + 60, SID), ' %d.5:%s' % (now + 60, SID), ' 1']
        cookies = ['%043d' % n for n in range(len(values))]
        self.start(rows=[key.replace(sha(COOKIE), sha(c)) + v for c, v in zip(cookies, values)] + [self.row()])
        for cookie, value in zip(cookies, values):
            self.assertFalse(self.passes(cookie=cookie), value)
        self.assertTrue(self.passes())

    def test_ipv6_64(self):
        self.start(rows=[self.row(address='2001:db8:1:2::'),
                         self.row(address='198.51.100.7', cookie='D' * 43),
                         self.row(address='2001:0:1:2::', cookie='E' * 43)])

        def via(ip, cookie=COOKIE):
            return self.passes(source=PROXY, headers=[('X-Real-IP', ip)], cookie=cookie)
        for ip in ('2001:db8:1:2::5', '2001:db8:1:2:ffff:ffff:ffff:ffff', '2001:DB8:1:2::'):
            self.assertTrue(via(ip), ip)
        for ip in ('2001:db8:1:3::5', '2001:db8:1:1:ffff::', '2001:db8::1', '198.51.100.7', '::1'):
            self.assertFalse(via(ip), ip)
        self.assertTrue(via('198.51.100.7', 'D' * 43))
        self.assertTrue(via('::ffff:198.51.100.7', 'D' * 43))
        for ip in ('198.51.100.8', '::ffff:198.51.100.8'):
            self.assertFalse(via(ip, 'D' * 43), ip)
        self.assertTrue(via('2001:0:1:2::9', 'E' * 43))
        # What HAProxy looks up is what the API writes.
        for ip in ('2001:db8:1:2::5', '2001:0:1:2::9', '::ffff:198.51.100.7'):
            self.assertIn('|%s|' % hm.waf_learn_address(ip), ''.join(self.rows_written()))

    def rows_written(self):
        with open(hm.WAF_LEARN_MAP_PATH) as fh:
            return fh.readlines()

    # --- time -------------------------------------------------------------

    def test_expiry_without_any_api(self):
        self.start(rows=[self.row(left=5), self.row(cookie='D' * 43, left=3606)])
        self.assertTrue(self.passes())
        self.assertFalse(self.passes(cookie='D' * 43), 'more than an hour ahead')
        self.stop()
        # A master, so that it can be reloaded; still no manager process.
        sock = self.path('m')
        self.proc = subprocess.Popen([harness.HAPROXY, '-W', '-db', '-S', sock, '-f', self.path('run.cfg')],
                                     stdout=self.log, stderr=self.log)
        rows = [self.row(left=4), self.row(cookie='D' * 43, left=3700)]
        with open(hm.WAF_LEARN_MAP_PATH, 'w') as fh:
            fh.write('\n'.join(rows) + '\n')
        answer = ''
        deadline = time.time() + 15
        while 'Success=1' not in answer and time.time() < deadline:
            time.sleep(0.1)
            try:
                answer = hm._hcc.cli_send('reload', sock, 10)
            except hm.HaproxyCliError:
                pass
        self.assertIn('Success=1', answer)
        # On one connection that stays open across the expiry.
        ends = int(rows[0].split()[1].split(':')[0])
        ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
        ctx.check_hostname = False
        conn = harness.http.client.HTTPSConnection('127.0.0.1', self.https_port, context=ctx, timeout=8,
                                                   source_address=(ME, 0))
        self.addCleanup(conn.close)
        got = {True: set(), False: set()}
        while time.time() < ends + 1.5:
            asked = time.time()
            conn.request('GET', '/', headers={'Host': SITE, 'Cookie': '%s=%s' % (NAME, COOKIE)})
            r = conn.getresponse()
            r.read()
            # HAProxy's clock is whole seconds: the second it ends in is open.
            if abs(asked - ends) > 0.3:
                got[asked < ends].add(r.status)
            time.sleep(0.1)
        self.assertEqual(got, {True: {200}, False: {403}})
        self.assertFalse(self.passes(cookie='D' * 43))

    # --- the cookie stays at the edge -------------------------------------

    def test_cookie_never_forwarded(self):
        self.start()
        ours = '%s=%s' % (NAME, COOKIE)
        cases = [(ours, None), (ours + ';', None), (ours + '; a=1; b=2', 'a=1; b=2'), ('a=1; ' + ours, 'a=1'),
                 ('a=1; %s; b=2' % ours, 'a=1; b=2'), ('a=1;%s;b=2' % ours, 'a=1;b=2'),
                 ('a="x y"; %s; __Host-whp-learn2=3; x__Host-whp-learn=4' % ours,
                  'a="x y"; __Host-whp-learn2=3; x__Host-whp-learn=4')]
        for cookie, want in cases:
            for kw in ({}, {'source': '127.0.0.9'}, {'tls': False}, {'host': OTHER}):
                self.agent.verdict = SCORE if not kw else CLEAN
                self.assertEqual(self.ask(cookie=None, headers=[('Cookie', cookie)], **kw)[0], 200, cookie)
                self.assertEqual(self.site_seen[-1]['headers'].get_all('Cookie'), want and [want], cookie)
                self.assertNotIn(COOKIE.lower().encode(), self.sent_to_waf())
        self.agent.verdict = CLEAN
        for cookie in ('a=1', '', 'a=1; b="c;d"; __Host-whp-learnx=5', 'x=__Host-whp-learn'):
            self.ask(cookie=None, headers=[('Cookie', cookie)])
            self.assertEqual(self.site_seen[-1]['headers'].get_all('Cookie'), [cookie])
        # Hand-made requests.
        for lines in ([ours, 'a=1'], ['a=1', ours], [ours] * 3, ['; '.join([ours] * n + ['a=1']) for n in (2, 9)],
                      ['a=1; %s =%s' % (NAME, COOKIE)]):
            self.assertEqual(self.ask(cookie=None, headers=[('Cookie', l) for l in lines])[0], 200)
            self.assertNotIn(COOKIE, str(self.site_seen[-1]['headers'].get_all('Cookie')), lines)
            self.assertNotIn(COOKIE.lower().encode(), self.sent_to_waf())

    def test_cookie_rules_take_linear_time(self):
        """They run on every request, before any rate limit: a hand-made Cookie
        must not cost more than an ordinary one of the same size."""
        self.start()
        self.agent.verdict = CLEAN
        size = 14000
        blanks = ' ' * size

        def seconds(cookie):
            ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
            ctx.check_hostname = False
            conn = harness.http.client.HTTPSConnection('127.0.0.1', self.https_port, context=ctx, timeout=30,
                                                       source_address=(ME, 0))
            best = 99
            try:
                for _ in range(20):
                    begun = time.perf_counter()
                    conn.request('GET', '/', headers={'Host': SITE, 'Cookie': cookie})
                    r = conn.getresponse()
                    r.read()
                    self.assertEqual(r.status, 200)
                    best = min(best, time.perf_counter() - begun)
            finally:
                conn.close()
            return best
        plain = seconds('a=' + 'b' * size)
        for name, cookie in {
                'value of blanks': NAME + '=' + blanks + 'x;y=1',
                'value of blanks, no end': NAME + '=' + blanks + 'x',
                'blanks after the semicolon': NAME + '=x;' + blanks + 'y=1',
                'blanks before the equals sign': NAME + blanks + 'x',
                'blanks in front': 'a;' + blanks + 'x',
                'many semicolons': ';' * size,
                'many semicolons and blanks': '; ' * (size // 2),
                'many names': (NAME + ';') * (size // 17),
                'many cookies': (NAME + '=x;') * (size // 19),
                'many empty ones': (NAME + ' = ; ') * (size // 21),
                'later, value of blanks': 'a=1;' + NAME + '=' + blanks + 'x;y=1'}.items():
            with self.subTest(name):
                took = seconds(cookie)
                # A quadratic one was 20 times the plain one.
                self.assertLess(took, 3 * plain + 0.001, '%.1f ms, plain %.1f ms' % (took * 1000, plain * 1000))

    # --- the other protections come first ---------------------------------

    def test_blocked_ip_and_rate_limits_first(self):
        self.edits = [('sc_http_req_rate(0) gt 5000', 'sc_http_req_rate(0) gt 12')]
        self.start(rows=[self.row(), self.row(address='127.0.0.5')], blocked=['127.0.0.5'])
        self.ask(source='127.0.0.5')
        self.assertEqual(self.site_seen, [])
        statuses = [self.ask()[0] for _ in range(16)]
        self.assertEqual((statuses[0], statuses[-1]), (200, 429))

    def test_suspended_site(self):
        self.start(env={'HAPROXY_SUSPENSION_ENABLED': '1'}, suspended=[SITE])
        self.ask()
        self.assertEqual(self.site_seen, [])

    # --- protocols --------------------------------------------------------

    def test_h3_counts_as_tls(self):
        curl = shutil.which('curl')
        if not curl or 'HTTP3' not in subprocess.run([curl, '-V'], capture_output=True, text=True, timeout=10).stdout:
            self.skipTest('curl without HTTP/3')
        os.environ['HAPROXY_HTTP3'] = ''
        self.start()
        for cookie, want in ((COOKIE, '200 3'), ('D' * 43, '403 3')):
            r = subprocess.run(
                [curl, '-sk', '--http3-only', '--max-time', '20', '--interface', ME, '-o', os.devnull,
                 '-w', '%{http_code} %{http_version}', '-H', 'Cookie: %s=%s' % (NAME, cookie), '-d', 'a=1',
                 '-H', 'Host: ' + SITE,      # the routing ACLs want no port
                 '--resolve', '%s:%d:127.0.0.1' % (SITE, self.https_port),
                 'https://%s:%d/' % (SITE, self.https_port)], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout, want, r.stderr)

    def test_copies_reach_haproxy(self):
        real = os.environ.get('WAF_LEARN_CORAZA')
        if not real:
            self.skipTest('WAF_LEARN_CORAZA not set')
        os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = real
        cfg = self.start()
        self.assertIn('server coraza-spoa ' + real, cfg)
        sqli, nested = '1%27%20OR%201=1%20UNION%20SELECT%20a,b%20FROM%20users--%20', 'a' + '[b]' * 17
        form = [('Content-Type', 'application/x-www-form-urlencoded'), ('User-Agent', 'Mozilla/5.0'), ('Accept', '*/*')]

        def post(body, cookie=COOKIE):
            status = self.ask(cookie=cookie, headers=form, body=body.encode())[0]
            time.sleep(0.2)
            with open(self.path('haproxy.log')) as fh:
                line = [l for l in fh if 'wrules=' in l][-1]
            return status, re.search(r'wrule=(\S+)', line).group(1), re.search(r'wrules=(\S+)', line).group(1).split(',')
        status, rule, _ = post('q=hello')
        self.assertEqual((status, rule), (200, '-'))
        status, rule, rules = post('q=' + sqli)
        self.assertEqual((status, rule), (200, '949110'), rules)
        self.assertEqual(post('q=' + sqli, 'D' * 43)[0], 403)
        status, rule, _ = post(nested + '=1')
        self.assertEqual((status, rule), (403, '209610'))
        status, rule, rules = post('%s=1&q=%s' % (nested, sqli))
        self.assertEqual((status, rule), (403, '949110'))
        self.assertIn('199610', rules)


if __name__ == '__main__':
    unittest.main()
