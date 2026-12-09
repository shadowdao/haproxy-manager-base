#!/usr/bin/env python3
"""Pin the scope of the `is_local` ACL in hap_listener.tpl.

`!is_local` exempts a source from the global rate limits / tarpits, the
wp-login and xmlrpc limits, the wp batch gates and the wp-admin gate. The
edge shares the Docker bridge `client-net` with every tenant site container;
Docker allocates bridges from 172.16.0.0/12 (client-net is 172.18.0.0/16 on
the fleet) and its default pools continue into 192.168.0.0/16. So `is_local`
is the container's own loopback only (scripts/healthcheck.sh probes
http://127.0.0.1/) and must not overlap any private range.

The client-net GATEWAY (where docker-proxy delivers host callers such as the
WHP watchdog AND every hairpinning tenant) is one tenant-shared identity, so
`is_bridge_gateway` matches NOTHING by default; only an explicit
HAPROXY_BRIDGE_GATEWAY opts in, and even then it is exempt from the GLOBAL
limits only, never from the WordPress gates. The watchdog instead probes
/.edge-health, which is answered to any source before every limit.

The GatewayBehaviour tests run the extracted production rules in a real
haproxy (skipped without one; the image build has one).

The ACL is read from the comment-stripped RENDERED config, so a commented-out
or duplicated definition cannot satisfy these tests.

Running
-------
    python3 scripts/test-is-local-acl.py
"""

import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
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

import haproxy_manager  # noqa: E402

PRIVATE_POOLS = [ipaddress.ip_network(n) for n in
                 ('172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8')]
# Representative addresses: the fleet's client-net gateway, a tenant on it,
# Docker's default bridge gateway, the extremes of the /12, Docker's
# 192.168 overflow pool and a 10/8 address.
PRIVATE_SAMPLES = ('172.18.0.1', '172.18.0.42', '172.17.0.1', '172.16.0.1',
                   '172.31.255.254', '192.168.0.1', '192.168.1.37', '10.0.0.1')

# Every rule that carried `!is_local` before this change, identified by a
# distinctive fragment of the live (comment-stripped) line, and whether it is
# a GLOBAL limit (gateway-exempt) or a WordPress gate (never gateway-exempt).
GLOBAL_RULES = (
    'sc_http_req_rate(0) gt 5000',
    'sc_http_req_rate(0) gt 3000',
    'sc_conn_rate(0) gt 500',
    'sc_conn_cur(0) gt 500',
    'sc_http_err_rate(0) gt 100',
)
WP_GATE_RULES = (
    'METH_POST wp_login_path { sc_http_req_rate(1) gt 30 }',
    'METH_POST wp_login_path !has_login_cookie',
    'METH_POST xmlrpc_path { sc_http_req_rate(2) gt 60 }',
    'if wp_batch_path !has_wp_logged_in',
    'if wp_batch_route !has_wp_logged_in',
    'if wp_batch_route_enc !has_wp_logged_in',
    'if wp_admin_word path_has_encoded_sep',
    'if wp_admin_path !wp_admin_safe_path',
    'if wp_admin_path wp_admin_safe_path !wp_admin_allowed',
)


def render_listener(bridge_gateways=()):
    return haproxy_manager.template_env.get_template('hap_listener.tpl').render(
        crt_path='/etc/haproxy/certs',
        suspension_enabled=False,
        coraza_spoe_backend=None,
        bridge_gateways=list(bridge_gateways),
    )


def live_lines(cfg):
    return [l.split('#', 1)[0].strip() for l in cfg.splitlines()
            if l.split('#', 1)[0].strip()]


def acl_args(cfg, name):
    out = []
    for code in live_lines(cfg):
        m = re.match(r'acl\s+%s\s+(.*)$' % re.escape(name), code)
        if m:
            out.append(m.group(1).split())
    return out


def is_local_networks(cfg):
    defs = acl_args(cfg, 'is_local')
    nets = []
    for toks in defs:
        if not toks or toks[0] != 'src':
            raise AssertionError('is_local is no longer a plain `src` ACL: %r' % toks)
        for tok in toks[1:]:
            if tok.startswith('-'):
                raise AssertionError('is_local uses a flag/file (%r); extend this test' % tok)
            nets.append(ipaddress.ip_network(tok, strict=False))
    return nets, len(defs)


def rule(cfg, fragment):
    hits = [l for l in live_lines(cfg) if l.startswith('http-request') and fragment in l]
    if len(hits) != 1:
        raise AssertionError('expected exactly one live rule containing %r, got %d'
                             % (fragment, len(hits)))
    return hits[0].split()


class IsLocalScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = render_listener()
        cls.nets, cls.defs = is_local_networks(cls.cfg)

    def covers(self, addr):
        ip = ipaddress.ip_address(addr)
        return any(ip.version == n.version and ip in n for n in self.nets)

    def test_defined_once(self):
        self.assertEqual(self.defs, 1, 'expected exactly one live `acl is_local` line')

    def test_keeps_loopback(self):
        self.assertTrue(self.covers('127.0.0.1'), 'is_local lost the container loopback')
        self.assertTrue(self.covers('::1'), 'is_local lost IPv6 loopback')

    def test_no_private_range(self):
        for n in self.nets:
            for pool in PRIVATE_POOLS:
                if n.version == 4:
                    self.assertFalse(n.overlaps(pool), '%s overlaps %s' % (n, pool))
        for addr in PRIVATE_SAMPLES:
            self.assertFalse(self.covers(addr), '%s is exempt via is_local' % addr)

    def test_every_former_is_local_rule_still_uses_it(self):
        for frag in GLOBAL_RULES + WP_GATE_RULES:
            self.assertIn('!is_local', rule(self.cfg, frag), frag)

    def test_gateway_exempt_from_global_limits_only(self):
        for frag in GLOBAL_RULES:
            self.assertIn('!is_bridge_gateway', rule(self.cfg, frag), frag)
        for frag in WP_GATE_RULES:
            self.assertNotIn('!is_bridge_gateway', rule(self.cfg, frag),
                             'WordPress gate must not exempt the bridge gateway: ' + frag)
        uses = [l for l in live_lines(self.cfg) if 'is_bridge_gateway' in l
                and not l.startswith('acl ')]
        allowed = [l for l in uses if any(f in l for f in GLOBAL_RULES)
                   or 'is_edge_health' in l]
        self.assertEqual(uses, allowed, 'is_bridge_gateway used outside the global limits')


class BridgeGatewayAcl(unittest.TestCase):
    def test_default_matches_nothing(self):
        # The production render path: generate_config() passes
        # bridge_gateways(), which is [] unless HAPROXY_BRIDGE_GATEWAY is set.
        saved = os.environ.pop('HAPROXY_BRIDGE_GATEWAY', None)
        try:
            self.assertEqual(haproxy_manager.bridge_gateways(), [])
        finally:
            if saved is not None:
                os.environ['HAPROXY_BRIDGE_GATEWAY'] = saved
        self.assertEqual(acl_args(render_listener([]), 'is_bridge_gateway'),
                         [['always_false']])

    def test_no_autodetection(self):
        self.assertFalse(hasattr(haproxy_manager, '_route_default_gateways'),
                         'gateway auto-detection must not come back: it re-exempts '
                         'every hairpinning tenant')

    def test_explicit_opt_in_renders_exact_address(self):
        self.assertEqual(acl_args(render_listener(['172.18.0.1']), 'is_bridge_gateway'),
                         [['src', '172.18.0.1']])

    def test_env_parsing(self):
        bg = haproxy_manager.bridge_gateways
        self.assertEqual(bg('172.19.0.1'), ['172.19.0.1'])
        self.assertEqual(bg(' 172.19.0.1 , 172.19.0.1,172.20.0.1'), ['172.19.0.1', '172.20.0.1'])
        self.assertEqual(bg('none'), [])
        self.assertEqual(bg(''), [])
        # CIDRs, junk and non-unicast are dropped, never widened.
        self.assertEqual(bg('172.18.0.0/16,abc,0.0.0.0,127.0.0.1,224.0.0.1'), [])


class EdgeHealthText(unittest.TestCase):
    def test_health_return_is_unconditional_and_first(self):
        lines = live_lines(render_listener())
        rets = [i for i, l in enumerate(lines)
                if l.startswith('http-request return') and 'is_edge_health' in l]
        self.assertEqual(len(rets), 1)
        self.assertTrue(lines[rets[0]].endswith('if is_edge_health'), lines[rets[0]])
        # Before tracking and before ANY rule that can deny / tarpit / reject /
        # redirect / return / call the WAF.
        blocking = re.compile(r'^(http-request\s+(deny|tarpit|reject|redirect|return|'
                              r'track-sc|send-spoe-group|silent-drop)|tcp-request)')
        first_block = next(i for i, l in enumerate(lines) if blocking.match(l))
        self.assertEqual(first_block, rets[0], 'something can act before /.edge-health: '
                         + lines[first_block])


# ---------------------------------------------------------------------------
# Behaviour against the REAL haproxy binary (skips without one; the image build
# has one). The production rules are extracted from the rendered template, not
# re-typed. The client is 127.0.0.1 standing in for a source that arrives as
# the client-net gateway, so the address-based exemptions that would match it
# (is_local, is_trusted_ip, is_whitelisted) are stubbed to a TEST-NET address.
# ---------------------------------------------------------------------------
HAPROXY = shutil.which('haproxy')
_KEEP = re.compile(
    r'^(acl is_edge_health |http-request return .*is_edge_health|stick-table type ip |'
    r'http-request track-sc0 |acl is_bridge_gateway |acl is_health_check |'
    r'http-request (deny|tarpit) .*sc_(http_req_rate|conn_rate|conn_cur|http_err_rate)\(0\)|'
    r'acl wp_batch_(path|route|route_enc) |acl has_wp_logged_in |'
    r'http-request deny .*if wp_batch_)')


def _free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _get(port, path, timeout=5):
    req = 'GET %s HTTP/1.1\r\nHost: site.example.com\r\nConnection: close\r\n\r\n' % path
    t0 = time.time()
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
        s.sendall(req.encode())
        buf = b''
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return int(buf.split(b'\r\n', 1)[0].split()[1]), time.time() - t0


class _Edge:
    def __init__(self, gateways):
        lines = [l for l in live_lines(render_listener(gateways)) if _KEEP.match(l)]
        joined = '\n'.join(lines)
        for needle in ('http-request return status 200', 'track-sc0', 'acl is_bridge_gateway',
                       'sc_http_err_rate(0) gt 100', 'if wp_batch_path'):
            assert needle in joined, 'extraction lost %r' % needle
        self.tmp = tempfile.mkdtemp(prefix='islocal-behaviour-')
        self.port = _free_port()
        conf = '\n'.join([
            'global', '    maxconn 200',
            'defaults', '    mode http', '    timeout connect 2s', '    timeout client 5s',
            '    timeout server 5s', '    timeout tarpit 1s',
            'frontend web', '    bind 127.0.0.1:%d' % self.port,
            '    acl is_local src 203.0.113.1',
            '    acl is_trusted_ip src 203.0.113.2',
            '    acl is_whitelisted src 203.0.113.3',
            '    http-request set-var(txn.real_ip) src',
            '    ' + joined.replace('\n', '\n    '),
            '    http-request return status 200 content-type text/plain string site',
            ''])
        path = os.path.join(self.tmp, 'edge.cfg')
        with open(path, 'w') as f:
            f.write(conf)
        chk = subprocess.run([HAPROXY, '-c', '-f', path], capture_output=True, text=True)
        assert chk.returncode == 0, 'haproxy -c rejected:\n' + chk.stdout + chk.stderr
        self.proc = subprocess.Popen([HAPROXY, '-db', '-f', path],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError('haproxy did not start listening')

    def close(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def push_errors(self, n=110):
        """n un-cookied /wp-json/batch/v1 requests: each is a 403 deny (WP gate)
        and counts toward http_err_rate."""
        codes = [_get(self.port, '/wp-json/batch/v1')[0] for _ in range(n)]
        return codes


@unittest.skipUnless(HAPROXY, 'SKIP: no haproxy binary on PATH (the image build has one)')
class GatewayBehaviour(unittest.TestCase):
    def test_default_gateway_source_gets_global_limits_and_wp_gates(self):
        edge = _Edge([])  # production default: is_bridge_gateway always_false
        try:
            self.assertEqual(_get(edge.port, '/')[0], 200)
            codes = edge.push_errors()
            self.assertEqual(codes[0], 403, 'WP batch gate did not apply')
            # Over 100 errors/30s: the global err-rate tarpit now applies.
            status, took = _get(edge.port, '/')
            self.assertEqual(status, 403)
            self.assertGreaterEqual(took, 0.9, 'expected a tarpit delay, got %.2fs' % took)
            # ... and /.edge-health still answers at once.
            status, took = _get(edge.port, '/.edge-health')
            self.assertEqual(status, 200)
            self.assertLess(took, 0.5)
        finally:
            edge.close()

    def test_opt_in_gateway_exempt_from_global_limits_only(self):
        edge = _Edge(['127.0.0.1'])  # HAPROXY_BRIDGE_GATEWAY=127.0.0.1 stand-in
        try:
            codes = edge.push_errors()
            self.assertTrue(all(c == 403 for c in codes), 'WP batch gate must still apply')
            status, took = _get(edge.port, '/')
            self.assertEqual(status, 200, 'opted-in gateway should skip the global tarpit')
            self.assertLess(took, 0.5)
        finally:
            edge.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
