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
WHP watchdog AND every hairpinning tenant) is one shared identity. It gets its
own ACL, `is_bridge_gateway`, which is exempt from the GLOBAL limits only and
never from the WordPress gates.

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
import sys
import tempfile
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


def render_listener(bridge_gateways=('172.18.0.1',)):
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
    def test_renders_exact_gateway(self):
        self.assertEqual(acl_args(render_listener(['172.18.0.1']), 'is_bridge_gateway'),
                         [['src', '172.18.0.1']])

    def test_undetermined_matches_nothing(self):
        self.assertEqual(acl_args(render_listener([]), 'is_bridge_gateway'),
                         [['always_false']])

    def test_env_override(self):
        bg = haproxy_manager.bridge_gateways
        self.assertEqual(bg('172.19.0.1'), ['172.19.0.1'])
        self.assertEqual(bg(' 172.19.0.1 , 172.19.0.1,172.20.0.1'), ['172.19.0.1', '172.20.0.1'])
        self.assertEqual(bg('none'), [])
        # CIDRs, junk and non-unicast are dropped, never widened.
        self.assertEqual(bg('172.18.0.0/16,abc,0.0.0.0,127.0.0.1,224.0.0.1'), [])

    def test_route_autodetect(self):
        with tempfile.NamedTemporaryFile('w', suffix='.route', delete=False) as fh:
            fh.write('Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n'
                     'eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\n'
                     'eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n')
        try:
            self.assertEqual(haproxy_manager.bridge_gateways('', route_file=fh.name),
                             ['172.18.0.1'])
            self.assertEqual(haproxy_manager.bridge_gateways('', route_file='/nonexistent'), [])
        finally:
            os.unlink(fh.name)


class EdgeHealth(unittest.TestCase):
    def test_health_return_before_limits_and_gated(self):
        lines = live_lines(render_listener())
        rets = [i for i, l in enumerate(lines) if 'is_edge_health' in l and l.startswith('http-request return')]
        first_limit = next(i for i, l in enumerate(lines) if 'sc_http_req_rate(0)' in l and l.startswith('http-request'))
        self.assertEqual(len(rets), 2)
        self.assertTrue(all(i < first_limit for i in rets))
        for i in rets:
            self.assertTrue(lines[i].endswith('is_edge_health is_local')
                            or lines[i].endswith('is_edge_health is_bridge_gateway'), lines[i])


if __name__ == '__main__':
    unittest.main(verbosity=2)
