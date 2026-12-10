#!/usr/bin/env python3
"""Pin the scope of the `is_local` ACL in hap_listener.tpl.

`!is_local` exempts a source from the global rate limits / tarpits, the
wp-login and xmlrpc limits, the wp batch gates and the wp-admin gate. The
edge shares the Docker bridge `client-net` with every tenant site container;
Docker allocates bridges from 172.16.0.0/12 (client-net is 172.18.0.0/16 on
the fleet) and its default pools continue into 192.168.0.0/16. So `is_local`
is the container's own loopback only (scripts/healthcheck.sh probes
http://127.0.0.1/) and must not overlap any private range -- WHEN
HAPROXY_LOCAL_LOOPBACK_ONLY is set (WHP sets it). The image DEFAULT keeps the
legacy loopback + RFC1918 scope so standalone (non-WHP) edges, whose LAN
clients relied on the exemption, are unchanged by an image update
(IsLocalDefaultScope / LoopbackOnlyFlag below).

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
                 ('172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8',
                  '100.64.0.0/10', 'fc00::/7')]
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


def _with_env(name, value, fn):
    saved = os.environ.pop(name, None)
    if value is not None:
        os.environ[name] = value
    try:
        return fn()
    finally:
        os.environ.pop(name, None)
        if saved is not None:
            os.environ[name] = saved


def render_listener(bridge_gateways=(), loopback_only=True):
    """Render through the production helper (haproxy_manager.is_local_networks),
    with HAPROXY_LOCAL_LOOPBACK_ONLY set (WHP) or unset (image default)."""
    nets = _with_env('HAPROXY_LOCAL_LOOPBACK_ONLY', '1' if loopback_only else None,
                     haproxy_manager.is_local_networks)
    return haproxy_manager.template_env.get_template('hap_listener.tpl').render(
        crt_path='/etc/haproxy/certs',
        suspension_enabled=False,
        coraza_spoe_backend=None,
        bridge_gateways=list(bridge_gateways),
        is_local_networks=nets,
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
                if n.version == pool.version:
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


class IsLocalDefaultScope(unittest.TestCase):
    """Image default (HAPROXY_LOCAL_LOOPBACK_ONLY unset): the legacy scope, so a
    standalone edge's LAN clients keep their exemption across an update."""
    LEGACY = ['127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']

    def test_default_render_is_legacy_scope(self):
        cfg = render_listener(loopback_only=False)
        self.assertEqual(acl_args(cfg, 'is_local'), [['src'] + self.LEGACY])
        for frag in GLOBAL_RULES + WP_GATE_RULES:
            self.assertIn('!is_local', rule(cfg, frag), frag)

    def test_template_without_the_variable_is_legacy_scope(self):
        # Any renderer that does not pass is_local_networks (other tests,
        # forks) must get the compatible scope, never the narrow one.
        cfg = haproxy_manager.template_env.get_template('hap_listener.tpl').render(
            crt_path='/etc/haproxy/certs', suspension_enabled=False,
            coraza_spoe_backend=None, bridge_gateways=[])
        self.assertEqual(acl_args(cfg, 'is_local'), [['src'] + self.LEGACY])

    def test_generate_config_passes_the_helper(self):
        import inspect
        src = inspect.getsource(haproxy_manager.generate_config)
        self.assertIn('is_local_networks = is_local_networks()', src)


class LoopbackOnlyFlag(unittest.TestCase):
    def test_parsing(self):
        f = haproxy_manager.local_loopback_only
        for v in ('1', 'true', 'TRUE', ' yes ', 'on'):
            self.assertTrue(f(v), v)
        for v in ('', '0', 'false', 'no', 'off', 'junk'):
            self.assertFalse(f(v), v)

    def test_unset_env_is_off(self):
        self.assertFalse(_with_env('HAPROXY_LOCAL_LOOPBACK_ONLY', None,
                                   haproxy_manager.local_loopback_only))
        self.assertEqual(_with_env('HAPROXY_LOCAL_LOOPBACK_ONLY', None,
                                   haproxy_manager.is_local_networks),
                         IsLocalDefaultScope.LEGACY)

    def test_set_env_is_loopback_only(self):
        self.assertEqual(_with_env('HAPROXY_LOCAL_LOOPBACK_ONLY', '1',
                                   haproxy_manager.is_local_networks),
                         ['127.0.0.0/8', '::1'])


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
        # Gateway auto-detection must not come back: it re-exempts every
        # hairpinning tenant. With the env var unset, nothing is returned even
        # though this process certainly has a default route, and the function
        # neither reads the routing table nor takes a route-file argument.
        import inspect
        self.assertFalse(hasattr(haproxy_manager, '_route_default_gateways'))
        src = inspect.getsource(haproxy_manager.bridge_gateways)
        self.assertNotIn('/proc/net/route', src)
        self.assertEqual(list(inspect.signature(haproxy_manager.bridge_gateways).parameters),
                         ['raw'])
        saved = os.environ.pop('HAPROXY_BRIDGE_GATEWAY', None)
        try:
            self.assertEqual(haproxy_manager.bridge_gateways(), [])
            self.assertEqual(haproxy_manager.bridge_gateways(None), [])
        finally:
            if saved is not None:
                os.environ['HAPROXY_BRIDGE_GATEWAY'] = saved

    def test_bad_entry_warned_once(self):
        with self.assertLogs(haproxy_manager.logger, level='WARNING') as cm:
            for _ in range(3):
                haproxy_manager.bridge_gateways('198.51.100.0/24,junk-once')
            haproxy_manager.logger.warning('sentinel')
        hits = [r for r in cm.output if 'junk-once' in r]
        self.assertEqual(len(hits), 1, cm.output)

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
    PROBES = ('if is_edge_health edge_probe_host !{ ssl_fc }',
              'if { path / } edge_probe_host !{ ssl_fc }')

    def test_probe_returns_after_tracking_before_any_blocking_rule(self):
        lines = live_lines(render_listener())
        rets = [i for i, l in enumerate(lines)
                if l.startswith('http-request return') and 'edge_probe_host' in l]
        self.assertEqual(len(rets), 2)
        for i, want in zip(rets, self.PROBES):
            self.assertTrue(lines[i].startswith('http-request return status 200 '
                                                'content-type text/plain string ok '), lines[i])
            self.assertTrue(lines[i].endswith(want), lines[i])
        track = next(i for i, l in enumerate(lines) if l.startswith('http-request track-sc0'))
        self.assertLess(track, rets[0], 'probe floods must still be counted (track-sc0 first)')
        blocking = re.compile(r'^(http-request\s+(deny|tarpit|reject|redirect|return|'
                              r'send-spoe-group|silent-drop)|tcp-request)')
        first_block = next(i for i, l in enumerate(lines) if blocking.match(l))
        self.assertEqual(first_block, rets[0], 'something can act before the probes: '
                         + lines[first_block])

    def test_probe_host_is_loopback_names_only(self):
        self.assertEqual(acl_args(render_listener(), 'edge_probe_host'),
                         [['hdr(host),field(1,:),lower', '-m', 'str', 'localhost', '127.0.0.1']])
        self.assertEqual(acl_args(render_listener(), 'is_edge_health'),
                         [['path', '/.edge-health']])


# ---------------------------------------------------------------------------
# Behaviour against the REAL haproxy binary (skips without one; the image build
# has one). The production rules are extracted from the rendered template, not
# re-typed. The client is 127.0.0.1 standing in for a source that arrives as
# the client-net gateway, so the address-based exemptions that would match it
# (is_local, is_trusted_ip, is_whitelisted) are stubbed to a TEST-NET address.
# ---------------------------------------------------------------------------
HAPROXY = shutil.which('haproxy')
_KEEP = re.compile(
    r'^(http-request normalize-uri |acl is_edge_health |acl edge_probe_host |'
    r'http-request return .*edge_probe_host|stick-table type ip |'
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


def _get(port, path, host='site.example.com', timeout=5):
    """(status, body, seconds) for one HTTP/1.1 GET."""
    req = 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % (path, host)
    t0 = time.time()
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as s:
        s.sendall(req.encode())
        buf = b''
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    head, _, body = buf.partition(b'\r\n\r\n')
    return int(head.split(b'\r\n', 1)[0].split()[1]), body.decode('latin-1'), time.time() - t0


class _Edge:
    def __init__(self, gateways):
        lines = [l for l in live_lines(render_listener(gateways)) if _KEEP.match(l)]
        joined = '\n'.join(lines)
        for needle in ('normalize-uri path-strip-dotdot full', 'if is_edge_health edge_probe_host',
                       'if { path / } edge_probe_host', 'track-sc0', 'acl is_bridge_gateway',
                       'sc_http_err_rate(0) gt 100', 'if wp_batch_path'):
            assert needle in joined, 'extraction lost %r' % needle
        self.tmp = tempfile.mkdtemp(prefix='islocal-behaviour-')
        self.port = _free_port()
        conf = '\n'.join([
            'global', '    expose-experimental-directives', '    maxconn 200',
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
        return [_get(self.port, '/wp-json/batch/v1')[0] for _ in range(n)]


@unittest.skipUnless(HAPROXY, 'SKIP: no haproxy binary on PATH (the image build has one)')
class GatewayBehaviour(unittest.TestCase):
    def test_probes_answer_only_for_loopback_host(self):
        edge = _Edge([])
        try:
            self.assertEqual(_get(edge.port, '/.edge-health', 'localhost')[:2], (200, 'ok'))
            self.assertEqual(_get(edge.port, '/.edge-health', 'localhost:80')[:2], (200, 'ok'))
            self.assertEqual(_get(edge.port, '/', 'localhost')[:2], (200, 'ok'))
            self.assertEqual(_get(edge.port, '/', '127.0.0.1')[:2], (200, 'ok'))
            # A customer domain does not expose the probe ...
            self.assertEqual(_get(edge.port, '/.edge-health')[:2], (200, 'site'))
            self.assertEqual(_get(edge.port, '/')[:2], (200, 'site'))
            # ... and the probe path cannot smuggle a gated path past the gates:
            # normalize-uri resolves the dot-segment first.
            self.assertEqual(_get(edge.port, '/.edge-health/../wp-json/batch/v1', 'localhost')[0], 403)
        finally:
            edge.close()

    def test_default_gateway_source_gets_global_limits_and_wp_gates(self):
        edge = _Edge([])  # production default: is_bridge_gateway always_false
        try:
            codes = edge.push_errors()
            self.assertEqual(codes[0], 403, 'WP batch gate did not apply')
            # Over 100 errors/30s: the global err-rate tarpit now applies.
            status, _, took = _get(edge.port, '/')
            self.assertEqual(status, 403)
            self.assertGreaterEqual(took, 0.9, 'expected a tarpit delay, got %.2fs' % took)
            # ... while both watchdog probes still answer at once.
            for path in ('/.edge-health', '/'):
                status, body, took = _get(edge.port, path, 'localhost')
                self.assertEqual((status, body), (200, 'ok'), path)
                self.assertLess(took, 0.5, path)
        finally:
            edge.close()

    def test_opt_in_gateway_exempt_from_global_limits_only(self):
        edge = _Edge(['127.0.0.1'])  # HAPROXY_BRIDGE_GATEWAY=127.0.0.1 stand-in
        try:
            codes = edge.push_errors()
            self.assertTrue(all(c == 403 for c in codes), 'WP batch gate must still apply')
            status, body, took = _get(edge.port, '/')
            self.assertEqual((status, body), (200, 'site'),
                             'opted-in gateway should skip the global tarpit')
            self.assertLess(took, 0.5)
        finally:
            edge.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
