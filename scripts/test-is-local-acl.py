#!/usr/bin/env python3
"""Pin the scope of the `is_local` ACL in hap_listener.tpl.

`!is_local` exempts a source from the global rate limits / tarpits, the
wp-login and xmlrpc limits, the wp batch gates and the wp-admin gate. The
edge shares the Docker bridge `client-net` with every tenant site container;
Docker allocates bridges from 172.16.0.0/12 (client-net is 172.18.0.0/16 on
the fleet). A tenant talking to the edge directly arrives from its own
client-net address, and a tenant hairpinning through the host's public IP
arrives from the client-net GATEWAY (docker-proxy with userland-proxy on, or
Docker's hairpin MASQUERADE with it off). So `is_local` must not cover any
part of 172.16.0.0/12 -- neither a tenant address nor the gateway -- and must
still cover the container's own loopback (scripts/healthcheck.sh probes
http://127.0.0.1/).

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

DOCKER_BRIDGE_POOL = ipaddress.ip_network('172.16.0.0/12')
# Representative addresses: the fleet's client-net gateway, a tenant on it,
# Docker's default bridge gateway, and the extremes of the /12.
BRIDGE_SAMPLES = ('172.18.0.1', '172.18.0.42', '172.17.0.1',
                  '172.16.0.1', '172.31.255.254')


def render_listener():
    return haproxy_manager.template_env.get_template('hap_listener.tpl').render(
        crt_path='/etc/haproxy/certs',
        suspension_enabled=False,
        coraza_spoe_backend=None,
    )


def is_local_networks(cfg):
    """Networks of every live `acl is_local ...` line (comments stripped)."""
    nets, defs = [], 0
    for line in cfg.splitlines():
        code = line.split('#', 1)[0].strip()
        m = re.match(r'acl\s+is_local\s+(.*)$', code)
        if not m:
            continue
        defs += 1
        toks = m.group(1).split()
        if not toks or toks[0] != 'src':
            raise AssertionError('is_local is no longer a plain `src` ACL: %r' % code)
        for tok in toks[1:]:
            if tok.startswith('-'):
                raise AssertionError('is_local uses a flag/file (%r); extend this test' % tok)
            nets.append(ipaddress.ip_network(tok, strict=False))
    return nets, defs


class IsLocalScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nets, cls.defs = is_local_networks(render_listener())

    def covers(self, addr):
        ip = ipaddress.ip_address(addr)
        return any(ip.version == n.version and ip in n for n in self.nets)

    def test_defined_once(self):
        self.assertEqual(self.defs, 1, 'expected exactly one live `acl is_local` line')

    def test_keeps_loopback(self):
        self.assertTrue(self.covers('127.0.0.1'), 'is_local lost the container loopback')

    def test_no_docker_bridge_range(self):
        for n in self.nets:
            if n.version == 4:
                self.assertFalse(n.overlaps(DOCKER_BRIDGE_POOL),
                                 '%s overlaps the Docker bridge pool %s (client-net)'
                                 % (n, DOCKER_BRIDGE_POOL))

    def test_client_net_gateway_and_tenants_not_exempt(self):
        for addr in BRIDGE_SAMPLES:
            self.assertFalse(self.covers(addr), '%s (client-net / docker bridge) is exempt' % addr)

    def test_rules_still_reference_is_local(self):
        # The exemption itself stays wired into the limits (we only narrowed
        # the ACL); a refactor that drops it silently should be noticed.
        cfg = render_listener()
        live = [l.split('#', 1)[0] for l in cfg.splitlines()]
        self.assertTrue(any('!is_local' in l and 'sc_http_req_rate(0)' in l for l in live))


if __name__ == '__main__':
    unittest.main(verbosity=2)
