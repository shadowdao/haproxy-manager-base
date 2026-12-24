#!/usr/bin/env python3
"""HAPROXY_HTTP3: on by default; off drops the QUIC bind and clears alt-svc.

`alt-svc: clear` rather than no header: browsers cache the h3 advertisement for
24h. The real `haproxy -c` of both shapes is in validate-rendered-config.py.

    python3 scripts/test-http3-toggle.py
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
sys.path.insert(0, MODULE_DIR)
import haproxy_manager as hm  # noqa: E402

QUIC_BIND = 'bind quic4@0.0.0.0:443 ssl crt /certs alpn h3'
ALT_SVC_H3 = 'http-after-response set-header alt-svc "h3=\\":443\\"; ma=86400"'
ALT_SVC_CLEAR = 'http-after-response set-header alt-svc "clear"'


def live_lines(cfg):
    return [l.strip() for l in cfg.splitlines()
            if l.strip() and not l.lstrip().startswith('#')]


class Template(unittest.TestCase):
    def check(self, cfg, enabled):
        lines = live_lines(cfg)
        self.assertIn('bind 0.0.0.0:443 ssl crt /certs alpn h2,http/1.1', lines)
        self.assertEqual([l for l in lines if 'quic' in l and l.startswith('bind ')],
                         [QUIC_BIND] if enabled else [])
        self.assertEqual([l for l in lines if 'alt-svc' in l],
                         [ALT_SVC_H3 if enabled else ALT_SVC_CLEAR])

    def render(self, **kw):
        return hm.template_env.get_template('hap_listener.tpl').render(crt_path='/certs', **kw)

    def test_on_when_variable_not_passed(self):
        self.check(self.render(), True)

    def test_on(self):
        self.check(self.render(http3_disabled=False), True)

    def test_off(self):
        self.check(self.render(http3_disabled=True), False)


class EnvVar(unittest.TestCase):
    """The real generate_config() reading HAPROXY_HTTP3."""

    def generate(self, value):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {name: os.path.join(tmp, name.lower()) for name in (
                'DB_FILE', 'HAPROXY_CONFIG_PATH', 'HAPROXY_BACKUP_PATH',
                'CLUSTER_SECRET_PATH', 'HAPROXY_SOCKET_PATH',
                'BLOCKED_IPS_MAP_PATH', 'BLOCKED_IPS_MAP_BACKUP_PATH',
                'ROUTED_HOSTS_PATH', 'ROUTED_HOSTS_BACKUP_PATH',
                'ROUTED_WILDCARDS_PATH', 'ROUTED_WILDCARDS_BACKUP_PATH')}
            with mock.patch.multiple(hm, SSL_CERTS_DIR='/certs',
                                     create_backup=lambda *a, **kw: (True, 'unavailable'),
                                     reload_haproxy_safely=lambda *a, **kw: (True, 'stubbed'),
                                     **paths), \
                    mock.patch.dict(os.environ):
                os.environ.pop('HAPROXY_HTTP3', None)
                if value is not None:
                    os.environ['HAPROXY_HTTP3'] = value
                hm.init_db()
                hm.generate_config()
                with open(paths['HAPROXY_CONFIG_PATH']) as fh:
                    return live_lines(fh.read())

    def test_default_and_unrecognised_values_stay_on(self):
        for value in (None, '', 'on', '1', 'true', 'nonsense'):
            lines = self.generate(value)
            self.assertIn(QUIC_BIND, lines, value)
            self.assertIn(ALT_SVC_H3, lines, value)

    def test_off_values(self):
        for value in ('off', 'OFF', ' false ', '0', 'no'):
            lines = self.generate(value)
            self.assertNotIn(QUIC_BIND, lines, value)
            self.assertIn(ALT_SVC_CLEAR, lines, value)
            self.assertNotIn(ALT_SVC_H3, lines, value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
