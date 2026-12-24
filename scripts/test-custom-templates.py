#!/usr/bin/env python3
"""Custom backend templates from the host-mounted HAPROXY_CUSTOM_TEMPLATE_DIR.

Built-in templates win a name clash, an absent or empty folder changes nothing,
an override name cannot climb out of either folder, and a domain whose backend
cannot be built gets no routing rules. The real `haproxy -c` of a custom
template, and of broken ones, is in validate-rendered-config.py.

    python3 scripts/test-custom-templates.py
"""
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
os.chdir(MODULE_DIR)
sys.path.insert(0, MODULE_DIR)
_TMP = tempfile.mkdtemp(prefix='haproxy-custom-templates-')
CUSTOM = os.path.join(_TMP, 'custom-templates')
os.environ['HAPROXY_CUSTOM_TEMPLATE_DIR'] = CUSTOM
import haproxy_manager as hm  # noqa: E402

TEMPLATE = 'backend {{ name }}-backend\n    # from-custom-folder\n'


def tearDownModule():
    shutil.rmtree(_TMP, ignore_errors=True)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as fh:
        fh.write(text)


class CustomTemplates(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(CUSTOM, ignore_errors=True)
        hm.template_env.cache.clear()

    def generate(self, override):
        return self.generate_sites(('a.example.test', 'site', override))[0]

    def generate_sites(self, *sites):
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
                                     **paths):
                hm.init_db()
                with sqlite3.connect(paths['DB_FILE']) as conn:
                    for i, (domain, name, override, *servers) in enumerate(sites, 1):
                        conn.execute("INSERT INTO domains (id, domain, template_override, is_wildcard) "
                                     "VALUES (?, ?, ?, ?)",
                                     (i, domain, override, domain.startswith('*.')))
                        conn.execute("INSERT INTO backends (id, name, domain_id) VALUES (?, ?, ?)",
                                     (i, name, i))
                        if servers != [False]:
                            conn.execute("INSERT INTO backend_servers (backend_id, server_name, "
                                         "server_address, server_port) "
                                         "VALUES (?, 'web1', '10.0.0.10', 80)", (i,))
                hm.generate_config()
                out = []
                for key in ('HAPROXY_CONFIG_PATH', 'ROUTED_HOSTS_PATH',
                            'ROUTED_WILDCARDS_PATH'):
                    with open(paths[key]) as fh:
                        out.append(fh.read())
                return out

    def test_custom_template_is_rendered(self):
        write(os.path.join(CUSTOM, 'mine.tpl'), TEMPLATE)
        self.assertIn('# from-custom-folder', self.generate('mine'))

    def test_absent_and_empty_folder(self):
        for make in (False, True):
            if make:
                os.makedirs(CUSTOM)
            with self.assertNoLogs(hm.logger, 'WARNING'):
                hm.warn_shadowed_custom_templates()
            self.assertIn('backend site-backend', self.generate(None))
            self.assertIn('backend site-backend', self.generate('hap_backend_basic'))

    def test_builtin_wins_and_warns(self):
        write(os.path.join(CUSTOM, 'hap_backend_basic.tpl'), TEMPLATE)
        with self.assertLogs(hm.logger, 'WARNING') as logs:
            cfg = self.generate('hap_backend_basic')
        self.assertNotIn('# from-custom-folder', cfg)
        self.assertIn('backend site-backend', cfg)
        self.assertTrue(any('hap_backend_basic.tpl' in line and 'built-in' in line
                            for line in logs.output))

    def test_unbuildable_backend_is_not_routed(self):
        write(os.path.join(CUSTOM, 'raises.tpl'), 'backend {{ name }}-backend\n{{ 1 / 0 }}\n')
        write(os.path.join(CUSTOM, 'syntax.tpl'), '{% for %}\n')
        for domain in ('bad.example.test', '*.bad.example.test'):
            for override, servers, template in (
                    ('gone', True, 'gone.tpl'),
                    ('raises', True, 'raises.tpl'),
                    ('syntax', True, 'syntax.tpl'),
                    (None, False, 'hap_backend.tpl'),
                    ('hap_backend_basic', False, 'hap_backend_basic.tpl')):
                with self.subTest(domain=domain, override=override, servers=servers):
                    with self.assertLogs(hm.logger, 'WARNING') as logs:
                        cfg, hosts, wildcards = self.generate_sites(
                            (domain, 'bad', override, servers),
                            ('ok.example.test', 'ok', None),
                            ('*.ok.example.test', 'okwild', None))
                    self.assertTrue(any(domain in line and template in line
                                        and 'NOT routed' in line for line in logs.output),
                                    logs.output)
                    self.assertNotIn('bad-', cfg)
                    self.assertNotIn('bad.example.test', cfg + hosts + wildcards)
                    used = set(re.findall(r'^\s*use_backend (\S+)', cfg, re.M))
                    self.assertEqual(used - set(re.findall(r'^backend (\S+)', cfg, re.M)), set())
                    self.assertLessEqual({'ok-backend', 'ok-sse-backend', 'okwild-backend'}, used)
                    self.assertIn('ok.example.test\n', hosts)
                    self.assertIn('.ok.example.test\n', wildcards)

    def test_override_cannot_leave_the_folders(self):
        write(os.path.join(_TMP, 'outside.tpl'), TEMPLATE)
        os.makedirs(CUSTOM)
        for name in ('../outside', 'x/../../outside', os.path.join(_TMP, 'outside')):
            with self.assertRaises(hm.jinja2.TemplateNotFound, msg=name):
                hm.template_env.get_template(name + '.tpl')
            self.assertNotIn('# from-custom-folder', self.generate(name))


if __name__ == '__main__':
    unittest.main(verbosity=2)
