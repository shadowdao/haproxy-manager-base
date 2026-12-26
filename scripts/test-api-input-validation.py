#!/usr/bin/env python3
"""API input that reaches haproxy.cfg, the blocked-IP map or the CLI socket.

Malformed values are refused at the API, and values already stored are left out
of every regeneration without stopping the rest of the config. The values WHP
and the README send stay accepted. `haproxy -c` of a config rendered over bad
stored values is in validate-rendered-config.py.

    python3 scripts/test-api-input-validation.py
"""
import importlib.util
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'custom_template_tests', os.path.join(HERE, 'test-custom-templates.py'))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
hm = base.hm

MARK = 'injected-line'
BAD_TEXT = f'x\n    {MARK}'
SERVER = {'name': 'site.example.test-01', 'address': 'site.example.test-01', 'port': 80}

GOOD_OPTIONS = (
    None, '', 'check', 'check backup', 'check ssl verify none', ' check\n',
    'check inter 2s fastinter 1s rise 2 fall 3', 'check\tweight 10',
    'resolvers docker_dns init-addr last,libc,none', 'check ssl verify none sni str(a.example.test)',
    'ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt alpn h2,http/1.1',
    'check send-proxy-v2 maxconn 100', 'cookie "a b" check', "cookie 'a\\' check",
)
BAD_OPTIONS = (BAD_TEXT, 'check\r' + MARK, 'check\0', 'check\x0bx', 'check \u2028x',
               'cookie "open', "cookie 'open", 'check \\', 'sni str("${HOME}")', 7, ['check'])
BAD_IPS = (BAD_TEXT, 'fe80::1%x\n' + MARK, 'fe80::1%x; del map', 'fe80::1% 1', '1.2.3.4\n5.6.7.8',
           '1.2.3.4 1', '1.2.3.4;x', '1.2.3', '1.2.3.0/33', '1.2.3.0/', '1.2.3.0/ 24',
           '1.2.3.0/0.0.0.255', '2001:db8::/129', 'example.test', 42, ['1.2.3.4'])
GOOD_IPS = ('203.0.113.5', '198.51.100.0/24', '10.1.2.3/8', '2001:db8::1',
            '2001:db8::/32', '198.51.100.0/255.255.255.0', '::ffff:203.0.113.5')


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = {name: os.path.join(tmp.name, name.lower()) for name in (
            'DB_FILE', 'HAPROXY_CONFIG_PATH', 'HAPROXY_BACKUP_PATH',
            'CLUSTER_SECRET_PATH', 'HAPROXY_SOCKET_PATH',
            'BLOCKED_IPS_MAP_PATH', 'BLOCKED_IPS_MAP_BACKUP_PATH',
            'ROUTED_HOSTS_PATH', 'ROUTED_HOSTS_BACKUP_PATH',
            'ROUTED_WILDCARDS_PATH', 'ROUTED_WILDCARDS_BACKUP_PATH')}
        self.commands = []
        patches = [
            mock.patch.multiple(hm, SSL_CERTS_DIR='/certs', API_KEY=None,
                                create_backup=lambda *a, **kw: (True, 'unavailable'),
                                reload_haproxy_safely=lambda *a, **kw: (True, 'stubbed'),
                                check_candidate=lambda plan: (True, []),
                                is_process_running=lambda *a: False,
                                log_operation=lambda *a, **kw: None,
                                clear_stale_certbot_locks=lambda: None,
                                _cli_send=lambda c, p, t: self.commands.append(c) or '',
                                **paths),
            mock.patch.object(hm.subprocess, 'run',
                              side_effect=AssertionError('no command may run')),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        hm.init_db()
        self.client = hm.app.test_client()

    def rows(self, sql):
        with sqlite3.connect(hm.DB_FILE) as conn:
            return conn.execute(sql).fetchall()

    def read(self, path):
        with open(path) as fh:
            return fh.read()

    def post_domain(self, **changes):
        body = {'domain': 'site.example.test', 'backend_name': 'site_example_test',
                'servers': [dict(SERVER, **changes.pop('server', {}))]}
        body.update(changes)
        return self.client.post('/api/domain', json=body)


class Domains(Case):
    def test_server_options(self):
        for options in GOOD_OPTIONS:
            with self.subTest(options=options):
                self.assertEqual(self.post_domain(server={'options': options}).status_code, 200)
                cfg = self.read(hm.HAPROXY_CONFIG_PATH)
                self.assertIn('server site.example.test-01 site.example.test-01:80 '
                              + (options or '').strip(), cfg)

    def test_refused_values_leave_nothing_behind(self):
        bad = [{'server': {'options': o}} for o in BAD_OPTIONS]
        bad += [{'server': {key: value}} for key, values in (
            ('name', (BAD_TEXT, 'a b', 'a#', '', None, 'a*b', 'a@b', 'a+b', 'a/b', 'a,b',
                      'a=b', '\u00e9')),
            ('address', (BAD_TEXT, 'a b', '10.0.0.1 check', '', None)),
            ('port', (BAD_TEXT, '80 check', -1, 65536, 1.5, True, None)),
        ) for value in values]
        bad += [{'domain': d} for d in (BAD_TEXT, 'a.test b.test', '-f', 'a/../b', 'a.test#', 5)]
        bad += [{'backend_name': n} for n in (BAD_TEXT, 'a b', 'a/b', 5)]
        bad += [{'template_override': t} for t in (
            BAD_TEXT, '../templates/hap_header', 'hap_header', './hap_header',
            'hap_default_backend', 'hap_listener', 'hap_coraza_spoe_engine')]
        for changes in bad:
            with self.subTest(changes=changes):
                self.assertEqual(self.post_domain(**changes).status_code, 400)
                self.assertEqual(self.rows('SELECT * FROM domains'), [])
                self.assertEqual(self.rows('SELECT * FROM backend_servers'), [])

    def test_values_whp_sends(self):
        for body in (
            {'domain': '*.example.test', 'backend_name': 'wildcard_example_test',
             'is_wildcard': True, 'template_override': 'hap_backend_websocket',
             'server': {'name': 'wildcard.example.test-01', 'address': 'wildcard.example.test-01',
                        'port': 443, 'options': 'check ssl verify none'}},
            {'domain': 'my_site.xn--bcher-kva.example', 'server': {'address': '2001:db8::1'}},
            {'domain': 'mail.example.test', 'backend_name': 'parked-mail_example_test',
             'server': {'name': 'default-page', 'address': '127.0.0.1', 'port': '8080'}},
        ):
            with self.subTest(body=body):
                self.assertEqual(self.post_domain(**body).status_code, 200)

    def test_stored_bad_values_do_not_stop_the_render(self):
        self.assertEqual(self.post_domain().status_code, 200)
        bad = (('options', BAD_TEXT), ('name', BAD_TEXT), ('address', BAD_TEXT),
               ('port', BAD_TEXT), ('backend', BAD_TEXT), ('domain', BAD_TEXT),
               ('override', 'hap_header'))
        with sqlite3.connect(hm.DB_FILE) as conn:
            for i, (field, value) in enumerate(bad, 100):
                row = {'domain': f'bad{i}.example.test', 'backend': f'bad{i}', 'override': None,
                       'name': 'web1', 'address': '10.0.0.1', 'port': 80, 'options': 'check'}
                row[field] = value
                conn.execute('INSERT INTO domains (id, domain, template_override) VALUES (?, ?, ?)',
                             (i, row['domain'], row['override']))
                conn.execute('INSERT INTO backends (id, name, domain_id) VALUES (?, ?, ?)',
                             (i, row['backend'], i))
                conn.execute('INSERT INTO backend_servers (backend_id, server_name, server_address, '
                             'server_port, server_options) VALUES (?, ?, ?, ?, ?)',
                             (i, row['name'], row['address'], row['port'], row['options']))
        self.assertEqual(self.client.get('/api/regenerate').status_code, 200)
        cfg = self.read(hm.HAPROXY_CONFIG_PATH)
        self.assertNotIn(f'\n    {MARK}', cfg)
        self.assertEqual(cfg.count('\nglobal\n'), 1)
        self.assertIn('backend site_example_test-backend', cfg)
        for i in range(100, 100 + len(bad)):
            self.assertNotIn(f'backend bad{i}-backend', cfg)
            self.assertNotIn(f'use_backend bad{i}-', cfg)

    def test_cleaned_values_are_stored(self):
        for _ in range(2):
            reply = self.post_domain(domain=' site.example.test\n', backend_name='site\t',
                                     server={'name': ' web1 ', 'address': '10.0.0.1\n',
                                             'port': '80', 'options': ' check '})
            self.assertEqual(reply.status_code, 200)
        self.assertEqual(self.rows('SELECT domain FROM domains'), [('site.example.test',)])
        self.assertEqual(self.rows('SELECT name FROM backends'), [('site',)])
        self.assertEqual(self.rows('SELECT server_name, server_address, server_port, '
                                   'server_options FROM backend_servers'),
                         [('web1', '10.0.0.1', 80, 'check')])
        reply = self.client.delete('/api/domain', json={'domain': 'site.example.test\n'})
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(self.rows('SELECT * FROM domains'), [])

    def test_stored_duplicates_are_rendered_once(self):
        stored = (('dup.example.test ', 'other'), ('dup.example.test', 'first'),
                  ('two.example.test', 'first '), ('three.example.test', 'first-sse'),
                  ('four.example.test', 'default'), ('DUP.example.test', 'upper'))
        with sqlite3.connect(hm.DB_FILE) as conn:
            for i, (domain, backend) in enumerate(stored, 1):
                conn.execute('INSERT INTO domains (id, domain) VALUES (?, ?)', (i, domain))
                conn.execute('INSERT INTO backends (id, name, domain_id) VALUES (?, ?, ?)',
                             (i, backend, i))
                conn.execute('INSERT INTO backend_servers (backend_id, server_name, server_address, '
                             "server_port) VALUES (?, 'web1', '10.0.0.1', 80)", (i,))
        with self.assertLogs(hm.logger, 'WARNING') as logs:
            self.assertEqual(self.client.get('/api/regenerate').status_code, 200)
        cfg = self.read(hm.HAPROXY_CONFIG_PATH)
        names = [line.split()[1] for line in cfg.splitlines() if line.startswith('backend ')]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn('first-backend', names)
        for skipped in ('other', 'upper', 'first-sse-sse'):
            self.assertNotIn(f'{skipped}-backend', names)
        self.assertEqual(cfg.count('hdr(host) -i dup.example.test\n'), 1)
        self.assertTrue(any('duplicate' in line for line in logs.output))

    def test_certificate_endpoints(self):
        for domain in (BAD_TEXT, 'a.example.test\n', '../x', 'a b'):
            with self.subTest(domain=domain):
                self.assertEqual(self.client.post('/api/ssl', json={'domain': domain}).status_code, 400)
                reply = self.client.post('/api/certificates/request', json={'domains': [domain]})
                self.assertEqual(reply.get_json()['results'][0]['message'], 'Invalid domain')
        for path in ('request', 'verify'):
            reply = self.client.post(f'/api/ssl/dns-challenge/{path}',
                                     json={'domain': 'example.test\n'})
            self.assertEqual(reply.status_code, 400)


class BlockedIps(Case):
    def test_accepted(self):
        for ip in GOOD_IPS:
            with self.subTest(ip=ip):
                reply = self.client.post('/api/blocked-ips', json={'ip_address': ip})
                self.assertEqual(reply.status_code, 200)
        self.assertEqual(sorted(self.read(hm.BLOCKED_IPS_MAP_PATH).splitlines()),
                         sorted(f'{ip} 1' for ip in GOOD_IPS))

    def test_refused(self):
        for ip in BAD_IPS:
            for path in ('/api/blocked-ips', '/api/security/temporary-block'):
                with self.subTest(ip=ip, path=path):
                    reply = self.client.post(path, json={'ip_address': ip})
                    self.assertEqual(reply.status_code, 400)
        self.assertEqual(self.rows('SELECT * FROM blocked_ips'), [])
        self.assertEqual(self.commands, [])

    def test_stored_bad_entries(self):
        stored = ['203.0.113.5', BAD_TEXT, 'fe80::1%x; ' + MARK, 'nonsense', ' 203.0.113.6\n']
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.executemany('INSERT INTO blocked_ips (ip_address) VALUES (?)',
                             [(ip,) for ip in stored])
        self.assertEqual(self.client.get('/api/regenerate').status_code, 200)
        self.assertEqual(sorted(self.read(hm.BLOCKED_IPS_MAP_PATH).splitlines()),
                         ['203.0.113.5 1', '203.0.113.6 1'])
        self.client.post('/api/blocked-ips/sync')
        # They can still be removed, without reaching the CLI socket.
        for ip in stored[1:4]:
            reply = self.client.delete('/api/blocked-ips', json={'ip_address': ip})
            self.assertEqual(reply.status_code, 200)
            self.assertFalse(reply.get_json()['runtime_map_updated'])
        self.assertTrue(self.commands)
        for command in self.commands:
            self.assertNotIn(MARK, command)


if __name__ == '__main__':
    unittest.main()
