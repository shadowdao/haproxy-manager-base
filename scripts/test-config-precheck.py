#!/usr/bin/env python3
"""A new backend HAProxy rejects is refused before it is stored.

Values can pass input validation and still be rejected by `haproxy -c`. Once
stored, such a row used to fail every later change. Covered here, with the real
haproxy binary: the refusal (database and config untouched), and that the check
does nothing else: publishing, start-up and a database that already fails the
check behave as they did without it.

    python3 scripts/test-config-precheck.py

Skips without haproxy and openssl, unless REQUIRE_REAL_HAPROXY=1.
"""

import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO = os.path.abspath(os.environ.get(
    'HAPROXY_MANAGER_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
os.chdir(REPO)
sys.path.insert(0, REPO)

TMP = tempfile.mkdtemp(prefix='precheck-test-')
CUSTOM = os.path.join(TMP, 'custom')
os.makedirs(CUSTOM)
os.environ['HAPROXY_CUSTOM_TEMPLATE_DIR'] = CUSTOM
SERVERS = ('{% for s in servers %}    server {{ s.server_name }} '
           '{{ s.server_address }}:{{ s.server_port }} {{ s.server_options }}\n{% endfor %}')
SSE = '\nbackend {{ name }}-sse-backend\n' + SERVERS
# Reads a file the database knows nothing about.
with open(os.path.join(CUSTOM, 'reads_a_file.tpl'), 'w') as fh:
    fh.write('backend {{ name }}-backend\n'
             '    http-request deny if { src -f /etc/haproxy/custom.list }\n' + SERVERS + SSE)
# Valid HAProxy: a directive of the section that is not indented.
with open(os.path.join(CUSTOM, 'unindented.tpl'), 'w') as fh:
    fh.write('backend {{ name }}-backend\n' + SERVERS
             + 'http-request deny if { path /private }\n' + SSE)
os.environ['HAPROXY_CONFIG_LOCK'] = os.path.join(TMP, 'config.lock')
_file_handler = logging.FileHandler
logging.FileHandler = lambda fn, *a, **kw: _file_handler(
    os.path.join(TMP, os.path.basename(fn)), *a, **kw)
import haproxy_manager as hm  # noqa: E402
logging.FileHandler = _file_handler
logging.disable(logging.CRITICAL)

HAVE_TOOLS = bool(shutil.which('haproxy') and shutil.which('openssl'))
if not HAVE_TOOLS and os.environ.get('REQUIRE_REAL_HAPROXY') == '1':
    sys.exit('FAIL: haproxy and openssl are required')

# Files the templates name that generate_config() does not write.
STATIC_FILES = ('cloudflare_ips.list', 'trusted_proxies.list', 'trusted_ips.list',
                'trusted_ips.map', 'proxy_auth.map', 'wpadmin_gate_exempt.list',
                'xmlrpc_exempt.list', 'suspended_domains.list')
PATHS = {
    'DB_FILE': 'db.sqlite', 'HAPROXY_CONFIG_PATH': 'haproxy.cfg',
    'HAPROXY_BACKUP_PATH': 'haproxy.cfg.backup', 'CLUSTER_SECRET_PATH': 'cluster-secret',
    'HAPROXY_SOCKET_PATH': 'haproxy.sock', 'SSL_CERTS_DIR': 'certs',
    'BLOCKED_IPS_MAP_PATH': 'blocked_ips.map',
    'BLOCKED_IPS_MAP_BACKUP_PATH': 'blocked_ips.map.backup',
    'CORAZA_SPOE_CONFIG_PATH': 'coraza-spoe.cfg',
    'CORAZA_SPOE_BACKUP_PATH': 'coraza-spoe.cfg.backup',
    'ROUTED_HOSTS_PATH': 'routed_hosts.list',
    'ROUTED_HOSTS_BACKUP_PATH': 'routed_hosts.list.backup',
    'ROUTED_WILDCARDS_PATH': 'routed_wildcards.list',
    'ROUTED_WILDCARDS_BACKUP_PATH': 'routed_wildcards.list.backup',
}


def make_cert(directory):
    os.makedirs(directory, exist_ok=True)
    key, crt = os.path.join(TMP, 'k.pem'), os.path.join(TMP, 'c.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=test.invalid', '-keyout', key, '-out', crt],
                   check=True, capture_output=True, timeout=60)
    with open(os.path.join(directory, 'default.pem'), 'w') as out:
        for part in (crt, key):
            with open(part) as fh:
                out.write(fh.read())


@unittest.skipUnless(HAVE_TOOLS, 'needs haproxy and openssl')
class Base(unittest.TestCase):

    def setUp(self):
        self.etc = tempfile.mkdtemp(dir=TMP)
        values = {k: os.path.join(self.etc, v) for k, v in PATHS.items()}
        for name in STATIC_FILES:
            open(os.path.join(self.etc, name), 'w').close()
        real_validate = hm.validate_config_file
        real_open = open

        def validate(path):
            # The templates name files under /etc/haproxy; use this test's.
            with real_open(path) as fh:
                text = fh.read().replace('/etc/haproxy/', self.etc + '/')
            with real_open(path + '.test', 'w') as fh:
                fh.write(text)
            status, message = real_validate(path + '.test')
            os.unlink(path + '.test')
            return status, message and message.replace(path + '.test', path)

        def redirected_open(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith('/var/log/'):
                path = os.path.join(TMP, os.path.basename(path))
            return real_open(path, *args, **kwargs)

        # Only the process start is faked: validation and rollback are real.
        self.spawn = mock.Mock()
        patcher = mock.patch.multiple(
            hm, create=True, open=redirected_open, validate_config_file=validate, API_KEY=None,
            spawn_haproxy_master=self.spawn, is_process_running=lambda name: False,
            add_ip_to_runtime_map=lambda *a, **kw: True, **values)
        patcher.start()
        self.addCleanup(patcher.stop)
        make_cert(values['SSL_CERTS_DIR'])
        hm.init_db()
        self.client = hm.app.test_client()

    def post(self, domain, address='127.0.0.1', options='check', servers=None, **extra):
        name = domain.replace('.', '_').replace('*', 'w') + '_backend'
        return self.client.post('/api/domain', json=dict({
            'domain': domain, 'backend_name': name,
            'servers': servers or [{'name': 's1', 'address': address, 'port': 80,
                                    'options': options}]}, **extra))

    def store(self, domain, address='127.0.0.1', options='check'):
        """A row written without any check, as older versions did."""
        name = domain.replace('.', '_') + '_backend'
        with sqlite3.connect(hm.DB_FILE) as conn:
            cur = conn.execute('INSERT INTO domains (domain) VALUES (?)', (domain,))
            cur = conn.execute('INSERT INTO backends (name, domain_id) VALUES (?, ?)',
                               (name, cur.lastrowid))
            conn.execute('INSERT INTO backend_servers (backend_id, server_name, server_address, '
                         'server_port, server_options) VALUES (?, "s1", ?, 80, ?)',
                         (cur.lastrowid, address, options))

    def dump(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            return list(conn.iterdump())

    def config(self):
        with open(hm.HAPROXY_CONFIG_PATH) as fh:
            return fh.read()

    def backends(self):
        return {line.split()[1] for line in self.config().splitlines()
                if line.startswith('backend ')}


class Refusal(Base):

    def assert_refused(self, **bad):
        self.assertEqual(self.post('good.example.test').status_code, 200)
        before = (self.dump(), self.config())
        self.spawn.reset_mock()
        for domain in ('new.example.test', 'good.example.test'):   # add and update
            response = self.post(domain, **bad)
            self.assertEqual(response.status_code, 400, response.get_json())
            self.assertEqual(response.get_json()['status'], 'error')
            self.assertEqual((self.dump(), self.config()), before)
        self.spawn.assert_not_called()
        self.assertEqual(self.post('later.example.test').status_code, 200)

    def test_misspelled_server_keyword(self):
        self.assert_refused(options='chek')

    def test_address_haproxy_cannot_use(self):
        self.assert_refused(address='a@b', template_override='hap_backend_basic')

    def test_unresolvable_name(self):
        self.assert_refused(address='no-such-host.invalid',
                            template_override='hap_backend_basic')

    def test_duplicate_server_names(self):
        server = {'name': 'twin', 'address': '127.0.0.1', 'port': 80}
        self.assert_refused(servers=[server, server])
        self.assertIn('duplicate server name',
                      self.post('x.example.test', servers=[server, server]).get_json()['message'])

    def test_the_check_is_on_the_whole_config(self):
        self.assertEqual(self.post('a.example.test').status_code, 200)
        before = (self.dump(), self.config())
        with self.assertRaises(hm.ConfigRejectedChange):
            hm.commit_change(lambda c: c.execute("UPDATE backend_servers SET server_options='chek'"),
                             'a.example.test')
        self.assertEqual((self.dump(), self.config()), before)


class AsBeforeWithoutTheChange(Base):
    """Publishing and start-up drop and rewrite nothing to make a config pass."""

    def test_startup_does_not_defer_resolution_to_make_the_config_pass(self):
        self.store('late.example.test', address='no-such-host.invalid')
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute("UPDATE domains SET template_override = 'hap_backend_basic'")
        with self.assertRaises(Exception):
            hm.generate_config()
        # On disk for start_haproxy() to retry once the name resolves.
        block = self.config().split('\nbackend late_example_test_backend-backend')[1]
        self.assertIn('no-such-host.invalid:80', block)
        self.assertNotIn('init-addr last,libc,none', block)

    def test_cause_outside_the_database_leaves_live_domains_alone(self):
        custom = os.path.join(self.etc, 'custom.list')
        open(custom, 'w').close()
        for n in range(3):
            self.assertEqual(self.post(f'site{n}.example.test',
                                       template_override='reads_a_file').status_code, 200)
        live = self.config()
        os.unlink(custom)
        self.assertEqual(self.post('other.example.test').status_code, 500)
        self.assertEqual(self.config(), live)

    def test_custom_block_is_never_cut_up(self):
        self.assertEqual(self.post('custom.example.test',
                                   template_override='unindented').status_code, 200)
        live = self.config()
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute("UPDATE backend_servers SET server_options = 'chek'")
        self.assertEqual(self.post('other.example.test').status_code, 500)
        self.assertEqual(self.config(), live)

    def test_many_bad_rows_can_be_repaired_one_at_a_time(self):
        for n in range(30):
            self.store(f'bad{n}.example.test', options='chek')
        with self.assertRaises(Exception):
            hm.generate_config()
        self.assertTrue(os.path.exists(hm.HAPROXY_CONFIG_PATH))

        def stored():
            with sqlite3.connect(hm.DB_FILE) as conn:
                return dict(conn.execute(
                    'SELECT d.domain, s.server_options FROM domains d JOIN backends b '
                    'ON b.domain_id = d.id JOIN backend_servers s ON s.backend_id = b.id'))

        self.assertEqual(self.post('bad0.example.test').status_code, 500)   # still others
        self.assertEqual(stored()['bad0.example.test'], 'check')
        self.client.delete('/api/domain', json={'domain': 'bad1.example.test'})
        self.assertNotIn('bad1.example.test', stored())
        # A new bad backend is still refused.
        before = self.dump()
        self.assertEqual(self.post('new.example.test', options='chek').status_code, 400)
        self.assertEqual(self.dump(), before)
        for n in range(2, 29):
            self.client.delete('/api/domain', json={'domain': f'bad{n}.example.test'})
        self.assertEqual(self.post('bad29.example.test').status_code, 200)
        self.assertIn('bad29_example_test_backend-backend', self.backends())


class Status(Base):

    def test_reports_failing_and_skipped(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute("INSERT INTO blocked_ips (ip_address) VALUES ('not-an-ip')")
        self.assertEqual(self.client.post('/api/blocked-ips',
                                          json={'ip_address': '192.0.2.1'}).status_code, 200)
        rows = {r['ip_address']: r for r in self.client.get('/api/blocked-ips').get_json()}
        self.assertTrue(rows['not-an-ip']['skipped'])
        self.assertNotIn('skipped', rows['192.0.2.1'])
        status = self.client.get('/api/config/status').get_json()
        self.assertEqual(status['status'], 'degraded')
        self.assertEqual([b['ip_address'] for b in status['blocked_ips']], ['not-an-ip'])
        self.store('typo.example.test', options='chek')
        status = self.client.get('/api/config/status').get_json()
        self.assertEqual(status['status'], 'failing')
        self.assertIn('typo_example_test_backend', status['error'])


class Locking(Base):

    def held_elsewhere(self, request):
        """Run a request while another thread holds the config lock."""
        result = {}
        thread = threading.Thread(target=lambda: result.update(response=request()))
        with mock.patch.object(hm, 'CONFIG_LOCK_WAIT', 0.3), hm.config_lock():
            thread.start()
            thread.join(60)
        return result['response']

    def test_wait_is_shorter_than_the_panel_timeout(self):
        self.assertLess(hm.CONFIG_LOCK_WAIT, 30)

    def test_blocking_an_ip_does_not_wait(self):
        response = self.held_elsewhere(lambda: hm.app.test_client().post(
            '/api/blocked-ips', json={'ip_address': '192.0.2.1'}))
        self.assertEqual(response.status_code, 200, response.get_json())

    def test_publishing_stored_data_is_not_refused(self):
        response = self.held_elsewhere(
            lambda: hm.app.test_client().get('/api/regenerate'))
        self.assertEqual(response.status_code, 200, response.get_json())

    def test_issued_certificate_is_recorded(self):
        self.assertEqual(self.post('tls.example.test').status_code, 200)
        real_run = subprocess.run

        def run(cmd, *args, **kwargs):
            if cmd[0] == 'certbot':
                return subprocess.CompletedProcess(cmd, 0, '', '')
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(hm.subprocess, 'run', run), mock.patch.multiple(
                hm, find_certbot_live_dir=lambda d: self.etc,
                publish_pem_bundle=mock.Mock(), clear_stale_certbot_locks=mock.Mock()):
            response = self.held_elsewhere(lambda: hm.app.test_client().post(
                '/api/ssl', json={'domain': 'tls.example.test'}))
        self.assertEqual(response.status_code, 200, response.get_json())
        with sqlite3.connect(hm.DB_FILE) as conn:
            self.assertEqual(conn.execute('SELECT ssl_enabled FROM domains').fetchone()[0], 1)

    def test_slow_certbot_delete_does_not_hold_the_lock(self):
        self.assertEqual(self.post('tls.example.test').status_code, 200)
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute('UPDATE domains SET ssl_enabled = 1, ssl_cert_path = ?',
                         (os.path.join(hm.SSL_CERTS_DIR, 'tls.pem'),))
        real_run = subprocess.run
        started, finish = threading.Event(), threading.Event()

        def run(cmd, *args, **kwargs):
            if cmd[0] == 'certbot':
                started.set()
                finish.wait(60)
                return subprocess.CompletedProcess(cmd, 0, '', '')
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(hm.subprocess, 'run', run), \
                mock.patch.object(hm, 'CONFIG_LOCK_WAIT', 1):
            thread = threading.Thread(target=lambda: hm.app.test_client().delete(
                '/api/domain', json={'domain': 'tls.example.test'}))
            thread.start()
            try:
                self.assertTrue(started.wait(30))
                response = self.post('other.example.test')
            finally:
                finish.set()
                thread.join(60)
        self.assertEqual(response.status_code, 200, response.get_json())


class Concurrency(Base):

    def test_concurrent_good_and_bad_changes(self):
        results = {}

        def run(domain, options):
            results[domain] = self.post(domain, options=options).status_code

        jobs = {f'good{i}.example.test': 'check' for i in range(3)}
        jobs.update({f'bad{i}.example.test': 'chek' for i in range(3)})
        threads = [threading.Thread(target=run, args=item) for item in jobs.items()]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        self.assertEqual(results, {d: 200 if o == 'check' else 400 for d, o in jobs.items()})
        with sqlite3.connect(hm.DB_FILE) as conn:
            self.assertEqual({r[0] for r in conn.execute('SELECT domain FROM domains')},
                             {d for d, o in jobs.items() if o == 'check'})
        for i in range(3):
            self.assertIn(f'good{i}_example_test_backend-backend', self.backends())

    def while_locked(self, request, change):
        """Start a request while another change holds the lock, then make it."""
        result = {}
        thread = threading.Thread(target=lambda: result.update(response=request()))
        with hm.config_lock():
            thread.start()
            thread.join(2)  # it either waits for the lock or has read too early
            change()
        thread.join(120)
        return result['response']

    def test_delete_does_not_remove_a_domain_that_reused_the_id(self):
        self.assertEqual(self.post('old.example.test').status_code, 200)

        def replace_it():
            with sqlite3.connect(hm.DB_FILE) as conn:
                for table in ('backend_servers', 'backends', 'domains'):
                    conn.execute(f'DELETE FROM {table}')
            self.store('new.example.test')   # gets the id old.example.test had

        response = self.while_locked(
            lambda: hm.app.test_client().delete('/api/domain',
                                                json={'domain': 'old.example.test'}),
            replace_it)
        self.assertEqual(response.status_code, 404, response.get_json())
        with sqlite3.connect(hm.DB_FILE) as conn:
            self.assertEqual(conn.execute('SELECT domain FROM domains').fetchall(),
                             [('new.example.test',)])

    def test_clear_expired_keeps_a_block_renewed_meanwhile(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute('ALTER TABLE blocked_ips ADD COLUMN expiry_time TEXT')
            conn.execute("INSERT INTO blocked_ips (ip_address, expiry_time) "
                         "VALUES ('192.0.2.7', '2000-01-01T00:00:00')")
        real_connect = sqlite3.connect
        renewed = []

        def renew(statement):
            # Between the SELECT and the first DELETE.
            if statement.lstrip().upper().startswith('BEGIN') and not renewed:
                renewed.append(True)
                with real_connect(hm.DB_FILE) as other:
                    other.execute("UPDATE blocked_ips SET expiry_time = '2999-01-01T00:00:00'")

        def connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(renew)
            return conn

        with mock.patch.object(hm.sqlite3, 'connect', connect):
            response = self.client.post('/api/security/clear-expired')
        self.assertTrue(renewed)
        self.assertEqual(response.get_json()['cleared_ips'], [])
        with real_connect(hm.DB_FILE) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM blocked_ips').fetchone()[0], 1)

    def test_lock_held_by_another_process(self):
        holder = subprocess.Popen(
            [sys.executable, '-c',
             'import fcntl,sys,time\nf=open(sys.argv[1],"a")\nfcntl.flock(f,fcntl.LOCK_EX)\n'
             'print("held",flush=True)\ntime.sleep(30)', hm.CONFIG_LOCK_PATH],
            stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.wait)
        self.addCleanup(holder.stdout.close)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), 'held')
        with mock.patch.object(hm, 'CONFIG_LOCK_WAIT', 0.3):
            self.assertEqual(self.post('a.example.test').status_code, 503)
        with sqlite3.connect(hm.DB_FILE) as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM domains').fetchone()[0], 0)


if __name__ == '__main__':
    try:
        unittest.main(verbosity=1)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
