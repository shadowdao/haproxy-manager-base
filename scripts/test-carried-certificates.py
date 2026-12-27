#!/usr/bin/env python3
"""Carried-over certificates: never replaced by one covering fewer names.

Run: python3 scripts/test-carried-certificates.py   (stdlib, openssl CLI).
Certificates are throwaway ones for reserved names, signed by a CA made for the
run and trusted through SSL_CERT_FILE. Without a haproxy binary the load check
is stubbed (REQUIRE_REAL_HAPROXY=1 refuses that).
"""

import hashlib
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
os.chdir(MODULE_DIR)
sys.path.insert(0, MODULE_DIR)

_LOG_DIR = tempfile.mkdtemp(prefix='haproxy-mgr-test-logs-')
_real_file_handler = logging.FileHandler
logging.FileHandler = lambda path, *a, **k: _real_file_handler(
    os.path.join(_LOG_DIR, os.path.basename(path)), *a, **k)
import haproxy_manager as hm  # noqa: E402
logging.FileHandler = _real_file_handler


CA_DIR = tempfile.mkdtemp(prefix='haproxy-mgr-test-ca-')


def make_ca(label):
    cert = os.path.join(CA_DIR, label + '.crt')
    key = os.path.join(CA_DIR, label + '.key')
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
         'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key, '-out', cert,
         '-days', '365', '-subj', f'/CN={label}'], check=True, capture_output=True)
    return cert, key


TRUSTED_CA = make_ca('trusted-test-ca')
OTHER_CA = make_ca('other-test-ca')
REAL_HAPROXY = shutil.which('haproxy') is not None
if not REAL_HAPROXY and os.environ.get('REQUIRE_REAL_HAPROXY'):
    raise SystemExit('REQUIRE_REAL_HAPROXY is set and there is no haproxy binary')


def make_cert(directory, label, names, days=30, ca=TRUSTED_CA):
    """A leaf signed by `ca`, or self-signed with ca=None."""
    cert = os.path.join(directory, label + '.crt')
    key = os.path.join(directory, label + '.key')
    signer = ['-CA', ca[0], '-CAkey', ca[1]] if ca else []
    subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
         'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key, '-out', cert,
         '-days', str(days), '-subj', f'/CN={names[0]}', *signer,
         '-addext', 'basicConstraints=critical,CA:FALSE',
         '-addext', 'subjectAltName=' + ','.join('DNS:' + n for n in names)],
        check=True, capture_output=True)
    return cert, key


def read(path):
    with open(path) as fh:
        return fh.read()


class CarriedCertificates(unittest.TestCase):
    SITE = 'example.test'

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.saved = {k: getattr(hm, k) for k in
                      ('SSL_CERTS_DIR', 'DB_FILE', 'commit_change', 'API_KEY', 'log_operation',
                       'haproxy_load_problem')}
        trust = os.environ.get('SSL_CERT_FILE')
        os.environ['SSL_CERT_FILE'] = TRUSTED_CA[0]
        self.addCleanup(lambda: os.environ.pop('SSL_CERT_FILE') if trust is None
                        else os.environ.__setitem__('SSL_CERT_FILE', trust))
        if not REAL_HAPROXY:
            hm.haproxy_load_problem = lambda _path: None
        self.addCleanup(lambda: [setattr(hm, k, v) for k, v in self.saved.items()])
        hm.SSL_CERTS_DIR = os.path.join(self.root, 'certs')
        hm.DB_FILE = os.path.join(self.root, 'db.sqlite')
        hm.API_KEY = None
        hm.log_operation = lambda *a, **k: None
        os.makedirs(hm.SSL_CERTS_DIR)
        hm.init_db()
        with sqlite3.connect(hm.DB_FILE) as conn:
            for name in (self.SITE, 'www.example.test'):
                conn.execute('INSERT INTO domains (domain) VALUES (?)', (name,))

        def commit(apply, _domain):
            with sqlite3.connect(hm.DB_FILE) as conn:
                return apply(conn.cursor())
        hm.commit_change = commit
        self.client = hm.app.test_client()
        self.dest = os.path.join(hm.SSL_CERTS_DIR, self.SITE + '.pem')
        # cpanel.example.test is on the certificate but not served here.
        self.carried = make_cert(self.root, 'carried',
                                 [self.SITE, 'www.example.test', 'cpanel.example.test'])

    def install(self, cert=None, key=None):
        cert = cert or self.carried[0]
        key = key or self.carried[1]
        return self.client.post('/api/certificates/carried', json={
            'domain': self.SITE, 'certificate': read(cert), 'key': read(key),
            'domains': ['www.example.test', 'cpanel.example.test']})

    def publish(self, label, names):
        cert, key = make_cert(self.root, label, names, days=90)
        hm.publish_pem_bundle(self.dest, [cert, key])

    def test_install_records_state_and_never_returns_the_key(self):
        answer = self.install()
        self.assertEqual(200, answer.status_code, answer.get_json())
        body = answer.get_json()
        self.assertEqual(['example.test', 'www.example.test'], body['attached'])
        self.assertIn('cpanel.example.test', body['names'])
        self.assertNotIn('PRIVATE KEY', answer.get_data(as_text=True))
        with sqlite3.connect(hm.DB_FILE) as conn:
            rows = conn.execute('SELECT ssl_enabled, ssl_cert_path FROM domains').fetchall()
        self.assertEqual([(1, self.dest)] * 2, rows)
        self.assertTrue(hm.edge_reach_secret())

    def assert_refused(self, answer, status=400):
        self.assertEqual(status, answer.status_code, answer.get_json())
        self.assertFalse(os.path.exists(self.dest))
        self.assertEqual({}, {h: 1 for h in hm.carried_state()[0]})
        self.assertEqual('', hm.edge_reach_secret())

    def test_untrusted_and_self_signed_are_refused(self):
        for label, ca in (('selfsigned', None), ('stranger', OTHER_CA)):
            cert, key = make_cert(self.root, label, [self.SITE], ca=ca)
            self.assert_refused(self.install(cert, key))

    def test_unlisted_served_names_are_refused(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.execute("INSERT INTO domains (domain) VALUES ('other.example.test')")
        for label, names in (('san', [self.SITE, 'other.example.test']),
                             ('wild', [self.SITE, '*.example.test'])):
            cert, key = make_cert(self.root, label, names)
            answer = self.install(cert, key)
            self.assert_refused(answer, 409)
            self.assertEqual(['other.example.test'], answer.get_json()['unlisted'])

    def test_every_block_must_be_what_it_says(self):
        chain, key = read(self.carried[0]), read(self.carried[1])
        junk = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
        for body in ({'certificate': chain + junk, 'key': key},
                     {'certificate': chain + key, 'key': key},
                     {'certificate': chain, 'key': key + key},
                     {'certificate': chain + '-----BEGIN CERTIFICATE-----\n', 'key': key}):
            self.assert_refused(self.client.post(
                '/api/certificates/carried', json={'domain': self.SITE, **body}))

    def test_bundle_haproxy_cannot_load_is_refused(self):
        real = hm.validate_config_file
        self.addCleanup(setattr, hm, 'validate_config_file', real)
        hm.haproxy_load_problem = self.saved['haproxy_load_problem']
        hm.validate_config_file = lambda path: ('invalid', 'no')
        self.assert_refused(self.install())

    def failing_commit(self):
        def commit(apply, _domain):
            with sqlite3.connect(hm.DB_FILE) as conn:
                apply(conn.cursor())
            raise hm.ConfigRejectedChange('rejected')
        hm.commit_change = commit

    def rows(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            return conn.execute('SELECT ssl_enabled, ssl_cert_path FROM domains').fetchall()

    def test_failed_commit_leaves_nothing_behind(self):
        before = self.rows()
        self.failing_commit()
        self.assert_refused(self.install())
        self.assertEqual(before, self.rows())

    def test_failed_commit_restores_the_previous_file(self):
        cert, key = make_cert(self.root, 'old', [self.SITE], days=5)
        hm.publish_pem_bundle(self.dest, [cert, key])
        before = read(self.dest)
        self.failing_commit()
        self.assertEqual(400, self.install().status_code)
        self.assertEqual(before, read(self.dest))
        self.assertEqual(set(), hm.carried_state()[0])

    def challenge(self, host, nonce='0' * 32):
        return self.client.get(f'/api/certificates/carried/reach?host={host}&nonce={nonce}')

    def listener(self):
        with sqlite3.connect(hm.DB_FILE) as conn:
            conn.row_factory = sqlite3.Row
            return hm.build_config(conn.cursor())['config']

    def test_reach_is_inert_until_used_and_goes_with_the_last_certificate(self):
        self.assertNotIn('edge-reach', self.listener())
        self.assertEqual(404, self.challenge(self.SITE).status_code)
        self.install()
        config = self.listener()
        self.assertIn('acl edge_reach_host hdr(host),field(1,:),lower -m str '
                      'example.test www.example.test\n', config)
        self.assertGreater(config.index('edge_reach_path'), config.index('use_backend default-backend if is_blocked_ip'))
        self.assertEqual(404, self.challenge('cpanel.example.test').status_code)
        body = self.challenge(self.SITE).get_json()
        secret = hm.edge_reach_secret()
        self.assertEqual(hashlib.sha256(f'{"0" * 32}.{self.SITE}.a.{secret}'.encode()).hexdigest(),
                         body['answer'])
        self.assertNotEqual(body['proof'], body['answer'])
        self.assertNotIn(secret, str(body))
        self.publish('full', [self.SITE, 'www.example.test'])
        hm.forget_stale_carried()
        self.assertEqual('', hm.edge_reach_secret())
        self.assertNotIn('edge-reach', self.listener())

    def test_wrong_key_is_refused(self):
        other = make_cert(self.root, 'other', [self.SITE])
        self.assertEqual(400, self.install(key=other[1]).status_code)
        self.assertFalse(os.path.exists(self.dest))

    def test_fewer_served_names_are_not_published(self):
        self.install()
        before = read(self.dest)
        with self.assertRaises(hm.CertificatePublishError):
            self.publish('apexonly', [self.SITE])
        self.assertEqual(before, read(self.dest))

    def test_all_served_names_may_replace_it(self):
        self.install()
        self.publish('full', [self.SITE, 'www.example.test'])
        # The mark belongs to the old certificate, so it no longer applies.
        self.publish('apexonly', [self.SITE])

    def test_unmarked_certificates_are_replaced_as_before(self):
        self.publish('both', [self.SITE, 'www.example.test'])
        self.publish('apexonly', [self.SITE])

    def test_bundle_order_is_refused_before_certbot(self):
        self.install()
        real = hm.subprocess.run

        def no_certbot(cmd, *a, **k):
            self.assertNotEqual('certbot', cmd[0])
            return real(cmd, *a, **k)
        hm.subprocess.run = no_certbot
        self.addCleanup(setattr, hm.subprocess, 'run', real)
        for path, body in (('/api/ssl/bundle', {'primary': self.SITE,
                                                'unreachable_names': ['www.example.test']}),
                           ('/api/ssl', {'domain': self.SITE})):
            answer = self.client.post(path, json=body)
            self.assertEqual(409, answer.status_code, path)
            self.assertEqual(['www.example.test'], answer.get_json()['would_drop'])

    def test_retirement_ignores_unreachable_names_for_a_carried_certificate(self):
        self.install()
        other = make_cert(self.root, 'new', [self.SITE], days=90)
        keep = os.path.join(hm.SSL_CERTS_DIR, 'new.example.test.pem')
        hm.publish_pem_bundle(keep, list(other))
        hm._quarantine_superseded_certs(keep, 'new.example.test', [self.SITE],
                                        ['www.example.test'])
        self.assertTrue(os.path.exists(self.dest))

    def test_renewal_scripts_keep_it(self):
        self.install()
        cert, _ = make_cert(self.root, 'narrow', [self.SITE])
        wide, _ = make_cert(self.root, 'wide',
                            [self.SITE, 'www.example.test', 'cpanel.example.test'])

        def narrows(new):
            return subprocess.run(
                ['bash', '-c', '. "$1"; cert_carried_narrows "$2" "$3"', 'sh',
                 os.path.join(MODULE_DIR, 'scripts', 'cert-publish-lib.sh'), new,
                 self.dest], capture_output=True).returncode == 0
        self.assertTrue(narrows(cert))
        self.assertFalse(narrows(wide))


if __name__ == '__main__':
    unittest.main()
