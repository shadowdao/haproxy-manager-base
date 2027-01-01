#!/usr/bin/env python3
"""WAF learn sessions: the store, the map, the API (HAPROXY_WAF_LEARN).

Off: the API answers 404 and no file appears. On: a session lasts at most one
hour and nothing extends it, a link enrols one browser once, the map file is
written before the running HAProxy is told, and DELETE says "ended" only after
the running map has been read back.

Offline: HAProxy's command socket is an in-memory fake (RuntimeMap).

    python3 scripts/test-waf-learn-api.py
"""
import hashlib
import json
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
os.chdir(MODULE_DIR)
sys.path.insert(0, MODULE_DIR)

_LOG_DIR = tempfile.mkdtemp(prefix='haproxy-mgr-test-logs-')
_real_file_handler = logging.FileHandler
logging.FileHandler = (
    lambda filename, *a, **kw: _real_file_handler(
        os.path.join(_LOG_DIR, os.path.basename(filename)), *a, **kw))
try:
    import haproxy_manager as hm  # noqa: E402
finally:
    logging.FileHandler = _real_file_handler

HOST = 'site.example.com'
ADDR = '198.51.100.7'
TOKEN = 'T' * 43
KEY = 'test-api-key'
PASS_HASH = 'ab' * 32


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def sid(char='a'):
    return 'wl_' + char * 26


class RuntimeMap:
    """The running HAProxy's copy of the map, as 3.4 behaves: `add map` keeps
    duplicates, `del map` takes away one entry, a mutation answers nothing."""

    def __init__(self):
        self.rows, self.sent = [], []
        self.ignore_add = self.ignore_del = self.down = False
        self.on_add = None

    def __call__(self, command, socket_path, timeout):
        self.sent.append(command)
        if self.down:
            raise hm.HaproxyCliError('no socket; command was %r' % command)
        if not command.startswith('@1 '):
            return "Unknown command: 'x'\n"
        words = command.split()[1:]
        if words[2] != hm.WAF_LEARN_MAP_PATH:
            return 'Unknown map identifier. Please use #<id> or <file>.\n'
        verb = words[0]
        if verb == 'show':
            return ''.join('0x7f0000000000 %s %s\n' % row for row in self.rows)
        if verb == 'add':
            if self.on_add:
                self.on_add()
            if not self.ignore_add:
                self.rows.append((words[3], words[4]))
            return ''
        if verb == 'del':
            hit = next((r for r in self.rows if r[0] == words[3]), None)
            if hit is None:
                return 'Key not found.\n'
            if not self.ignore_del:
                self.rows.remove(hit)
            return ''
        hit = next((r for r in self.rows if r[0] == words[3]), None)
        if hit is None:
            return 'type=str, case=sensitive, found=no\n'
        return 'type=str, case=sensitive, found=yes, idx=tree, key="%s", value="%s", type="str"\n' % hit


class Base(unittest.TestCase):
    ON = {'HAPROXY_WAF_LEARN': '1', 'HAPROXY_CORAZA_SPOE_BACKEND': '127.0.0.1:9000'}

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='waf-learn-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.map_path, self.json_path = self.path('waf_learn.map'), self.path('waf_learn_sessions.json')
        self.runtime = RuntimeMap()
        for patch in (
                mock.patch.multiple(
                    hm, WAF_LEARN_MAP_PATH=self.map_path, WAF_LEARN_SESSIONS_PATH=self.json_path,
                    CONFIG_LOCK_PATH=self.path('config.lock'), API_KEY=KEY,
                    HAPROXY_RELOAD_LOCK_PATH=self.path('reload.lock'), _cli_send=self.runtime),
                mock.patch.dict(os.environ, self.ON)):
            patch.start()
            self.addCleanup(patch.stop)
        self.client = hm.app.test_client()

    def path(self, name):
        return os.path.join(self.tmp, name)

    def call(self, method, path, body=None, key=KEY):
        headers = {'Authorization': 'Bearer ' + key} if key else {}
        return self.client.open('/api/waf-learn/' + path, method=method, json=body, headers=headers)

    def body(self, **kw):
        now = int(time.time())
        d = {'id': sid(), 'host': HOST, 'link_hash': sha(TOKEN),
             'link_expires': now + 300, 'expires': now + 1800}
        d.update(kw)
        return d

    def create(self, **kw):
        r = self.call('POST', 'sessions', self.body(**kw))
        self.assertEqual(r.status_code, 201, r.data)
        return r.get_json()

    def session(self, which=None):
        return self.call('GET', 'sessions/' + (which or sid())).get_json()

    def enrol(self, host=HOST, token=TOKEN, address=ADDR, cdn=()):
        return hm.waf_learn_enrol(host, token, address, cdn)

    def read(self, path):
        with open(path) as fh:
            return fh.read()

    def write(self, path, content):
        with open(path, 'w') as fh:
            fh.write(content)

    def at(self, seconds):
        real = time.time
        return mock.patch.object(hm.time, 'time', lambda: real() + seconds)


class Switch(Base):

    CALLS = [('GET', 'status', None), ('GET', 'sessions', None), ('GET', 'sessions/' + sid(), None),
             ('POST', 'sessions', {}), ('DELETE', 'sessions/' + sid(), None)]

    def test_off_is_404_and_writes_nothing(self):
        for env in ({'HAPROXY_WAF_LEARN': ''}, {'HAPROXY_WAF_LEARN': '0'}, {'HAPROXY_WAF_LEARN': 'nonsense'},
                    {'HAPROXY_CORAZA_SPOE_BACKEND': ''}):
            with mock.patch.dict(os.environ, env):
                self.assertFalse(hm.waf_learn_enabled())
                for method, path, _ in self.CALLS:
                    for key in (KEY, None):
                        r = self.call(method, path, self.body() if method == 'POST' else None, key)
                        self.assertEqual(r.status_code, 404, (env, method, path))
                self.assertIsNone(self.enrol())
                hm.waf_learn_startup()
        self.assertEqual(os.listdir(self.tmp), [])
        self.assertEqual(self.runtime.sent, [])

    def test_on_values(self):
        for value in ('1', 'true', 'YES', ' on '):
            with mock.patch.dict(os.environ, {'HAPROXY_WAF_LEARN': value}):
                self.assertTrue(hm.waf_learn_enabled(), value)

    def test_needs_api_key(self):
        for method, path, body in self.CALLS:
            for key in (None, 'wrong'):
                self.assertEqual(self.call(method, path, body, key).status_code, 401, (method, path))
        self.assertFalse(os.path.exists(self.json_path))

    def test_capability_listed(self):
        with mock.patch.dict(os.environ, {'HAPROXY_WAF_LEARN': ''}):
            r = self.client.get('/api/capabilities', headers={'Authorization': 'Bearer ' + KEY})
        self.assertIn('waf-learn', r.get_json()['capabilities'])

    def test_status(self):
        got = self.call('GET', 'status').get_json()
        self.assertAlmostEqual(got.pop('now'), time.time(), delta=3)
        self.assertEqual(got, {'enabled': True, 'rendered': True, 'max_seconds': 3600})

    def test_status_when_the_running_config_has_no_rules(self):
        self.runtime.down = True
        self.assertIs(self.call('GET', 'status').get_json()['rendered'], False)
        self.runtime.down = False
        with mock.patch.object(hm, '_cli_send', lambda *a: 'Unknown map identifier.\n'):
            self.assertIs(self.call('GET', 'status').get_json()['rendered'], False)


class Create(Base):

    def refused(self, body):
        r = self.call('POST', 'sessions', body)
        self.assertEqual(r.status_code, 400, body)
        self.assertEqual(self.call('GET', 'sessions').get_json(), [])

    def test_expiry_over_one_hour_refused(self):
        now = int(time.time())
        for bad in (now + 3603, now - 1, now, 0, -1, now + 60.5, str(now + 60), True, None, [], 10 ** 30):
            self.refused(self.body(expires=bad, link_expires=now + 30))
        self.create(expires=now + 3600)

    def test_link_expiry(self):
        now = int(time.time())
        for bad in (now + 603, now, 0, True, '5', now + 60.5, None):
            self.refused(self.body(link_expires=bad))
        self.refused(self.body(expires=now + 100, link_expires=now + 101))

    def test_bad_fields(self):
        for bad in ('wl_' + 'a' * 25, 'wl_' + 'A' * 26, 'wl_' + '1' * 26, sid() + '\n', '', None, 7):
            self.refused(self.body(id=bad))
        for bad in ('', 'localhost', '*.example.com', 'a b.example.com', 'a|b.example.com', '192.0.2.1',
                    'a.example.com/x', 'a.example.com\n', '-a.example.com', 'a..example.com',
                    'x' * 64 + '.example.com', '.example.com', 'a.example.com:x', None, 7):
            self.refused(self.body(host=bad))
        for bad in ('ab' * 31, 'AB' * 32, 'zz' * 32, PASS_HASH + '\n', '', None, 7):
            self.refused(self.body(link_hash=bad))
        missing = self.body()
        del missing['link_hash']
        for bad in (missing, self.body(token=TOKEN), [], 'x', None):
            self.refused(bad)

    def test_answer_has_no_link_hash(self):
        got = self.create()
        self.assertEqual(set(got), {'id', 'host', 'state', 'created', 'link_expires', 'expires'})
        self.assertEqual(got['state'], 'pending')
        self.assertEqual(self.session(), got)
        self.assertEqual(self.call('GET', 'sessions').get_json(), [got])
        self.assertEqual(self.call('GET', 'sessions/' + sid('b')).status_code, 404)

    def test_cannot_extend(self):
        first = self.create()
        for state in ('pending', 'enrolled', 'ended'):
            if state == 'enrolled':
                self.enrol()
            elif state == 'ended':
                self.call('DELETE', 'sessions/' + sid())
            for kw in ({'expires': first['expires'] + 900}, {'host': 'other.example.com'}):
                self.assertEqual(self.call('POST', 'sessions', self.body(**kw)).status_code, 409, state)
            self.assertEqual(self.session()['expires'], first['expires'])
            self.assertEqual(self.session()['state'], state)
        for method in ('PUT', 'PATCH', 'POST'):
            self.assertEqual(self.call(method, 'sessions/' + sid(), {}).status_code, 405)

    def test_one_session_per_host(self):
        self.create()
        for spelling in (HOST, 'SITE.Example.com', HOST + '.', HOST + ':443', 'Site.example.com.:8443'):
            r = self.call('POST', 'sessions', self.body(id=sid('b'), host=spelling))
            self.assertEqual(r.status_code, 409, spelling)
        self.create(id=sid('c'), host='other.example.com')
        self.call('DELETE', 'sessions/' + sid())
        self.assertEqual(self.create(id=sid('d'), host='SITE.example.com.')['host'], HOST)

    def test_host_is_free_after_expiry(self):
        self.create()
        with self.at(301):      # the link has run out
            self.assertEqual(self.session()['end_reason'], 'link_expired')
            self.create(id=sid('b'))
            self.assertIsNotNone(self.enrol())
        with self.at(301 + 1801):
            self.assertEqual(self.session(sid('b'))['end_reason'], 'expired')
            self.create(id=sid('c'))

    def test_ended_sessions_do_not_pile_up(self):
        self.create()
        with self.at(3 * 86400):
            self.create(id=sid('b'))
        self.assertNotIn(sid(), self.read(self.json_path))


class Enrol(Base):

    def rows(self):
        return [line.split() for line in self.read(self.map_path).splitlines()]

    def test_enrol(self):
        made = self.create()
        cookie, expires = self.enrol(host='SITE.example.com:443')
        self.assertRegex(cookie, r'^[A-Za-z0-9_-]{43}$')
        self.assertEqual(expires, made['expires'])
        row = ['%s|%s|%s' % (HOST, ADDR, sha(cookie)), '%d:%s' % (expires, sid())]
        self.assertEqual(self.rows(), [row])
        self.assertEqual(self.runtime.rows, [tuple(row)])
        got = self.session()
        self.assertEqual((got['state'], got['address']), ('enrolled', ADDR))
        self.assertAlmostEqual(got['enrolled_at'], time.time(), delta=3)
        for path in (self.map_path, self.json_path):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)

    def test_modes_are_put_right(self):
        for path in (self.map_path, self.json_path):
            self.write(path, '')
            os.chmod(path, 0o644)
        self.create()
        self.enrol()
        for path in (self.map_path, self.json_path):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)

    def test_addresses(self):
        for given, want in (('2001:db8:1:2:3:4:5:6', '2001:db8:1:2::'), ('2001:DB8::9', '2001:db8::'),
                            ('::ffff:198.51.100.7', ADDR), ('2001:db8:1:2::', '2001:db8:1:2::'),
                            ('2001:0:1:2::5', '2001:0:1:2::')):
            self.assertEqual(hm.waf_learn_address(given), want)
        for bad in ('', 'junk', None, '198.51.100.7, 192.0.2.1', 'fe80::1%eth0', '198.51.100.0/24', 5, '-'):
            self.assertIsNone(hm.waf_learn_address(bad), bad)
            self.create(id=sid('b'))
            self.assertIsNone(self.enrol(address=bad))
            self.call('DELETE', 'sessions/' + sid('b'))
            os.unlink(self.json_path)

    def test_enrol_once(self):
        self.create()
        gate, got = threading.Barrier(8, timeout=10), []

        def run():
            gate.wait()
            got.append(self.enrol())
        threads = [threading.Thread(target=run) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(len([g for g in got if g]), 1)
        self.assertEqual(len(got), 8)
        self.assertEqual(len(self.runtime.rows), 1)
        self.assertIsNone(self.enrol())

    def test_enrol_once_across_processes(self):
        self.create()
        start, pids = time.time() + 0.3, []
        for n in range(4):
            pid = os.fork()
            if not pid:
                code = 3
                try:
                    time.sleep(max(0, start - time.time()))
                    code = 0 if self.enrol() else 1
                finally:
                    os._exit(code)
            pids.append(pid)
        codes = sorted(os.waitstatus_to_exitcode(os.waitpid(p, 0)[1]) for p in pids)
        self.assertEqual(codes, [0, 1, 1, 1])
        self.assertEqual(len(self.rows()), 1)

    def test_what_does_not_enrol(self):
        self.create()
        for kw in ({'host': 'other.example.com'}, {'host': None}, {'token': 'U' * 43}, {'token': ''},
                   {'token': None}, {'token': sha(TOKEN)}, {'token': TOKEN + '\n'}):
            self.assertIsNone(self.enrol(**kw), kw)
        with self.at(301):
            self.assertIsNone(self.enrol())
        self.assertFalse(os.path.exists(self.map_path))
        self.assertEqual(self.runtime.sent, [])
        self.assertIsNotNone(self.enrol(), 'none of that used the link up')

    def test_a_stranger_takes_no_lock(self):
        # Anyone can post here: a wrong token must not queue for (or hold up)
        # configuration changes.
        self.create()
        with mock.patch.object(hm, 'config_lock', side_effect=AssertionError('lock taken')):
            self.assertIsNone(self.enrol(token='U' * 43))

    def test_untrusted_cdn_ends_the_session(self):
        self.create()
        self.assertIsNone(self.enrol(token='U' * 43, cdn=['Via']))
        self.assertEqual(self.session()['state'], 'pending', 'only the link holder can end it')
        self.assertIsNone(self.enrol(cdn=['Via', 'CF-Connecting-IP', 'X-Evil\n']))
        got = self.session()
        self.assertEqual((got['state'], got['end_reason']), ('ended', 'cdn'))
        self.assertEqual(got['cdn_headers'], ['CF-Connecting-IP', 'Via'])
        self.assertIsNone(self.enrol())
        self.assertEqual(self.runtime.rows, [])

    def test_map_file_before_runtime(self):
        self.create()
        seen = []
        self.runtime.on_add = lambda: seen.append(self.read(self.map_path))
        self.assertIsNotNone(self.enrol())
        self.assertIn(HOST, seen[0])

    def failed_enrolment(self):
        with self.assertRaises(hm.WafLearnError):
            self.enrol()
        self.assertEqual(self.read(self.map_path), '')
        self.assertEqual(self.session()['state'], 'pending')

    def test_runtime_failure_undoes_both(self):
        self.create()
        self.runtime.ignore_add = True          # accepted, but nothing added
        self.failed_enrolment()
        self.runtime.ignore_add, self.runtime.down = False, True
        self.failed_enrolment()
        self.runtime.down = False
        # The add worked, the record could not be stored.
        real = hm._waf_learn_save
        with mock.patch.object(hm, '_waf_learn_save', side_effect=OSError('disk full')):
            self.failed_enrolment()
        self.assertEqual(self.runtime.rows, [])
        self.assertIs(hm._waf_learn_save, real)
        self.assertIsNotNone(self.enrol(), 'the link can be tried again')

    def test_waits_for_a_reload(self):
        """A worker loading the old file must not become the running one."""
        self.create()
        with mock.patch.object(hm, 'WAF_LEARN_RELOAD_WAIT', 0.2), hm._reload_lock(1):
            with self.assertRaises(hm.ConfigError):
                self.enrol()
        self.assertEqual(self.runtime.rows, [])


class End(Base):

    def test_delete(self):
        self.create()
        self.create(id=sid('b'), host='other.example.com')
        self.enrol()
        self.enrol(host='other.example.com')
        r = self.call('DELETE', 'sessions/' + sid())
        self.assertEqual((r.status_code, r.get_json()), (200, {'ended': True}))
        self.assertEqual((self.session()['state'], self.session()['end_reason']), ('ended', 'deleted'))
        for rows in (self.read(self.map_path), str(self.runtime.rows)):
            self.assertNotIn(sid(), rows)
            self.assertIn(sid('b'), rows)
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)
        self.assertEqual(self.call('DELETE', 'sessions/' + sid('z')).status_code, 200)
        self.assertEqual(self.call('DELETE', 'sessions/nonsense').status_code, 200)

    def test_delete_reads_back(self):
        self.create()
        self.enrol()
        self.runtime.ignore_del = True
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 503)
        self.assertEqual(self.session()['state'], 'enrolled', 'it may still pass, so it is not ended')
        self.assertEqual(self.read(self.map_path), '', 'a reload ends it in any case')
        self.runtime.ignore_del, self.runtime.down = False, True
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 503)
        self.runtime.down = False
        self.runtime.rows *= 5      # duplicates
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)
        self.assertEqual(self.runtime.rows, [])
        self.assertEqual(self.session()['end_reason'], 'deleted')

    def test_more_duplicates_than_one_call_removes(self):
        self.create()
        self.enrol()
        self.runtime.rows *= hm.MAP_DUPLICATE_LIMIT + 1
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 503)
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)

    def test_delete_works_without_the_record(self):
        self.create()
        self.enrol()
        self.write(self.json_path, '{corrupt')
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)
        self.assertEqual((self.runtime.rows, self.read(self.map_path)), ([], ''))

    def test_delete_with_an_unwritable_file_still_ends_it_now(self):
        self.create()
        self.enrol()
        with mock.patch.object(hm, '_waf_learn_write_map', side_effect=OSError('disk full')):
            self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 503)
        self.assertEqual(self.runtime.rows, [])
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)
        self.assertEqual(self.read(self.map_path), '')

    def test_a_deleted_link_is_dead_even_if_haproxy_does_not_answer(self):
        self.create()
        self.runtime.down = True
        self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 503)
        self.runtime.down = False
        self.assertIsNone(self.enrol())

    def test_running_config_without_the_map(self):
        self.create()
        with mock.patch.object(hm, '_cli_send', lambda *a: 'Unknown map identifier.\n'):
            self.assertEqual(self.call('DELETE', 'sessions/' + sid()).status_code, 200)


class Startup(Base):

    def test_startup_prunes(self):
        now = int(time.time())
        self.create()
        self.create(id=sid('b'), host='other.example.com')
        cookie, expires = self.enrol()
        good = self.read(self.map_path)
        row = '%s|%s|%s' % (HOST, ADDR, '%s')
        self.write(self.map_path, good + good + '\n'.join([
            row % sha('1') + ' %d:%s' % (now - 1, sid()),
            row % sha('2') + ' %d:%s' % (now + 3700, sid()),
            row % sha('3') + ' %d:%s' % (expires, sid('z')),        # no such session
            row % sha('4') + ' %d:%s' % (expires, sid('b')),        # not enrolled
            row % sha('5') + ' %d:%s' % (expires + 5, sid()),       # not the session's end
            row % sha('6') + ' %d' % expires, row % sha('7'), 'junk', '# x', '',
            '%s|192.0.2.9|%s %d:%s' % (HOST, sha('8'), expires, sid()),
            'a b c d', '\x00\x01']))
        hm.waf_learn_startup()
        self.assertEqual(self.read(self.map_path), good)
        self.assertEqual(self.session()['state'], 'enrolled')
        self.assertEqual(self.session(sid('b'))['state'], 'pending')

    def test_startup_drops_sessions_over_an_hour_ahead(self):
        self.create()
        self.enrol()
        with self.at(-3600):        # the clock was wrong before the restart
            hm.waf_learn_startup()
            self.assertEqual(self.call('GET', 'sessions').get_json(), [])
        self.assertEqual(self.read(self.map_path), '')

    def test_corrupt_files_never_stop_the_start(self):
        self.create()
        self.enrol()
        good = self.read(self.map_path)
        stored = json.loads(self.read(self.json_path))
        bad = ['', '{', 'null', '5', '[1]', '{"sessions": 5}', '{"sessions": [5, null, {}]}', '[' * 100000]
        for change in ({'expires': 'x'}, {'id': 5}, {'state': 'open'}, {'host': 'A B'}, {'address': 7},
                       {'link_hash': None}, {'expires': True}):
            doc = json.loads(json.dumps(stored))
            doc['sessions'][0].update(change)
            bad.append(json.dumps(doc))
        for content in bad:
            self.write(self.json_path, content)
            self.write(self.map_path, good)
            hm.waf_learn_startup()
            self.assertEqual(self.read(self.map_path), '', content[:80])
            self.assertEqual(self.call('GET', 'sessions').get_json(), [])
        with open(self.json_path, 'wb') as fh:
            fh.write(b'\xff\xfe')
        with open(self.map_path, 'wb') as fh:
            fh.write(b'\xff\xfe x\n')
        hm.waf_learn_startup()
        self.assertEqual(self.read(self.map_path), '')
        with mock.patch.object(hm, '_waf_learn_write_map', side_effect=OSError('read-only')):
            hm.waf_learn_startup()

    def test_startup_runs_before_haproxy(self):
        order = []
        with mock.patch.multiple(
                hm, init_db=mock.DEFAULT, clear_stale_certbot_locks=lambda: {'cleared': [], 'held': []},
                certbot_register=mock.DEFAULT, generate_self_signed_cert=mock.DEFAULT,
                waf_learn_startup=lambda: order.append('prune'),
                generate_config=lambda: order.append('config'),
                start_haproxy=lambda: order.append('start')):
            hm.do_initial_setup()
        self.assertEqual(order, ['prune', 'config', 'start'])

    def test_rollback_keeps_map(self):
        names = {os.path.basename(p) for pair in hm._config_backup_pairs() for p in pair}
        self.assertFalse([n for n in names if 'learn' in n])
        config, backup = self.path('haproxy.cfg'), self.path('haproxy.cfg.backup')
        others = {n: self.path(n.lower()) for n in (
            'BLOCKED_IPS_MAP_PATH', 'BLOCKED_IPS_MAP_BACKUP_PATH', 'CORAZA_SPOE_CONFIG_PATH',
            'CORAZA_SPOE_BACKUP_PATH', 'ROUTED_HOSTS_PATH', 'ROUTED_HOSTS_BACKUP_PATH',
            'ROUTED_WILDCARDS_PATH', 'ROUTED_WILDCARDS_BACKUP_PATH')}
        with mock.patch.multiple(hm, HAPROXY_CONFIG_PATH=config, HAPROXY_BACKUP_PATH=backup, **others):
            self.create()
            self.enrol()
            self.write(config, 'old')
            self.assertTrue(hm.promote_current_config_to_backup())
            self.call('DELETE', 'sessions/' + sid())
            self.write(config, 'new')
            self.assertTrue(hm.restore_backup()[0])
            self.assertEqual(self.read(config), 'old')
        self.assertEqual(self.read(self.map_path), '', 'the ended session did not come back')


class Secrets(Base):

    def test_no_secret_in_logs(self):
        seen, answers = [], []

        class Capture(logging.Handler):
            def emit(self, record):
                seen.append(self.format(record))
        handler = Capture()
        handler.setFormatter(logging.Formatter('%(message)s'))
        root = logging.getLogger()
        root.addHandler(handler)
        self.addCleanup(root.removeHandler, handler)

        secrets = {TOKEN, sha(TOKEN)}
        made = []
        real = hm.secrets.token_urlsafe
        with mock.patch.object(hm.secrets, 'token_urlsafe', lambda n: made.append(real(n)) or made[-1]):
            answers.append(self.call('POST', 'sessions', self.body()))
            for flags in ({'ignore_add': True}, {'down': True}, {}):
                self.runtime.ignore_add, self.runtime.down = flags.get('ignore_add', False), flags.get('down', False)
                try:
                    self.enrol()
                except hm.ConfigError as e:
                    import traceback
                    seen.append(traceback.format_exc() + str(e))
            self.runtime.ignore_del = True
            answers.append(self.call('DELETE', 'sessions/' + sid()))
            self.runtime.ignore_del, self.runtime.down = False, True
            answers.append(self.call('DELETE', 'sessions/' + sid()))
            self.runtime.down = False
            answers.append(self.call('POST', 'sessions', self.body()))
            answers.append(self.call('POST', 'sessions', self.body(id='x', token=TOKEN)))
            with mock.patch.object(hm, '_waf_learn_save', side_effect=OSError('disk full')):
                answers.append(self.call('POST', 'sessions', self.body(id=sid('b'), host='b.example.com')))
            answers.append(self.call('GET', 'sessions'))
            answers.append(self.call('GET', 'status'))
            answers.append(self.call('DELETE', 'sessions/' + sid()))
        self.assertEqual(len(made), 3)
        self.assertTrue([s for s in seen if sid() in s], 'control: the sessions are logged')
        secrets |= set(made) | {sha(c) for c in made}
        text = '\n'.join(seen) + '\n'.join(a.get_data(as_text=True) for a in answers)
        for name in os.listdir(_LOG_DIR):
            text += self.read(os.path.join(_LOG_DIR, name))
        for secret in secrets:
            self.assertNotIn(secret, text)
        stored = self.read(self.json_path)
        for secret in {TOKEN} | set(made) | {sha(c) for c in made}:
            self.assertNotIn(secret, stored)


if __name__ == '__main__':
    unittest.main()
