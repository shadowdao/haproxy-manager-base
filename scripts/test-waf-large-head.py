#!/usr/bin/env python3
"""A very large request head.

Its body is stamped partial, and HAPROXY_CORAZA_DENY_UNSEEN_BODY
(opt-in) refuses it unless the whole body is in. Behaviour is run on the real
haproxy binary with the stamp and deny lines verbatim from the listener.

    python3 scripts/test-waf-large-head.py
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

MODULE_DIR = os.path.abspath(
    os.environ.get('HAPROXY_MANAGER_DIR',
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')))
sys.path.insert(0, MODULE_DIR)
import haproxy_manager as hm  # noqa: E402

HAPROXY = shutil.which('haproxy')


def render(**kw):
    return hm.template_env.get_template('hap_listener.tpl').render(
        crt_path='/certs', coraza_spoe_backend='127.0.0.1:9000', **kw)


def live_lines(cfg):
    return [l.strip() for l in cfg.splitlines()
            if l.strip() and not l.lstrip().startswith('#')]


class Template(unittest.TestCase):

    def test_head_is_measured_as_received(self):
        lines = live_lines(render(coraza_deny_unseen_body=True))
        measured = next(i for i, l in enumerate(lines)
                        if 'set-var(txn.waf_head_len)' in l)
        for needle in ('http-request normalize-uri', 'http-request del-header',
                       'http-request set-path'):
            self.assertLess(measured, next(i for i, l in enumerate(lines)
                                           if l.startswith(needle)), needle)

    def test_off_by_default_denies_nothing(self):
        off = render(coraza_deny_unseen_body=False)
        self.assertEqual(off, render())
        self.assertNotIn('headers-too-large-to-inspect', off)

    def test_deny_runs_before_the_waf_call(self):
        lines = live_lines(render(coraza_deny_unseen_body=True))
        deny = [i for i, l in enumerate(lines) if 'headers-too-large-to-inspect' in l]
        self.assertEqual(len(deny), 2)
        self.assertLess(deny[-1], lines.index('http-request send-spoe-group coraza coraza-req'))


PAD = [('X-Pad%d' % i, 'a' * 2600) for i in range(5)]     # about 13 KB
CL = 'Content-Length'
CHUNKED = [('Transfer-Encoding', 'chunked')]


def _free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAPROXY or os.environ.get('REQUIRE_REAL_HAPROXY'), 'no haproxy binary')
class Behaviour(unittest.TestCase):

    def run_haproxy(self, deny):
        rules = [l for l in live_lines(render(coraza_deny_unseen_body=deny))
                 if l.startswith('http-request set-var(txn.waf_')
                 or l.startswith('http-request normalize-uri ')
                 or l.startswith('http-request del-header X-Forwarded-For ')
                 or l.startswith('acl waf_') or 'headers-too-large-to-inspect' in l]
        port = _free_port()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = os.path.join(tmp.name, 'haproxy.cfg')
        with open(cfg, 'w') as fh:
            fh.write('global\n    tune.bufsize 16384\n    expose-experimental-directives\n'
                     'defaults\n    mode http\n    timeout connect 2s\n'
                     '    timeout client 5s\n    timeout server 5s\n'
                     '    timeout http-request 3s\n'
                     'frontend t\n    bind 127.0.0.1:%d\n    option http-buffer-request\n'
                     '    acl from_trusted_proxy src 192.0.2.1\n    %s\n'
                     '    http-request return status 200 hdr x-waf-body "%%[var(txn.waf_body)]"\n'
                     % (port, '\n    '.join(rules)))
        proc = subprocess.Popen([HAPROXY, '-db', '-f', cfg],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        def stop():
            proc.terminate()
            proc.wait(timeout=10)
            proc.stderr.close()
        self.addCleanup(stop)
        for _ in range(100):
            try:
                socket.create_connection(('127.0.0.1', port), timeout=1).close()
                return port
            except OSError:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
        raise AssertionError('haproxy did not start: %r' % proc.stderr.read(4000))

    def ask(self, port, method, headers, body=b'', target='/p'):
        head = '%s %s HTTP/1.1\r\nHost: site.example.com\r\nConnection: close\r\n' % (method, target)
        head += ''.join('%s: %s\r\n' % h for h in headers)
        with socket.create_connection(('127.0.0.1', port), timeout=8) as s:
            s.sendall(head.encode() + b'\r\n' + body)
            data = b''
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        status = data.split(b' ', 2)[1].decode()
        stamp = ''
        for line in data.split(b'\r\n'):
            if line.lower().startswith(b'x-waf-body:'):
                stamp = line.split(b':', 1)[1].strip().decode()
        return status, stamp

    def cases(self):
        chunk = b'3\r\na=1\r\n0\r\n\r\n'
        big = b'a' * 10000
        chunked_big = b'%x\r\n%s\r\n0\r\n\r\n' % (len(big), big)
        return [
            # (request, status with the deny on, stamp with it off)
            (('GET', []), '200', ''),
            (('GET', PAD), '200', ''),
            (('POST', PAD + [(CL, '0')]), '200', 'complete'),
            (('POST', PAD + [(CL, '3')], b'a=1'), '200', 'complete'),
            (('POST', PAD + [(CL, '10000')], big), '431', 'partial'),
            (('POST', PAD + CHUNKED, chunk), '431', 'partial'),
            (('PUT', PAD + CHUNKED, chunked_big), '431', 'partial'),
            (('GET', PAD + [(CL, '10000')], big), '431', 'partial'),
            (('POST', [(CL, '10000')], big), '200', 'complete'),
            (('POST', CHUNKED, chunk), '200', 'complete'),
            # bytes gone by the time the stamp is decided still count
            (('POST', CHUNKED, chunk, '/' * 13000 + 'p'), '431', 'partial'),
            (('POST', [('X-Forwarded-For', 'a' * 2600)] * 5 + CHUNKED, chunk),
             '431', 'partial'),
            # a long target takes the room too
            (('POST', CHUNKED, chunked_big, '/p?q=' + 'a' * 8000), '200', 'partial'),
        ]

    def test_deny_off_forwards_and_stamps(self):
        port = self.run_haproxy(False)
        for i, (req, _, stamp) in enumerate(self.cases()):
            with self.subTest(case=i):
                self.assertEqual(self.ask(port, *req), ('200', stamp))

    def test_deny_on(self):
        port = self.run_haproxy(True)
        for i, (req, status, _) in enumerate(self.cases()):
            with self.subTest(case=i):
                got = self.ask(port, *req)[0]
                # long target: head under the limit is not refused
                self.assertEqual(got, status)


if __name__ == '__main__':
    unittest.main()
