#!/usr/bin/env python3
"""Offline tests for scripts/select-arm64-runner.py and its wiring in build-push.yaml."""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'select-arm64-runner.py')


def runner(status='online', disabled=False, label='arm64', busy=False):
    return {'name': 'pi', 'status': status, 'disabled': disabled, 'busy': busy, 'labels': [{'name': label}]}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Authorization') != 'token good':
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.server.body)

    def log_message(self, *args):
        pass


class SelectTests(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = 'http://127.0.0.1:%d/runners' % self.srv.server_port

    def mode(self, runners=None, body=None, token='good', url=None):
        self.srv.body = body if body is not None else json.dumps({'runners': runners}).encode()
        with tempfile.NamedTemporaryFile() as out:
            p = subprocess.run([sys.executable, SCRIPT], capture_output=True, text=True,
                               env=dict(os.environ, RUNNER_STATUS_TOKEN=token, RUNNERS_URL=url or self.url,
                                        GITHUB_OUTPUT=out.name))
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out.name) as fh:
                return fh.read().strip().split('=')[1]

    def test_online_runner_is_native_even_when_busy(self):
        self.assertEqual(self.mode([runner()]), 'native')
        self.assertEqual(self.mode([runner(busy=True)]), 'native')

    def test_offline_disabled_or_unlabelled_is_emulated(self):
        for runners in ([], [runner(status='offline')], [runner(disabled=True)], [runner(label='overflow-arm64')]):
            self.assertEqual(self.mode(runners), 'emulated', runners)

    def test_every_failure_is_emulated(self):
        self.assertEqual(self.mode([runner()], token=''), 'emulated')
        self.assertEqual(self.mode([runner()], token='wrong'), 'emulated')
        self.assertEqual(self.mode([runner()], url='http://127.0.0.1:1/runners'), 'emulated')
        for body in (b'<html>', b'{}', b'[]', b'{"runners": null}', b'{"runners": [1]}'):
            self.assertEqual(self.mode(body=body), 'emulated', body)


class WorkflowWiring(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, '..', '.gitea', 'workflows', 'build-push.yaml')) as fh:
            wf = fh.read()
        self.native = wf.split('\n  arm64-native:\n')[1].split('\n  Build-and-Push:\n')[0]
        self.publish = wf.split('\n  Build-and-Push:\n')[1]

    def test_the_arm64_runner_gets_no_secret_and_pushes_nothing(self):
        self.assertNotIn('secrets.', self.native)
        self.assertNotIn('push=true', self.native)
        self.assertNotIn('docker/login-action', self.native)

    def test_publish_needs_a_native_success_or_an_emulated_build(self):
        self.assertIn("needs.arm64-native.result == 'success' || "
                      "(needs.arm64-native.result == 'skipped' && needs.plan.outputs.arm64 == 'emulated')", self.publish)


if __name__ == '__main__':
    unittest.main()
