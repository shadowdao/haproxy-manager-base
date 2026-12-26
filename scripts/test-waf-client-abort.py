#!/usr/bin/env python3
"""A client that leaves early must not get a request past the WAF.

HAProxy 3.3 made `option abortonclose` the default. With it, a client that
sends its request and closes (or half-closes) at once interrupts the SPOE call
to Coraza; the WAF fails open and the request is STILL sent to the backend
(measured on 3.4.11). hap_header.tpl turns the option off.

A real haproxy runs the real generated config against a fake SPOE agent that
speaks SPOP and takes a while to answer "deny", so the client is certainly gone
before the verdict. The backend must never receive such a request.

Covered here: HTTP/1.1 on 80 and on 443, and HTTP/2 (stream reset and
connection close). HTTP/3 needs a QUIC client, which the image does not carry.
Skipped without haproxy unless REQUIRE_REAL_HAPROXY=1.

    python3 scripts/test-waf-client-abort.py
"""

import importlib.util
import os
import socket
import ssl
import struct
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    'panel_app_harness', os.path.join(HERE, 'test-panel-app-route.py'))
harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(harness)

SITE = 'site.example.com'
VERDICT_DELAY = 0.6     # seconds the fake WAF "inspects"
ATTEMPTS = 3


def varint(value):
    if value < 240:
        return bytes([value])
    out = bytearray([(value & 0xff) | 0xf0])
    value = (value - 240) >> 4
    while value >= 128:
        out.append((value & 0xff) | 0x80)
        value = (value - 128) >> 7
    out.append(value)
    return bytes(out)


def read_varint(data, pos):
    value = data[pos]
    pos += 1
    if value >= 240:
        shift = 4
        while True:
            byte = data[pos]
            pos += 1
            value += byte << shift
            shift += 7
            if byte < 128:
                break
    return value, pos


def string(text):
    return varint(len(text)) + text.encode()


def frame(kind, stream, frame_id, payload):
    body = bytes([kind]) + struct.pack('>I', 1) + varint(stream) + varint(frame_id) + payload
    return struct.pack('>I', len(body)) + body


class DenyingAgent:
    """Just enough SPOP: the HELLO exchange, then deny every NOTIFY, late."""

    def __init__(self):
        self.notified = 0
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        lock = threading.Lock()

        def send(data):
            with lock:
                try:
                    conn.sendall(data)
                except OSError:
                    pass

        stream = conn.makefile('rb')
        try:
            while True:
                head = stream.read(4)
                if len(head) < 4:
                    return
                data = stream.read(struct.unpack('>I', head)[0])
                kind, pos = data[0], 5
                stream_id, pos = read_varint(data, pos)
                frame_id, pos = read_varint(data, pos)
                if kind == 1:           # HAPROXY-HELLO
                    send(frame(101, 0, 0, string('version') + b'\x08' + string('2.0')
                               + string('max-frame-size') + b'\x03' + varint(16380)
                               + string('capabilities') + b'\x08' + string('pipelining')))
                elif kind == 3:         # NOTIFY -> ACK: set-var txn action = deny
                    self.notified += 1
                    ack = frame(103, stream_id, frame_id, b'\x01\x03\x02'
                                + string('action') + b'\x08' + string('deny'))
                    threading.Timer(VERDICT_DELAY, send, args=(ack,)).start()
                elif kind == 2:         # HAPROXY-DISCONNECT
                    return
        except OSError:
            return
        finally:
            conn.close()


@unittest.skipUnless(harness.HAPROXY or harness.REQUIRE, 'no haproxy binary')
class ClientAbort(harness.Live):

    def setUp(self):
        super().setUp()
        self.agent = DenyingAgent()
        self.addCleanup(self.agent.sock.close)
        os.environ['HAPROXY_CORAZA_SPOE_BACKEND'] = '127.0.0.1:%d' % self.agent.sock.getsockname()[1]
        self.start()    # with the panel route on, as the harness expects

    def render(self):
        cfg = super().render()
        # The shipped 100 ms would fail open before a slow test box answers.
        path = harness.hm.CORAZA_SPOE_CONFIG_PATH
        with open(path) as fh:
            engine = fh.read()
        self.assertIn('processing  100ms', engine)
        with open(path, 'w') as fh:
            fh.write(engine.replace('processing  100ms', 'processing  5s'))
        return cfg

    def request(self):
        body = b'content=$a($b)'
        return (b'POST /x HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\n'
                b'Content-Length: %d\r\nConnection: close\r\n\r\n%s' % (SITE.encode(), len(body), body))

    def connect(self, tls):
        sock = socket.create_connection(
            ('127.0.0.1', self.https_port if tls else self.http_port), 8)
        if tls:
            ctx = ssl.create_default_context(cafile=self.path('ca/ca.pem'))
            ctx.check_hostname = False
            sock = ctx.wrap_socket(sock, server_hostname=harness.HOST)
        return sock

    def assert_nothing_reached_the_site(self, asked):
        deadline = time.time() + 10
        while self.agent.notified < asked and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.agent.notified, asked, 'control: the WAF was asked each time')
        time.sleep(VERDICT_DELAY + 1)
        self.assertEqual(self.site_seen, [], 'an uninspected request reached the site')

    def test_control_a_client_that_waits_is_refused(self):
        for tls in (False, True):
            sock = self.connect(tls)
            sock.sendall(self.request())
            sock.settimeout(8)
            self.assertEqual(sock.recv(12), b'HTTP/1.1 403', tls)
            sock.close()
        self.assert_nothing_reached_the_site(2)

    def leave(self, tls, how):
        socks = []
        for attempt in range(ATTEMPTS):
            sock = self.connect(tls)
            sock.sendall(self.request())
            time.sleep(0.1)
            if how == 'half-close':
                # TCP FIN under TLS too; the read side stays open.
                socket.socket.shutdown(sock, socket.SHUT_WR)
                socks.append(sock)
            else:
                sock.close()
        self.socks += socks
        self.assert_nothing_reached_the_site(ATTEMPTS)

    def test_http1_port_80_half_close(self):
        self.leave(False, 'half-close')

    def test_http1_port_80_close(self):
        self.leave(False, 'close')

    def test_http1_port_443_half_close(self):
        self.leave(True, 'half-close')

    def test_http1_port_443_close(self):
        self.leave(True, 'close')

    def leave_http2(self, reset):
        body = b'content=$a($b)'
        for attempt in range(ATTEMPTS):
            conn = harness.H2(self.https_port, self.path('ca/ca.pem'), '127.0.0.2')
            fields = [(':method', 'POST'), (':scheme', 'https'), (':path', '/x'),
                      (':authority', SITE), ('content-length', str(len(body)))]
            conn.frame(1, 4, 1, b''.join(b'\x00' + conn.string(n) + conn.string(v)
                                         for n, v in fields))
            conn.frame(0, 1, 1, body)       # END_STREAM
            time.sleep(0.1)
            if reset:
                conn.frame(3, 0, 1, (8).to_bytes(4, 'big'))     # RST_STREAM CANCEL
                time.sleep(0.05)
                self.socks.append(conn.sock)
            else:
                conn.sock.close()
        self.assert_nothing_reached_the_site(ATTEMPTS)

    def test_http2_stream_reset(self):
        self.leave_http2(reset=True)

    def test_http2_connection_close(self):
        self.leave_http2(reset=False)


# Only the tests of this file: the harness's own run from their own script.
for _name in dir(harness.Live):
    if _name.startswith('test_') and _name not in vars(ClientAbort):
        setattr(ClientAbort, _name, None)


if __name__ == '__main__':
    unittest.main(verbosity=2)
