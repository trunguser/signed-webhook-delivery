import http.client
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from webhook_receiver import BoundedThreadingHTTPServer, make_handler
from webhook_signature import sign_request


class ServerLimitsTests(unittest.TestCase):
    def test_timeout_setup_error_closes_connection_and_releases_slot(self):
        class FailingTimeoutSocket:
            def __init__(self, connection, error):
                self.connection = connection
                self.error = error

            def settimeout(self, _timeout):
                raise self.error

            def shutdown(self, how):
                self.connection.shutdown(how)

            def close(self):
                self.connection.close()

        for error in (OSError("socket unavailable"), OverflowError("timeout overflow")):
            with self.subTest(error=type(error).__name__):
                server = BoundedThreadingHTTPServer(
                    ("127.0.0.1", 0), BaseHTTPRequestHandler,
                    max_active_requests=1,
                )
                connection, peer = socket.socketpair()
                request = FailingTimeoutSocket(connection, error)
                peer.settimeout(1)
                self.assertTrue(server._request_slots.acquire(blocking=False))
                recovered = False
                try:
                    server.process_request_thread(request, ("127.0.0.1", 1))
                    self.assertEqual(peer.recv(1), b"")
                    recovered = server._request_slots.acquire(blocking=False)
                    self.assertTrue(recovered)
                finally:
                    if recovered:
                        server._request_slots.release()
                    request.close()
                    peer.close()
                    server.server_close()

    def test_slow_header_drip_cannot_hold_request_slot_past_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            handler = make_handler(b"test-secret", str(Path(directory) / "events.sqlite3"))
            server = BoundedThreadingHTTPServer(
                ("127.0.0.1", 0), handler,
                max_active_requests=1,
                header_read_timeout_seconds=0.5,
            )
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            client = socket.create_connection(("127.0.0.1", server.server_port), timeout=1)
            client.settimeout(1.2)
            stop = threading.Event()

            def drip():
                while not stop.is_set():
                    try:
                        client.sendall(b"x")
                    except OSError:
                        break
                    stop.wait(0.03)

            sender = threading.Thread(target=drip, daemon=True)
            sender.start()
            try:
                try:
                    closed = client.recv(1) == b""
                except ConnectionResetError:
                    closed = True
                self.assertTrue(closed)

                body = b'{"id":"evt-after-header-timeout"}'
                timestamp = int(time.time())
                headers = {
                    "Content-Type": "application/json",
                    "X-Webhook-Timestamp": str(timestamp),
                    "X-Hub-Signature-256": sign_request(b"test-secret", body, timestamp),
                }
                deadline = time.monotonic() + 2
                while True:
                    probe = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=1)
                    try:
                        probe.request("POST", "/webhook", body, headers)
                        status = probe.getresponse().status
                    finally:
                        probe.close()
                    if status == 200 or time.monotonic() >= deadline:
                        break
                    time.sleep(0.01)
                self.assertEqual(status, 200)
            finally:
                stop.set()
                sender.join(1)
                client.close()
                server.shutdown()
                server.server_close()
                worker.join(1)

    def test_invalid_header_timeout_is_rejected_by_server(self):
        for value in (0, -1, True, "1", float("nan"), float("inf"), 60.1, 1e10):
            with self.subTest(value=value), self.assertRaises(ValueError):
                BoundedThreadingHTTPServer(
                    ("127.0.0.1", 0), BaseHTTPRequestHandler,
                    header_read_timeout_seconds=value,
                )

    def test_silent_client_releases_request_slot_after_header_timeout(self):
        entered = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                entered.set()

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), Handler,
            max_active_requests=1,
            header_read_timeout_seconds=0.5,
        )
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        silent = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
        try:
            self.assertTrue(entered.wait(2))
            probe = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            try:
                probe.request("GET", "/")
                self.assertEqual(probe.getresponse().status, 503)
            finally:
                probe.close()
            self.assertEqual(silent.recv(1), b"")

            deadline = time.monotonic() + 2
            while True:
                probe = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
                try:
                    probe.request("GET", "/")
                    status = probe.getresponse().status
                finally:
                    probe.close()
                if status == 200 or time.monotonic() >= deadline:
                    break
                time.sleep(0.01)
            self.assertEqual(status, 200)
        finally:
            silent.close()
            server.shutdown()
            server.server_close()
            worker.join(2)

    def test_overload_is_rejected_and_capacity_recovers(self):
        entered = threading.Event()
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/hold":
                    entered.set()
                    release.wait(5)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = BoundedThreadingHTTPServer(("127.0.0.1", 0), Handler, max_active_requests=1)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        first = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            first.request("GET", "/hold")
            self.assertTrue(entered.wait(5))
            second = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                second.request("GET", "/next")
                response = second.getresponse()
                self.assertEqual(response.status, 503)
                self.assertEqual(response.read(), b"")
            finally:
                second.close()

            release.set()
            self.assertEqual(first.getresponse().status, 200)
            first.close()
            deadline = time.monotonic() + 2
            while True:
                third = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                try:
                    third.request("GET", "/next")
                    status = third.getresponse().status
                finally:
                    third.close()
                if status == 200 or time.monotonic() >= deadline:
                    break
                time.sleep(0.01)
            self.assertEqual(status, 200)
        finally:
            release.set()
            first.close()
            server.shutdown()
            server.server_close()
            worker.join(5)


if __name__ == "__main__":
    unittest.main()
