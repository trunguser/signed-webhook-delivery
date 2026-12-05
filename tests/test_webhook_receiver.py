import http.client
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from webhook_receiver import MAX_BODY_BYTES, make_handler
from webhook_signature import sign_payload


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = b"local-test-secret"
        cls.temp_directory = tempfile.TemporaryDirectory()
        cls.database_path = str(Path(cls.temp_directory.name) / "events.sqlite3")
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(cls.secret, cls.database_path)
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp_directory.cleanup()

    def request(self, body, signature=None, method="POST", path="/webhook"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        headers = {"Content-Type": "application/json"}
        if signature is not None:
            headers["X-Hub-Signature-256"] = signature
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_valid_signed_request(self):
        body = b'{"id":"evt-1"}'
        self.assertEqual(
            self.request(body, sign_payload(self.secret, body)), (200, b"accepted")
        )

    def test_missing_signature(self):
        self.assertEqual(self.request(b'{"id":"evt-missing-signature"}')[0], 401)

    def test_modified_body(self):
        original = b'{"id":"evt-1"}'
        changed = b'{"id":"evt-modified"}'
        self.assertEqual(
            self.request(changed, sign_payload(self.secret, original))[0], 401
        )

    def test_invalid_json_after_valid_signature(self):
        body = b"not-json"
        self.assertEqual(self.request(body, sign_payload(self.secret, body))[0], 400)

    def test_oversized_body(self):
        body = b"x" * (MAX_BODY_BYTES + 1)
        self.assertEqual(self.request(body, sign_payload(self.secret, body))[0], 413)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.request(None, method="GET")[0], 405)

    def test_exact_request_replay_is_acknowledged_as_duplicate(self):
        body = b'{"id":"evt-replay"}'
        signature = sign_payload(self.secret, body)
        first = self.request(body, signature)
        second = self.request(body, signature)
        self.assertEqual(first, (200, b"accepted"))
        self.assertEqual(second, (200, b"duplicate"))

    def test_same_event_id_with_different_body_is_conflict(self):
        first = b'{"id":"evt-conflict","value":1}'
        changed = b'{"id":"evt-conflict","value":2}'
        self.assertEqual(self.request(first, sign_payload(self.secret, first))[0], 200)
        self.assertEqual(
            self.request(changed, sign_payload(self.secret, changed)),
            (409, b"event id conflict"),
        )

    def test_event_id_is_required(self):
        body = b'{"event":"build.completed"}'
        self.assertEqual(self.request(body, sign_payload(self.secret, body))[0], 400)

    def test_duplicate_is_remembered_after_server_restart(self):
        body = b'{"id":"evt-restart"}'
        signature = sign_payload(self.secret, body)
        self.assertEqual(self.request(body, signature)[1], b"accepted")

        restarted = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.secret, self.database_path)
        )
        thread = threading.Thread(target=restarted.serve_forever, daemon=True)
        thread.start()
        original_server = self.server
        try:
            self.server = restarted
            self.assertEqual(self.request(body, signature), (200, b"duplicate"))
        finally:
            self.server = original_server
            restarted.shutdown()
            restarted.server_close()
            thread.join()

    def test_concurrent_duplicates_have_one_winner(self):
        body = b'{"id":"evt-concurrent"}'
        signature = sign_payload(self.secret, body)
        barrier = threading.Barrier(8)
        results = []
        results_lock = threading.Lock()

        def deliver():
            barrier.wait()
            result = self.request(body, signature)
            with results_lock:
                results.append(result)

        workers = [threading.Thread(target=deliver) for _ in range(8)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()

        self.assertEqual(results.count((200, b"accepted")), 1)
        self.assertEqual(results.count((200, b"duplicate")), 7)


if __name__ == "__main__":
    unittest.main()
