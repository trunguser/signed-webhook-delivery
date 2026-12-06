import http.client
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from webhook_receiver import MAX_BODY_BYTES, make_handler
from webhook_signature import sign_request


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

    def request(self, body, signature=None, timestamp=None, method="POST", path="/webhook"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        headers = {"Content-Type": "application/json"}
        if signature is not None:
            headers["X-Hub-Signature-256"] = signature
        if timestamp is not None:
            headers["X-Webhook-Timestamp"] = str(timestamp)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def signed_request(self, body, timestamp=None):
        timestamp = int(time.time()) if timestamp is None else timestamp
        return self.request(body, sign_request(self.secret, body, timestamp), timestamp)

    def test_valid_signed_request(self):
        self.assertEqual(self.signed_request(b'{"id":"evt-1"}'), (200, b"accepted"))

    def test_missing_signature(self):
        self.assertEqual(self.request(b'{"id":"evt-missing-signature"}', timestamp=int(time.time()))[0], 401)

    def test_missing_timestamp(self):
        body = b'{"id":"evt-missing-timestamp"}'
        self.assertEqual(self.request(body, sign_request(self.secret, body, int(time.time())))[0], 401)

    def test_modified_body(self):
        original = b'{"id":"evt-1"}'
        changed = b'{"id":"evt-modified"}'
        timestamp = int(time.time())
        self.assertEqual(self.request(changed, sign_request(self.secret, original, timestamp), timestamp)[0], 401)

    def test_stale_signed_request_is_rejected(self):
        self.assertEqual(self.signed_request(b'{"id":"evt-stale"}', int(time.time()) - 301)[0], 401)

    def test_future_signed_request_outside_skew_is_rejected(self):
        self.assertEqual(self.signed_request(b'{"id":"evt-future"}', int(time.time()) + 301)[0], 401)

    def test_malformed_signed_timestamp_is_rejected(self):
        body = b'{"id":"evt-malformed-time"}'
        signature = sign_request(self.secret, body, int(time.time()))
        self.assertEqual(self.request(body, signature, "not-a-timestamp")[0], 401)

    def test_invalid_json_after_valid_signature(self):
        self.assertEqual(self.signed_request(b"not-json")[0], 400)

    def test_oversized_body(self):
        body = b"x" * (MAX_BODY_BYTES + 1)
        timestamp = int(time.time())
        self.assertEqual(self.request(body, sign_request(self.secret, body, timestamp), timestamp)[0], 413)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.request(None, method="GET")[0], 405)

    def test_exact_request_replay_is_acknowledged_as_duplicate(self):
        body = b'{"id":"evt-replay"}'
        self.assertEqual(self.signed_request(body)[1], b"accepted")
        self.assertEqual(self.signed_request(body)[1], b"duplicate")

    def test_same_event_id_with_different_body_is_conflict(self):
        first = b'{"id":"evt-conflict","value":1}'
        changed = b'{"id":"evt-conflict","value":2}'
        self.assertEqual(self.signed_request(first)[0], 200)
        self.assertEqual(self.signed_request(changed), (409, b"event id conflict"))

    def test_event_id_is_required(self):
        self.assertEqual(self.signed_request(b'{"event":"build.completed"}')[0], 400)

    def test_duplicate_is_remembered_after_server_restart(self):
        body = b'{"id":"evt-restart"}'
        self.assertEqual(self.signed_request(body)[1], b"accepted")
        restarted = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.secret, self.database_path)
        )
        thread = threading.Thread(target=restarted.serve_forever, daemon=True)
        thread.start()
        original_server = self.server
        try:
            self.server = restarted
            self.assertEqual(self.signed_request(body), (200, b"duplicate"))
        finally:
            self.server = original_server
            restarted.shutdown()
            restarted.server_close()
            thread.join()

    def test_concurrent_duplicates_have_one_winner(self):
        body = b'{"id":"evt-concurrent"}'
        barrier = threading.Barrier(8)
        results = []
        results_lock = threading.Lock()

        def deliver():
            barrier.wait()
            result = self.signed_request(body)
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
