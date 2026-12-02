import http.client
import threading
import unittest
from http.server import ThreadingHTTPServer

from webhook_receiver import MAX_BODY_BYTES, make_handler
from webhook_signature import sign_payload


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = b"local-test-secret"
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.secret))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, body, signature=None, method="POST", path="/webhook"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        headers = {"Content-Type": "application/json"}
        if signature is not None:
            headers["X-Hub-Signature-256"] = signature
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            response.read()
            return response.status
        finally:
            conn.close()

    def test_valid_signed_request(self):
        body = b'{"id":"evt-1"}'
        self.assertEqual(self.request(body, sign_payload(self.secret, body)), 200)

    def test_missing_signature(self):
        self.assertEqual(self.request(b'{"id":"evt-1"}'), 401)

    def test_modified_body(self):
        original = b'{"id":"evt-1"}'
        changed = b'{"id":"evt-2"}'
        self.assertEqual(self.request(changed, sign_payload(self.secret, original)), 401)

    def test_invalid_json_after_valid_signature(self):
        body = b"not-json"
        self.assertEqual(self.request(body, sign_payload(self.secret, body)), 400)

    def test_oversized_body(self):
        body = b"x" * (MAX_BODY_BYTES + 1)
        self.assertEqual(self.request(body, sign_payload(self.secret, body)), 413)

    def test_get_is_not_allowed(self):
        self.assertEqual(self.request(None, method="GET"), 405)

    def test_exact_request_replay_is_currently_accepted(self):
        body = b'{"id":"evt-replay"}'
        signature = sign_payload(self.secret, body)
        first = self.request(body, signature)
        second = self.request(body, signature)
        self.assertEqual((first, second), (200, 200))


if __name__ == "__main__":
    unittest.main()
