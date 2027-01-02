import http.client
import json
import select
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path

from webhook_receiver import (
    MAX_BODY_BYTES,
    _clock_seconds,
    _is_json_content_type,
    make_handler,
)
from webhook_signature import sign_request, sign_v1_request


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

    def request(
        self, body, signature=None, timestamp=None, method="POST",
        path="/webhook", content_type="application/json"
    ):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        headers = {}
        if content_type is not None:
            headers["Content-Type"] = content_type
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

    def request_with_raw_headers(self, body, headers):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=2
        )
        try:
            conn.putrequest("POST", "/webhook", skip_host=True)
            for name, value in headers:
                conn.putheader(name, value)
            conn.endheaders(body)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def signed_request(self, body, timestamp=None):
        timestamp = int(time.time()) if timestamp is None else timestamp
        return self.request(body, sign_request(self.secret, body, timestamp), timestamp)

    def test_valid_signed_request(self):
        self.assertEqual(self.signed_request(b'{"id":"evt-1"}'), (200, b"accepted"))

    def test_oversized_json_integer_returns_400_without_receipt(self):
        body = b'{"id":"evt-large-integer","n":' + b"9" * 5000 + b"}"
        self.assertEqual(self.signed_request(body), (400, b"invalid JSON"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                ("evt-large-integer",),
            ).fetchone()
        self.assertIsNone(row)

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

    def test_clock_failure_returns_503_and_retry_can_be_accepted(self):
        clock_values = iter(("invalid", 100))
        with tempfile.TemporaryDirectory() as directory:
            database_path = str(Path(directory) / "clock.sqlite3")
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                make_handler(
                    self.secret,
                    database_path,
                    clock=lambda: next(clock_values),
                    timestamp_tolerance_seconds=0,
                ),
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            body = b'{"id":"evt-clock-retry"}'
            signature = sign_request(self.secret, body, 100)

            def send():
                connection = http.client.HTTPConnection(
                    "127.0.0.1", server.server_port, timeout=2
                )
                try:
                    connection.request(
                        "POST",
                        "/webhook",
                        body=body,
                        headers={
                            "Content-Type": "application/json",
                            "X-Hub-Signature-256": signature,
                            "X-Webhook-Timestamp": "100",
                        },
                    )
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()

            try:
                self.assertEqual(send(), (503, b"service unavailable"))
                self.assertEqual(send(), (200, b"accepted"))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_non_callable_clock_is_rejected_at_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = str(Path(directory) / "clock.sqlite3")
            with self.assertRaises(TypeError):
                make_handler(self.secret, database_path, clock=100)

    def test_invalid_clock_samples_are_rejected(self):
        for value in (True, -1, "100", float("nan"), float("inf")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _clock_seconds(lambda value=value: value)

    def test_malformed_signed_timestamp_is_rejected(self):
        body = b'{"id":"evt-malformed-time"}'
        signature = sign_request(self.secret, body, int(time.time()))
        self.assertEqual(self.request(body, signature, "not-a-timestamp")[0], 401)

    def test_duplicate_security_headers_are_rejected(self):
        body = b'{"id":"evt-ambiguous"}'
        timestamp = int(time.time())
        signature = sign_request(self.secret, body, timestamp)
        base = [
            ("Host", "127.0.0.1"),
            ("Content-Encoding", "identity"),
            ("Content-Length", str(len(body))),
            ("Content-Type", "application/json"),
            ("X-Webhook-Timestamp", str(timestamp)),
            ("X-Hub-Signature-256", signature),
        ]
        cases = {
            "content-length": [("Content-Length", str(len(body)))],
            "content-encoding": [("Content-Encoding", "identity")],
            "host": [("Host", "127.0.0.1")],
            "timestamp": [("X-Webhook-Timestamp", str(timestamp))],
            "signature": [("X-Hub-Signature-256", signature)],
            "content-type": [("Content-Type", "application/json")],
        }
        for name, duplicate in cases.items():
            with self.subTest(header=name):
                self.assertEqual(
                    self.request_with_raw_headers(body, base + duplicate),
                    (400, b"ambiguous request"),
                )

    def test_host_header_must_be_present_and_nonempty(self):
        for name, host_headers in (
            ("missing", []),
            ("empty", [("Host", "")]),
            ("blank", [("Host", "   ")]),
        ):
            with self.subTest(host=name):
                event_id = "evt-host-" + name
                body = ('{"id":"' + event_id + '"}').encode()
                timestamp = int(time.time())
                headers = host_headers + [
                    ("Content-Length", str(len(body))),
                    ("Content-Type", "application/json"),
                    ("X-Webhook-Timestamp", str(timestamp)),
                    ("X-Hub-Signature-256", sign_request(self.secret, body, timestamp)),
                ]
                self.assertEqual(
                    self.request_with_raw_headers(body, headers),
                    (400, b"ambiguous request"),
                )
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    receipt = connection.execute(
                        "SELECT event_id FROM received_events WHERE event_id = ?",
                        (event_id,),
                    ).fetchone()
                self.assertIsNone(receipt)

    def test_transfer_encoding_with_content_length_is_rejected(self):
        body = b'{"id":"evt-transfer-encoding"}'
        timestamp = int(time.time())
        headers = [
            ("Host", "127.0.0.1"),
            ("Content-Length", str(len(body))),
            ("Transfer-Encoding", "chunked"),
            ("X-Webhook-Timestamp", str(timestamp)),
            ("X-Hub-Signature-256", sign_request(self.secret, body, timestamp)),
        ]
        self.assertEqual(
            self.request_with_raw_headers(body, headers),
            (400, b"ambiguous request"),
        )

    def test_unsupported_content_encoding_is_rejected_before_persistence(self):
        body = b'{"id":"evt-content-encoding"}'
        timestamp = int(time.time())
        headers = [
            ("Host", "127.0.0.1"),
            ("Content-Length", str(len(body))),
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
            ("X-Webhook-Timestamp", str(timestamp)),
            ("X-Hub-Signature-256", sign_request(self.secret, body, timestamp)),
        ]

        self.assertEqual(
            self.request_with_raw_headers(body, headers),
            (415, b"unsupported content encoding"),
        )
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            stored = connection.execute(
                "SELECT 1 FROM received_events WHERE event_id = ?",
                ("evt-content-encoding",),
            ).fetchone()
        self.assertIsNone(stored)

    def test_identity_content_encoding_is_accepted(self):
        body = b'{"id":"evt-identity-content-encoding"}'
        timestamp = int(time.time())
        headers = [
            ("Host", "127.0.0.1"),
            ("Content-Length", str(len(body))),
            ("Content-Type", "application/json"),
            ("Content-Encoding", "identity"),
            ("X-Webhook-Timestamp", str(timestamp)),
            ("X-Hub-Signature-256", sign_request(self.secret, body, timestamp)),
        ]

        self.assertEqual(
            self.request_with_raw_headers(body, headers),
            (200, b"accepted"),
        )

    def test_content_length_requires_ascii_decimal_grammar(self):
        body = b'{"id":"evt-content-length"}'
        timestamp = int(time.time())
        signature = sign_request(self.secret, body, timestamp)
        base = [
            ("Host", "127.0.0.1"),
            ("Content-Type", "application/json"),
            ("X-Webhook-Timestamp", str(timestamp)),
            ("X-Hub-Signature-256", signature),
        ]
        length = str(len(body))
        invalid_values = (
            "+" + length,
            length[0] + "_" + length[1:],
            length + "," + length,
            "0x" + format(len(body), "x"),
        )
        for value in invalid_values:
            with self.subTest(value=value):
                self.assertEqual(
                    self.request_with_raw_headers(
                        body,
                        base + [("Content-Length", value)],
                    ),
                    (400, b"invalid request"),
                )
        self.assertEqual(
            self.request_with_raw_headers(
                body,
                base + [("Content-Length", "00" + length)],
            ),
            (200, b"accepted"),
        )

    def test_json_media_type_is_required_and_bounded(self):
        body = b'{"id":"evt-media-type"}'
        timestamp = int(time.time())
        signature = sign_request(self.secret, body, timestamp)
        for content_type in (
            None,
            "text/plain",
            "application/json; profile=webhook",
            "application/json; charset=utf-8; version=1",
        ):
            with self.subTest(content_type=content_type):
                self.assertEqual(
                    self.request(
                        body,
                        signature,
                        timestamp,
                        content_type=content_type,
                    ),
                    (415, b"unsupported media type"),
                )
        self.assertEqual(
            self.request(
                body,
                signature,
                timestamp,
                content_type='application/json; charset="UTF-8"',
            ),
            (200, b"accepted"),
        )

    def test_json_media_type_rejects_malformed_quoted_charset(self):
        for content_type in (
            'application/json; charset="utf-8',
            'application/json; charset=utf-8"',
            'application/json; charset=""utf-8""',
        ):
            with self.subTest(content_type=content_type):
                self.assertFalse(_is_json_content_type(content_type))
        self.assertTrue(
            _is_json_content_type('application/json; charset="UTF-8"')
        )

    def test_duplicate_object_keys_and_constants_are_rejected(self):
        bodies = (
            b'{"id":"evt-first","id":"evt-second"}',
            b'{"id":"evt-nested","data":{"role":"reader","role":"admin"}}',
            b'{"id":"evt-nan","value":NaN}',
            b'{"id":"evt-infinity","value":Infinity}',
        )
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(
                    self.signed_request(body),
                    (400, b"invalid JSON"),
                )

    def test_json_float_overflow_is_rejected_before_persistence(self):
        body = b'{"id":"evt-float-overflow","value":1e999}'
        self.assertEqual(self.signed_request(body), (400, b"invalid JSON"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                ("evt-float-overflow",),
            ).fetchone()
        self.assertIsNone(row)

    def test_unpaired_json_surrogates_are_rejected_before_persistence(self):
        bodies = (
            (b'{"id":"evt-surrogate-value","value":"\\ud800"}', "evt-surrogate-value"),
            (b'{"id":"evt-surrogate-key","nested":{"\\udfff":1}}', "evt-surrogate-key"),
            (b'{"id":"evt-surrogate-list","items":[{"value":"\\udc00"}]}', "evt-surrogate-list"),
        )
        for body, event_id in bodies:
            with self.subTest(event_id=event_id):
                self.assertEqual(self.signed_request(body), (400, b"invalid JSON"))
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    receipt = connection.execute(
                        "SELECT event_id FROM received_events WHERE event_id = ?",
                        (event_id,),
                    ).fetchone()
                self.assertIsNone(receipt)

    def test_valid_json_surrogate_pair_is_accepted(self):
        body = b'{"id":"evt-surrogate-pair","value":"\\ud834\\udd1e"}'
        self.assertEqual(self.signed_request(body), (200, b"accepted"))

    def test_excessive_json_nesting_is_rejected_before_persistence(self):
        body = (
            b'{"id":"evt-deep-json","nested":'
            + (b"[" * 64)
            + b"0"
            + (b"]" * 64)
            + b"}"
        )
        self.assertEqual(self.signed_request(body), (400, b"invalid JSON"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                ("evt-deep-json",),
            ).fetchone()
        self.assertIsNone(receipt)

    def test_json_nesting_ignores_brackets_inside_strings(self):
        body = json.dumps(
            {"id": "evt-string-brackets", "value": "[{" * 100},
            separators=(",", ":"),
        ).encode()
        self.assertEqual(self.signed_request(body), (200, b"accepted"))

    def test_json_nesting_accepts_the_documented_limit(self):
        body = (
            b'{"id":"evt-json-depth-limit","nested":'
            + (b"[" * 63)
            + b"0"
            + (b"]" * 63)
            + b"}"
        )
        self.assertEqual(self.signed_request(body), (200, b"accepted"))

    def test_invalid_json_after_valid_signature(self):
        self.assertEqual(self.signed_request(b"not-json")[0], 400)

    def test_json_body_must_be_strict_utf8(self):
        encoded_bodies = (
            json.dumps({"id": "evt-utf16"}).encode("utf-16"),
            json.dumps({"id": "evt-utf32"}).encode("utf-32"),
            json.dumps({"id": "evt-utf8-bom"}).encode("utf-8-sig"),
        )
        for body in encoded_bodies:
            with self.subTest(prefix=body[:4]):
                self.assertEqual(
                    self.signed_request(body),
                    (400, b"invalid JSON"),
                )
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM received_events "
                "WHERE event_id IN ('evt-utf16', 'evt-utf32', 'evt-utf8-bom')"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_oversized_body(self):
        body = b"x" * (MAX_BODY_BYTES + 1)
        timestamp = int(time.time())
        self.assertEqual(self.request(body, sign_request(self.secret, body, timestamp), timestamp)[0], 413)

    def test_partial_body_is_bounded_by_absolute_read_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = str(Path(directory) / "body-timeout.sqlite3")
            server = ThreadingHTTPServer(
                ("127.0.0.1", 0),
                make_handler(
                    self.secret,
                    database_path,
                    body_read_timeout_seconds=0.05,
                ),
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = socket.create_connection(
                ("127.0.0.1", server.server_port), timeout=1
            )
            client.settimeout(1)
            headers = (
                b"POST /webhook HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 32\r\n"
                b"X-Webhook-Timestamp: 100\r\n"
                b"X-Hub-Signature-256: sha256=" + b"0" * 64 + b"\r\n\r\n"
            )
            started_at = time.monotonic()
            try:
                client.sendall(headers)
                for _ in range(32):
                    client.sendall(b"x")
                    time.sleep(0.02)
                    if select.select([client], [], [], 0)[0]:
                        break
                response = client.recv(4096)
                elapsed = time.monotonic() - started_at
            finally:
                client.close()
                server.shutdown()
                server.server_close()
                thread.join()
            self.assertIn(b" 408 ", response.split(b"\r\n", 1)[0])
            self.assertLess(elapsed, 0.5)
            with closing(sqlite3.connect(database_path)) as connection, connection:
                count = connection.execute(
                    "SELECT COUNT(*) FROM received_events"
                ).fetchone()[0]
            self.assertEqual(count, 0)

    def test_invalid_body_read_deadline_configuration_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = str(Path(directory) / "deadline.sqlite3")
            for value in (0, -1, True, "1", float("nan"), float("inf"), 1e10):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        make_handler(
                            self.secret,
                            database_path,
                            body_read_timeout_seconds=value,
                        )
            with self.assertRaises(TypeError):
                make_handler(
                    self.secret,
                    database_path,
                    monotonic_clock=100,
                )

    def test_get_is_not_allowed(self):
        self.assertEqual(self.request(None, method="GET")[0], 405)

    def test_health_and_readiness_endpoints(self):
        self.assertEqual(
            self.request(None, method="GET", path="/healthz"), (200, b"ok")
        )
        self.assertEqual(
            self.request(None, method="GET", path="/readyz"), (200, b"ready")
        )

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

    def test_event_id_uses_one_safe_identity_grammar(self):
        for index, event_id in enumerate(("event with space", "event\nline", "event-🙂")):
            with self.subTest(event_id=event_id):
                body = json.dumps(
                    {"id": event_id, "sequence": index},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode()
                self.assertEqual(
                    self.signed_request(body),
                    (400, b"invalid event id"),
                )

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


class RotatingKeyReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_directory = tempfile.TemporaryDirectory()
        cls.database_path = str(Path(cls.temp_directory.name) / "rotating.sqlite3")
        cls.keys = {"old-2026": b"old-secret", "new-2026": b"new-secret"}
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(cls.keys, cls.database_path)
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp_directory.cleanup()

    def request(self, event_id, key_id, *, secret=None, version="v1"):
        body = ('{"id":"%s"}' % event_id).encode()
        timestamp = int(time.time())
        signing_secret = self.keys[key_id] if secret is None else secret
        signature = sign_v1_request(signing_secret, body, timestamp, key_id)
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=2
        )
        try:
            connection.request(
                "POST",
                "/webhook",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Webhook-Version": version,
                    "X-Webhook-Key-Id": key_id,
                    "X-Webhook-Timestamp": str(timestamp),
                    "X-Hub-Signature-256": signature,
                },
            )
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_old_and_new_keys_are_accepted_during_rotation(self):
        self.assertEqual(self.request("evt-old-key", "old-2026"), (200, b"accepted"))
        self.assertEqual(self.request("evt-new-key", "new-2026"), (200, b"accepted"))

    def test_unknown_key_and_wrong_protocol_are_rejected_generically(self):
        self.assertEqual(
            self.request("evt-unknown", "unknown", secret=b"unknown-secret"),
            (401, b"unauthorized"),
        )
        self.assertEqual(
            self.request("evt-version", "new-2026", version="v2"),
            (401, b"unauthorized"),
        )


if __name__ == "__main__":
    unittest.main()
