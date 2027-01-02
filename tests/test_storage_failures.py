import hashlib
import http.client
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from event_store import EventStore
from webhook_receiver import make_handler
from webhook_signature import sign_request


class FaultingConnection:
    def __init__(self, connection, failure):
        self.connection = connection
        self.failure = failure

    def execute(self, statement, parameters=()):
        normalized = statement.lstrip().upper()
        if self.failure == "insert" and normalized.startswith("INSERT"):
            raise sqlite3.OperationalError("private database path; INSERT failed")
        if self.failure == "read" and normalized.startswith("SELECT"):
            raise sqlite3.OperationalError("private database path; SELECT failed")
        return self.connection.execute(statement, parameters)

    def __enter__(self):
        return self

    def close(self):
        self.connection.close()

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self.connection.rollback()
            self.connection.close()
            return False
        if self.failure == "commit":
            self.connection.rollback()
            self.connection.close()
            raise sqlite3.OperationalError("private database path; COMMIT failed")
        self.connection.commit()
        self.connection.close()
        return False


class StorageFailureTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        self.secret = b"storage-test-secret"
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(self.secret, self.database_path)
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp_directory.cleanup()

    def request(self, event_id, value=None):
        import json

        payload = {"id": event_id}
        if value is not None:
            payload["value"] = value
        body = json.dumps(payload, separators=(",", ":")).encode()
        timestamp = int(__import__("time").time())
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=3
        )
        try:
            connection.request(
                "POST",
                "/webhook",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-Hub-Signature-256": sign_request(self.secret, body, timestamp),
                    "X-Webhook-Timestamp": str(timestamp),
                },
            )
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def _faulting_connect(self, failure):
        def connect(_store):
            connection = sqlite3.connect(self.database_path, timeout=5)
            connection.execute("PRAGMA busy_timeout = 5000")
            return FaultingConnection(connection, failure)
        return connect

    def assert_sanitized_storage_error(self, response):
        self.assertEqual(response, (503, b"storage unavailable"))
        body = response[1].decode()
        for sensitive in (
            self.database_path,
            "INSERT",
            "SELECT",
            "COMMIT",
            "storage-test-secret",
        ):
            self.assertNotIn(sensitive, body)

    def test_ignored_claim_and_cleanup_do_not_report_success(self):
        store = EventStore(self.database_path)
        self.assertEqual(self.request("evt-retain"), (200, b"accepted"))
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute("""
                CREATE TRIGGER skip_claim BEFORE UPDATE ON processing_jobs
                BEGIN SELECT RAISE(IGNORE); END
            """)
            with self.subTest("claim"), self.assertRaises(sqlite3.DatabaseError):
                store.claim_next(now=100)
            db.execute("DROP TRIGGER skip_claim")
            claim = store.claim_next(now=101)
            self.assertEqual(claim.attempt_count, 1)
            self.assertTrue(store.complete(claim))
            db.execute("""
                CREATE TRIGGER skip_cleanup BEFORE DELETE ON received_events
                BEGIN SELECT RAISE(IGNORE); END
            """)
            with self.subTest("cleanup"), self.assertRaises(sqlite3.DatabaseError):
                store.purge_terminal(before=253402300799)
            self.assertEqual(self.request("evt-retain"), (200, b"duplicate"))
            db.execute("DROP TRIGGER skip_cleanup")
            self.assertEqual(store.purge_terminal(before=253402300799), 1)

    def test_ignored_job_insert_rolls_back_receipt(self):
        with closing(sqlite3.connect(self.database_path)) as db:
            db.execute("""
                CREATE TRIGGER skip_job BEFORE INSERT ON processing_jobs
                BEGIN SELECT RAISE(IGNORE); END
            """)
            self.assert_sanitized_storage_error(self.request("evt-job"))
            for table in ("received_events", "processing_jobs"):
                self.assertIsNone(db.execute(f"SELECT 1 FROM {table}").fetchone())
            db.execute("DROP TRIGGER skip_job")
        self.assertEqual(self.request("evt-job"), (200, b"accepted"))
        self.assertEqual(self.request("evt-job"), (200, b"duplicate"))
        self.assertEqual(self.request("evt-job", 1), (409, b"event id conflict"))

    def test_ignored_insert_without_matching_receipt_returns_503(self):
        self.assertEqual(self.request("evt-first"), (200, b"accepted"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                "CREATE UNIQUE INDEX receipt_prefix_unique "
                "ON received_events(substr(event_id, 1, 3))"
            )

        self.assert_sanitized_storage_error(self.request("evt-second"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            rows = connection.execute(
                "SELECT event_id FROM received_events ORDER BY event_id"
            ).fetchall()
        self.assertEqual(rows, [("evt-first",)])

    def test_database_open_failure_returns_sanitized_503(self):
        with patch.object(
            EventStore,
            "_connect",
            side_effect=sqlite3.OperationalError(
                f"cannot open {self.database_path}"
            ),
        ):
            self.assert_sanitized_storage_error(self.request("evt-open"))

    def test_readiness_fails_closed_without_leaking_database_details(self):
        with patch.object(
            EventStore,
            "_connect",
            side_effect=sqlite3.OperationalError(
                f"cannot open private database {self.database_path}"
            ),
        ):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_port, timeout=3
            )
            try:
                connection.request("GET", "/readyz")
                response = connection.getresponse()
                result = response.status, response.read()
            finally:
                connection.close()
        self.assert_sanitized_storage_error(result)

    def test_readiness_rejects_a_read_only_database(self):
        def query_only_connect(_store):
            connection = sqlite3.connect(self.database_path)
            connection.execute("PRAGMA query_only = ON")
            return connection

        with patch.object(EventStore, "_connect", query_only_connect):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_port, timeout=3
            )
            try:
                connection.request("GET", "/readyz")
                response = connection.getresponse()
                result = response.status, response.read()
            finally:
                connection.close()

        self.assertEqual(result, (503, b"storage unavailable"))

    def test_readiness_rejects_missing_processing_queue(self):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute("DROP TABLE processing_jobs")

        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=3
        )
        try:
            connection.request("GET", "/readyz")
            response = connection.getresponse()
            result = response.status, response.read()
        finally:
            connection.close()

        self.assertEqual(result, (503, b"storage unavailable"))
        self.assertEqual(self.request("evt-queue-unavailable"), result)

    def test_liveness_does_not_depend_on_storage(self):
        with patch.object(
            EventStore,
            "_connect",
            side_effect=sqlite3.OperationalError("database unavailable"),
        ):
            connection = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_port, timeout=3
            )
            try:
                connection.request("GET", "/healthz")
                response = connection.getresponse()
                result = response.status, response.read()
            finally:
                connection.close()
        self.assertEqual(result, (200, b"ok"))

    def test_insert_failure_returns_sanitized_503(self):
        with patch.object(
            EventStore, "_connect", self._faulting_connect("insert")
        ):
            self.assert_sanitized_storage_error(self.request("evt-insert"))

    def test_read_failure_returns_sanitized_503(self):
        self.assertEqual(self.request("evt-read"), (200, b"accepted"))
        with patch.object(
            EventStore, "_connect", self._faulting_connect("read")
        ):
            self.assert_sanitized_storage_error(self.request("evt-read"))

    def test_commit_failure_returns_503_and_retry_is_accepted(self):
        with patch.object(
            EventStore, "_connect", self._faulting_connect("commit")
        ):
            self.assert_sanitized_storage_error(self.request("evt-commit"))

        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT body_sha256 FROM received_events WHERE event_id = ?",
                ("evt-commit",),
            ).fetchone()
            job = connection.execute(
                "SELECT state FROM processing_jobs WHERE event_id = ?",
                ("evt-commit",),
            ).fetchone()
        self.assertIsNone(row)
        self.assertIsNone(job)
        self.assertEqual(self.request("evt-commit"), (200, b"accepted"))
        self.assertEqual(self.request("evt-commit"), (200, b"duplicate"))

    def test_success_response_follows_durable_commit(self):
        body = b'{"id":"evt-durable"}'
        store = EventStore(self.database_path)
        result = store.record("evt-durable", body)
        self.assertEqual(result, "new")
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT body_sha256 FROM received_events WHERE event_id = ?",
                ("evt-durable",),
            ).fetchone()
        self.assertEqual(row, (hashlib.sha256(body).hexdigest(),))

    def test_http_accepted_is_written_only_after_receipt_commit(self):
        handler = self.server.RequestHandlerClass
        original_reply = handler._reply
        observations = []

        def inspect_before_reply(request_handler, status, message):
            if status == 200 and message == b"accepted":
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    row = connection.execute(
                        "SELECT body_sha256 FROM received_events WHERE event_id = ?",
                        ("evt-http-durable",),
                    ).fetchone()
                observations.append(row is not None)
            return original_reply(request_handler, status, message)

        with patch.object(handler, "_reply", inspect_before_reply):
            response = self.request("evt-http-durable")

        self.assertEqual(response, (200, b"accepted"))
        self.assertEqual(observations, [True])

    def test_conflict_remains_409_after_storage_hardening(self):
        self.assertEqual(self.request("evt-conflict", 1), (200, b"accepted"))
        self.assertEqual(
            self.request("evt-conflict", 2), (409, b"event id conflict")
        )

    def test_missing_processing_job_returns_sanitized_503(self):
        self.assertEqual(
            self.request("evt-missing-processing-job"),
            (200, b"accepted"),
        )
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                "DELETE FROM processing_jobs WHERE event_id = ?",
                ("evt-missing-processing-job",),
            )

        self.assert_sanitized_storage_error(
            self.request("evt-missing-processing-job")
        )


if __name__ == "__main__":
    unittest.main()
