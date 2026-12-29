import sqlite3
import tempfile
import unittest
from pathlib import Path

from event_store import EventStore
from webhook_sender import DeliveryStore


class SchemaCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp_directory.name) / "schema.sqlite3")

    def tearDown(self):
        self.temp_directory.cleanup()

    def versions(self):
        with sqlite3.connect(self.database) as connection:
            return connection.execute(
                """
                SELECT component, version
                FROM component_schema_versions
                ORDER BY component
                """
            ).fetchall()

    def test_fresh_components_record_independent_versions(self):
        EventStore(self.database)
        DeliveryStore(self.database)
        self.assertEqual(
            self.versions(),
            [("delivery_store", 1), ("event_store", 1)],
        )

    def test_compatible_database_reopens_without_changing_version(self):
        EventStore(self.database)
        EventStore(self.database)
        self.assertEqual(self.versions(), [("event_store", 1)])

    def test_receipt_store_rejects_missing_columns(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "CREATE TABLE received_events (event_id TEXT PRIMARY KEY)"
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "incompatible"):
            EventStore(self.database)

    def test_delivery_store_rejects_missing_columns(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                "CREATE TABLE outbound_deliveries (event_id TEXT PRIMARY KEY)"
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "incompatible"):
            DeliveryStore(self.database)

    def test_receipt_store_rejects_wrong_primary_key(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE received_events (
                    event_id TEXT,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "primary key"):
            EventStore(self.database)

    def test_receipt_store_rejects_case_insensitive_primary_key(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE received_events (
                    event_id TEXT PRIMARY KEY COLLATE NOCASE,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "primary key collation"):
            EventStore(self.database)

    def test_delivery_store_rejects_case_insensitive_primary_key(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE outbound_deliveries (
                    event_id TEXT PRIMARY KEY COLLATE NOCASE,
                    url TEXT NOT NULL,
                    body BLOB NOT NULL,
                    key_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    available_at INTEGER NOT NULL,
                    lease_until INTEGER,
                    last_status INTEGER,
                    last_error TEXT
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "primary key collation"):
            DeliveryStore(self.database)

    def test_delivery_attempt_history_rejects_case_insensitive_primary_key(self):
        DeliveryStore(self.database)
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TABLE delivery_attempts")
            connection.execute(
                """
                CREATE TABLE delivery_attempts (
                    event_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    attempted_at INTEGER NOT NULL,
                    http_status INTEGER,
                    error_code TEXT,
                    PRIMARY KEY (event_id COLLATE NOCASE, attempt_number)
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "primary key collation"):
            DeliveryStore(self.database)

    def test_receipt_store_rejects_missing_processing_job_foreign_key(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE received_events (
                    event_id TEXT PRIMARY KEY,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE processing_jobs (
                    event_id TEXT PRIMARY KEY,
                    body BLOB NOT NULL,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    available_at INTEGER NOT NULL,
                    lease_until INTEGER,
                    last_error TEXT
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "foreign key"):
            EventStore(self.database)

    def test_receipt_store_rejects_nullable_processing_body(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE received_events (
                    event_id TEXT PRIMARY KEY,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE processing_jobs (
                    event_id TEXT PRIMARY KEY
                        REFERENCES received_events(event_id),
                    body BLOB,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    available_at INTEGER NOT NULL,
                    lease_until INTEGER,
                    last_error TEXT
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "nullability"):
            EventStore(self.database)

    def test_delivery_store_rejects_nullable_delivery_body(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                CREATE TABLE outbound_deliveries (
                    event_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    body BLOB,
                    key_id TEXT NOT NULL,
                    state TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    available_at INTEGER NOT NULL,
                    lease_until INTEGER,
                    last_status INTEGER,
                    last_error TEXT
                )
                """
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "nullability"):
            DeliveryStore(self.database)

    def test_newer_component_version_fails_closed(self):
        EventStore(self.database)
        with sqlite3.connect(self.database) as connection:
            connection.execute(
                """
                UPDATE component_schema_versions
                SET version = 2
                WHERE component = 'event_store'
                """
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "unsupported"):
            EventStore(self.database)


if __name__ == "__main__":
    unittest.main()
