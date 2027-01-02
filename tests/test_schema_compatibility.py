import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore, ProcessingJob
from webhook_sender import DeliveryStore


class SchemaCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp_directory.name) / "schema.sqlite3")

    def tearDown(self):
        self.temp_directory.cleanup()

    def versions(self):
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
            [("delivery_store", 1), ("event_store", 2)],
        )

    def test_compatible_database_reopens_without_changing_version(self):
        EventStore(self.database)
        EventStore(self.database)
        self.assertEqual(self.versions(), [("event_store", 2)])

    def create_v1_store(self):
        DeliveryStore(self.database)
        with closing(sqlite3.connect(self.database)) as connection:
            connection.executescript("""
                INSERT INTO component_schema_versions VALUES ('event_store', 1);
                CREATE TABLE received_events (
                    event_id TEXT PRIMARY KEY, body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE processing_jobs (
                    event_id TEXT PRIMARY KEY REFERENCES received_events(event_id),
                    body BLOB NOT NULL, state TEXT NOT NULL DEFAULT 'queued',
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    available_at INTEGER NOT NULL DEFAULT 0,
                    lease_until INTEGER, last_error TEXT
                );
                INSERT INTO received_events (event_id, body_sha256)
                    VALUES ('evt', 'digest');
                INSERT INTO processing_jobs
                    (event_id, body, state, attempt_count, lease_until)
                    VALUES ('evt', X'7B7D', 'processing', 1, 110);
            """)

    def test_upgrade_preserves_active_lease_until_recovery(self):
        self.create_v1_store()
        store = EventStore(self.database)
        self.assertEqual(self.versions(), [("delivery_store", 1), ("event_store", 2)])
        self.assertFalse(store.complete(ProcessingJob("evt", b"{}", 1)))
        self.assertIsNone(store.claim_next(now=109))
        recovered = store.claim_next(now=110)
        self.assertEqual((recovered.body, recovered.attempt_count), (b"{}", 2))
        self.assertTrue(EventStore(self.database).complete(recovered))

    def test_ignored_version_update_rolls_back_claim_column(self):
        self.create_v1_store()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("""
                CREATE TRIGGER ignore_upgrade BEFORE UPDATE ON component_schema_versions
                BEGIN SELECT RAISE(IGNORE); END
            """)
        with self.assertRaisesRegex(sqlite3.DatabaseError, "upgrade failed"):
            EventStore(self.database)
        self.assertEqual(self.versions(), [("delivery_store", 1), ("event_store", 1)])
        with closing(sqlite3.connect(self.database)) as connection:
            columns = connection.execute("PRAGMA table_info(processing_jobs)")
            self.assertNotIn("claim_token", [row[1] for row in columns])

    def test_receipt_store_rejects_missing_columns(self):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "CREATE TABLE received_events (event_id TEXT PRIMARY KEY)"
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "incompatible"):
            EventStore(self.database)

    def test_delivery_store_rejects_missing_columns(self):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "CREATE TABLE outbound_deliveries (event_id TEXT PRIMARY KEY)"
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "incompatible"):
            DeliveryStore(self.database)

    def test_receipt_store_rejects_wrong_primary_key(self):
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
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
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                """
                UPDATE component_schema_versions
                SET version = 3
                WHERE component = 'event_store'
                """
            )
        with self.assertRaisesRegex(sqlite3.DatabaseError, "unsupported"):
            EventStore(self.database)


if __name__ == "__main__":
    unittest.main()
