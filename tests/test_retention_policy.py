import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore
from retention_policy import main, retention_cutoff, run_cleanup
from sqlite_schema import SQLITE_MAX_UNIXEPOCH


class RetentionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        self.store = EventStore(self.database_path)

    def tearDown(self):
        self.temp_directory.cleanup()

    def terminal_event(self, event_id, received_at):
        self.store.record(event_id, ('{"id":"' + event_id + '"}').encode())
        self.assertTrue(self.store.complete(self.store.claim_next(now=2000)))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """
                UPDATE received_events
                SET received_at = datetime(?, 'unixepoch')
                WHERE event_id = ?
                """,
                (received_at, event_id),
            )

    def test_requires_double_tolerance_for_future_signed_requests(self):
        with self.assertRaisesRegex(ValueError, "at least twice"):
            retention_cutoff(
                now=1000,
                retention_seconds=599,
                timestamp_tolerance_seconds=300,
            )
        self.assertEqual(
            retention_cutoff(
                now=1000,
                retention_seconds=600,
                timestamp_tolerance_seconds=300,
            ),
            400,
        )

    def test_cleanup_applies_policy_cutoff_and_limit(self):
        self.terminal_event("expired", 100)
        self.terminal_event("retained", 500)
        result = run_cleanup(
            self.database_path,
            now=1000,
            retention_seconds=600,
            timestamp_tolerance_seconds=300,
            limit=1,
        )
        self.assertEqual(result, {"cutoff": 400, "deleted": 1, "limit": 1})
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            remaining = connection.execute(
                "SELECT event_id FROM received_events ORDER BY event_id"
            ).fetchall()
        self.assertEqual(remaining, [("retained",)])

    def test_exact_replay_horizon_boundary_is_retained(self):
        self.terminal_event("boundary", 400)
        first = run_cleanup(
            self.database_path,
            now=1000,
            retention_seconds=600,
            timestamp_tolerance_seconds=300,
        )
        second = run_cleanup(
            self.database_path,
            now=1001,
            retention_seconds=600,
            timestamp_tolerance_seconds=300,
        )
        self.assertEqual(first["deleted"], 0)
        self.assertEqual(second["deleted"], 1)

    def test_missing_database_is_not_created(self):
        missing = Path(self.temp_directory.name) / "missing.sqlite3"
        with self.assertRaises(FileNotFoundError):
            run_cleanup(
                missing,
                now=1000,
                retention_seconds=600,
                timestamp_tolerance_seconds=300,
            )
        self.assertFalse(missing.exists())

    def test_uninitialized_database_is_not_adopted_by_cleanup(self):
        uninitialized = Path(self.temp_directory.name) / "uninitialized.sqlite3"
        uninitialized.touch()

        with self.assertRaisesRegex(sqlite3.DatabaseError, "schema"):
            run_cleanup(
                uninitialized,
                now=1000,
                retention_seconds=600,
                timestamp_tolerance_seconds=300,
            )

        with closing(sqlite3.connect(uninitialized)) as connection, connection:
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        self.assertEqual(tables, [])

    def test_compatible_unversioned_database_can_be_adopted(self):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute("DROP TABLE component_schema_versions")

        result = run_cleanup(
            self.database_path,
            now=1000,
            retention_seconds=600,
            timestamp_tolerance_seconds=300,
        )

        self.assertEqual(result, {"cutoff": 400, "deleted": 0, "limit": 100})
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            version = connection.execute(
                "SELECT component, version FROM component_schema_versions"
            ).fetchall()
        self.assertEqual(version, [("event_store", 2)])

    def test_rejects_invalid_policy_values(self):
        for value in (-1, True, 1.5, "1000"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    retention_cutoff(
                        now=value,
                        retention_seconds=600,
                        timestamp_tolerance_seconds=300,
                    )
        with self.assertRaisesRegex(ValueError, "SQLite"):
            retention_cutoff(
                now=SQLITE_MAX_UNIXEPOCH + 601,
                retention_seconds=600,
                timestamp_tolerance_seconds=300,
            )
        self.assertEqual(
            retention_cutoff(
                now=SQLITE_MAX_UNIXEPOCH + 600,
                retention_seconds=600,
                timestamp_tolerance_seconds=300,
            ),
            SQLITE_MAX_UNIXEPOCH,
        )

    def test_cli_emits_bounded_machine_readable_result(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(
                [
                    "--database",
                    self.database_path,
                    "--retention-seconds",
                    "600",
                    "--timestamp-tolerance",
                    "300",
                    "--limit",
                    "5",
                ],
                clock=lambda: 1000,
            )
        self.assertEqual(
            json.loads(output.getvalue()),
            {"cutoff": 400, "deleted": 0, "limit": 5},
        )

    def test_cli_redacts_storage_failure_and_preserves_receipt(self):
        self.terminal_event("sensitive-event-id", 100)
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """
                CREATE TRIGGER reject_receipt_delete
                BEFORE DELETE ON received_events
                BEGIN
                    SELECT RAISE(ABORT, 'sensitive-storage-detail');
                END
                """
            )
        error = io.StringIO()
        with contextlib.redirect_stderr(error):
            with self.assertRaises(SystemExit):
                main(
                    [
                        "--database",
                        self.database_path,
                        "--retention-seconds",
                        "600",
                        "--timestamp-tolerance",
                        "300",
                    ],
                    clock=lambda: 1000,
                )
        message = error.getvalue()
        self.assertIn("retention cleanup failed", message)
        self.assertNotIn("sensitive-storage-detail", message)
        self.assertNotIn("sensitive-event-id", message)
        self.assertNotIn(self.database_path, message)
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                ("sensitive-event-id",),
            ).fetchone()
            job = connection.execute(
                "SELECT state FROM processing_jobs WHERE event_id = ?",
                ("sensitive-event-id",),
            ).fetchone()
        self.assertEqual((receipt, job), (("sensitive-event-id",), ("succeeded",)))


if __name__ == "__main__":
    unittest.main()
