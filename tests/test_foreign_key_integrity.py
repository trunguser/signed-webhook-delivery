import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore


class ForeignKeyIntegrityTests(unittest.TestCase):
    def test_every_store_connection_enforces_foreign_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EventStore(str(Path(directory) / "events.sqlite3"))
            with closing(store._connect()) as connection, connection:
                enabled = connection.execute("PRAGMA foreign_keys").fetchone()[0]
            self.assertEqual(enabled, 1)

    def test_orphan_processing_job_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EventStore(str(Path(directory) / "events.sqlite3"))
            with self.assertRaises(sqlite3.IntegrityError):
                with closing(store._connect()) as connection, connection:
                    connection.execute(
                        "INSERT INTO processing_jobs (event_id, body) VALUES (?, ?)",
                        ("missing-receipt", b"{}"),
                    )

    def test_normal_receipt_and_job_transaction_still_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            store = EventStore(str(Path(directory) / "events.sqlite3"))
            self.assertEqual(store.record("evt-integrity", b'{"id":"evt-integrity"}'), "new")
            with closing(store._connect()) as connection, connection:
                job = connection.execute(
                    "SELECT event_id, state FROM processing_jobs WHERE event_id = ?",
                    ("evt-integrity",),
                ).fetchone()
            self.assertEqual(job, ("evt-integrity", "queued"))


if __name__ == "__main__":
    unittest.main()
