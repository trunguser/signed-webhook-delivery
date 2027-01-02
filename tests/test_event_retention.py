import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore
from sqlite_schema import SQLITE_MAX_UNIXEPOCH


class EventRetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        self.store = EventStore(self.database_path)

    def tearDown(self):
        self.temp_directory.cleanup()

    def set_received_at(self, event_id, timestamp):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """
                UPDATE received_events
                SET received_at = datetime(?, 'unixepoch')
                WHERE event_id = ?
                """,
                (timestamp, event_id),
            )

    def state(self, event_id):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            job = connection.execute(
                "SELECT state FROM processing_jobs WHERE event_id = ?",
                (event_id,),
            ).fetchone()
        return receipt, job

    def test_purges_only_old_terminal_events(self):
        self.store.record("failed", b'{"id":"failed"}')
        self.set_received_at("failed", 100)
        failed = self.store.claim_next(now=1000)
        self.assertTrue(self.store.fail(failed, "terminal"))

        self.store.record("processing", b'{"id":"processing"}')
        self.set_received_at("processing", 100)
        processing = self.store.claim_next(now=1000)
        self.assertEqual(processing.event_id, "processing")

        self.store.record("retry", b'{"id":"retry"}')
        self.set_received_at("retry", 100)
        retry = self.store.claim_next(now=1000)
        self.assertTrue(self.store.fail(retry, "temporary", retry_at=2000))

        self.store.record("succeeded", b'{"id":"succeeded"}')
        self.set_received_at("succeeded", 100)
        succeeded = self.store.claim_next(now=1000)
        self.assertTrue(self.store.complete(succeeded))

        self.store.record("recent", b'{"id":"recent"}')
        self.set_received_at("recent", 300)
        recent = self.store.claim_next(now=1000)
        self.assertTrue(self.store.complete(recent))

        self.store.record("queued", b'{"id":"queued"}')
        self.set_received_at("queued", 100)

        self.assertEqual(self.store.purge_terminal(before=200), 2)
        self.assertEqual(self.state("failed"), (None, None))
        self.assertEqual(self.state("succeeded"), (None, None))
        self.assertEqual(self.state("queued")[1], ("queued",))
        self.assertEqual(self.state("processing")[1], ("processing",))
        self.assertEqual(self.state("retry")[1], ("queued",))
        self.assertEqual(self.state("recent")[1], ("succeeded",))

    def test_limit_bounds_each_cleanup_transaction(self):
        for event_id in ("evt-1", "evt-2"):
            body = ('{"id":"' + event_id + '"}').encode()
            self.store.record(event_id, body)
            self.set_received_at(event_id, 100)
            self.assertTrue(self.store.complete(self.store.claim_next(now=1000)))

        self.assertEqual(self.store.purge_terminal(before=200, limit=1), 1)
        self.assertEqual(self.store.purge_terminal(before=200, limit=1), 1)
        self.assertEqual(self.store.purge_terminal(before=200, limit=1), 0)

    def test_purged_event_id_can_be_recorded_again(self):
        body = b'{"id":"evt-reused"}'
        self.store.record("evt-reused", body)
        self.set_received_at("evt-reused", 100)
        self.assertTrue(self.store.complete(self.store.claim_next(now=1000)))
        self.assertEqual(self.store.purge_terminal(before=200), 1)
        self.assertEqual(self.store.record("evt-reused", body), "new")

    def test_reused_id_rejects_stale_claim_after_purge(self):
        other = EventStore(self.database_path)
        for action in ("complete", "retry", "fail"):
            with self.subTest(action=action):
                body = b'{"id":"' + action.encode() + b'"}'
                self.assertEqual(self.store.record(action, body), "new")
                self.set_received_at(action, 100)
                stale = self.store.claim_next(now=100, lease_seconds=10)
                recovered = other.claim_next(now=110)
                self.assertTrue(other.complete(recovered))
                self.assertEqual(other.purge_terminal(before=200), 1)

                self.assertEqual(other.record(action, body), "new")
                current = other.claim_next(now=300)
                self.assertEqual(current.attempt_count, stale.attempt_count)
                if action == "complete":
                    changed = self.store.complete(stale)
                elif action == "retry":
                    changed = self.store.fail(stale, "late", retry_at=400)
                else:
                    changed = self.store.fail(stale, "late")
                self.assertFalse(changed)
                with closing(sqlite3.connect(self.database_path)) as connection:
                    row = connection.execute(
                        "SELECT state, body, lease_until, last_error "
                        "FROM processing_jobs WHERE event_id = ?", (action,)
                    ).fetchone()
                self.assertEqual(row, ("processing", body, 330, None))
                self.assertTrue(other.complete(current))

    def test_rejects_invalid_cleanup_bounds(self):
        for before in (-1, True, 1.5, "100", SQLITE_MAX_UNIXEPOCH + 1):
            with self.subTest(before=before):
                with self.assertRaises(ValueError):
                    self.store.purge_terminal(before=before)
        for limit in (0, 1001, True, 1.5, "10"):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    self.store.purge_terminal(before=100, limit=limit)
        self.assertEqual(
            self.store.purge_terminal(before=SQLITE_MAX_UNIXEPOCH),
            0,
        )

    def test_receipt_delete_failure_rolls_back_job_delete(self):
        body = b'{"id":"rollback"}'
        self.store.record("rollback", body)
        self.set_received_at("rollback", 100)
        self.assertTrue(self.store.complete(self.store.claim_next(now=1000)))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                """
                CREATE TRIGGER reject_receipt_delete
                BEFORE DELETE ON received_events
                BEGIN
                    SELECT RAISE(ABORT, 'receipt-delete-internal-detail');
                END
                """
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.purge_terminal(before=200)
        self.assertEqual(self.state("rollback"), (("rollback",), ("succeeded",)))
        self.assertEqual(self.store.record("rollback", body), "duplicate")


if __name__ == "__main__":
    unittest.main()
