import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore


class ProcessingQueueTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        self.store = EventStore(self.database_path)

    def tearDown(self):
        self.temp_directory.cleanup()

    def test_receipt_and_job_are_created_in_one_transaction(self):
        body = b'{"id":"evt-1"}'
        self.assertEqual(self.store.record("evt-1", body), "new")
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = 'evt-1'"
            ).fetchone()
            job = connection.execute(
                "SELECT state, body FROM processing_jobs WHERE event_id = 'evt-1'"
            ).fetchone()
        self.assertEqual(receipt, ("evt-1",))
        self.assertEqual(job, ("queued", body))

    def test_duplicate_does_not_create_a_second_job(self):
        body = b'{"id":"evt-duplicate"}'
        self.assertEqual(self.store.record("evt-duplicate", body), "new")
        self.assertEqual(self.store.record("evt-duplicate", body), "duplicate")
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM processing_jobs WHERE event_id = 'evt-duplicate'"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_duplicate_fails_closed_when_its_processing_job_is_missing(self):
        body = b'{"id":"evt-missing-job"}'
        self.assertEqual(self.store.record("evt-missing-job", body), "new")
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                "DELETE FROM processing_jobs WHERE event_id = ?",
                ("evt-missing-job",),
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "processing job"):
            self.store.record("evt-missing-job", body)

        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt = connection.execute(
                "SELECT event_id FROM received_events WHERE event_id = ?",
                ("evt-missing-job",),
            ).fetchone()
            job = connection.execute(
                "SELECT event_id FROM processing_jobs WHERE event_id = ?",
                ("evt-missing-job",),
            ).fetchone()
        self.assertEqual(receipt, ("evt-missing-job",))
        self.assertIsNone(job)

    def test_invalid_event_identity_is_rejected_before_persistence(self):
        invalid_ids = ("", "x" * 129, "event with space", "event\nline", "event-🙂")
        for event_id in invalid_ids:
            with self.subTest(event_id=event_id):
                with self.assertRaises(ValueError):
                    self.store.record(event_id, b"{}")
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            receipt_count = connection.execute(
                "SELECT COUNT(*) FROM received_events"
            ).fetchone()[0]
            job_count = connection.execute(
                "SELECT COUNT(*) FROM processing_jobs"
            ).fetchone()[0]
        self.assertEqual((receipt_count, job_count), (0, 0))

    def test_claim_complete_and_invalid_transition(self):
        body = b'{"id":"evt-complete"}'
        self.store.record("evt-complete", body)
        job = self.store.claim_next(now=100, lease_seconds=30)
        self.assertEqual((job.event_id, job.body, job.attempt_count), ("evt-complete", body, 1))
        self.assertTrue(self.store.complete(job))
        self.assertFalse(self.store.complete(job))
        self.assertIsNone(self.store.claim_next(now=200))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT state, body FROM processing_jobs WHERE event_id = 'evt-complete'"
            ).fetchone()
            receipt = connection.execute(
                "SELECT body_sha256 FROM received_events WHERE event_id = 'evt-complete'"
            ).fetchone()
        self.assertEqual(row, ("succeeded", b""))
        self.assertIsNotNone(receipt[0])
        self.assertEqual(self.store.record("evt-complete", body), "duplicate")

    def test_failed_job_can_be_retried_after_schedule(self):
        body = b'{"id":"evt-retry"}'
        self.store.record("evt-retry", body)
        first = self.store.claim_next(now=100)
        self.assertTrue(self.store.fail(first, "temporary failure", retry_at=150))
        self.assertIsNone(self.store.claim_next(now=149))
        second = self.store.claim_next(now=150)
        self.assertEqual(second.attempt_count, 2)
        self.assertEqual(second.body, body)

    def test_terminal_failure_discards_payload(self):
        body = b'{"id":"evt-failed"}'
        self.store.record("evt-failed", body)
        job = self.store.claim_next(now=100)
        self.assertTrue(self.store.fail(job, "permanent failure"))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT state, body FROM processing_jobs WHERE event_id = 'evt-failed'"
            ).fetchone()
        self.assertEqual(row, ("failed", b""))
        self.assertEqual(self.store.record("evt-failed", body), "duplicate")

    def test_due_recovery_precedes_fresh_backlog(self):
        self.store.record("z-retry", b"{}")
        first = self.store.claim_next(now=100, lease_seconds=10)
        self.assertTrue(self.store.fail(first, "temporary", retry_at=110))
        self.store.record("z-expired", b"{}")
        self.store.claim_next(now=102, lease_seconds=10)
        for event_id in ("a", "b", "c", "d"):
            self.store.record(event_id, b"{}")

        def take(now):
            return self.store.claim_next(now=now, lease_seconds=30).event_id

        self.assertEqual(take(109), "a")
        self.assertEqual(take(112), "z-retry")
        self.assertEqual(take(112), "z-expired")
        self.assertEqual(take(112), "b")

    def test_expired_lease_is_recovered_after_crash(self):
        self.store.record("evt-crash", b'{"id":"evt-crash"}')
        first = self.store.claim_next(now=100, lease_seconds=10)
        self.assertIsNone(self.store.claim_next(now=109))
        recovered = self.store.claim_next(now=110)
        self.assertEqual(recovered.event_id, first.event_id)
        self.assertEqual(recovered.attempt_count, 2)

    def test_claim_rejects_timestamps_outside_sqlite_integer_range(self):
        self.store.record("evt-time-range", b'{}')
        for now in (2**63 - 1, 2**63):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError, "SQLite integer range"):
                    self.store.claim_next(now=now, lease_seconds=1)
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                "SELECT state, attempt_count, lease_until "
                "FROM processing_jobs WHERE event_id = 'evt-time-range'"
            ).fetchone()
        self.assertEqual(row, ("queued", 0, None))

    def test_recovered_claim_fences_stale_completion_and_failure(self):
        self.store.record("evt-fenced", b'{"id":"evt-fenced"}')
        stale = self.store.claim_next(now=100, lease_seconds=10)
        current = self.store.claim_next(now=110, lease_seconds=10)
        self.assertEqual(stale.attempt_count, 1)
        self.assertEqual(current.attempt_count, 2)
        self.assertFalse(self.store.complete(stale))
        self.assertFalse(self.store.fail(stale, "late failure", retry_at=200))
        self.assertTrue(self.store.complete(current))
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            row = connection.execute(
                """
                SELECT state, attempt_count, lease_until, last_error, body
                FROM processing_jobs WHERE event_id = 'evt-fenced'
                """
            ).fetchone()
        self.assertEqual(row, ("succeeded", 2, None, None, b""))

    def test_concurrent_claim_has_one_winner(self):
        self.store.record("evt-race", b'{"id":"evt-race"}')
        barrier = threading.Barrier(6)
        results = []
        lock = threading.Lock()

        def claim():
            barrier.wait()
            result = self.store.claim_next(now=100)
            with lock:
                results.append(result)

        workers = [threading.Thread(target=claim) for _ in range(6)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(sum(result is not None for result in results), 1)


if __name__ == "__main__":
    unittest.main()
