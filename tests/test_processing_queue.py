import sqlite3
import tempfile
import threading
import unittest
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
        with sqlite3.connect(self.database_path) as connection:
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
        with sqlite3.connect(self.database_path) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM processing_jobs WHERE event_id = 'evt-duplicate'"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_claim_complete_and_invalid_transition(self):
        body = b'{"id":"evt-complete"}'
        self.store.record("evt-complete", body)
        job = self.store.claim_next(now=100, lease_seconds=30)
        self.assertEqual((job.event_id, job.body, job.attempt_count), ("evt-complete", body, 1))
        self.assertTrue(self.store.complete(job))
        self.assertFalse(self.store.complete(job))
        self.assertIsNone(self.store.claim_next(now=200))
        with sqlite3.connect(self.database_path) as connection:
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
        with sqlite3.connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT state, body FROM processing_jobs WHERE event_id = 'evt-failed'"
            ).fetchone()
        self.assertEqual(row, ("failed", b""))
        self.assertEqual(self.store.record("evt-failed", body), "duplicate")

    def test_expired_lease_is_recovered_after_crash(self):
        self.store.record("evt-crash", b'{"id":"evt-crash"}')
        first = self.store.claim_next(now=100, lease_seconds=10)
        self.assertIsNone(self.store.claim_next(now=109))
        recovered = self.store.claim_next(now=110)
        self.assertEqual(recovered.event_id, first.event_id)
        self.assertEqual(recovered.attempt_count, 2)

    def test_recovered_claim_fences_stale_completion_and_failure(self):
        self.store.record("evt-fenced", b'{"id":"evt-fenced"}')
        stale = self.store.claim_next(now=100, lease_seconds=10)
        current = self.store.claim_next(now=110, lease_seconds=10)
        self.assertEqual(stale.attempt_count, 1)
        self.assertEqual(current.attempt_count, 2)
        self.assertFalse(self.store.complete(stale))
        self.assertFalse(self.store.fail(stale, "late failure", retry_at=200))
        self.assertTrue(self.store.complete(current))
        with sqlite3.connect(self.database_path) as connection:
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
