import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore
from webhook_sender import DeliveryStore, DeliveryWorker
from webhook_worker import RetryPolicy, RunResult, WebhookWorker


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "events.db"
        self.effects = []
        self.now = 100

    def enqueue(self, store, event="evt"):
        if isinstance(store, EventStore):
            return store.record(event, b"{}")
        return store.enqueue(event, "https://example.test/", b"{}", "primary")

    def run_worker(self, store):
        options = dict(clock=lambda: self.now, retry_policy=RetryPolicy(max_attempts=1))
        if isinstance(store, EventStore):
            worker = WebhookWorker(store, self.post, **options)
        else:
            worker = DeliveryWorker(store, {"primary": b"fixture"}, self, **options)
        return worker.run_once()

    def post(self, *args):
        self.effects.append(self.now)
        return 204

    def test_restart_does_not_repeat_an_opted_in_effect(self):
        for kind in (EventStore, DeliveryStore):
            with self.subTest(kind=kind.__name__):
                store = kind(self.path)
                store.review_on_expiry = True
                self.enqueue(store)
                stale = store.claim_next(now=100, lease_seconds=30)
                self.effects = [100]  # Effect happened, no result was committed.
                self.now = 129
                restarted = kind(self.path)
                self.assertEqual(self.run_worker(restarted), RunResult.IDLE)
                self.now = 130
                result = self.run_worker(restarted)
                self.assertEqual(self.effects, [100])
                self.assertEqual(result, RunResult.REVIEW_REQUIRED)
                self.assertEqual(self.run_worker(kind(self.path)), RunResult.IDLE)
                if kind is EventStore:
                    self.assertFalse(store.complete(stale))
                    self.assertFalse(store.fail(stale, "late", retry_at=131))
                    self.assertEqual(store.purge_terminal(before=253402300799), 0)
                else:
                    with self.assertRaisesRegex(RuntimeError, "lease"):
                        store.finish_attempt(stale, 131, status=204, succeeded=True)
                review, = restarted.pending_reviews()
                self.assertEqual((review.event_id, review.attempt_count), ("evt", 1))
                self.assertEqual(self.enqueue(store), "duplicate")
                self.assertTrue(restarted.resolve_review(review, decision="confirm"))
                self.assertFalse(store.resolve_review(review, decision="retry"))
                self.assertEqual(self.run_worker(store), RunResult.IDLE)

    def test_default_still_reclaims_after_final_attempt(self):
        for kind in (EventStore, DeliveryStore):
            with self.subTest(kind=kind.__name__):
                store = kind(self.path)
                self.enqueue(store)
                store.claim_next(now=100, lease_seconds=30)
                self.effects = []
                self.now = 130
                self.assertEqual(self.run_worker(kind(self.path)), RunResult.SUCCEEDED)
                self.assertEqual(self.effects, [130])

    def test_manual_retry_survives_restart_and_stale_decision(self):
        for kind in (EventStore, DeliveryStore):
            with self.subTest(kind=kind.__name__):
                store = kind(self.path, review_on_expiry=True)
                self.enqueue(store)
                store.claim_next(now=100, lease_seconds=10)
                self.now = 110
                self.assertEqual(self.run_worker(store), RunResult.REVIEW_REQUIRED)
                old, = store.pending_reviews()
                with self.assertRaises(ValueError):
                    store.resolve_review(old, decision="unknown")
                self.assertTrue(store.resolve_review(old, decision="retry"))
                reopened = kind(self.path)
                claim = reopened.claim_next(now=111, lease_seconds=10)
                self.assertEqual((claim.body, claim.attempt_count), (b"{}", 2))
                self.now = 121
                self.assertEqual(self.run_worker(reopened), RunResult.REVIEW_REQUIRED)
                self.assertFalse(store.resolve_review(old, decision="confirm"))
                current, = reopened.pending_reviews()
                self.assertTrue(reopened.resolve_review(current, decision="retry"))
                self.assertEqual(self.run_worker(reopened), RunResult.SUCCEEDED)
                self.assertEqual(reopened.pending_reviews(), [])

    def test_held_processing_decision_cannot_cross_retention(self):
        store = EventStore(self.path, review_on_expiry=True)
        for start in (100, 200):
            self.assertEqual(self.enqueue(store), "new")
            store.claim_next(now=start, lease_seconds=10)
            self.now = start + 10
            self.assertEqual(self.run_worker(store), RunResult.REVIEW_REQUIRED)
            review, = store.pending_reviews()
            if start == 100:
                old = review
                self.assertTrue(store.resolve_review(old, decision="confirm"))
                self.assertEqual(store.purge_terminal(before=253402300799), 1)
        self.assertFalse(store.resolve_review(old, decision="retry"))
        self.assertTrue(store.resolve_review(review, decision="confirm"))

    def test_failed_hold_rolls_back_without_dispatch(self):
        for kind, table in ((EventStore, "processing_jobs"),
                            (DeliveryStore, "outbound_deliveries")):
            with self.subTest(kind=kind.__name__):
                store = kind(self.path, review_on_expiry=True)
                self.enqueue(store)
                store.claim_next(now=100, lease_seconds=30)
                self.now = 130
                with closing(sqlite3.connect(self.path)) as db:
                    db.execute(f"""
                        CREATE TRIGGER skip_hold BEFORE UPDATE ON {table}
                        BEGIN SELECT RAISE(IGNORE); END
                    """)
                    with self.assertRaises(sqlite3.DatabaseError):
                        self.run_worker(store)
                    self.assertEqual(store.pending_reviews(), [])
                    db.execute("DROP TRIGGER skip_hold")
                self.assertEqual(self.run_worker(store), RunResult.REVIEW_REQUIRED)
                self.assertEqual(self.effects, [])

    def test_only_one_operator_can_resolve_a_hold(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        for kind in (EventStore, DeliveryStore):
            with self.subTest(kind=kind.__name__):
                store = kind(self.path, review_on_expiry=True)
                self.enqueue(store)
                store.claim_next(now=100, lease_seconds=10)
                self.now = 110
                self.assertEqual(self.run_worker(store), RunResult.REVIEW_REQUIRED)
                review, = store.pending_reviews()
                start = Barrier(2, timeout=5)

                def decide(action):
                    start.wait()
                    return store.resolve_review(review, decision=action)

                with ThreadPoolExecutor(2) as pool:
                    results = list(pool.map(decide, ["confirm", "retry"]))
                self.assertCountEqual(results, [True, False])
                self.assertEqual(store.pending_reviews(), [])
