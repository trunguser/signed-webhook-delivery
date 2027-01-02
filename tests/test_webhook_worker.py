import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from event_store import EventStore
from sqlite_schema import SQLITE_MAX_INTEGER
from webhook_worker import RetryPolicy, RunResult, WebhookWorker


class WebhookWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        self.store = EventStore(self.database_path)

    def tearDown(self):
        self.temp_directory.cleanup()

    def add_job(self, event_id="evt-1"):
        body = ('{"id":"%s"}' % event_id).encode()
        self.assertEqual(self.store.record(event_id, body), "new")
        return body

    def job_row(self, event_id="evt-1"):
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            return connection.execute(
                """
                SELECT state, attempt_count, available_at, lease_until, last_error
                FROM processing_jobs WHERE event_id = ?
                """,
                (event_id,),
            ).fetchone()

    def test_async_handler_rejected_before_claim(self):
        async def handle(job):
            pass

        self.add_job()
        before = self.job_row()
        with self.assertRaises(TypeError):
            WebhookWorker(self.store, handle, clock=lambda: 100)
        self.assertEqual(self.job_row(), before)

    def test_wrapped_coroutine_uses_failure_policy(self):
        async def handle(job):
            pass

        body = self.add_job()
        results = []

        def wrapped(job):
            self.assertEqual(job.body, body)
            result = handle(job)
            results.append(result)
            self.addCleanup(result.close)
            return result

        worker = WebhookWorker(
            self.store, wrapped, retry_policy=RetryPolicy(max_attempts=2, jitter_ratio=0),
            clock=iter([100, 100, 101, 101]).__next__,
        )
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(self.job_row(), ("queued", 1, 101, None, "TypeError"))
        self.assertIsNone(results[0].cr_frame)
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(self.job_row(), ("failed", 2, 0, None, "TypeError"))
        self.assertIsNone(results[1].cr_frame)

    def test_idle_worker_does_not_call_handler(self):
        calls = []
        worker = WebhookWorker(self.store, calls.append, clock=lambda: 100)
        self.assertEqual(worker.run_once(), RunResult.IDLE)
        self.assertEqual(calls, [])

    def test_successful_handler_completes_job(self):
        body = self.add_job()
        handled = []
        worker = WebhookWorker(self.store, handled.append, clock=lambda: 100)
        self.assertEqual(worker.run_once(), RunResult.SUCCEEDED)
        self.assertEqual((handled[0].event_id, handled[0].body), ("evt-1", body))
        self.assertEqual(self.job_row(), ("succeeded", 1, 0, None, None))

    def test_corrupt_stored_body_is_failed_before_handler(self):
        self.add_job()
        with closing(sqlite3.connect(self.database_path)) as connection, connection:
            connection.execute(
                "UPDATE processing_jobs SET body = ? WHERE event_id = ?",
                ("not-bytes", "evt-1"),
            )
        handled = []
        worker = WebhookWorker(self.store, handled.append, clock=lambda: 100)

        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(handled, [])
        self.assertEqual(
            self.job_row(),
            ("failed", 1, 0, None, "InvalidStoredJob"),
        )

    def test_invalid_stored_attempt_count_is_failed_before_handler(self):
        for event_id, corrupt_value in (
            ("evt-negative-attempt", -1),
            ("evt-text-attempt", "not-an-integer"),
            ("evt-exhausted-attempt", SQLITE_MAX_INTEGER),
        ):
            with self.subTest(corrupt_value=corrupt_value):
                self.add_job(event_id)
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    connection.execute(
                        "UPDATE processing_jobs SET attempt_count = ? "
                        "WHERE event_id = ?",
                        (corrupt_value, event_id),
                    )
                handled = []
                worker = WebhookWorker(
                    self.store,
                    handled.append,
                    clock=lambda: 100,
                )

                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(handled, [])
                self.assertEqual(
                    self.job_row(event_id),
                    (
                        "failed",
                        corrupt_value,
                        0,
                        None,
                        "InvalidStoredJob",
                    ),
                )
                with closing(sqlite3.connect(self.database_path)) as connection, connection:
                    body = connection.execute(
                        "SELECT body FROM processing_jobs WHERE event_id = ?",
                        (event_id,),
                    ).fetchone()[0]
                self.assertEqual(body, b"")

    def test_failure_schedules_exponential_retry_with_jitter(self):
        self.add_job()

        def fail(_job):
            raise ConnectionError("private upstream details")

        policy = RetryPolicy(
            max_attempts=3,
            base_delay_seconds=10,
            max_delay_seconds=60,
            jitter_ratio=0.2,
        )
        worker = WebhookWorker(
            self.store,
            fail,
            retry_policy=policy,
            clock=lambda: 100,
            random_source=lambda: 0.5,
        )
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(self.job_row(), ("queued", 1, 110, None, "ConnectionError"))

    def test_retry_delay_starts_when_handler_finishes(self):
        self.add_job()
        clock_values = iter((100, 130))

        def fail(_job):
            raise ConnectionError("handler failed")

        worker = WebhookWorker(
            self.store,
            fail,
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=10,
                max_delay_seconds=10,
                jitter_ratio=0,
            ),
            clock=lambda: next(clock_values),
            random_source=lambda: 0.5,
        )
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.job_row(),
            ("queued", 1, 140, None, "ConnectionError"),
        )

    def test_invalid_completion_clock_does_not_strand_processing_lease(self):
        self.add_job()
        clock_values = iter((100, "invalid"))

        def fail(_job):
            raise ConnectionError("handler failed")

        worker = WebhookWorker(
            self.store,
            fail,
            clock=lambda: next(clock_values),
        )
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.job_row(),
            ("failed", 1, 0, None, "InvalidClockValue"),
        )

    def test_backward_completion_clock_is_clamped_to_claim_time(self):
        self.add_job()
        clock_values = iter((100, 90))

        def fail(_job):
            raise ConnectionError("handler failed")

        worker = WebhookWorker(
            self.store,
            fail,
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=10,
                max_delay_seconds=10,
                jitter_ratio=0,
            ),
            clock=lambda: next(clock_values),
            random_source=lambda: 0.5,
        )
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.job_row(),
            ("queued", 1, 110, None, "ConnectionError"),
        )

    def test_retry_scheduling_failure_does_not_strand_processing_lease(self):
        def raise_source():
            raise RuntimeError("random source unavailable")

        sources = (lambda: "0.5", lambda: float("nan"), raise_source)
        for index, source in enumerate(sources):
            event_id = f"evt-random-{index}"
            with self.subTest(index=index):
                self.add_job(event_id)

                def fail(_job):
                    raise ConnectionError("handler failed")

                worker = WebhookWorker(
                    self.store,
                    fail,
                    clock=lambda: 100,
                    random_source=source,
                )
                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(
                    self.job_row(event_id),
                    ("failed", 1, 0, None, "RetrySchedulingError"),
                )

    def test_retry_timestamp_overflow_does_not_strand_processing_lease(self):
        self.add_job()

        def fail(_job):
            raise ConnectionError("handler failed")

        now = SQLITE_MAX_INTEGER - 30
        worker = WebhookWorker(
            self.store,
            fail,
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=31,
                max_delay_seconds=31,
                jitter_ratio=0,
            ),
            lease_seconds=30,
            clock=lambda: now,
            random_source=lambda: 0.5,
        )

        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.job_row(),
            ("failed", 1, 0, None, "RetrySchedulingError"),
        )

    def test_retry_timestamp_accepts_sqlite_integer_boundary(self):
        self.add_job()

        def fail(_job):
            raise ConnectionError("handler failed")

        now = SQLITE_MAX_INTEGER - 31
        worker = WebhookWorker(
            self.store,
            fail,
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=31,
                max_delay_seconds=31,
                jitter_ratio=0,
            ),
            lease_seconds=30,
            clock=lambda: now,
            random_source=lambda: 0.5,
        )

        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.job_row(),
            ("queued", 1, SQLITE_MAX_INTEGER, None, "ConnectionError"),
        )

    def test_terminal_failure_after_attempt_budget(self):
        self.add_job()
        policy = RetryPolicy(max_attempts=2, jitter_ratio=0)

        def fail(_job):
            raise ValueError("payload content must not be persisted")

        first = WebhookWorker(
            self.store, fail, retry_policy=policy, clock=lambda: 100
        )
        self.assertEqual(first.run_once(), RunResult.RETRY_SCHEDULED)
        second = WebhookWorker(
            self.store, fail, retry_policy=policy, clock=lambda: 101
        )
        self.assertEqual(second.run_once(), RunResult.FAILED)
        self.assertEqual(self.job_row(), ("failed", 2, 0, None, "ValueError"))

    def test_retry_policy_caps_backoff(self):
        policy = RetryPolicy(
            max_attempts=10,
            base_delay_seconds=5,
            max_delay_seconds=20,
            jitter_ratio=0,
        )
        self.assertEqual(policy.delay_seconds(1, 0.5), 5)
        self.assertEqual(policy.delay_seconds(2, 0.5), 10)
        self.assertEqual(policy.delay_seconds(20, 0.5), 20)

    def test_capped_backoff_avoids_huge_exponent(self):
        class CappedAttempt(int):
            def __sub__(self, _other):
                raise AssertionError("capped backoff must not compute an exponent")

        policy = RetryPolicy(
            base_delay_seconds=5,
            max_delay_seconds=5,
            jitter_ratio=0,
        )
        self.assertEqual(policy.delay_seconds(CappedAttempt(2), 0.5), 5)
        self.assertEqual(policy.delay_seconds(SQLITE_MAX_INTEGER, 0.5), 5)

    def test_jittered_delay_stays_within_configured_bounds(self):
        policy = RetryPolicy(
            max_attempts=10,
            base_delay_seconds=1,
            max_delay_seconds=20,
            jitter_ratio=1,
        )
        cases = ((1, 0, 1), (20, 0.999999, 20))
        for attempt_count, random_value, expected in cases:
            with self.subTest(
                attempt_count=attempt_count, random_value=random_value
            ):
                self.assertEqual(
                    policy.delay_seconds(attempt_count, random_value), expected
                )

    def test_retry_policy_rejects_non_integer_limits(self):
        invalid_values = (
            {"max_attempts": 1.5},
            {"base_delay_seconds": 1.5},
            {"max_delay_seconds": 1.5},
            {"max_delay_seconds": True},
        )
        for values in invalid_values:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    RetryPolicy(**values)

    def test_retry_delay_rejects_invalid_runtime_inputs(self):
        policy = RetryPolicy()
        invalid_values = (
            (1.5, 0.5),
            (True, 0.5),
            (1, False),
            (1, "0.5"),
        )
        for attempt_count, random_value in invalid_values:
            with self.subTest(
                attempt_count=attempt_count, random_value=random_value
            ):
                with self.assertRaises(ValueError):
                    policy.delay_seconds(attempt_count, random_value)

    def test_retry_policy_rejects_non_numeric_jitter_ratio(self):
        for jitter_ratio in (True, "0.2", None):
            with self.subTest(jitter_ratio=jitter_ratio):
                with self.assertRaises(ValueError):
                    RetryPolicy(jitter_ratio=jitter_ratio)

    def test_worker_rejects_fractional_lease_duration(self):
        with self.assertRaises(ValueError):
            WebhookWorker(self.store, lambda job: None, lease_seconds=1.5)

    def test_worker_rejects_non_callable_clock_at_startup(self):
        with self.assertRaises(TypeError):
            WebhookWorker(self.store, lambda job: None, clock=100)

    def test_invalid_clock_sample_is_rejected_before_claim(self):
        invalid_values = (True, -1, "100", float("nan"), float("inf"))
        for index, value in enumerate(invalid_values):
            event_id = f"evt-clock-{index}"
            with self.subTest(value=value):
                self.add_job(event_id)
                worker = WebhookWorker(
                    self.store,
                    lambda job: None,
                    clock=lambda value=value: value,
                )
                with self.assertRaisesRegex(ValueError, "clock"):
                    worker.run_once()
                self.assertEqual(
                    self.job_row(event_id),
                    ("queued", 0, 0, None, None),
                )


if __name__ == "__main__":
    unittest.main()
