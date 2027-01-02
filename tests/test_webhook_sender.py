import http.client
import http.server
import sqlite3
import socket
import ssl
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from sqlite_schema import SQLITE_MAX_INTEGER
from webhook_sender import (
    DeadlineSocket,
    DeadlineSocketIO,
    DestinationPolicy,
    DestinationPolicyError,
    DestinationResolutionError,
    DeliveryStore,
    DeliveryWorker,
    ExchangeDeadline,
    HttpTransport,
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
)
from webhook_worker import RetryPolicy, RunResult


class FakeTransport:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def post(self, url, body, headers, timeout):
        self.calls.append((url, body, headers, timeout))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class WebhookSenderTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp_directory.name) / "sender.sqlite3")
        self.store = DeliveryStore(self.database)
        self.secret = b"sender-secret"

    def tearDown(self):
        self.temp_directory.cleanup()

    def enqueue(self, event_id="evt-1"):
        body = ('{"id":"%s"}' % event_id).encode()
        self.assertEqual(
            self.store.enqueue(event_id, "https://example.test/webhook", body, "primary"),
            "new",
        )
        return body

    def row(self, table, event_id="evt-1"):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            if table == "delivery":
                return connection.execute(
                    """
                    SELECT state, attempt_count, available_at, last_status, last_error
                    FROM outbound_deliveries WHERE event_id = ?
                    """, (event_id,)
                ).fetchone()
            return connection.execute(
                """
                SELECT attempt_number, http_status, error_code
                FROM delivery_attempts WHERE event_id = ? ORDER BY attempt_number
                """, (event_id,)
            ).fetchall()

    def worker(self, outcomes, now=100):
        transport = FakeTransport(outcomes)
        worker = DeliveryWorker(
            self.store, {"primary": self.secret}, transport,
            retry_policy=RetryPolicy(max_attempts=2, base_delay_seconds=10,
                                     max_delay_seconds=10, jitter_ratio=0),
            clock=lambda: now, random_source=lambda: 0.5,
        )
        return worker, transport

    def attempt_time(self, event_id="evt-1"):
        with closing(sqlite3.connect(self.database)) as connection, connection:
            return connection.execute(
                "SELECT attempted_at FROM delivery_attempts WHERE event_id = ?",
                (event_id,),
            ).fetchone()[0]

    def test_invalid_signing_keyring_is_rejected_before_claim(self):
        invalid_keyrings = (
            {},
            {"primary": "not-bytes"},
            {"primary": b""},
            {"invalid key id": self.secret},
        )
        for keyring in invalid_keyrings:
            with self.subTest(keyring=keyring):
                with self.assertRaises(ValueError):
                    DeliveryWorker(self.store, keyring, FakeTransport([]))

    def test_invalid_delivery_input_is_rejected_before_persistence(self):
        cases = (
            ("", "https://example.test/webhook", b"{}", "primary"),
            ("x" * 129, "https://example.test/webhook", b"{}", "primary"),
            ("line\r\nInjected: value", "https://example.test/webhook", b"{}", "primary"),
            ("event with space", "https://example.test/webhook", b"{}", "primary"),
            ("event-🙂", "https://example.test/webhook", b"{}", "primary"),
            ("evt-url-type", 123, b"{}", "primary"),
            ("evt-url-space", " https://example.test/webhook", b"{}", "primary"),
            ("evt-url-malformed", "https://[::1", b"{}", "primary"),
            ("evt-body-type", "https://example.test/webhook", "{}", "primary"),
            (
                "evt-body-size",
                "https://example.test/webhook",
                b"x" * (64 * 1024 + 1),
                "primary",
            ),
            ("evt-key", "https://example.test/webhook", b"{}", "invalid key"),
        )
        for event_id, url, body, key_id in cases:
            with self.subTest(event_id=event_id):
                with self.assertRaises(ValueError):
                    self.store.enqueue(event_id, url, body, key_id)
        with closing(sqlite3.connect(self.database)) as connection, connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM outbound_deliveries"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_delivery_input_accepts_protocol_boundaries(self):
        self.assertEqual(
            self.store.enqueue(
                "e" * 128,
                "https://example.test/webhook",
                b"x" * (64 * 1024),
                "k" * 64,
            ),
            "new",
        )
        self.assertEqual(
            self.store.enqueue(
                "evt_1.v2~retry",
                "https://example.test/webhook",
                b"{}",
                "primary",
            ),
            "new",
        )

    def test_corrupt_stored_delivery_is_failed_before_transport(self):
        cases = (
            ("evt-corrupt-body", "body", "not-bytes"),
            ("evt-corrupt-id", "event_id", "event id with spaces"),
        )
        for event_id, column, corrupt_value in cases:
            with self.subTest(column=column):
                self.enqueue(event_id)
                with closing(sqlite3.connect(self.database)) as connection, connection:
                    connection.execute(
                        f"UPDATE outbound_deliveries SET {column} = ? "
                        "WHERE event_id = ?",
                        (corrupt_value, event_id),
                    )
                stored_event_id = (
                    corrupt_value if column == "event_id" else event_id
                )
                transport = FakeTransport([204])
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    transport,
                    clock=lambda: 100,
                )

                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(transport.calls, [])
                self.assertEqual(
                    self.row("delivery", stored_event_id),
                    ("failed", 1, 0, None, "InvalidStoredDelivery"),
                )
                self.assertEqual(
                    self.row("attempts", stored_event_id),
                    [(1, None, "InvalidStoredDelivery")],
                )

    def test_invalid_stored_attempt_count_is_failed_before_transport(self):
        for event_id, corrupt_value in (
            ("evt-negative-attempt", -1),
            ("evt-text-attempt", "not-an-integer"),
            ("evt-exhausted-attempt", SQLITE_MAX_INTEGER),
        ):
            with self.subTest(corrupt_value=corrupt_value):
                self.enqueue(event_id)
                with closing(sqlite3.connect(self.database)) as connection, connection:
                    connection.execute(
                        "UPDATE outbound_deliveries SET attempt_count = ? "
                        "WHERE event_id = ?",
                        (corrupt_value, event_id),
                    )
                transport = FakeTransport([204])
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    transport,
                    clock=lambda: 100,
                )

                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(transport.calls, [])
                self.assertEqual(
                    self.row("delivery", event_id),
                    (
                        "failed",
                        corrupt_value,
                        0,
                        None,
                        "InvalidStoredDelivery",
                    ),
                )
                self.assertEqual(self.row("attempts", event_id), [])

    def test_delivery_worker_rejects_fractional_lease_duration(self):
        with self.assertRaises(ValueError):
            DeliveryWorker(
                self.store,
                {"primary": self.secret},
                FakeTransport([]),
                lease_seconds=1.5,
            )

    def test_delivery_lease_must_outlast_exchange_timeout(self):
        self.enqueue("evt-invalid-lease")
        for timeout, lease in ((10, 10), (10.5, 10), (60, 30)):
            with self.subTest(timeout=timeout, lease=lease):
                with self.assertRaisesRegex(ValueError, "lease"):
                    DeliveryWorker(
                        self.store,
                        {"primary": self.secret},
                        FakeTransport([]),
                        timeout_seconds=timeout,
                        lease_seconds=lease,
                    )
        self.assertEqual(
            self.row("delivery", "evt-invalid-lease"),
            ("queued", 0, 0, None, None),
        )
        DeliveryWorker(
            self.store,
            {"primary": self.secret},
            FakeTransport([]),
            timeout_seconds=10.5,
            lease_seconds=11,
        )

    def test_claim_rejects_timestamps_outside_sqlite_integer_range(self):
        self.enqueue()
        for now in (2**63 - 1, 2**63):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError, "SQLite integer range"):
                    self.store.claim_next(now, 1)
        self.assertEqual(
            self.row("delivery"),
            ("queued", 0, 0, None, None),
        )

    def test_delivery_worker_rejects_invalid_exchange_timeout(self):
        invalid_timeouts = (
            0, -1, True, float("nan"), float("inf"), "1", 60.1, 1e10,
            10**1000,
        )
        for timeout_seconds in invalid_timeouts:
            with self.subTest(timeout_seconds=timeout_seconds):
                with self.assertRaises(ValueError):
                    DeliveryWorker(
                        self.store,
                        {"primary": self.secret},
                        FakeTransport([]),
                        timeout_seconds=timeout_seconds,
                    )

    def test_transport_rejects_excessive_timeout_before_resolution(self):
        resolver = Mock()
        transport = HttpTransport({"https://example.test"}, resolver=resolver)
        for timeout in (None, 60.1, 1e10, 10**1000):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                transport.post("https://example.test/webhook", b"{}", {}, timeout)
        resolver.assert_not_called()

    def test_exchange_deadline_rejects_excessive_numeric_timeout(self):
        for timeout in (60.1, 1e10, 10**1000):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                ExchangeDeadline(timeout)

    def test_due_recovery_precedes_fresh_backlog(self):
        self.enqueue("z-retry")
        first = self.store.claim_next(now=100, lease_seconds=10)
        self.store.finish_attempt(first, 100, status=503, retry_at=110)
        self.enqueue("z-expired")
        self.store.claim_next(now=102, lease_seconds=10)
        for event_id in ("a", "b", "c", "d"):
            self.enqueue(event_id)

        def take(now):
            return self.store.claim_next(now=now, lease_seconds=30).event_id

        self.assertEqual(take(109), "a")
        self.assertEqual(take(112), "z-retry")
        self.assertEqual(take(112), "z-expired")
        self.assertEqual(take(112), "b")

    def test_ignored_delivery_claim_stops_before_transport(self):
        self.enqueue()
        worker, transport = self.worker([204])
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("""
                CREATE TRIGGER skip_claim BEFORE UPDATE ON outbound_deliveries
                BEGIN SELECT RAISE(IGNORE); END
            """)
            with self.assertRaises(sqlite3.DatabaseError):
                worker.run_once()
            self.assertEqual(transport.calls, [])
            db.execute("DROP TRIGGER skip_claim")
        self.assertEqual(worker.run_once(), RunResult.SUCCEEDED)
        self.assertEqual(len(transport.calls), 1)

    def test_ignored_history_insert_rolls_back_transition(self):
        self.enqueue()
        claim = self.store.claim_next(100, 30)
        before = self.row("delivery")
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("""
                CREATE TRIGGER skip_history BEFORE INSERT ON delivery_attempts
                BEGIN SELECT RAISE(IGNORE); END
            """)
            with self.assertRaises(sqlite3.DatabaseError):
                self.store.finish_attempt(claim, 101, status=204, succeeded=True)
            self.assertEqual(self.row("delivery"), before)
            self.assertEqual(self.row("history"), [])
            self.assertIsNone(self.store.claim_next(102, 30))
            db.execute("DROP TRIGGER skip_history")
        self.store.finish_attempt(claim, 103, status=204, succeeded=True)
        self.assertEqual(self.row("delivery")[0], "succeeded")
        self.assertEqual(self.row("history"), [(1, 204, None)])

    def test_success_signs_request_and_records_history(self):
        body = self.enqueue()
        worker, transport = self.worker([204])
        self.assertEqual(worker.run_once(), RunResult.SUCCEEDED)
        _, sent_body, headers, timeout = transport.calls[0]
        self.assertEqual(sent_body, body)
        self.assertEqual(headers["Idempotency-Key"], "evt-1")
        self.assertEqual(headers["X-Webhook-Key-Id"], "primary")
        self.assertTrue(headers["X-Hub-Signature-256"].startswith("sha256="))
        self.assertEqual(timeout, 10)
        self.assertEqual(self.row("delivery"), ("succeeded", 1, 0, 204, None))
        self.assertEqual(self.row("attempts"), [(1, 204, None)])

    def test_retryable_status_is_scheduled(self):
        self.enqueue()
        worker, _ = self.worker([503])
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(self.row("delivery"), ("queued", 1, 110, 503, None))

    def test_unexpected_transport_error_is_bounded_and_does_not_strand_lease(self):
        self.enqueue("evt-adapter-error")
        clock_values = iter((100, 100, 110, 110))
        transport = FakeTransport([
            RuntimeError("secret adapter diagnostic"),
            RuntimeError("secret adapter diagnostic"),
        ])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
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
            self.row("delivery", "evt-adapter-error"),
            ("queued", 1, 110, None, "UnexpectedTransportError"),
        )
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.row("delivery", "evt-adapter-error"),
            ("failed", 2, 0, None, "UnexpectedTransportError"),
        )
        self.assertEqual(
            self.row("attempts", "evt-adapter-error"),
            [(1, None, "UnexpectedTransportError"),
             (2, None, "UnexpectedTransportError")],
        )

    def test_retry_delay_starts_when_network_attempt_finishes(self):
        self.enqueue()
        clock_values = iter((100, 130))
        transport = FakeTransport([503])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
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
        self.assertEqual(self.row("delivery"), ("queued", 1, 140, 503, None))
        self.assertEqual(self.attempt_time(), 130)

    def test_invalid_completion_clock_does_not_strand_delivery(self):
        self.enqueue()
        clock_values = iter((100, "invalid"))
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            FakeTransport([503]),
            clock=lambda: next(clock_values),
        )
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.row("delivery"),
            ("failed", 1, 0, None, "InvalidClockValue"),
        )
        self.assertEqual(self.attempt_time(), 100)

    def test_invalid_start_clock_is_rejected_before_claim(self):
        invalid_values = (True, "100", float("nan"), float("inf"), -1)
        for index, value in enumerate(invalid_values):
            event_id = f"evt-clock-{index}"
            with self.subTest(value=value):
                self.enqueue(event_id)
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    FakeTransport([]),
                    clock=lambda value=value: value,
                )
                with self.assertRaisesRegex(ValueError, "clock"):
                    worker.run_once()
                self.assertEqual(
                    self.row("delivery", event_id),
                    ("queued", 0, 0, None, None),
                )

    def test_unsignable_start_clock_is_rejected_before_claim(self):
        self.enqueue("evt-clock-protocol-range")
        transport = FakeTransport([204])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
            clock=lambda: 10**12,
        )

        with self.assertRaisesRegex(ValueError, "clock"):
            worker.run_once()

        self.assertEqual(transport.calls, [])
        self.assertEqual(
            self.row("delivery", "evt-clock-protocol-range"),
            ("queued", 0, 0, None, None),
        )

    def test_largest_signable_clock_value_is_accepted(self):
        self.enqueue("evt-clock-protocol-boundary")
        transport = FakeTransport([204])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
            clock=lambda: 10**12 - 1,
        )

        self.assertEqual(worker.run_once(), RunResult.SUCCEEDED)
        self.assertEqual(
            transport.calls[0][2]["X-Webhook-Timestamp"],
            str(10**12 - 1),
        )

    def test_exchange_clock_failure_does_not_strand_delivery_lease(self):
        def raise_clock_error():
            raise RuntimeError("monotonic clock unavailable")

        clock_sources = (raise_clock_error, lambda: float("nan"))
        for index, clock_source in enumerate(clock_sources):
            event_id = f"evt-exchange-clock-{index}"
            with self.subTest(index=index):
                self.enqueue(event_id)

                def resolver(_host, port, *, type):
                    return [
                        (
                            socket.AF_INET,
                            type,
                            socket.IPPROTO_TCP,
                            "",
                            ("93.184.216.34", port),
                        )
                    ]

                transport = HttpTransport(
                    {"https://example.test"},
                    resolver=resolver,
                    monotonic_clock=clock_source,
                )
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    transport,
                    retry_policy=RetryPolicy(
                        max_attempts=2,
                        base_delay_seconds=10,
                        max_delay_seconds=10,
                        jitter_ratio=0,
                    ),
                    clock=lambda: 100,
                    random_source=lambda: 0.5,
                )

                self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
                self.assertEqual(
                    self.row("delivery", event_id),
                    ("queued", 1, 110, None, "ExchangeClockError"),
                )
                self.assertEqual(
                    self.row("attempts", event_id),
                    [(1, None, "ExchangeClockError")],
                )

    def test_retry_scheduling_failure_does_not_strand_delivery_lease(self):
        def raise_source():
            raise RuntimeError("random source unavailable")

        sources = (lambda: "0.5", lambda: float("nan"), raise_source)
        for index, source in enumerate(sources):
            event_id = f"evt-random-{index}"
            with self.subTest(index=index):
                self.enqueue(event_id)
                transport = FakeTransport([503])
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    transport,
                    clock=lambda: 100,
                    random_source=source,
                )
                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(
                    self.row("delivery", event_id),
                    ("failed", 1, 0, 503, "RetrySchedulingError"),
                )

    def test_permanent_client_error_is_not_retried(self):
        self.enqueue()
        worker, _ = self.worker([400])
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(self.row("delivery"), ("failed", 1, 0, 400, None))

    def test_invalid_transport_status_is_recorded_without_stranding_lease(self):
        for index, status in enumerate((True, 204.5, "204", 99, 600)):
            event_id = f"evt-invalid-{index}"
            with self.subTest(status=status):
                self.enqueue(event_id)
                worker, _ = self.worker([status])
                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(
                    self.row("delivery", event_id),
                    ("failed", 1, 0, None, "InvalidTransportStatus"),
                )

    def test_redirect_is_permanent_and_not_followed(self):
        self.enqueue()
        worker, transport = self.worker([302])
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(self.row("delivery"), ("failed", 1, 0, 302, None))

    def test_transport_rejects_insecure_and_credentialed_urls(self):
        transport = HttpTransport()
        for url in (
            "http://example.test/webhook",
            "https://user:password@example.test/webhook",
            "https://example.test/webhook#secret",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    transport.post(url, b"{}", {}, 1)

    def test_destination_policy_is_default_deny(self):
        policy = DestinationPolicy()
        with self.assertRaisesRegex(ValueError, "not allowlisted"):
            policy.validate("https://example.test/webhook")

    def test_destination_policy_normalizes_malformed_url(self):
        policy = DestinationPolicy({"https://example.test"})
        with self.assertRaisesRegex(
            DestinationPolicyError, "malformed"
        ):
            policy.validate("https://[::1")

    def test_destination_policy_allows_paths_on_an_exact_origin(self):
        policy = DestinationPolicy({"https://example.test"})
        parsed = policy.validate("https://example.test/webhook?source=queue")
        self.assertEqual(parsed.path, "/webhook")
        self.assertEqual(parsed.query, "source=queue")

    def test_destination_policy_rejects_empty_userinfo_and_fragment(self):
        policy = DestinationPolicy({"https://example.test"})
        for url in (
            "https://@example.test/webhook",
            "https://:@example.test/webhook",
            "https://example.test/webhook#",
        ):
            with self.subTest(url=url):
                with self.assertRaisesRegex(
                    DestinationPolicyError, "credentials or a fragment"
                ):
                    policy.validate(url)

        for origin in ("https://@example.test", "https://example.test#"):
            with self.subTest(origin=origin):
                with self.assertRaisesRegex(
                    DestinationPolicyError, "credentials or a fragment"
                ):
                    DestinationPolicy({origin})

    def test_destination_policy_rejects_host_and_port_substitution(self):
        policy = DestinationPolicy({"https://example.test:8443"})
        for url in (
            "https://other.test:8443/webhook",
            "https://example.test/webhook",
            "https://example.test:443/webhook",
        ):
            with self.subTest(url=url):
                with self.assertRaisesRegex(ValueError, "not allowlisted"):
                    policy.validate(url)

    def test_destination_policy_rejects_ambiguous_url_normalization(self):
        policy = DestinationPolicy({"https://example.test"})
        for url in (
            "https://example.test:0/webhook",
            "https://examp\nle.test/webhook",
            "https://example.test/\twebhook",
            "https://example.test/webhook\x7f",
        ):
            with self.subTest(url=url):
                with self.assertRaises(DestinationPolicyError):
                    policy.validate(url)

        for origin in ("https://example.test:0", "https://examp\nle.test"):
            with self.subTest(origin=origin):
                with self.assertRaises(DestinationPolicyError):
                    DestinationPolicy({origin})

    def test_destination_policy_rejects_non_origin_configuration(self):
        for origin in (
            "https://example.test/webhook",
            "https://example.test?mode=test",
            "https://user@example.test",
        ):
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    DestinationPolicy({origin})

    def test_http_requires_both_opt_in_and_an_exact_origin(self):
        policy = DestinationPolicy(
            {"http://127.0.0.1:8080"}, allow_http=True
        )
        parsed = policy.validate("http://127.0.0.1:8080/webhook")
        self.assertEqual(parsed.hostname, "127.0.0.1")
        with self.assertRaises(ValueError):
            DestinationPolicy({"http://127.0.0.1:8080"})

    def test_transport_accepts_only_global_resolution_by_default(self):
        def resolver(host, port, *, type):
            self.assertEqual(
                (host, port, type),
                ("example.test", 443, socket.SOCK_STREAM),
            )
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (
                    socket.AF_INET6,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0),
                ),
            ]

        transport = HttpTransport({"https://example.test"}, resolver=resolver)
        parsed, addresses = transport.resolve("https://example.test/webhook")
        self.assertEqual(parsed.hostname, "example.test")
        self.assertEqual(set(addresses), {
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        })

    def test_transport_rejects_mixed_global_and_non_global_resolution(self):
        def resolver(host, port, *, type):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]

        transport = HttpTransport({"https://example.test"}, resolver=resolver)
        with self.assertRaisesRegex(ValueError, "non-global"):
            transport.resolve("https://example.test/webhook")

    def test_transport_resolution_fails_closed(self):
        def resolver(host, port, *, type):
            raise socket.gaierror("resolver unavailable")

        transport = HttpTransport({"https://example.test"}, resolver=resolver)
        with self.assertRaisesRegex(DestinationResolutionError, "resolution failed"):
            transport.resolve("https://example.test/webhook")

    def test_resolution_failure_is_recorded_and_retried(self):
        def resolver(host, port, *, type):
            raise socket.gaierror("private resolver details")

        self.enqueue()
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            HttpTransport({"https://example.test"}, resolver=resolver),
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=10,
                max_delay_seconds=10,
                jitter_ratio=0,
            ),
            clock=lambda: 100,
            random_source=lambda: 0.5,
        )
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.row("delivery"),
            ("queued", 1, 110, None, "DestinationResolutionError"),
        )
        self.assertEqual(
            self.row("attempts"),
            [(1, None, "DestinationResolutionError")],
        )

    def test_retry_timestamp_overflow_terminalizes_claim(self):
        self.enqueue("evt-retry-overflow")
        transport = FakeTransport([503])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=SQLITE_MAX_INTEGER,
                max_delay_seconds=SQLITE_MAX_INTEGER,
                jitter_ratio=0,
            ),
            clock=lambda: 100,
            random_source=lambda: 0.5,
        )

        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(
            self.row("delivery", "evt-retry-overflow"),
            ("failed", 1, 0, 503, "RetrySchedulingError"),
        )
        self.assertEqual(
            self.row("attempts", "evt-retry-overflow"),
            [(1, 503, "RetrySchedulingError")],
        )

    def test_retry_timestamp_accepts_sqlite_integer_boundary(self):
        self.enqueue("evt-retry-boundary")
        delay = SQLITE_MAX_INTEGER - 100
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            FakeTransport([503]),
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=delay,
                max_delay_seconds=delay,
                jitter_ratio=0,
            ),
            clock=lambda: 100,
            random_source=lambda: 0.5,
        )

        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.row("delivery", "evt-retry-boundary"),
            ("queued", 1, SQLITE_MAX_INTEGER, 503, None),
        )

    def test_destination_policy_failure_is_terminal_without_retry(self):
        self.enqueue()
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            HttpTransport(),
            retry_policy=RetryPolicy(
                max_attempts=2,
                base_delay_seconds=10,
                max_delay_seconds=10,
                jitter_ratio=0,
            ),
            clock=lambda: 100,
            random_source=lambda: 0.5,
        )
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.row("delivery"),
            ("failed", 1, 0, None, "DestinationPolicyError"),
        )
        self.assertEqual(
            self.row("attempts"),
            [(1, None, "DestinationPolicyError")],
        )

    def test_malformed_destination_does_not_strand_delivery_lease(self):
        self.enqueue("evt-malformed-url")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "UPDATE outbound_deliveries SET url = ? WHERE event_id = ?",
                ("https://[::1", "evt-malformed-url"),
            )
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            HttpTransport({"https://example.test"}),
            clock=lambda: 100,
        )

        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(
            self.row("delivery", "evt-malformed-url"),
            ("failed", 1, 0, None, "InvalidStoredDelivery"),
        )
        self.assertEqual(
            self.row("attempts", "evt-malformed-url"),
            [(1, None, "InvalidStoredDelivery")],
        )

    def test_malformed_resolver_records_fail_delivery_without_stranding_lease(self):
        for event_id, answer in (
            ("evt-null-dns", None),
            ("evt-dict-dns", [{"address": "8.8.8.8"}]),
        ):
            with self.subTest(event_id=event_id):
                self.enqueue(event_id)
                worker = DeliveryWorker(
                    self.store,
                    {"primary": self.secret},
                    HttpTransport(
                        {"https://example.test"},
                        resolver=lambda host, port, *, type: answer,
                    ),
                    clock=lambda: 100,
                )
                self.assertEqual(worker.run_once(), RunResult.FAILED)
                self.assertEqual(
                    self.row("delivery", event_id),
                    ("failed", 1, 0, None, "DestinationPolicyError"),
                )
                self.assertEqual(
                    self.row("attempts", event_id),
                    [(1, None, "DestinationPolicyError")],
                )

    def test_transport_rejects_empty_and_malformed_resolution(self):
        answers = (
            [],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ())],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (134744072, 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("2606:4700:4700::1111", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 444))],
        )
        for answer in answers:
            with self.subTest(answer=answer):
                transport = HttpTransport(
                    {"https://example.test"},
                    resolver=lambda host, port, *, type: answer,
                )
                with self.assertRaisesRegex(ValueError, "no addresses|invalid"):
                    transport.resolve("https://example.test/webhook")

    def test_non_global_resolution_requires_explicit_transport_opt_in(self):
        def resolver(host, port, *, type):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
            ]

        transport = HttpTransport(
            {"http://127.0.0.1:8080"},
            allow_http=True,
            allow_non_global_addresses=True,
            resolver=resolver,
        )
        parsed, addresses = transport.resolve("http://127.0.0.1:8080/webhook")
        self.assertEqual(parsed.hostname, "127.0.0.1")
        self.assertEqual(addresses, ("127.0.0.1",))

    def test_pinned_connection_falls_back_without_resolving_hostname(self):
        calls = []
        connected_socket = object()

        def connector(address, timeout, source_address):
            calls.append((address, timeout, source_address))
            if address[0] == "93.184.216.34":
                raise TimeoutError("first address unavailable")
            return connected_socket

        connection = PinnedHTTPConnection(
            "example.test",
            443,
            ("93.184.216.34", "93.184.216.35"),
            timeout=2,
            connector=connector,
            monotonic_clock=lambda: 100,
        )
        connection.connect()
        self.assertIs(connection.sock.sock, connected_socket)
        self.assertEqual(
            calls,
            [
                (("93.184.216.34", 443), 2, None),
                (("93.184.216.35", 443), 2, None),
            ],
        )

    def test_pinned_https_preserves_original_tls_identity(self):
        class RawSocket:
            def settimeout(self, timeout):
                self.timeout = timeout

        raw_socket = RawSocket()
        tls_socket = object()
        calls = []

        class Context:
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True
            post_handshake_auth = None

            def wrap_socket(self, sock, *, server_hostname):
                calls.append((sock, server_hostname))
                return tls_socket

        connection = PinnedHTTPSConnection(
            "hooks.example.test",
            443,
            ("93.184.216.34",),
            timeout=2,
            connector=lambda address, timeout, source: raw_socket,
            context=Context(),
        )
        connection.connect()
        self.assertIs(connection.sock.sock, tls_socket)
        self.assertEqual(calls, [(raw_socket, "hooks.example.test")])

    def test_pinned_https_fails_over_after_tls_handshake_error(self):
        class RawSocket:
            def __init__(self, address):
                self.address = address
                self.closed = False

            def settimeout(self, timeout):
                self.timeout = timeout

            def close(self):
                self.closed = True

        raw_sockets = []
        tls_socket = object()
        connector_calls = []
        tls_calls = []
        clock_values = iter((100, 100, 100.5, 101, 101.5))

        def connector(address, timeout, source_address):
            connector_calls.append((address, timeout, source_address))
            raw_socket = RawSocket(address[0])
            raw_sockets.append(raw_socket)
            return raw_socket

        class Context:
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True
            post_handshake_auth = None

            def wrap_socket(self, sock, *, server_hostname):
                tls_calls.append((sock.address, server_hostname))
                if sock.address == "93.184.216.34":
                    raise ssl.SSLError("first TLS endpoint unavailable")
                return tls_socket

        connection = PinnedHTTPSConnection(
            "hooks.example.test",
            443,
            ("93.184.216.34", "93.184.216.35"),
            timeout=2,
            connector=connector,
            context=Context(),
            monotonic_clock=lambda: next(clock_values),
        )

        connection.connect()

        self.assertIs(connection.sock.sock, tls_socket)
        self.assertEqual(
            connector_calls,
            [
                (("93.184.216.34", 443), 2, None),
                (("93.184.216.35", 443), 1, None),
            ],
        )
        self.assertEqual(
            tls_calls,
            [
                ("93.184.216.34", "hooks.example.test"),
                ("93.184.216.35", "hooks.example.test"),
            ],
        )
        self.assertEqual(
            [raw_socket.timeout for raw_socket in raw_sockets],
            [1.5, 0.5],
        )
        self.assertTrue(raw_sockets[0].closed)
        self.assertFalse(raw_sockets[1].closed)

    def test_pinned_https_closes_raw_socket_on_unexpected_setup_error(self):
        for failing_step in ("settimeout", "wrap_socket"):
            with self.subTest(failing_step=failing_step):
                class RawSocket:
                    closed = False

                    def settimeout(self, timeout):
                        if failing_step == "settimeout":
                            raise ValueError("invalid socket timeout")

                    def close(self):
                        self.closed = True

                class Context:
                    verify_mode = ssl.CERT_REQUIRED
                    check_hostname = True
                    post_handshake_auth = None

                    def wrap_socket(self, sock, *, server_hostname):
                        raise ValueError("invalid TLS context")

                raw_socket = RawSocket()
                connector = Mock(return_value=raw_socket)
                connection = PinnedHTTPSConnection(
                    "hooks.example.test",
                    443,
                    ("93.184.216.34", "93.184.216.35"),
                    timeout=2,
                    connector=connector,
                    context=Context(),
                )

                with self.assertRaises(ValueError):
                    connection.connect()
                self.assertTrue(raw_socket.closed)
                connector.assert_called_once()

    def test_pinned_failover_shares_one_connection_timeout_budget(self):
        calls = []
        clock_values = iter((100, 100, 103, 105))

        def connector(address, timeout, source_address):
            calls.append((address, timeout))
            raise TimeoutError("address unavailable")

        connection = PinnedHTTPConnection(
            "example.test",
            443,
            ("93.184.216.34", "93.184.216.35", "93.184.216.36"),
            timeout=5,
            connector=connector,
            monotonic_clock=lambda: next(clock_values),
        )
        with self.assertRaisesRegex(TimeoutError, "deadline exceeded"):
            connection.connect()
        self.assertEqual(
            calls,
            [
                (("93.184.216.34", 443), 5),
                (("93.184.216.35", 443), 2),
            ],
        )

    def test_transport_connects_to_the_validated_address_set(self):
        instances = []

        class Response:
            status = 204

            def __init__(self):
                self.closed = False

            def read(self, limit):
                return b""

            def close(self):
                self.closed = True

        class Connection:
            def __init__(self, host, port, addresses, *, timeout, deadline):
                self.arguments = host, port, addresses, timeout
                self.deadline = deadline
                instances.append(self)

            def request(self, method, path, *, body, headers):
                self.request_arguments = method, path, body, headers

            def getresponse(self):
                self.response = Response()
                return self.response

            def close(self):
                pass

        def resolver(host, port, *, type):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            ]

        transport = HttpTransport({"https://example.test"}, resolver=resolver)
        with patch("webhook_sender.PinnedHTTPSConnection", Connection):
            status = transport.post(
                "https://example.test/events?source=queue",
                b"{}",
                {"Content-Type": "application/json"},
                3,
            )
        self.assertEqual(status, 204)
        self.assertEqual(
            instances[0].arguments,
            ("example.test", 443, ("93.184.216.34",), 3),
        )
        self.assertEqual(
            instances[0].request_arguments[:3],
            ("POST", "/events?source=queue", b"{}"),
        )
        self.assertTrue(instances[0].response.closed)

    def test_transport_rejects_caller_host_header_before_resolution(self):
        for scheme in ("https", "http"):
            for header_name in ("Host", "hOsT", b"HOST"):
                with self.subTest(scheme=scheme, header_name=header_name):
                    resolver = Mock()
                    transport = HttpTransport(
                        {f"{scheme}://example.test"},
                        allow_http=scheme == "http",
                        resolver=resolver,
                    )
                    with self.assertRaisesRegex(ValueError, "Host header"):
                        transport.post(
                            f"{scheme}://example.test/webhook",
                            b"{}",
                            {header_name: "other.test"},
                            2,
                        )
                    resolver.assert_not_called()

    def test_transport_rejects_caller_body_framing_before_resolution(self):
        for scheme in ("https", "http"):
            for header_name in (
                "Content-Length", "cOnTeNt-LeNgTh", b"CONTENT-LENGTH",
                "Transfer-Encoding", "tRaNsFeR-eNcOdInG", b"TRANSFER-ENCODING",
            ):
                with self.subTest(scheme=scheme, header_name=header_name):
                    resolver = Mock()
                    transport = HttpTransport(
                        {f"{scheme}://example.test"},
                        allow_http=scheme == "http",
                        resolver=resolver,
                    )
                    with self.assertRaisesRegex(ValueError, "framing header"):
                        transport.post(
                            f"{scheme}://example.test/webhook",
                            b"{}",
                            {header_name: "1"},
                            2,
                        )
                    resolver.assert_not_called()

    def test_transport_requires_immutable_body_bytes_before_resolution(self):
        for body in ("{}", bytearray(b"{}"), [b"{", b"}"], None):
            with self.subTest(body=body):
                resolver = Mock()
                transport = HttpTransport(
                    {"https://example.test"}, resolver=resolver
                )
                with self.assertRaisesRegex(TypeError, "body must be bytes"):
                    transport.post(
                        "https://example.test/webhook",
                        body,
                        {"Content-Type": "application/json"},
                        2,
                    )
                resolver.assert_not_called()

    def test_transport_frames_body_from_its_actual_bytes(self):
        received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["Content-Length"])
                received.append((
                    self.headers.get_all("Content-Length"),
                    self.headers.get("Transfer-Encoding"),
                    self.rfile.read(length),
                ))
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_port

        def resolver(host, requested_port, *, type):
            self.assertEqual((host, requested_port), ("127.0.0.1", port))
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, requested_port)),
            ]

        transport = HttpTransport(
            {f"http://127.0.0.1:{port}"},
            allow_http=True,
            allow_non_global_addresses=True,
            resolver=resolver,
        )
        body = b'{"id":"evt-framing"}'
        try:
            self.assertEqual(
                transport.post(
                    f"http://127.0.0.1:{port}/webhook",
                    body,
                    {"Content-Type": "application/json"},
                    2,
                ),
                204,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)
        self.assertEqual(received, [([str(len(body))], None, body)])

    def test_dns_resolution_consumes_the_exchange_timeout_budget(self):
        class Clock:
            value = 0

            def __call__(self):
                return self.value

        clock = Clock()

        def resolver(host, port, *, type):
            clock.value = 6
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            ]

        class Connection:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                return type(
                    "Response",
                    (),
                    {
                        "status": 204,
                        "read": lambda self, limit: b"",
                        "close": lambda self: None,
                    },
                )()

            def close(self):
                pass

        transport = HttpTransport(
            {"https://example.test"},
            resolver=resolver,
            monotonic_clock=clock,
        )

        with patch("webhook_sender.PinnedHTTPSConnection", Connection):
            with self.assertRaisesRegex(TimeoutError, "deadline exceeded"):
                transport.post(
                    "https://example.test/events",
                    b"{}",
                    {"Content-Type": "application/json"},
                    5,
                )

    def test_deadline_reader_stops_slow_incremental_progress(self):
        clock_values = iter((0, 0.04, 0.09, 0.11))
        deadline = ExchangeDeadline(0.1, lambda: next(clock_values))

        class Socket:
            def __init__(self):
                self.calls = 0
                self.timeouts = []

            def settimeout(self, timeout):
                self.timeouts.append(round(timeout, 2))

            def recv_into(self, buffer):
                self.calls += 1
                buffer[0] = 120
                return 1

        sock = Socket()
        reader = DeadlineSocketIO(sock, deadline)
        buffer = bytearray(1)
        self.assertEqual(reader.readinto(buffer), 1)
        self.assertEqual(reader.readinto(buffer), 1)
        with self.assertRaisesRegex(TimeoutError, "deadline exceeded"):
            reader.readinto(buffer)
        self.assertEqual(sock.calls, 2)
        self.assertEqual(sock.timeouts, [0.06, 0.01])

    def test_slow_drip_response_cannot_restart_exchange_timeout(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Length", "30")
                self.end_headers()
                for _ in range(30):
                    try:
                        self.wfile.write(b"x")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    time.sleep(0.04)

            def log_message(self, format, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_port

        def resolver(host, requested_port, *, type):
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    6,
                    "",
                    ("127.0.0.1", requested_port),
                ),
            ]

        transport = HttpTransport(
            {f"http://127.0.0.1:{port}"},
            allow_http=True,
            allow_non_global_addresses=True,
            resolver=resolver,
        )
        started = time.monotonic()
        try:
            with self.assertRaises(TimeoutError):
                transport.post(
                    f"http://127.0.0.1:{port}/webhook",
                    b"{}",
                    {"Content-Type": "application/json"},
                    0.12,
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)
        self.assertLess(time.monotonic() - started, 0.7)

    def test_connection_close_response_body_is_readable(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            connection = PinnedHTTPConnection(
                "127.0.0.1", server.server_port, ("127.0.0.1",), timeout=1
            )
            connection.request("POST", "/", body=b"{}")
            response = connection.getresponse()
            try:
                self.assertEqual(response.read(), b"ok")
            finally:
                response.close()
                connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(1)

    def test_deadline_reader_retains_socket_after_connection_close(self):
        left, right = socket.socketpair()
        reader = DeadlineSocket(left, ExchangeDeadline(1)).makefile("rb")
        try:
            right.sendall(b"ok")
            left.close()
            self.assertEqual(reader.read(2), b"ok")
        finally:
            reader.close()
            right.close()

    def test_recovered_delivery_fences_a_stale_result(self):
        self.enqueue()
        stale = self.store.claim_next(100, 10)
        current = self.store.claim_next(110, 10)
        self.assertEqual(stale.attempt_count, 1)
        self.assertEqual(current.attempt_count, 2)
        with self.assertRaisesRegex(RuntimeError, "lease was lost"):
            self.store.finish_attempt(stale, 111, status=204, succeeded=True)
        self.assertEqual(self.row("attempts"), [])
        self.assertEqual(
            self.row("delivery"),
            ("delivering", 2, 0, None, None),
        )
        self.store.finish_attempt(current, 112, status=204, succeeded=True)
        self.assertEqual(
            self.row("delivery"),
            ("succeeded", 2, 0, 204, None),
        )
        self.assertEqual(self.row("attempts"), [(2, 204, None)])

    def test_attempt_history_collision_is_failed_before_transport(self):
        self.enqueue()
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                """
                INSERT INTO delivery_attempts
                    (event_id, attempt_number, attempted_at, error_code)
                VALUES (?, ?, ?, ?)
                """,
                ("evt-1", 1, 50, "PreexistingHistory"),
            )
        transport = FakeTransport([204])
        worker = DeliveryWorker(
            self.store,
            {"primary": self.secret},
            transport,
            clock=lambda: 100,
        )

        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(transport.calls, [])
        self.assertEqual(
            self.row("delivery"),
            ("failed", 0, 0, None, "InvalidAttemptHistory"),
        )
        self.assertEqual(
            self.row("attempts"),
            [(1, None, "PreexistingHistory")],
        )

    def test_timeout_is_redacted_and_stops_after_budget(self):
        self.enqueue()
        first, _ = self.worker([TimeoutError("private endpoint")], now=100)
        self.assertEqual(first.run_once(), RunResult.RETRY_SCHEDULED)
        second, _ = self.worker([TimeoutError("private endpoint")], now=110)
        self.assertEqual(second.run_once(), RunResult.FAILED)
        self.assertEqual(self.row("delivery"), ("failed", 2, 0, None, "TimeoutError"))
        self.assertEqual(
            self.row("attempts"),
            [(1, None, "TimeoutError"), (2, None, "TimeoutError")],
        )

    def test_malformed_http_response_is_recorded_and_retried(self):
        self.enqueue()
        worker, _ = self.worker([
            http.client.BadStatusLine("private upstream response")
        ])
        self.assertEqual(worker.run_once(), RunResult.RETRY_SCHEDULED)
        self.assertEqual(
            self.row("delivery"),
            ("queued", 1, 110, None, "BadStatusLine"),
        )
        self.assertEqual(
            self.row("attempts"),
            [(1, None, "BadStatusLine")],
        )

    def test_unknown_key_fails_without_network_call(self):
        self.store.enqueue(
            "evt-1", "https://example.test/webhook", b'{}', "retired"
        )
        worker, transport = self.worker([])
        self.assertEqual(worker.run_once(), RunResult.FAILED)
        self.assertEqual(transport.calls, [])

    def test_duplicate_and_conflicting_enqueue_are_distinct(self):
        body = self.enqueue()
        self.assertEqual(
            self.store.enqueue("evt-1", "https://example.test/webhook", body, "primary"),
            "duplicate",
        )
        self.assertEqual(
            self.store.enqueue("evt-1", "https://other.test/webhook", body, "primary"),
            "conflict",
        )

    def test_ignored_insert_without_matching_delivery_is_storage_error(self):
        self.enqueue("evt-first")
        with closing(sqlite3.connect(self.database)) as connection, connection:
            connection.execute(
                "CREATE UNIQUE INDEX delivery_prefix_unique "
                "ON outbound_deliveries(substr(event_id, 1, 3))"
            )

        with self.assertRaisesRegex(sqlite3.DatabaseError, "matching delivery"):
            self.store.enqueue(
                "evt-second", "https://example.test/webhook",
                b'{"id":"evt-second"}', "primary",
            )
        with closing(sqlite3.connect(self.database)) as connection, connection:
            rows = connection.execute(
                "SELECT event_id FROM outbound_deliveries ORDER BY event_id"
            ).fetchall()
        self.assertEqual(rows, [("evt-first",)])


if __name__ == "__main__":
    unittest.main()
    ExchangeDeadline,
