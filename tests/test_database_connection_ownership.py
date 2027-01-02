import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import event_store
import webhook_sender
from event_store import EventStore
from webhook_sender import DeliveryStore


class TrackingConnection(sqlite3.Connection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.was_closed = False
        self.fail_statement = None

    def execute(self, statement, parameters=()):
        if self.fail_statement and statement.lstrip().upper().startswith(
            self.fail_statement
        ):
            raise sqlite3.OperationalError("injected database failure")
        return super().execute(statement, parameters)

    def close(self):
        self.was_closed = True
        super().close()


class DatabaseConnectionOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.original_connect = sqlite3.connect

    def tearDown(self):
        self.temp_directory.cleanup()

    def test_stores_reject_private_memory_database(self):
        for store in (EventStore, DeliveryStore):
            for path in (":memory:", "./:memory:", Path(":memory:")):
                with self.subTest(store=store.__name__, path=path):
                    with self.assertRaisesRegex(ValueError, "file-backed"):
                        store(path)

    def test_file_backed_stores_survive_reopen(self):
        path = Path(self.temp_directory.name) / "memory.sqlite3"
        delivery = ("evt", "https://example.test/", b"{}", "primary")
        self.assertEqual(EventStore(path).record("evt", b"{}"), "new")
        self.assertEqual(DeliveryStore(path).enqueue(*delivery), "new")
        self.assertEqual(EventStore(path).record("evt", b"{}"), "duplicate")
        self.assertEqual(DeliveryStore(path).enqueue(*delivery), "duplicate")
        self.assertEqual(EventStore(path).record("evt", b"[]"), "conflict")
        changed = ("evt", "https://example.test/", b"[]", "primary")
        self.assertEqual(DeliveryStore(path).enqueue(*changed), "conflict")

    def tracking_connect(self, connections, fail_statement=None):
        def connect(*args, **kwargs):
            kwargs["factory"] = TrackingConnection
            connection = self.original_connect(*args, **kwargs)
            connection.fail_statement = fail_statement
            connections.append(connection)
            return connection

        return connect

    def assert_all_closed(self, connections):
        self.assertTrue(connections)
        self.assertTrue(all(connection.was_closed for connection in connections))

    def test_idle_claim_skips_ineligible_backlog(self):
        path = Path(self.temp_directory.name) / "backlog.sqlite3"
        events = EventStore(path)
        deliveries = DeliveryStore(path)
        count = 4096
        with closing(sqlite3.connect(path)) as db, db:
            db.executemany(
                "INSERT INTO received_events(event_id, body_sha256) VALUES (?, ?)",
                ((str(i), "digest") for i in range(count)),
            )
            db.execute("""
                INSERT INTO processing_jobs(event_id, body, state, attempt_count, lease_until)
                SELECT event_id, X'7B7D', 'processing', 1, 500 FROM received_events
            """)
            db.execute("""
                INSERT INTO outbound_deliveries(event_id, url, body, key_id, state)
                SELECT event_id, 'https://example.test/', X'7B7D', 'primary', 'succeeded'
                FROM received_events
            """)

        for store in (events, deliveries):
            with self.subTest(store=type(store).__name__):
                connection = store._connect()
                # A full scan costs more than one VM instruction per row.
                # Count progress callbacks instead of timing a particular machine.
                ticks = []
                connection.set_progress_handler(lambda: ticks.append(1), count)
                with patch.object(store, "_connect", return_value=connection):
                    self.assertIsNone(store.claim_next(now=100, lease_seconds=30))
                self.assertEqual(len(ticks), 0)

    def test_event_store_closes_every_opened_connection(self):
        connections = []
        database_path = str(Path(self.temp_directory.name) / "events.sqlite3")
        with patch.object(
            event_store.sqlite3,
            "connect",
            side_effect=self.tracking_connect(connections),
        ):
            store = EventStore(database_path)
            store.record("evt-1", b'{}')
            job = store.claim_next(now=100)
            store.complete(job)
            store.check_ready()

        self.assert_all_closed(connections)

    def test_delivery_store_closes_every_opened_connection(self):
        connections = []
        database_path = str(Path(self.temp_directory.name) / "deliveries.sqlite3")
        with patch.object(
            webhook_sender.sqlite3,
            "connect",
            side_effect=self.tracking_connect(connections),
        ):
            store = DeliveryStore(database_path)
            store.enqueue("evt-1", "https://example.test/hook", b'{}', "key-1")
            delivery = store.claim_next(100, 30)
            store.finish_attempt(delivery, 101, status=204, succeeded=True)

        self.assert_all_closed(connections)

    def test_store_setup_failure_closes_connection_before_retry(self):
        for store in (EventStore, DeliveryStore):
            with self.subTest(store=store.__name__):
                path = Path(self.temp_directory.name) / (store.__name__ + ".sqlite3")
                connections = []
                with patch.object(
                    sqlite3, "connect",
                    side_effect=self.tracking_connect(connections, "PRAGMA"),
                ):
                    with self.assertRaisesRegex(
                        sqlite3.OperationalError, "injected database failure"
                    ):
                        store(path)
                self.assert_all_closed(connections)
                store(path)

    def test_stores_close_connections_when_transactions_raise(self):
        event_path = str(Path(self.temp_directory.name) / "failure-events.sqlite3")
        delivery_path = str(
            Path(self.temp_directory.name) / "failure-deliveries.sqlite3"
        )
        event_store_instance = EventStore(event_path)
        delivery_store_instance = DeliveryStore(delivery_path)
        stores = (
            (event_store, event_store_instance.check_ready),
            (
                webhook_sender,
                lambda: delivery_store_instance.claim_next(100, 30),
            ),
        )
        for module, operation in stores:
            with self.subTest(module=module.__name__):
                connections = []
                with patch.object(
                    module.sqlite3,
                    "connect",
                    side_effect=self.tracking_connect(connections, "SELECT"),
                ):
                    with self.assertRaisesRegex(
                        sqlite3.OperationalError, "injected database failure"
                    ):
                        operation()

                self.assert_all_closed(connections)


if __name__ == "__main__":
    unittest.main()
