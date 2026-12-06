"""Durable, atomic event deduplication backed by SQLite."""

import hashlib
import sqlite3
from pathlib import Path


class EventStore:
    def __init__(self, database_path: str):
        self.database_path = str(Path(database_path))
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def _initialize(self):
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS received_events (
                    event_id TEXT PRIMARY KEY,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )

    def record(self, event_id: str, body: bytes) -> str:
        """Return 'new', 'duplicate', or 'conflict' for an authenticated event."""
        digest = hashlib.sha256(body).hexdigest()
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO received_events (event_id, body_sha256) VALUES (?, ?)",
                (event_id, digest),
            )
            if cursor.rowcount == 1:
                return "new"
            stored_digest = connection.execute(
                "SELECT body_sha256 FROM received_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()[0]
        return "duplicate" if stored_digest == digest else "conflict"

    def check_ready(self) -> None:
        """Raise ``sqlite3.Error`` unless the receipt database is usable."""
        with self._connect() as connection:
            connection.execute("SELECT 1 FROM received_events LIMIT 1").fetchone()
