"""Durable, atomic event deduplication backed by SQLite."""

import hashlib
import secrets
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field

from event_identity import validate_event_id
from sqlite_schema import (
    ReviewRequired,
    SQLITE_MAX_INTEGER,
    SQLITE_MAX_UNIXEPOCH,
    ensure_component_schema,
    sqlite_lease_deadline,
    sqlite_store_path,
)


@dataclass(frozen=True)
class ProcessingJob:
    event_id: str
    body: bytes
    attempt_count: int
    claim_token: bytes | None = field(default=None, repr=False)


class InvalidStoredProcessingJobError(RuntimeError):
    pass


@dataclass(frozen=True)
class ProcessingReview:
    event_id: str
    attempt_count: int
    claim_token: bytes = field(repr=False)


class EventStore:
    def __init__(self, database_path: str, *, review_on_expiry=False):
        self.review_on_expiry = review_on_expiry
        self.database_path = sqlite_store_path(database_path)
        self._initialize()

    @property
    def review_on_expiry(self):
        return self._review_on_expiry

    @review_on_expiry.setter
    def review_on_expiry(self, value):
        if not isinstance(value, bool):
            raise ValueError("review_on_expiry must be a boolean")
        self._review_on_expiry = value

    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=5)
        try:
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("PRAGMA foreign_keys = ON")
            if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise sqlite3.OperationalError("foreign key enforcement unavailable")
            return connection
        except Exception:
            connection.close()
            raise

    def _initialize(self):
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS received_events (
                    event_id TEXT PRIMARY KEY,
                    body_sha256 TEXT NOT NULL,
                    received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS processing_jobs (
                    event_id TEXT PRIMARY KEY REFERENCES received_events(event_id),
                    body BLOB NOT NULL,
                    state TEXT NOT NULL DEFAULT 'queued'
                        CHECK (state IN ('queued', 'processing', 'succeeded', 'failed')),
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    available_at INTEGER NOT NULL DEFAULT 0,
                    lease_until INTEGER,
                    last_error TEXT,
                    claim_token BLOB
                )
                """
            )
            # Validate the existing layout and version before upgrading either.
            has_token = any(
                row[1] == "claim_token"
                for row in connection.execute("PRAGMA table_info(processing_jobs)")
            )
            ensure_component_schema(
                connection,
                "event_store",
                2 if has_token else 1,
                {
                    "received_events": {
                        "event_id": "TEXT",
                        "body_sha256": "TEXT",
                        "received_at": "TEXT",
                    },
                    "processing_jobs": {
                        "event_id": "TEXT",
                        "body": "BLOB",
                        "state": "TEXT",
                        "attempt_count": "INTEGER",
                        "available_at": "INTEGER",
                        "lease_until": "INTEGER",
                        "last_error": "TEXT",
                        **({"claim_token": "BLOB"} if has_token else {}),
                    },
                },
                {
                    "received_events": {"event_id"},
                    "processing_jobs": {"event_id"},
                },
                {
                    "processing_jobs": {
                        ("event_id", "received_events", "event_id")
                    }
                },
                not_null_columns={
                    "received_events": {"body_sha256", "received_at"},
                    "processing_jobs": {
                        "body",
                        "state",
                        "attempt_count",
                        "available_at",
                    },
                },
            )
            if not has_token:
                connection.execute(
                    "ALTER TABLE processing_jobs ADD COLUMN claim_token BLOB"
                )
                updated = connection.execute(
                    "UPDATE component_schema_versions SET version = 2 "
                    "WHERE component = 'event_store' AND version = 1"
                )
                if updated.rowcount != 1:
                    raise sqlite3.DatabaseError("event store upgrade failed")
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS processing_jobs_claimable
                ON processing_jobs (state, available_at, lease_until)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS processing_jobs_expiry
                ON processing_jobs (state, lease_until) WHERE state = 'processing'
                """
            )

    def record(self, event_id: str, body: bytes) -> str:
        """Return 'new', 'duplicate', or 'conflict' for an authenticated event."""
        validate_event_id(event_id)
        digest = hashlib.sha256(body).hexdigest()
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO received_events (event_id, body_sha256) VALUES (?, ?)",
                (event_id, digest),
            )
            if cursor.rowcount == 1:
                job = connection.execute(
                    "INSERT INTO processing_jobs (event_id, body) VALUES (?, ?)",
                    (event_id, body),
                )
                if job.rowcount != 1:
                    raise sqlite3.DatabaseError("processing job was not inserted")
                return "new"
            stored = connection.execute(
                """
                SELECT received_events.body_sha256, processing_jobs.event_id
                FROM received_events
                LEFT JOIN processing_jobs USING (event_id)
                WHERE received_events.event_id = ?
                """,
                (event_id,),
            ).fetchone()
            if stored is None:
                raise sqlite3.DatabaseError(
                    "ignored receipt insert has no matching event ID"
                )
            if stored[1] is None:
                raise sqlite3.DatabaseError(
                    "receipt is missing its processing job"
                )
        return "duplicate" if stored[0] == digest else "conflict"

    def claim_next(self, *, now: int, lease_seconds: int = 30):
        """Atomically lease one queued job or recover an expired lease."""
        lease_until = sqlite_lease_deadline(now, lease_seconds)
        invalid_stored_job = False
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT event_id, body, attempt_count, state, last_error
                FROM processing_jobs
                WHERE (state = 'queued' AND available_at <= ?)
                   OR (state = 'processing' AND lease_until <= ?)
                ORDER BY
                    CASE WHEN state = 'queued' AND attempt_count = 0
                         THEN 1 ELSE 0 END,
                    CASE WHEN state = 'queued' THEN available_at ELSE lease_until END,
                    event_id
                LIMIT 1
                """,
                (now, now),
            ).fetchone()
            if row is None:
                return None
            event_id, body, attempt_count = row[:3]
            hold = row[-2] == "processing" and row[-1] == "ReviewOnExpiry"
            manual_retry = row[-2] == "queued" and row[-1] == "review:retry"
            marker = "ReviewOnExpiry" if self.review_on_expiry or manual_retry else None
            invalid_stored_job = (
                isinstance(attempt_count, bool)
                or not isinstance(attempt_count, int)
                or attempt_count < 0
                or attempt_count >= SQLITE_MAX_INTEGER
            )
            if hold:
                updated = connection.execute(
                    """
                    UPDATE processing_jobs
                    SET lease_until = NULL, claim_token = ?, last_error = 'OutcomeUnknown'
                    WHERE event_id = ?
                    """,
                    (secrets.token_bytes(16), event_id),
                )
            elif invalid_stored_job:
                updated = connection.execute(
                    """
                    UPDATE processing_jobs
                    SET state = 'failed', available_at = 0,
                        claim_token = NULL, lease_until = NULL,
                        last_error = 'InvalidStoredJob', body = X''
                    WHERE event_id = ?
                    """,
                    (event_id,),
                )
            else:
                # Retention can reset attempt_count by deleting the prior receipt.
                claim_token = secrets.token_bytes(16)
                updated = connection.execute(
                    """
                    UPDATE processing_jobs
                    SET state = 'processing', attempt_count = attempt_count + 1,
                        lease_until = ?, claim_token = ?, last_error = ?
                    WHERE event_id = ?
                    """,
                    (lease_until, claim_token, marker, event_id),
                )
            if updated.rowcount != 1:
                raise sqlite3.DatabaseError("claim transition was not recorded")
        if hold:
            raise ReviewRequired
        if invalid_stored_job:
            raise InvalidStoredProcessingJobError(
                "processing job attempt count is invalid"
            )
        return ProcessingJob(event_id, body, attempt_count + 1, claim_token)

    def pending_reviews(self, *, after=""):
        """Read up to 100 held attempts in event ID order."""
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT event_id, attempt_count, claim_token FROM processing_jobs
                WHERE state = 'processing' AND lease_until IS NULL
                    AND last_error = 'OutcomeUnknown' AND event_id > ?
                ORDER BY event_id LIMIT 100
                """,
                (after,),
            ).fetchall()
        return [ProcessingReview(*row) for row in rows]

    def resolve_review(self, review: ProcessingReview, *, decision: str) -> bool:
        """Apply one operator decision only to the observed held attempt."""
        if not isinstance(review, ProcessingReview):
            raise TypeError("expected ProcessingReview")
        if decision not in ("confirm", "retry"):
            raise ValueError("decision must be confirm or retry")
        state = "succeeded" if decision == "confirm" else "queued"
        marker = "ConfirmedExternally" if decision == "confirm" else "review:retry"
        with closing(self._connect()) as connection, connection:
            changed = connection.execute(
                """
                UPDATE processing_jobs
                SET state = ?, available_at = 0, last_error = ?, claim_token = NULL,
                    body = CASE WHEN ? = 'succeeded' THEN X'' ELSE body END
                WHERE event_id = ? AND attempt_count = ? AND claim_token = ?
                    AND state = 'processing' AND lease_until IS NULL
                    AND last_error = 'OutcomeUnknown'
                """,
                (
                    state, marker, state, review.event_id,
                    review.attempt_count, review.claim_token,
                ),
            )
        return changed.rowcount == 1

    def complete(self, job: ProcessingJob) -> bool:
        """Mark the current claim successful; reject an obsolete claim."""
        if not isinstance(job, ProcessingJob):
            raise TypeError("job must be a ProcessingJob")
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                UPDATE processing_jobs
                SET state = 'succeeded', body = X'', lease_until = NULL,
                    claim_token = NULL, last_error = NULL
                WHERE event_id = ? AND state = 'processing'
                    AND lease_until IS NOT NULL
                    AND attempt_count = ? AND claim_token = ?
                """,
                (job.event_id, job.attempt_count, job.claim_token),
            )
        return cursor.rowcount == 1

    def fail(self, job: ProcessingJob, error: str, *, retry_at=None) -> bool:
        """Release a lease for bounded retry or mark it terminally failed."""
        if not isinstance(error, str) or not error:
            raise ValueError("error must be a non-empty string")
        if retry_at is not None and (
            isinstance(retry_at, bool)
            or not isinstance(retry_at, int)
            or retry_at < 0
            or retry_at > SQLITE_MAX_INTEGER
        ):
            raise ValueError("retry_at must fit a non-negative SQLite integer")
        state = "queued" if retry_at is not None else "failed"
        available_at = retry_at if retry_at is not None else 0
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                """
                UPDATE processing_jobs
                SET state = ?, available_at = ?, lease_until = NULL,
                    claim_token = NULL, last_error = ?,
                    body = CASE WHEN ? = 'failed' THEN X'' ELSE body END
                WHERE event_id = ? AND state = 'processing'
                    AND lease_until IS NOT NULL
                    AND attempt_count = ? AND claim_token = ?
                """,
                (
                    state,
                    available_at,
                    error[:512],
                    state,
                    job.event_id,
                    job.attempt_count,
                    job.claim_token,
                ),
            )
        return cursor.rowcount == 1

    def purge_terminal(self, *, before: int, limit: int = 100) -> int:
        """Delete bounded terminal receipts older than a Unix-second cutoff."""
        if (
            isinstance(before, bool)
            or not isinstance(before, int)
            or before < 0
            or before > SQLITE_MAX_UNIXEPOCH
        ):
            raise ValueError("before must fit SQLite's Unix-second range")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or limit < 1
            or limit > 1000
        ):
            raise ValueError("limit must be an integer from 1 to 1000")
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT processing_jobs.event_id
                FROM processing_jobs
                JOIN received_events USING (event_id)
                WHERE processing_jobs.state IN ('succeeded', 'failed')
                    AND received_events.received_at < datetime(?, 'unixepoch')
                ORDER BY received_events.received_at, processing_jobs.event_id
                LIMIT ?
                """,
                (before, limit),
            ).fetchall()
            event_ids = [row[0] for row in rows]
            deleted = connection.executemany(
                "DELETE FROM processing_jobs WHERE event_id = ?",
                ((event_id,) for event_id in event_ids),
            )
            if deleted.rowcount != len(event_ids):
                raise sqlite3.DatabaseError("incomplete retention delete")
            deleted = connection.executemany(
                "DELETE FROM received_events WHERE event_id = ?",
                ((event_id,) for event_id in event_ids),
            )
            if deleted.rowcount != len(event_ids):
                raise sqlite3.DatabaseError("incomplete retention delete")
        return len(event_ids)

    def check_ready(self) -> None:
        """Raise ``sqlite3.Error`` unless the receipt database is usable."""
        with closing(self._connect()) as connection, connection:
            connection.execute("PRAGMA busy_timeout = 1000")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("SELECT 1 FROM received_events LIMIT 1").fetchone()
            connection.execute(
                "UPDATE received_events SET event_id = event_id WHERE 0"
            )
            connection.execute("SELECT 1 FROM processing_jobs LIMIT 1").fetchone()
            connection.execute(
                "UPDATE processing_jobs SET event_id = event_id WHERE 0"
            )
