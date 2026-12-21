"""Operator-invoked retention policy for terminal webhook receipts."""

import argparse
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from event_store import EventStore
from sqlite_schema import SQLITE_MAX_UNIXEPOCH


def _require_retention_schema(path):
    uri = path.resolve().as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type = 'table'
                    AND name IN ('received_events', 'processing_jobs')
                """
            ).fetchall()
        }
    if tables != {"received_events", "processing_jobs"}:
        raise sqlite3.DatabaseError("retention database schema is missing")


def retention_cutoff(*, now, retention_seconds, timestamp_tolerance_seconds):
    for name, value in (
        ("now", now),
        ("retention_seconds", retention_seconds),
        ("timestamp_tolerance_seconds", timestamp_tolerance_seconds),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    minimum_retention = timestamp_tolerance_seconds * 2
    if retention_seconds < minimum_retention:
        raise ValueError(
            "retention_seconds must be at least twice timestamp_tolerance_seconds"
        )
    cutoff = max(0, now - retention_seconds)
    if cutoff > SQLITE_MAX_UNIXEPOCH:
        raise ValueError("retention cutoff exceeds SQLite's Unix-second range")
    return cutoff


def run_cleanup(
    database_path,
    *,
    now,
    retention_seconds,
    timestamp_tolerance_seconds,
    limit=100,
):
    path = Path(database_path)
    if not path.is_file():
        raise FileNotFoundError("database file does not exist")
    _require_retention_schema(path)
    cutoff = retention_cutoff(
        now=now,
        retention_seconds=retention_seconds,
        timestamp_tolerance_seconds=timestamp_tolerance_seconds,
    )
    deleted = EventStore(str(path)).purge_terminal(before=cutoff, limit=limit)
    return {"cutoff": cutoff, "deleted": deleted, "limit": limit}


def main(argv=None, *, clock=time.time):
    parser = argparse.ArgumentParser(
        description="Delete terminal webhook receipts outside the replay horizon"
    )
    parser.add_argument("--database", required=True)
    parser.add_argument("--retention-seconds", type=int, required=True)
    parser.add_argument("--timestamp-tolerance", type=int, default=300)
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        result = run_cleanup(
            args.database,
            now=int(clock()),
            retention_seconds=args.retention_seconds,
            timestamp_tolerance_seconds=args.timestamp_tolerance,
            limit=args.limit,
        )
    except (FileNotFoundError, ValueError):
        parser.error("invalid retention policy or database path")
    except sqlite3.Error:
        parser.error("retention cleanup failed")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
