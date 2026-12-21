import re
import sqlite3


IDENTIFIER_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
SQLITE_MAX_INTEGER = 2**63 - 1
SQLITE_MAX_UNIXEPOCH = 253402300799


def sqlite_lease_deadline(now, lease_seconds):
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be non-negative integer Unix seconds")
    if (
        isinstance(lease_seconds, bool)
        or not isinstance(lease_seconds, int)
        or lease_seconds < 1
    ):
        raise ValueError("lease_seconds must be a positive integer")
    if now > SQLITE_MAX_INTEGER - lease_seconds:
        raise ValueError("lease deadline exceeds SQLite integer range")
    return now + lease_seconds


def sqlite_retry_timestamp(now, delay_seconds):
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise ValueError("now must be non-negative integer Unix seconds")
    if (
        isinstance(delay_seconds, bool)
        or not isinstance(delay_seconds, int)
        or delay_seconds < 1
    ):
        raise ValueError("retry delay must be a positive integer")
    if now > SQLITE_MAX_INTEGER - delay_seconds:
        raise ValueError("retry timestamp exceeds SQLite integer range")
    return now + delay_seconds


def ensure_component_schema(
    connection,
    component,
    version,
    required_columns,
    primary_keys,
    foreign_keys=None,
    *,
    not_null_columns,
):
    if (
        not isinstance(component, str)
        or not IDENTIFIER_PATTERN.fullmatch(component)
        or type(version) is not int
        or version < 1
    ):
        raise ValueError("invalid schema identity")
    foreign_keys = foreign_keys or {}
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS component_schema_versions (
            component TEXT PRIMARY KEY,
            version INTEGER NOT NULL CHECK (version > 0)
        )
        """
    )
    for table, expected in required_columns.items():
        if not IDENTIFIER_PATTERN.fullmatch(table):
            raise ValueError("invalid table identifier")
        rows = connection.execute(
            f'PRAGMA table_info("{table}")'
        ).fetchall()
        if not rows:
            raise sqlite3.DatabaseError("required database table is missing")
        actual = {row[1]: row[2].upper() for row in rows}
        if any(actual.get(name) != declared.upper() for name, declared in expected.items()):
            raise sqlite3.DatabaseError("database schema is incompatible")
        actual_primary_key = {row[1] for row in rows if row[5]}
        if actual_primary_key != set(primary_keys.get(table, ())):
            raise sqlite3.DatabaseError("database primary key is incompatible")
        actual_not_null = {row[1] for row in rows if row[3]}
        if actual_not_null != set(not_null_columns.get(table, ())):
            raise sqlite3.DatabaseError(
                "database column nullability is incompatible"
            )
        if table in foreign_keys:
            actual_foreign_keys = {
                (row[3], row[2], row[4])
                for row in connection.execute(
                    f'PRAGMA foreign_key_list("{table}")'
                ).fetchall()
            }
            if actual_foreign_keys != set(foreign_keys[table]):
                raise sqlite3.DatabaseError(
                    "database foreign key is incompatible"
                )
    stored = connection.execute(
        "SELECT version FROM component_schema_versions WHERE component = ?",
        (component,),
    ).fetchone()
    if stored is None:
        connection.execute(
            "INSERT INTO component_schema_versions (component, version) VALUES (?, ?)",
            (component, version),
        )
    elif stored[0] != version:
        raise sqlite3.DatabaseError("database schema version is unsupported")
