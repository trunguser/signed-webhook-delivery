import re
import sqlite3


IDENTIFIER_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def ensure_component_schema(
    connection,
    component,
    version,
    required_columns,
    primary_keys,
):
    if (
        not isinstance(component, str)
        or not IDENTIFIER_PATTERN.fullmatch(component)
        or type(version) is not int
        or version < 1
    ):
        raise ValueError("invalid schema identity")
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
