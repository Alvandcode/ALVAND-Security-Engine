"""SQLite connection handling: pragmas, migrations, integrity checks."""

from __future__ import annotations

from pathlib import Path
from sqlite3 import Connection, connect

from .schema import apply_migrations, current_version


def open_database(path: str | Path, *, readonly: bool = False) -> Connection:
    """Open (and migrate) the engine database.

    Returns a connection with foreign keys enforced, WAL journaling for
    concurrent readers, and a sane busy timeout. Read-only connections skip
    migrations entirely.

    ``check_same_thread`` is disabled deliberately: engines run sequentially
    (one worker at a time), so the connection is never used concurrently.
    """
    conn = connect(str(path), timeout=30.0, check_same_thread=False)
    conn.row_factory = None
    # Explicit transaction control: connections run in autocommit mode and
    # multi-statement operations manage BEGIN/COMMIT/ROLLBACK themselves.
    conn.isolation_level = None
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    if readonly:
        conn.execute("PRAGMA query_only = ON")
    else:
        apply_migrations(conn)
    return conn


def schema_version(conn: Connection) -> int:
    """Version of the schema the database currently uses."""
    return current_version(conn)


def integrity_ok(conn: Connection) -> bool:
    """Run SQLite's full integrity check; False on any reported problem."""
    rows = conn.execute("PRAGMA integrity_check").fetchall()
    return len(rows) == 1 and rows[0][0] == "ok"


def foreign_keys_ok(conn: Connection) -> bool:
    """Run the foreign-key consistency check."""
    return conn.execute("PRAGMA foreign_key_check").fetchall() == []


def get_meta(conn: Connection, key: str) -> str | None:
    """Read one key from the meta table (None when absent)."""
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def set_meta(conn: Connection, key: str, value: str) -> None:
    """Write one key to the meta table (caller commits)."""
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
