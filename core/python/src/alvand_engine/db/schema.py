"""Migrations and schema versioning.

Migrations are applied in order inside transactions and tracked with the
``PRAGMA user_version`` counter. A migration never runs twice; a failed
migration leaves the database at its previous version (transactional).
"""

from __future__ import annotations

from pathlib import Path
from sqlite3 import Connection

#: Directory containing the ordered ``NNNN_name.sql`` migration files.
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"


def _migration_files() -> list[tuple[int, Path]]:
    """All migration files sorted by their numeric prefix."""
    out: list[tuple[int, Path]] = []
    for f in sorted(MIGRATIONS_DIR.glob("*.sql")):
        try:
            version = int(f.name.split("_", 1)[0])
        except ValueError as exc:
            raise RuntimeError(f"bad migration filename: {f.name}") from exc
        out.append((version, f))
    return out


def current_version(conn: Connection) -> int:
    """Currently applied schema version (0 = empty database)."""
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


def apply_migrations(conn: Connection) -> list[int]:
    """Apply all pending migrations in order.

    Returns the versions applied by this call. Each migration runs in a
    transaction so a failure never leaves a half-applied schema.
    """
    applied: list[int] = []
    current = current_version(conn)
    for version, path in _migration_files():
        if version <= current:
            continue
        sql = path.read_text(encoding="utf-8")
        try:
            # Explicit BEGIN/COMMIT inside the script: executescript autocommits
            # its own prologue, so transactionality must come from the script.
            conn.executescript(
                "BEGIN;\n" + sql + f"\nPRAGMA user_version = {version};\nCOMMIT;"
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        applied.append(version)
    return applied
