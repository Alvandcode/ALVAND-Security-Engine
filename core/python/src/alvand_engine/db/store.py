"""Store operations: insert/upsert/query intelligence records.

Duplicate policy (per record, per source triple ``(record_type, value,
source)``):

- ``update`` (default): refresh ``last_seen``/``source_ref``/metadata when the
  incoming record is newer; repeated copies of the same record never become
  independent evidence (scoring relies on this).
- ``skip``: ignore if it already exists.
- ``reject``: raise ``DuplicateRecordError`` (strict import mode).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from sqlite3 import Connection
from typing import Literal, Iterator

from .records import Record, metadata_json
from .timefmt import iso_utc

DuplicatePolicy = Literal["update", "skip", "reject"]


class DuplicateRecordError(ValueError):
    """Raised in ``reject`` mode when an identical triple already exists."""


@dataclass
class UpsertResult:
    added: int = 0
    updated: int = 0
    skipped: int = 0


def upsert_record(
    conn: Connection,
    record: Record,
    *,
    on_duplicate: DuplicatePolicy = "update",
) -> UpsertResult:
    """Insert one validated record, handling duplicates per policy."""
    existing = find(conn, record.record_type, record.value, record.source)
    if existing is not None:
        if on_duplicate == "reject":
            raise DuplicateRecordError(
                f"duplicate: {record.record_type}/{record.value}/{record.source}"
            )
        if on_duplicate == "skip":
            return UpsertResult(skipped=1)
        # update mode: only refresh if the incoming record is newer or richer.
        if existing.last_seen and record.last_seen and record.last_seen < existing.last_seen:
            return UpsertResult(skipped=1)
        conn.execute(
            """
            UPDATE intel_records
               SET last_seen = ?, source_ref = ?, license = ?, confidence = ?,
                   metadata = ?
             WHERE record_type = ? AND value = ? AND source = ?
            """,
            (
                record.last_seen, record.source_ref, record.license,
                record.confidence, metadata_json(record),
                record.record_type, record.value, record.source,
            ),
        )
        return UpsertResult(updated=1)

    conn.execute(
        """
        INSERT INTO intel_records
            (id, record_type, value, source, source_ref, first_seen, last_seen,
             collected_at, license, confidence, metadata)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.id, record.record_type, record.value, record.source,
            record.source_ref, record.first_seen, record.last_seen,
            record.collected_at, record.license, record.confidence,
            metadata_json(record),
        ),
    )
    return UpsertResult(added=1)


def upsert_many(
    conn: Connection,
    records: Iterator[Record] | list[Record],
    *,
    on_duplicate: DuplicatePolicy = "update",
) -> UpsertResult:
    """Upsert a batch inside one explicit transaction. Atomic: any failure
    rolls the whole batch back."""
    result = UpsertResult()
    conn.execute("BEGIN")
    try:
        for record in records:
            r = upsert_record(conn, record, on_duplicate=on_duplicate)
            result.added += r.added
            result.updated += r.updated
            result.skipped += r.skipped
        conn.execute("COMMIT")
    except Exception:
        conn.rollback()
        raise
    return result


def find(
    conn: Connection, record_type: str, value: str, source: str | None = None
) -> Record | None:
    """Look up one record by type+value (optionally pinned to one source)."""
    if source is None:
        row = conn.execute(
            "SELECT * FROM intel_records WHERE record_type = ? AND value = ? LIMIT 1",
            (record_type, value),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM intel_records WHERE record_type = ? AND value = ? "
            "AND source = ? LIMIT 1",
            (record_type, value, source),
        ).fetchone()
    return _row_to_record(row) if row else None


def count(conn: Connection, record_type: str | None = None) -> int:
    """Number of stored records, optionally filtered by type."""
    if record_type is None:
        row = conn.execute("SELECT COUNT(*) FROM intel_records").fetchone()
    else:
        row = conn.execute(
            "SELECT COUNT(*) FROM intel_records WHERE record_type = ?",
            (record_type,),
        ).fetchone()
    return int(row[0])


def sources(conn: Connection) -> list[str]:
    """All distinct sources present in the store."""
    return [r[0] for r in conn.execute(
        "SELECT DISTINCT source FROM intel_records ORDER BY source"
    ).fetchall()]


def _row_to_record(row: tuple) -> Record:
    return Record(
        id=row[0],
        record_type=row[1],
        value=row[2],
        source=row[3],
        source_ref=row[4],
        first_seen=row[5],
        last_seen=row[6],
        collected_at=row[7],
        license=row[8],
        confidence=row[9],
        metadata=json.loads(row[10]),
    )


def save_scan_report(conn: Connection, report: dict) -> None:
    """Append a completed scan report to the local scan history."""
    file_info = report.get("file", {})
    conn.execute(
        """
        INSERT OR REPLACE INTO scan_history
            (id, file_sha256, file_name, status, classification, risk_score,
             report_json, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report["scan_id"],
            file_info.get("sha256", ""),
            file_info.get("name"),
            report.get("status", ""),
            report.get("classification"),
            report.get("risk_score"),
            json.dumps(report, sort_keys=True),
            iso_utc(0) if not report.get("completed_at") else report["completed_at"],
        ),
    )
    conn.commit()


def record_update(
    conn: Connection,
    *,
    from_version: str | None,
    to_version: str,
    status: str,
    added: int = 0,
    updated: int = 0,
    removed: int = 0,
    details: dict | None = None,
) -> None:
    """Append one row to the update history (Phase 3 consumes this)."""
    conn.execute(
        """
        INSERT INTO update_history
            (from_version, to_version, applied_at, status, records_added,
             records_updated, records_removed, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            from_version, to_version, iso_utc(time.time()),
            status, added, updated, removed,
            json.dumps(details or {}, sort_keys=True),
        ),
    )
    conn.commit()
