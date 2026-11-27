"""JSONL import/export for the intelligence database.

JSON Lines is the exchange format for update packages: one validated record
per line. Import is strict by default (all-or-nothing); batch mode accepts
the valid subset and returns per-line rejection reasons so publishers can
fix their data without losing good records.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from sqlite3 import Connection
from typing import Iterable

from .records import Record, RecordValidationError, validate_record
from .store import DuplicatePolicy, upsert_many


@dataclass
class ImportReport:
    """Honest accounting of one import run."""

    lines: int = 0
    added: int = 0
    updated: int = 0
    skipped: int = 0
    rejected: list[tuple[int, list[str]]] = None  # (line_number, reasons)

    def __post_init__(self) -> None:
        if self.rejected is None:
            self.rejected = []

    def to_dict(self) -> dict:
        return {
            "lines": self.lines,
            "added": self.added,
            "updated": self.updated,
            "skipped": self.skipped,
            "rejected": [{"line": n, "reasons": r} for n, r in self.rejected],
        }


class StrictModeError(ValueError):
    """Raised when strict import hits an invalid or duplicate line."""


def export_jsonl(conn: Connection, out_path: str | Path) -> int:
    """Export every record as JSONL; returns the record count written."""
    cur = conn.execute(
        """
        SELECT id, record_type, value, source, source_ref, first_seen,
               last_seen, collected_at, license, confidence, metadata
          FROM intel_records
         ORDER BY record_type, value
        """
    )
    written = 0
    with Path(out_path).open("w", encoding="utf-8", newline="\n") as fh:
        for row in cur:
            record = {
                "id": row[0], "record_type": row[1], "value": row[2],
                "source": row[3], "source_ref": row[4], "first_seen": row[5],
                "last_seen": row[6], "collected_at": row[7], "license": row[8],
                "confidence": row[9], "metadata": json.loads(row[10]),
            }
            fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
            fh.write("\n")
            written += 1
    return written


def import_jsonl(
    conn: Connection,
    path: str | Path,
    *,
    strict: bool = True,
    on_duplicate: DuplicatePolicy = "update",
) -> ImportReport:
    """Import records from a JSONL file.

    - ``strict=True``: atomic all-or-nothing; the first invalid line aborts.
    - ``strict=False``: valid records are stored, invalid lines are listed in
      the returned report with exact line numbers and reasons.
    """
    report = ImportReport()
    accepted: list[Record] = []

    with Path(path).open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            report.lines += 1
            try:
                data = json.loads(line)
                if not isinstance(data, dict):
                    raise RecordValidationError(["line is not a JSON object"])
                accepted.append(validate_record(data))
            except (json.JSONDecodeError, RecordValidationError) as exc:
                reasons = getattr(exc, "reasons", None) or [str(exc)]
                if strict:
                    raise StrictModeError(f"line {lineno}: {reasons}") from exc
                report.rejected.append((lineno, reasons))

    if strict:
        result = upsert_many(conn, accepted, on_duplicate=on_duplicate)
    else:
        # Batch mode: only the accepted subset, still transactional per batch.
        from .store import upsert_record
        for rec in accepted:
            try:
                r = upsert_record(conn, rec, on_duplicate=on_duplicate)
                report.added += r.added
                report.updated += r.updated
                report.skipped += r.skipped
            except Exception as exc:  # defensive: unexpected storage errors
                report.rejected.append((0, [str(exc)]))
        conn.commit()
        return report

    report.added = result.added
    report.updated = result.updated
    report.skipped = result.skipped
    return report


def iter_jsonl(path: str | Path) -> Iterable[dict]:
    """Yield parsed JSON objects from a JSONL file (raises on bad lines)."""
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield json.loads(line)
