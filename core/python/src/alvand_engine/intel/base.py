"""Collector base: HTTP helpers, normalization, honest run reports."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..db.records import Record, RecordValidationError, validate_record

USER_AGENT = "alvand-security-engine/0.7 (+https://github.com/Alvandcode/ALVAND-Security-Engine)"


class CollectorError(Exception):
    """Network or protocol failure inside a collector."""


def http_post_json(
    url: str, form: dict[str, str], *, headers: dict[str, str] | None = None, timeout: int = 60
) -> dict[str, Any]:
    """POST a form and parse a JSON response (collected data is untrusted)."""
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"User-Agent": USER_AGENT, **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        raise CollectorError(f"request failed for {url}: {exc}") from exc


def http_get_json(url: str, *, timeout: int = 60) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError) as exc:
        raise CollectorError(f"request failed for {url}: {exc}") from exc


@dataclass
class CollectorReport:
    """Honest accounting of one collection run."""

    source: str
    license: str | None
    allow_publish: bool
    fetched: int = 0
    accepted: int = 0
    rejected: list[tuple[str, list[str]]] = field(default_factory=list)
    skipped_duplicates: int = 0
    notes: list[str] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "license": self.license,
            "allow_publish": self.allow_publish,
            "fetched": self.fetched,
            "accepted": self.accepted,
            "rejected": [{"item": i, "reasons": r} for i, r in self.rejected],
            "skipped_duplicates": self.skipped_duplicates,
            "notes": self.notes,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }


def normalize(raw: dict[str, Any], **overrides: Any) -> Record:
    """Validate + normalize one raw record dict; raises RecordValidationError."""
    data = dict(raw)
    data.update(overrides)
    return validate_record(data)


def to_iso_utc(value):
    """Convert common feed timestamp formats to ISO-8601 UTC.

    Feeds use '2026-01-01 00:00:00' or '2026-01-01 10:00:00 UTC' (UTC by
    their documentation). Already-ISO values pass through. Returns None when
    nothing sensible remains (record then defaults to 'now').
    """
    if not isinstance(value, str) or not value.strip():
        return None
    import time as _t

    v = value.strip().replace(" UTC", "")
    if v.endswith("Z"):
        try:
            _t.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
            return v
        except ValueError:
            return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            _t.strptime(v, fmt)
            return v.replace(" ", "T") + "Z"
        except ValueError:
            continue
    return None


def run_collector(
    collector,
    db_path: str,
    *,
    store_module=None,
) -> tuple[list[Record], CollectorReport]:
    """Run a collector: fetch, normalize, store with dedup, return report.

    Any single bad record never aborts the run — it is rejected with reasons.
    Storage failures DO abort (partial writes are never silent).
    """
    from ..db import store as _store
    from ..db.timefmt import iso_utc
    import sqlite3

    store_module = store_module or _store
    report = CollectorReport(
        source=collector.SOURCE_NAME,
        license=collector.LICENSE,
        allow_publish=collector.ALLOW_PUBLISH,
        started_at=iso_utc(time.time()),
    )

    conn = None
    try:
        from ..db import connection as db_connection

        conn = db_connection.open_database(db_path)
        raw_records = collector.fetch()
        for raw in raw_records:
            report.fetched += 1
            try:
                record = collector.normalize_record(raw)
            except RecordValidationError as exc:
                report.rejected.append(
                    (str(raw.get(collector.IDENTIFIER_FIELD, "?"))[:40], exc.reasons)
                )
                continue
            except CollectorError as exc:
                report.rejected.append((str(raw)[:40], [str(exc)]))
                continue
            result = store_module.upsert_record(
                conn, record, on_duplicate="update"
            )
            if result.added:
                report.accepted += 1
            else:
                report.skipped_duplicates += result.updated + result.skipped
    finally:
        if conn is not None:
            conn.close()

    report.notes.extend(collector.finish_notes())
    report.finished_at = iso_utc(time.time())
    return report
