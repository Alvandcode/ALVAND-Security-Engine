"""Tests for database connection, migrations and store operations."""

from __future__ import annotations

from pathlib import Path

import pytest

from alvand_engine.db import connection, store
from alvand_engine.db.records import Record, validate_record
from alvand_engine.db.store import DuplicateRecordError

SHA = "a" * 64


@pytest.fixture
def db(tmp_path: Path):
    conn = connection.open_database(tmp_path / "test.sqlite")
    yield conn
    conn.close()


def rec(**overrides) -> Record:
    base = {
        "record_type": "sha256",
        "value": SHA,
        "source": "test-source",
        "confidence": "high",
        "last_seen": "2026-02-01T00:00:00Z",
    }
    base.update(overrides)
    return validate_record(base)


def test_migrations_applied_and_versioned(db):
    assert connection.schema_version(db) == 1


def test_reopening_is_idempotent(tmp_path: Path):
    path = tmp_path / "again.sqlite"
    c1 = connection.open_database(path)
    c2 = connection.open_database(path)
    assert connection.schema_version(c1) == connection.schema_version(c2) == 1
    c1.close()
    c2.close()


def test_integrity_check(db):
    assert connection.integrity_ok(db)
    assert connection.foreign_keys_ok(db)


def test_insert_and_find(db):
    r = store.upsert_record(db, rec())
    assert r.added == 1
    found = store.find(db, "sha256", SHA)
    assert found is not None
    assert found.source == "test-source"
    assert found.license is None  # unreviewed is stored as NULL, honestly


def test_duplicate_update_mode_keeps_newest(db):
    store.upsert_record(db, rec(last_seen="2026-02-01T00:00:00Z"))
    r = store.upsert_record(db, rec(last_seen="2026-03-01T00:00:00Z",
                                    source_ref="official-42"))
    assert r.updated == 1
    found = store.find(db, "sha256", SHA)
    assert found.last_seen == "2026-03-01T00:00:00Z"
    assert found.source_ref == "official-42"


def test_duplicate_update_mode_ignores_older(db):
    store.upsert_record(db, rec(last_seen="2026-04-01T00:00:00Z"))
    r = store.upsert_record(db, rec(last_seen="2026-01-01T00:00:00Z"))
    assert r.skipped == 1


def test_duplicate_skip_mode(db):
    store.upsert_record(db, rec())
    r = store.upsert_record(db, rec(), on_duplicate="skip")
    assert r.skipped == 1
    assert store.count(db) == 1


def test_duplicate_reject_mode(db):
    store.upsert_record(db, rec())
    with pytest.raises(DuplicateRecordError):
        store.upsert_record(db, rec(), on_duplicate="reject")


def test_batch_is_atomic(db):
    records = [rec(value=f"{'b' * 63}{c}") for c in "abc"] + [None]  # None breaks
    with pytest.raises(Exception):
        store.upsert_many(db, records)
    assert store.count(db) == 0  # rollback, nothing half-stored


def test_count_by_type_and_sources(db):
    store.upsert_record(db, rec())
    store.upsert_record(db, rec(record_type="domain", value="evil.example.com"))
    assert store.count(db, "sha256") == 1
    assert store.count(db) == 2
    assert store.sources(db) == ["test-source"]


def test_save_scan_report_and_query(db):
    report = {
        "scan_id": "s-1",
        "file": {"name": "x.exe", "sha256": SHA},
        "status": "COMPLETED",
        "classification": "NO_KNOWN_MATCH",
        "risk_score": None,
        "completed_at": "2026-01-02T03:04:05Z",
    }
    store.save_scan_report(db, report)
    row = db.execute(
        "SELECT file_name, classification FROM scan_history WHERE id = 's-1'"
    ).fetchone()
    assert row == ("x.exe", "NO_KNOWN_MATCH")


def test_record_update_history(db):
    store.record_update(
        db, from_version="0.1.0", to_version="0.1.1", status="applied",
        added=5, updated=1, removed=0, details={"manifest": "m1"},
    )
    row = db.execute(
        "SELECT to_version, status, records_added FROM update_history"
    ).fetchone()
    assert row == ("0.1.1", "applied", 5)
