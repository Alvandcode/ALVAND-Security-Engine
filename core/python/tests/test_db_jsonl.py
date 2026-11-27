"""Tests for JSONL import/export."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from alvand_engine.db import connection, jsonl
from alvand_engine.db.jsonl import StrictModeError
from alvand_engine.db import store

SHA_A = "a" * 64
SHA_B = "b" * 64


@pytest.fixture
def db(tmp_path: Path):
    conn = connection.open_database(tmp_path / "t.sqlite")
    yield conn
    conn.close()


def write_jsonl(tmp_path: Path, lines: list[dict | str]) -> Path:
    p = tmp_path / "in.jsonl"
    p.write_text(
        "\n".join(
            l if isinstance(l, str) else json.dumps(l) for l in lines
        ),
        encoding="utf-8",
    )
    return p


def valid(value: str, **kw) -> dict:
    return {
        "record_type": "sha256",
        "value": value,
        "source": "feed-test",
        "confidence": "medium",
        "collected_at": "2026-01-01T00:00:00Z",
        **kw,
    }


def test_strict_import_all_or_nothing(db, tmp_path: Path):
    path = write_jsonl(tmp_path, [valid(SHA_A), valid(SHA_B)])
    report = jsonl.import_jsonl(db, path, strict=True)
    assert report.added == 2
    assert store.count(db) == 2


def test_strict_import_rejects_everything_on_bad_line(db, tmp_path: Path):
    path = write_jsonl(tmp_path, [valid(SHA_A), {"record_type": "sha256"}])
    with pytest.raises(StrictModeError):
        jsonl.import_jsonl(db, path, strict=True)
    assert store.count(db) == 0  # atomic: good record not half-imported


def test_batch_import_reports_rejections(db, tmp_path: Path):
    bad = {"record_type": "sha256", "value": "not-a-hash", "source": "s",
           "confidence": "low"}
    path = write_jsonl(tmp_path, [valid(SHA_A), bad, "not json at all"])
    report = jsonl.import_jsonl(db, path, strict=False)
    assert report.added == 1
    assert len(report.rejected) == 2
    assert report.rejected[0][0] == 2  # line 2
    assert report.rejected[1][0] == 3


def test_duplicate_handling_in_import(db, tmp_path: Path):
    path = write_jsonl(tmp_path, [valid(SHA_A), valid(SHA_A)])
    report = jsonl.import_jsonl(db, path)
    assert report.added == 1
    assert report.updated == 1  # same triple refreshed, not double-counted
    assert store.count(db) == 1


def test_export_roundtrip(db, tmp_path: Path):
    path = write_jsonl(tmp_path, [valid(SHA_A), valid(SHA_B)])
    jsonl.import_jsonl(db, path, strict=True)
    out = tmp_path / "out.jsonl"
    assert jsonl.export_jsonl(db, out) == 2
    lines = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    assert {l["value"] for l in lines} == {SHA_A, SHA_B}
    # re-import is a clean no-op update
    report = jsonl.import_jsonl(db, out, strict=True)
    assert report.added == 0 and report.updated == 2
    assert store.count(db) == 2


def test_blank_lines_skipped(db, tmp_path: Path):
    path = write_jsonl(tmp_path, [valid(SHA_A), "", ""])
    report = jsonl.import_jsonl(db, path, strict=True)
    assert report.added == 1
    assert report.lines == 1
