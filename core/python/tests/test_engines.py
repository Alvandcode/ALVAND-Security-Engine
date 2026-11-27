"""End-to-end engine tests: hash intel, IOC intel, secrets, isolation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from alvand_engine.config import Config
from alvand_engine.db import connection
from alvand_engine.db import store
from alvand_engine.db.records import validate_record
from alvand_engine.scanner import Scanner


@pytest.fixture
def intel_db(tmp_path: Path):
    conn = connection.open_database(tmp_path / "intel.sqlite")
    yield conn, tmp_path / "intel.sqlite"
    conn.close()


def add_record(conn, **kw):
    base = {
        "record_type": "sha256",
        "value": "a" * 64,
        "source": "feed-test",
        "confidence": "high",
        "collected_at": "2026-01-01T00:00:00Z",
    }
    base.update(kw)
    store.upsert_record(conn, validate_record(base))


def test_known_malicious_hash_scores_high(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    payload = b"definitely malicious payload for testing"
    digest = hashlib.sha256(payload).hexdigest()
    add_record(conn, value=digest)
    target = tmp_path / "evil.bin"
    target.write_bytes(payload)

    report = Scanner(Config(db_path=str(db_path))).scan(target)
    assert report["status"] == "COMPLETED"
    assert report["risk_score"] >= 90
    assert report["classification"] == "MALICIOUS_INDICATORS"
    assert report["confidence"] == "high"
    assert any(e["engine"] == "hash_intel" for e in report["evidence"])
    assert report["database_version"] == "0.2.0"


def test_same_hash_three_sources_one_group(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    payload = b"x"
    digest = hashlib.sha256(payload).hexdigest()
    for src in ("s1", "s2", "s3"):
        add_record(conn, value=digest, source=src)
    target = tmp_path / "f.bin"
    target.write_bytes(payload)
    report = Scanner(Config(db_path=str(db_path))).scan(target)
    # One group max + no extra independent groups -> no bonus inflation.
    assert report["risk_score"] == 95


def test_unknown_file_is_no_known_match(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    target = tmp_path / "unknown.bin"
    target.write_bytes(b"nothing known about this")
    report = Scanner(Config(db_path=str(db_path))).scan(target)
    assert report["classification"] == "NO_KNOWN_MATCH"
    assert report["risk_score"] == 0
    assert report["status"] == "COMPLETED"


def test_ioc_intel_matches_domain_in_content(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    add_record(
        conn,
        record_type="domain",
        value="evil-c2.example.com",
        confidence="medium",
    )
    target = tmp_path / "note.txt"
    target.write_text("connect to http://evil-c2.example.com/payload now\n")
    report = Scanner(Config(db_path=str(db_path))).scan(target)
    ioc_evidence = [e for e in report["evidence"] if e["engine"] == "ioc_intel"]
    assert ioc_evidence
    assert report["risk_score"] >= 60
    assert report["classification"] in ("SUSPICIOUS", "HIGH_RISK")


def test_ioc_intel_ignores_clean_text(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    target = tmp_path / "clean.txt"
    target.write_text("hello world, nothing suspicious here\n")
    report = Scanner(Config(db_path=str(db_path))).scan(target)
    assert not [e for e in report["evidence"] if e["engine"] == "ioc_intel"]


def test_secrets_engine_finds_and_masks_aws_key(tmp_path: Path):
    target = tmp_path / "config.txt"
    target.write_text("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
    report = Scanner(Config()).scan(target)
    secret_evidence = [e for e in report["evidence"] if e["engine"] == "secrets"]
    assert secret_evidence
    detail = json.dumps(report)  # whole report as text
    assert "AKIAIOSFODNN7EXAMPLE" not in detail  # full value never leaks
    assert "AKIAIOSF" in detail  # masked prefix visible


def test_secrets_engine_ignores_binary(tmp_path: Path):
    target = tmp_path / "blob.bin"
    target.write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE\x00")
    report = Scanner(Config()).scan(target)
    assert not [e for e in report["evidence"] if e["engine"] == "secrets"]


def test_without_db_engines_unavailable_but_scan_completes(tmp_path: Path):
    target = tmp_path / "plain.bin"
    target.write_bytes(b"some content")
    report = Scanner(Config()).scan(target)
    assert report["status"] == "COMPLETED"
    assert report["classification"] == "NO_KNOWN_MATCH"
    assert any(
        "database not configured" in w for w in report["warnings"]
    )
    assert any(
        e["name"] == "hash_intel" and e["status"] == "unavailable"
        for e in report["engines_used"]
    )


def test_engine_failure_means_scan_incomplete(tmp_path: Path, monkeypatch):
    from alvand_engine.engines import hash_intel

    target = tmp_path / "f.bin"
    target.write_bytes(b"data")

    def boom(self, ctx):
        raise RuntimeError("engine exploded")

    monkeypatch.setattr(hash_intel.HashIntelEngine, "run", boom)
    report = Scanner(Config()).scan(target)
    assert report["status"] == "SCAN_INCOMPLETE"
    assert any("hash_intel" in w and "failed" in w for w in report["warnings"])
    assert report["confidence"] == "low"


def test_engine_timeout_means_scan_incomplete(tmp_path: Path, monkeypatch):
    from alvand_engine.config import Limits
    from alvand_engine.engines import secrets as secrets_mod
    from alvand_engine.engines.base import EngineResult
    import time as _time

    target = tmp_path / "f.bin"
    target.write_bytes(b"data")

    def slow(self, ctx):
        _time.sleep(2)
        return EngineResult(engine="secrets", status="ok")

    monkeypatch.setattr(secrets_mod.SecretsEngine, "run", slow)
    cfg = Config(limits=Limits(max_scan_seconds=1))
    report = Scanner(cfg).scan(target)
    assert report["status"] == "SCAN_INCOMPLETE"
    assert any(
        e["name"] == "secrets" and e["status"] == "timed_out"
        for e in report["engines_used"]
    )


def test_report_has_score_breakdown(intel_db, tmp_path: Path):
    conn, db_path = intel_db
    target = tmp_path / "f.bin"
    target.write_bytes(b"z")
    report = Scanner(Config(db_path=str(db_path))).scan(target)
    assert "score_breakdown" in report  # explainability is part of the contract
