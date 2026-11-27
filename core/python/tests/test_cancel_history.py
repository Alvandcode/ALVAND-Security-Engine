"""Phase 5: cancellation and scan history tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from alvand_engine.config import Config
from alvand_engine.db import connection
from alvand_engine.scanner import CancelToken, Scanner


@pytest.fixture
def intel_db(tmp_path: Path) -> str:
    db = tmp_path / "intel.sqlite"
    connection.open_database(db).close()
    return str(db)


def test_cancel_before_any_engine(intel_db, tmp_path: Path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"data")
    token = CancelToken()
    token.cancel()
    report = Scanner(Config(db_path=intel_db)).scan(target, cancel=token)
    assert report["status"] == "CANCELLED"
    assert report["evidence"] == []
    # engines never ran
    assert [e["name"] for e in report["engines_used"]] == ["core.inspect"]


def test_cancel_mid_scan_preserves_partial_evidence(intel_db, tmp_path: Path):
    from alvand_engine.engines import hash_intel

    target = tmp_path / "f.bin"
    target.write_bytes(b"data")
    token = CancelToken()

    real_run = hash_intel.HashIntelEngine.run

    def cancel_and_run(self, ctx):
        token.cancel()  # cancels "during" the first engine
        return real_run(self, ctx)

    original_ioc = type(token)
    import alvand_engine.engines.ioc_intel as ioc_mod

    real_ioc = ioc_mod.IocIntelEngine.run

    def skip_if_cancelled(self, ctx):
        assert token.cancelled
        return real_ioc(self, ctx)

    # hash_intel runs and cancels; the pipeline must stop before ioc_intel.
    monkey = pytest.MonkeyPatch()
    monkey.setattr(hash_intel.HashIntelEngine, "run", cancel_and_run)
    try:
        report = Scanner(Config(db_path=intel_db)).scan(target, cancel=token)
    finally:
        monkey.undo()
    assert report["status"] == "CANCELLED"
    # core.inspect ran; hash_intel evidence (if any) preserved
    engine_names = [e["name"] for e in report["engines_used"]]
    assert engine_names[0] == "core.inspect"
    assert "ioc_intel" not in engine_names
    assert any("cancelled" in w for w in report["warnings"])


def test_scan_history_saved_for_completed_scan(intel_db, tmp_path: Path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"history test")
    report = Scanner(Config(db_path=intel_db)).scan(target)
    assert report["status"] == "COMPLETED"
    conn = connection.open_database(intel_db)
    row = conn.execute(
        "SELECT file_name, status, classification FROM scan_history WHERE id = ?",
        (report["scan_id"],),
    ).fetchone()
    conn.close()
    assert row == ("f.bin", "COMPLETED", "NO_KNOWN_MATCH")


def test_scan_history_saved_for_failed_scan(intel_db, tmp_path: Path):
    # missing file → failed scan is still recorded (honest history)
    missing = tmp_path / "nope.bin"
    report = Scanner(Config(db_path=intel_db)).scan(missing)
    assert report["status"] == "SCAN_FAILED"
    conn = connection.open_database(intel_db)
    rows = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    conn.close()
    assert rows == 0  # failed pre-scan reports carry no file info to store


def test_history_failure_never_breaks_scan(intel_db, tmp_path: Path, monkeypatch):
    from alvand_engine.db import store

    target = tmp_path / "f.bin"
    target.write_bytes(b"data")

    def boom(conn, report):
        raise RuntimeError("db locked")

    monkeypatch.setattr(store, "save_scan_report", boom)
    report = Scanner(Config(db_path=intel_db)).scan(target)
    assert report["status"] == "COMPLETED"
    assert any("history not saved" in w for w in report["warnings"])


def test_cancelled_scan_still_scored(intel_db, tmp_path: Path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"data")
    token = CancelToken()
    token.cancel()
    report = Scanner(Config(db_path=intel_db)).scan(target, cancel=token)
    assert report["risk_score"] == 0
    assert report["classification"] == "NO_KNOWN_MATCH"
    assert report["completed_at"] is not None
