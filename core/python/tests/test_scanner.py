"""Tests for the scanning pipeline and standard report."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from alvand_engine.config import Config, Limits
from alvand_engine.reporting import classification_from_score, ScanStatus
from alvand_engine.scanner import Scanner
from alvand_engine.errors import InputRejected


def test_report_shape_completed(text_file: Path):
    report = Scanner().scan(text_file)
    assert report["schema_version"] == 1
    assert report["status"] == "COMPLETED"
    assert report["classification"] == "NO_KNOWN_MATCH"
    assert report["risk_score"] == 0  # Phase 4: scoring always runs, 0 = no evidence
    assert report["file"]["sha256"] == hashlib.sha256(b"hello alvand\n").hexdigest()
    assert report["file"]["size"] == text_file.stat().st_size
    assert any("database" in w for w in report["warnings"])
    assert report["completed_at"] is not None
    assert report["duration_ms"] >= 0


def test_missing_file_scan_failed(tmp_path: Path):
    report = Scanner().scan(tmp_path / "nope.bin")
    assert report["status"] == "SCAN_FAILED"
    assert report["classification"] is None


def test_empty_file_scan_failed(empty_file: Path):
    report = Scanner().scan(empty_file)
    assert report["status"] == "SCAN_FAILED"
    assert report["error"] == "input_rejected"


def test_oversized_file_rejected(tmp_path: Path):
    limits = Limits(max_file_size=4)
    p = tmp_path / "big.bin"
    p.write_bytes(b"123456")
    report = Scanner(Config(limits=limits)).scan(p)
    assert report["status"] == "SCAN_FAILED"
    assert report["error"] == "input_rejected"


def test_no_known_match_is_not_clean_language():
    # Guard against ever labeling NO_KNOWN_MATCH as clean/safe.
    from alvand_engine import reporting

    assert "CLEAN" not in reporting.CLASSIFICATIONS
    assert "SAFE" not in reporting.CLASSIFICATIONS
    assert "NO_KNOWN_MATCH" in reporting.CLASSIFICATIONS


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "SAFE_INDICATORS"),
        (19, "SAFE_INDICATORS"),
        (20, "LOW_RISK"),
        (39, "LOW_RISK"),
        (40, "SUSPICIOUS"),
        (69, "SUSPICIOUS"),
        (70, "HIGH_RISK"),
        (89, "HIGH_RISK"),
        (90, "MALICIOUS_INDICATORS"),
        (100, "MALICIOUS_INDICATORS"),
    ],
)
def test_classification_bands(score: int, expected: str):
    assert classification_from_score(score) == expected


def test_classification_rejects_out_of_range():
    with pytest.raises(ValueError):
        classification_from_score(101)
    with pytest.raises(ValueError):
        classification_from_score(-1)


def test_status_values_distinct():
    values = {s.value for s in ScanStatus}
    assert values == {"COMPLETED", "SCAN_INCOMPLETE", "SCAN_FAILED", "CANCELLED"}
    assert len(values) == 4


def test_report_is_serializable(text_file: Path):
    report = Scanner().scan(text_file)
    dumped = json.dumps(report)  # must not raise
    assert isinstance(dumped, str)
