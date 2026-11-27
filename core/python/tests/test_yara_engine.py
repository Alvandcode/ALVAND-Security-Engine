"""YARA engine tests (yara-python must be installed)."""

from __future__ import annotations

import pytest

from alvand_engine.config import Config
from alvand_engine.scanner import Scanner

yara = pytest.importorskip("yara")

RULE_MATCHING = """
rule alvand_test_marker
{
    meta:
        description = "test marker"
        confidence = "high"
    strings:
        $a = "ALVAND_TEST_MARKER_STRING"
    condition:
        $a
}
"""

RULE_INNOCENT = """
rule alvand_innocent_rule
{
    meta:
        confidence = "low"
    strings:
        $a = "ZZZZ_NOT_IN_FILE_ZZZZ"
    condition:
        $a
}
"""

MALFORMED = "rule broken { this is not valid yara }"


def write_rules(tmp_path, *contents):
    d = tmp_path / "rules"
    d.mkdir()
    for i, c in enumerate(contents):
        (d / f"rule{i}.yar").write_text(c)
    return d


def test_yara_match_scores_high(tmp_path):
    rules = write_rules(tmp_path, RULE_MATCHING, RULE_INNOCENT)
    target = tmp_path / "sample.bin"
    target.write_bytes(b"data ALVAND_TEST_MARKER_STRING data")
    report = Scanner(Config(yara_rules_dir=str(rules))).scan(target)
    findings = [e for e in report["evidence"] if e["engine"] == "yara"]
    assert len(findings) == 1
    assert findings[0]["kind"] == "yara_match:alvand_test_marker"
    assert findings[0]["confidence"] == "high"
    assert report["risk_score"] >= 85
    assert report["classification"] in ("MALICIOUS_INDICATORS", "HIGH_RISK")


def test_malformed_rule_skipped_with_warning(tmp_path):
    rules = write_rules(tmp_path, RULE_MATCHING, MALFORMED)
    target = tmp_path / "sample.bin"
    target.write_bytes(b"data ALVAND_TEST_MARKER_STRING data")
    report = Scanner(Config(yara_rules_dir=str(rules))).scan(target)
    # valid rule still matched
    assert any(e["engine"] == "yara" for e in report["evidence"])
    # malformed surfaced honestly
    assert any("malformed YARA rule" in w for w in report["warnings"])
    assert report["status"] == "COMPLETED"  # skip ≠ failure


def test_no_rules_dir_is_unavailable(tmp_path):
    target = tmp_path / "f.bin"
    target.write_bytes(b"data")
    report = Scanner(Config()).scan(target)
    assert any(
        e["name"] == "yara" and e["status"] == "unavailable"
        for e in report["engines_used"]
    )
    assert any("rules directory" in w for w in report["warnings"])


def test_only_malformed_rules_is_unavailable(tmp_path):
    rules = write_rules(tmp_path, MALFORMED)
    target = tmp_path / "f.bin"
    target.write_bytes(b"data")
    report = Scanner(Config(yara_rules_dir=str(rules))).scan(target)
    assert any(
        e["name"] == "yara" and e["status"] == "unavailable"
        for e in report["engines_used"]
    )
    assert any("malformed YARA rule" in w for w in report["warnings"])


def test_no_match_is_clean_in_yara_but_no_known_match_overall(tmp_path):
    rules = write_rules(tmp_path, RULE_INNOCENT)
    target = tmp_path / "f.bin"
    target.write_bytes(b"nothing suspicious")
    report = Scanner(Config(yara_rules_dir=str(rules))).scan(target)
    assert not [e for e in report["evidence"] if e["engine"] == "yara"]
    assert report["classification"] == "NO_KNOWN_MATCH"
