"""Scoring engine tests: explainability, no stacking, honest bands."""

from __future__ import annotations

import pytest

from alvand_engine.scoring import classify, score_evidence


def ev(kind, weight, detail="d", engine="e") -> dict:
    return {"engine": engine, "kind": kind, "detail": detail,
            "weight": weight, "confidence": "high"}


def test_no_evidence_is_no_known_match():
    r = score_evidence([])
    assert r.score == 0
    assert r.classification == "NO_KNOWN_MATCH"


def test_single_hash_match_dominates():
    r = score_evidence([ev("hash_match:sha256", 95, "exact match source=x")])
    assert r.score == 95
    assert r.classification == "MALICIOUS_INDICATORS"
    assert r.confidence == "high"


def test_same_hash_from_many_sources_does_not_stack():
    # Three sources reporting the SAME sha256 = ONE evidence group.
    evidence = [
        ev("hash_match:sha256", 95, f"source=s{i}") for i in range(3)
    ]
    r = score_evidence(evidence)
    assert r.score == 95  # not 100+, not averaged away


def test_same_ioc_from_many_sources_does_not_stack():
    detail = "ioc in file content matches local intelligence: evil.example.com (source=s1)"
    evidence = [ev("ioc_match:domain", 85, detail, engine="ioc_intel") for _ in range(3)]
    r = score_evidence(evidence)
    assert r.score == 85


def test_multiple_independent_groups_bonus_capped():
    evidence = [
        ev("hash_match:sha256", 95),
        ev("ioc_match:domain", 85, "…: a.example.com (source=s)"),
        ev("secret:aws_access_key", 45, "offset 1", engine="secrets"),
    ]
    r = score_evidence(evidence)
    assert r.score == min(100, 95 + 10)  # 2 extra groups -> +10 capped
    assert len(r.breakdown) == 3


def test_weights_below_threshold_do_not_create_bonus_groups():
    r = score_evidence([ev("hash_match:sha256", 95), ev("secret:x", 0)])
    assert r.score == 95  # zero-weight evidence ignored entirely


def test_classify_bands():
    assert classify(0) == "SAFE_INDICATORS"
    assert classify(19) == "SAFE_INDICATORS"
    assert classify(20) == "LOW_RISK"
    assert classify(39) == "LOW_RISK"
    assert classify(40) == "SUSPICIOUS"
    assert classify(69) == "SUSPICIOUS"
    assert classify(70) == "HIGH_RISK"
    assert classify(89) == "HIGH_RISK"
    assert classify(90) == "MALICIOUS_INDICATORS"
    assert classify(100) == "MALICIOUS_INDICATORS"


def test_weak_evidence_stays_low():
    r = score_evidence([ev("ioc_match:ipv4", 35, "…: 1.2.3.4 (source=s)")])
    assert r.score == 35
    assert r.classification == "LOW_RISK"  # 20-39 band
    assert r.confidence == "low"
