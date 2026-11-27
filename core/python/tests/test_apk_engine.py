"""APK engine tests using real (harmless) Androguard test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from alvand_engine.config import Config
from alvand_engine.engines.apk_engine import _dangerous_combos, _strip_perm
from alvand_engine.scanner import Scanner

pytest.importorskip("androguard")

FIXTURES = Path(__file__).parent / "fixtures"


def test_permission_helper_strips_namespace():
    assert _strip_perm("android.permission.SEND_SMS") == "SEND_SMS"


def test_dangerous_combo_detection():
    hits = _dangerous_combos({"SEND_SMS", "RECEIVE_SMS", "INTERNET"})
    assert hits and hits[0][0] == 55
    # single permission never triggers
    assert _dangerous_combos({"SEND_SMS"}) == []
    assert _dangerous_combos(set()) == []


def test_real_apk_parsed(tmp_path):
    target = tmp_path / "tc.apk"
    target.write_bytes((FIXTURES / "TC-debug.apk").read_bytes())
    report = Scanner(Config()).scan(target)
    assert report["status"] == "COMPLETED"
    summaries = [e for e in report["evidence"] if e["kind"] == "apk_summary"]
    assert summaries and "package=org.t0t0.androguard.TC" in summaries[0]["detail"]
    # harmless test app: summary is weight 0 → NO_KNOWN_MATCH, score 0
    assert report["risk_score"] == 0
    assert report["classification"] == "NO_KNOWN_MATCH"


def test_real_apk_with_permissions(tmp_path):
    target = tmp_path / "vol.apk"
    target.write_bytes((FIXTURES / "a2dp.apk").read_bytes())
    report = Scanner(Config()).scan(target)
    assert report["status"] == "COMPLETED"
    summaries = [e for e in report["evidence"] if e["kind"] == "apk_summary"]
    assert summaries and "permissions=" in summaries[0]["detail"]
    # permission count > 0 in this real app
    import re

    m = re.search(r"permissions=(\d+)", summaries[0]["detail"])
    assert int(m.group(1)) > 0


def test_corrupt_apk_is_failed_not_clean(tmp_path):
    target = tmp_path / "fake.apk"
    target.write_bytes(b"PK\x03\x04" + b"\x00" * 32)  # zip magic, no content
    report = Scanner(Config()).scan(target)
    apk = [e for e in report["engines_used"] if e["name"] == "apk_analysis"]
    assert apk and apk[0]["status"] in ("failed", "unavailable")
    assert report["classification"] == "NO_KNOWN_MATCH"  # score unaffected
    assert report["status"] == "SCAN_INCOMPLETE" if apk[0]["status"] == "failed" else True


def test_non_apk_zip_not_selected(tmp_path):
    target = tmp_path / "plain.zip"
    target.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    report = Scanner(Config()).scan(target)
    assert not [e for e in report["engines_used"] if e["name"] == "apk_analysis"]
