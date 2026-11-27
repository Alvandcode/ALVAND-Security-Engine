"""Feodo Tracker collector tests (CC0)."""

from __future__ import annotations

import json

import pytest

from alvand_engine.intel import base as intel_base
from alvand_engine.intel import feodo
from alvand_engine.db import store

SAMPLE = [
    {
        "ip_address": "185.10.10.10",
        "port": "8080",
        "malware": "Dridex",
        "confidence_level": "High",
        "first_seen": "2026-01-01 00:00:00",
        "last_online": "2026-01-02",
    },
    {
        "ip_address": "192.0.2.5",
        "port": "443",
        "malware": "Emotet",
        "confidence_level": "Medium",
        "first_seen": "2026-01-01 00:00:00",
    },
    {"ip_address": "", "confidence_level": "High"},            # bad: no IP
    {"ip_address": "10.0.0.1", "confidence_level": "Extreme"},  # bad: conf
]


def test_fetch_and_store(intel_db, monkeypatch):
    monkeypatch.setattr(
        feodo, "http_get_json", lambda url, timeout=60: SAMPLE
    )
    from alvand_engine.intel.base import run_collector

    report = run_collector(feodo, intel_db)
    assert report.fetched == 4
    assert report.accepted == 2
    assert len(report.rejected) == 2
    assert report.license == "CC0-1.0"
    assert report.allow_publish is True
    from alvand_engine.db import connection as _c
    conn = _c.open_database(intel_db, readonly=True)
    rec = store.find(conn, "ipv4", "185.10.10.10")
    assert rec.source == "feodo-tracker"
    assert rec.confidence == "high"
    assert rec.license == "CC0-1.0"
    assert rec.metadata["malware"] == "Dridex"
    rec2 = store.find(conn, "ipv4", "192.0.2.5")
    assert rec2.confidence == "medium"
    conn.close()


def test_rerun_dedupes(intel_db, monkeypatch):
    monkeypatch.setattr(
        feodo, "http_get_json", lambda url, timeout=60: SAMPLE
    )
    from alvand_engine.intel.base import run_collector

    run_collector(feodo, intel_db)
    report = run_collector(feodo, intel_db)
    assert report.accepted == 0
    assert report.skipped_duplicates == 2
