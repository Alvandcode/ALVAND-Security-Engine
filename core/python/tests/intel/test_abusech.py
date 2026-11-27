"""abuse.ch collectors tests (MalwareBazaar / URLhaus / ThreatFox)."""

from __future__ import annotations

import pytest

from alvand_engine.intel import base as intel_base
from alvand_engine.intel import malwarebazaar, threatfox, urlhaus
from alvand_engine.intel.base import run_collector
from alvand_engine.db import store


def _open(intel_db):
    from alvand_engine.db import connection

    return connection.open_database(intel_db)


# --- MalwareBazaar ---------------------------------------------------------

MB_RESPONSE = {
    "query_status": "ok",
    "data": [
        {
            "sha256": "a" * 64,
            "sha1": "b" * 40,
            "md5": "c" * 32,
            "file_name": "invoice.exe",
            "signature": "AgentTesla",
            "tags": ["exe", "stealer"],
            "file_type": "exe",
        },
        {"sha256": "", "file_name": "bad.json"},  # rejected: no hash
    ],
}


def test_malwarebazaar_terms_and_store(intel_db, monkeypatch):
    monkeypatch.setattr(
        malwarebazaar, "http_post_json", lambda url, form, headers=None, timeout=60: MB_RESPONSE
    )
    report = run_collector(malwarebazaar, intel_db)
    assert report.fetched == 2
    assert report.accepted == 1
    assert report.license is None  # never invented
    assert report.allow_publish is False  # terms-restricted
    assert any("allow_publish=False" in n for n in report.notes)
    conn = _open(intel_db)
    rec = store.find(conn, "sha256", "a" * 64)
    assert rec.source == "malwarebazaar"
    assert rec.confidence == "high"
    assert rec.license is None
    assert rec.metadata["signature"] == "AgentTesla"
    conn.close()


def test_malwarebazaar_bad_query_status(intel_db, monkeypatch):
    monkeypatch.setattr(
        malwarebazaar, "http_post_json",
        lambda url, form, headers=None, timeout=60: {"query_status": "no_hash_limit"},
    )
    with pytest.raises(intel_base.CollectorError):
        list(malwarebazaar.fetch())


# --- URLhaus ---------------------------------------------------------------

UH_RESPONSE = {
    "query_status": "ok",
    "urls": [
        {
            "id": "42",
            "url": "http://evil.example.com/payload.bin",
            "url_status": "online",
            "threat": "malware_download",
            "date_added": "2026-01-01 10:00:00 UTC",
            "tags": [],
        },
        {"id": "43", "url": "", "url_status": "offline"},
    ],
}


def test_urlhaus_stores_url_and_host(intel_db, monkeypatch):
    monkeypatch.setattr(
        urlhaus, "http_post_json", lambda url, form, headers=None, timeout=60: UH_RESPONSE
    )
    report = run_collector(urlhaus, intel_db)
    assert report.accepted == 1
    assert len(report.rejected) == 1
    conn = _open(intel_db)
    rec = store.find(conn, "url", "http://evil.example.com/payload.bin")
    assert rec.metadata["host"] == "evil.example.com"
    assert rec.confidence == "high"
    assert rec.license is None
    conn.close()


# --- ThreatFox -------------------------------------------------------------

TF_RESPONSE = {
    "query_status": "ok",
    "data": [
        {
            "id": "77",
            "ioc": "185.10.10.10:443",
            "ioc_type": "ip:port",
            "malware": "win.agenttesla",
            "confidence_level": 75,
            "first_seen": "2026-01-01T00:00:00Z",
        },
        {
            "id": "78",
            "ioc": "c2.evil.example.com",
            "ioc_type": "domain",
            "malware": "win.emotet",
            "confidence_level": 30,
        },
        {
            "id": "79",
            "ioc": "weird",
            "ioc_type": "btc_address",  # unsupported type → rejected
            "confidence_level": 90,
        },
        {
            "id": "80",
            "ioc": "1.2.3.4:80",
            "ioc_type": "ip:port",
            "confidence_level": "not-a-number",  # rejected
        },
    ],
}


def test_threatfox_confidence_mapping_and_types(intel_db, monkeypatch):
    monkeypatch.setattr(
        threatfox, "http_post_json", lambda url, form, headers=None, timeout=60: TF_RESPONSE
    )
    report = run_collector(threatfox, intel_db)
    assert report.fetched == 4
    assert report.accepted == 2
    assert len(report.rejected) == 2
    conn = _open(intel_db)
    rec = store.find(conn, "ipv4", "185.10.10.10")  # port stripped
    assert rec.confidence == "high"  # 75 >= 75
    assert rec.metadata["confidence_level_raw"] == 75
    rec2 = store.find(conn, "domain", "c2.evil.example.com")
    assert rec2.confidence == "low"  # 30 < 40
    conn.close()
