"""Tests for record validation and normalization."""

from __future__ import annotations

import pytest

from alvand_engine.db.records import (
    RecordValidationError,
    Record,
    validate_record,
    RECORD_TYPES,
)

SHA = "a" * 64


def good(**overrides) -> dict:
    base = {
        "record_type": "sha256",
        "value": SHA,
        "source": "test-source",
        "confidence": "high",
        "collected_at": "2026-01-01T00:00:00Z",
    }
    base.update(overrides)
    return base


def test_valid_record_passes_and_gets_id():
    rec = validate_record(good())
    assert len(rec.id) == 32
    assert rec.first_seen == "2026-01-01T00:00:00Z"


@pytest.mark.parametrize(
    ("rtype", "value", "normalized"),
    [
        ("sha256", "A" * 64, "a" * 64),
        ("md5", "B" * 32, "b" * 32),
        ("domain", "EVIL.Example.COM.", "evil.example.com"),
        ("ipv4", "8.8.8.8", "8.8.8.8"),
        ("ipv6", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("url", "https://Example.com/path", "https://Example.com/path"),
    ],
)
def test_normalization(rtype, value, normalized):
    rec = validate_record(good(record_type=rtype, value=value))
    assert rec.value == normalized


@pytest.mark.parametrize(
    ("rtype", "bad_value"),
    [
        ("sha256", "abc"),                      # too short
        ("sha256", "Z" * 64),                   # non-hex
        ("sha1", "a" * 41),
        ("md5", "a" * 33),
        ("domain", "-bad-.com"),
        ("domain", "a" * 300 + ".com"),
        ("ipv4", "999.1.1.1"),
        ("ipv6", "192.168.1.1"),                # ipv4 value in ipv6 field
        ("url", "ftp://example.com"),           # non-http scheme
        ("url", "https://"),                    # no host
    ],
)
def test_bad_values_rejected(rtype, bad_value):
    with pytest.raises(RecordValidationError):
        validate_record(good(record_type=rtype, value=bad_value))


def test_ipv4_field_rejects_ipv6_value():
    with pytest.raises(RecordValidationError):
        validate_record(good(record_type="ipv4", value="2001:db8::1"))


def test_wrong_record_type_rejected():
    with pytest.raises(RecordValidationError):
        validate_record(good(record_type="sha999"))
    assert "yara_rule" not in RECORD_TYPES  # added only in Phase 4, honestly


def test_missing_source_rejected():
    with pytest.raises(RecordValidationError):
        validate_record(good(source=""))


def test_bad_confidence_rejected():
    with pytest.raises(RecordValidationError):
        validate_record(good(confidence="certain"))


def test_bad_timestamp_rejected():
    with pytest.raises(RecordValidationError):
        validate_record(good(collected_at="yesterday"))


def test_unknown_field_rejected():
    with pytest.raises(RecordValidationError):
        validate_record(good(surprise="field"))


def test_license_may_be_none_but_never_fabricated():
    rec = validate_record(good())
    assert rec.license is None  # explicit: unreviewed, not invented


def test_collected_at_defaults_to_now():
    rec = validate_record(good())
    assert rec.collected_at.endswith("Z")


def test_roundtrip_dict():
    rec = validate_record(good(metadata={"tags": ["malware"]}))
    again = Record.from_dict(rec.to_dict())
    assert again == rec
