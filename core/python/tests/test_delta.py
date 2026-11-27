"""Delta package validation and generation tests."""

from __future__ import annotations

import pytest

from alvand_engine.updater.delta import (
    DeltaError,
    VersionError,
    build_delta,
    delta_bytes,
    parse_version,
    validate_delta,
)

SHA = "a" * 64


def rec(value=SHA, rtype="sha256", **kw) -> dict:
    return {
        "record_type": rtype,
        "value": value,
        "source": "feed-x",
        "confidence": "high",
        "collected_at": "2026-01-01T00:00:00Z",
        **kw,
    }


def delta(**kw) -> dict:
    base = {
        "schema_version": 1,
        "from_version": "1.0.0",
        "to_version": "1.0.1",
        "created_at": "2026-01-01T00:00:00Z",
        "add": [rec()],
        "update": [],
        "remove": [],
    }
    base.update(kw)
    return base


def test_valid_delta_passes():
    pkg = validate_delta(delta())
    assert pkg.from_version == "1.0.0"
    assert pkg.to_version == "1.0.1"


@pytest.mark.parametrize(
    ("bad", "match"),
    [
        (delta(schema_version=2), "schema_version"),
        (delta(from_version="1.0"), "X.Y.Z"),
        (delta(to_version="1.0.0"), "greater than"),
        (delta(to_version="1.0.0"), "rollback"),
        (delta(created_at="yesterday"), "ISO-8601"),
        (delta(add=[{"record_type": "sha256"}]), "add"),
        (delta(remove=[{"record_type": "sha256"}]), "remove"),
        (delta(update="nope"), "list"),
    ],
)
def test_invalid_deltas_rejected(bad, match):
    with pytest.raises(DeltaError, match=match):
        validate_delta(bad)


def test_replay_version_equal_rejected():
    with pytest.raises(DeltaError, match="greater than"):
        validate_delta(delta(from_version="1.0.1", to_version="1.0.1"))


def test_non_object_rejected():
    with pytest.raises(DeltaError):
        validate_delta([1, 2, 3])


def test_build_delta_splits_add_and_update():
    existing = {("sha256", SHA)}
    pkg = build_delta(
        existing_values=existing,
        new_records=[rec(), rec(value="b" * 64)],
        from_version="1.0.0",
        to_version="1.0.1",
    )
    assert len(pkg["add"]) == 1       # b*64 is new
    assert len(pkg["update"]) == 1    # a*64 already known


def test_build_delta_rejects_backwards_version():
    with pytest.raises(VersionError):
        build_delta(
            existing_values=set(),
            new_records=[],
            from_version="2.0.0",
            to_version="1.0.0",
        )


def test_validate_delta_is_used_on_build_output():
    pkg = build_delta(
        existing_values=set(),
        new_records=[rec()],
        from_version="1.0.0",
        to_version="1.0.1",
    )
    # Round-trip: the generated document validates again byte-for-byte.
    assert validate_delta(pkg).to_dict() == pkg


def test_parse_version():
    assert parse_version("0.2.0") == (0, 2, 0)
    with pytest.raises(VersionError):
        parse_version("1.0")
    with pytest.raises(VersionError):
        parse_version("1.0.0-beta")
    with pytest.raises(VersionError):
        parse_version(None)


def test_delta_bytes_canonical():
    a = delta_bytes(delta(add=[]))
    b = delta_bytes({"add": [], "created_at": "2026-01-01T00:00:00Z",
                     "from_version": "1.0.0", "remove": [],
                     "schema_version": 1, "to_version": "1.0.1",
                     "update": []})
    assert a == b  # key order must not matter
