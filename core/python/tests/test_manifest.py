"""Manifest canonicalization, signing and verification tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from alvand_engine.updater import ed25519
from alvand_engine.updater.manifest import (
    FileEntry,
    ManifestError,
    build_manifest,
    canonical_json,
    hash_file,
    sign_manifest,
    verify_manifest,
)

SECRET = bytes(range(32))
TRUSTED = ed25519.public_key(SECRET).hex()


def manifest() -> dict:
    return build_manifest(
        database_version="1.0.1",
        files=[FileEntry("delta.json", "a" * 64, 123)],
        created_at="2026-01-01T00:00:00Z",
    )


def test_canonical_json_is_stable():
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert canonical_json({"a": [1, {"z": 0, "y": 1}]}) == b'{"a":[1,{"y":1,"z":0}]}'


def test_sign_and_verify_roundtrip():
    signed = sign_manifest(manifest(), SECRET.hex())
    content = verify_manifest(signed, TRUSTED)
    assert content["database_version"] == "1.0.1"
    assert "signature" not in content


def test_tampered_content_rejected():
    signed = sign_manifest(manifest(), SECRET.hex())
    signed["database_version"] = "9.9.9"  # attacker edits after signing
    with pytest.raises(ManifestError, match="verification FAILED"):
        verify_manifest(signed, TRUSTED)


def test_tampered_file_hash_rejected():
    signed = sign_manifest(manifest(), SECRET.hex())
    signed["files"][0]["sha256"] = "b" * 64
    with pytest.raises(ManifestError, match="verification FAILED"):
        verify_manifest(signed, TRUSTED)


def test_unsigned_manifest_rejected():
    with pytest.raises(ManifestError, match="not signed"):
        verify_manifest(manifest(), TRUSTED)


def test_wrong_pinned_key_rejected():
    signed = sign_manifest(manifest(), SECRET.hex())
    other = ed25519.public_key(bytes(range(32, 64))).hex()
    with pytest.raises(ManifestError, match="unpinned key"):
        verify_manifest(signed, other)


def test_unsupported_algorithm_rejected():
    signed = sign_manifest(manifest(), SECRET.hex())
    signed["signature"]["algorithm"] = "md5"
    # Re-sign with the new algorithm to isolate the algorithm check.
    from alvand_engine.updater.manifest import canonical_json as cj

    sig = ed25519.sign(cj({k: v for k, v in signed.items() if k != "signature"}), SECRET)
    signed["signature"]["signature"] = sig.hex()
    with pytest.raises(ManifestError, match="algorithm"):
        verify_manifest(signed, TRUSTED)


def test_empty_file_list_rejected():
    m = build_manifest(database_version="1.0.1", files=[], created_at="2026-01-01T00:00:00Z")
    signed = sign_manifest(m, SECRET.hex())
    with pytest.raises(ManifestError, match="no files"):
        verify_manifest(signed, TRUSTED)


def test_bad_manifest_version_rejected():
    m = manifest()
    m["manifest_version"] = 99
    signed = sign_manifest(m, SECRET.hex())
    with pytest.raises(ManifestError, match="manifest version"):
        verify_manifest(signed, TRUSTED)


def test_hash_file(tmp_path: Path):
    p = tmp_path / "f.bin"
    p.write_bytes(b"payload")
    sha, size = hash_file(p)
    import hashlib

    assert sha == hashlib.sha256(b"payload").hexdigest()
    assert size == len(b"payload")
