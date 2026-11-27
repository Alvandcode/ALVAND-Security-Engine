"""Tests for the Rust bridge and hashing provenance."""

from __future__ import annotations

from pathlib import Path

import pytest

from alvand_engine import rust_bridge
from alvand_engine.errors import FileNotFoundError_, InputRejected, RustCoreError


def test_empty_sha256_constant():
    assert rust_bridge.EMPTY_SHA256 == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_inspect_with_rust_core(text_file: Path):
    result = rust_bridge.inspect_file(text_file)
    assert len(result["sha256"]) == 64
    assert result["hasher"] == "rust-core"
    assert result["file_type"] == "generic"


def test_inspect_known_digest(text_file: Path):
    result = rust_bridge.inspect_file(text_file)
    import hashlib

    assert result["sha256"] == hashlib.sha256(b"hello alvand\n").hexdigest()


def test_inspect_detects_pe(fake_pe_file: Path):
    result = rust_bridge.inspect_file(fake_pe_file)
    assert result["file_type"] == "windows-pe"


def test_missing_file_raises(text_file: Path):
    with pytest.raises(FileNotFoundError_):
        rust_bridge.inspect_file(Path(text_file.parent / "does-not-exist.bin"))


def test_empty_file_rejected(empty_file: Path):
    with pytest.raises(InputRejected):
        rust_bridge.inspect_file(empty_file)


def test_fallback_path_reports_hashlib(tmp_path: Path, monkeypatch):
    # Force the "binary missing" branch and verify the honest fallback.
    monkeypatch.delenv("ALVAND_CORE_PATH", raising=False)
    monkeypatch.setattr(rust_bridge, "_find_binary", lambda override=None: None)
    p = tmp_path / "f.bin"
    p.write_bytes(b"abc")
    result = rust_bridge.inspect_file(p)
    assert result["hasher"] == "python-hashlib"
    assert len(result["sha256"]) == 64


def test_invalid_json_raises(tmp_path: Path, monkeypatch):
    class FakeProc:
        returncode = 0
        stdout = "not-json"
        stderr = ""

    monkeypatch.setattr(
        rust_bridge.subprocess, "run", lambda *a, **kw: FakeProc()
    )
    p = tmp_path / "ok.bin"
    p.write_bytes(b"data")
    with pytest.raises(RustCoreError):
        rust_bridge.inspect_file(p)
