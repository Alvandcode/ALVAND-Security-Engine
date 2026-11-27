"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def empty_file(tmp_path: Path) -> Path:
    p = tmp_path / "empty.bin"
    p.write_bytes(b"")
    return p


@pytest.fixture
def text_file(tmp_path: Path) -> Path:
    p = tmp_path / "notes.txt"
    p.write_bytes(b"hello alvand\n")
    return p


@pytest.fixture
def fake_pe_file(tmp_path: Path) -> Path:
    p = tmp_path / "prog.exe"
    p.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00\x04" + b"\x00" * 16)
    return p
