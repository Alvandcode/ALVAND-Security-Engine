"""Bridge between the Python orchestrator and the Rust core binary.

The Rust core (`alvand-core`) performs hashing, file identification and
validation. Communication is via a documented JSON CLI (see
``core/rust/src/main.rs`` and ``docs/rust-core-cli.md``) — deliberately no
FFI, keeping the interface stable and easy to audit.

If the binary is missing, hashing falls back to Python's hashlib and the
fallback is explicitly reported so consumers never mistake the code path.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any, TypedDict

from .errors import FileNotFoundError_, InputRejected, RustCoreError

#: Digest of the empty string, used by tests.
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

#: Chunk size for the Python hashing fallback (64 KiB).
_CHUNK = 64 * 1024


class InspectResult(TypedDict):
    """Result of inspecting one file."""

    sha256: str
    size_bytes: int
    name: str
    file_type: str
    extension: str | None
    hasher: str  # "rust-core" or "python-hashlib" (honest provenance)


def _find_binary(override: str | None = None) -> Path | None:
    """Locate the ``alvand-core`` binary.

    Search order: explicit override, ``ALVAND_CORE_PATH`` environment
    variable, sibling ``core/rust/target/release`` folder.
    """
    candidates: list[Path] = []
    if override:
        candidates.append(Path(override))
    env = os.environ.get("ALVAND_CORE_PATH")
    if env:
        candidates.append(Path(env))
    release = Path(__file__).resolve().parents[3] / "rust" / "target" / "release"
    for name in ("alvand-core.exe", "alvand-core"):
        candidates.append(release / name)
    for c in candidates:
        if c.is_file():
            return c
    return None


def rust_core_available(override: str | None = None) -> bool:
    """Return True when the Rust core binary can be located."""
    return _find_binary(override) is not None


def inspect_file(path: Path, rust_core_path: str | None = None) -> InspectResult:
    """Validate, hash and identify one file.

    Uses the Rust core when available; otherwise falls back to hashlib and a
    minimal magic-byte check, reporting which hasher was used. Raises
    :class:`RustCoreError` when the binary exists but fails (fail loudly
    rather than silently degrading an already-degraded code path).
    """
    binary = _find_binary(rust_core_path)
    if binary is not None:
        try:
            proc = subprocess.run(
                [str(binary), "inspect", str(path)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RustCoreError(f"rust core invocation failed: {exc}") from exc
        if proc.returncode not in (0, 2):
            raise RustCoreError(
                f"rust core failed (exit {proc.returncode}): {proc.stderr.strip()[:200]}"
            )
        try:
            data: dict[str, Any] = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RustCoreError("rust core returned invalid JSON") from exc
        if data.get("error") == "not_found":
            raise FileNotFoundError_(str(path))
        if data.get("error"):
            # Other rejections (too_large, empty, invalid_path...) are user-input
            # problems, not engine faults.
            raise InputRejected(f"{data['error']}: {path.name}")
        return InspectResult(
            sha256=data["sha256"],
            size_bytes=data["size_bytes"],
            name=data["name"],
            file_type=data["file_type"],
            extension=data.get("extension"),
            hasher="rust-core",
        )

    # --- fallback path: no Rust binary -------------------------------------
    return _inspect_python(path)


_MAGIC: tuple[bytes, str] = (
    (b"MZ", "windows-pe"),
    (b"PK", "zip"),
    (b"\x7fELF", "elf"),
    (b"%PDF", "pdf"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
)


def _inspect_python(path: Path) -> InspectResult:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise FileNotFoundError_(str(path)) from exc
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            hasher.update(chunk)
    header = b""
    with path.open("rb") as fh:
        header = fh.read(16)
    ftype = "generic"
    for magic, name in _MAGIC:
        if header.startswith(magic):
            ftype = name
            break
    return InspectResult(
        sha256=hasher.hexdigest(),
        size_bytes=size,
        name=path.name,
        file_type=ftype,
        extension=path.suffix.lstrip(".").lower() or None,
        hasher="python-hashlib",
    )

