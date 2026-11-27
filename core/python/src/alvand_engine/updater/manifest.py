"""Cryptographic manifest for update packages.

A manifest binds the package content (file hashes) to a database version and
a timestamp, signed with Ed25519. Clients verify the signature against the
pinned public key before trusting ANY content — production clients fail
closed (an unsigned manifest is never accepted).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from . import ed25519

MANIFEST_VERSION = 1
ALGORITHM = "ed25519"


class ManifestError(ValueError):
    """Raised for invalid, tampered or unverifiable manifests."""


def canonical_json(obj: dict) -> bytes:
    """Canonical serialization: sorted keys, minimal separators. The signature
    is computed over exactly these bytes, so every consumer sees the same
    message regardless of key ordering."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


@dataclass
class FileEntry:
    """One file inside the package, bound by its SHA-256."""

    path: str
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


def build_manifest(
    *,
    database_version: str,
    files: list[FileEntry],
    created_at: str,
    manifest_version: int = MANIFEST_VERSION,
) -> dict:
    """Create an unsigned manifest dict."""
    return {
        "manifest_version": manifest_version,
        "database_version": database_version,
        "created_at": created_at,
        "files": [f.to_dict() for f in files],
    }


def sign_manifest(manifest: dict, secret_key_hex: str) -> dict:
    """Return the manifest with an Ed25519 signature attached."""
    secret = ed25519.from_hex(secret_key_hex)
    public = ed25519.public_key(secret)
    sig = ed25519.sign(canonical_json(manifest), secret)
    return {
        **manifest,
        "signature": {
            "algorithm": ALGORITHM,
            "public_key": public.hex(),
            "signature": sig.hex(),
        },
    }


def verify_manifest(signed: dict, trusted_public_key_hex: str) -> dict:
    """Verify a signed manifest against the pinned public key.

    Returns the unsigned manifest content on success. Raises
    :class:`ManifestError` on ANY mismatch — fail closed.
    """
    signature = signed.get("signature")
    if not isinstance(signature, dict):
        raise ManifestError("manifest is not signed (fail closed)")
    if signature.get("algorithm") != ALGORITHM:
        raise ManifestError(f"unsupported signature algorithm: {signature.get('algorithm')!r}")

    content = {k: v for k, v in signed.items() if k != "signature"}
    try:
        sig = bytes.fromhex(signature.get("signature", ""))
    except (ValueError, TypeError):
        raise ManifestError("signature is not valid hex")
    try:
        expected_key = ed25519.from_hex(trusted_public_key_hex)
    except ed25519.Ed25519Error as exc:
        raise ManifestError(f"pinned public key invalid: {exc}")

    pinned = signature.get("public_key", "")
    if pinned.lower() != trusted_public_key_hex.lower():
        raise ManifestError("manifest signed by an unpinned key (rejected)")

    manifest_version = content.get("manifest_version")
    if manifest_version != MANIFEST_VERSION:
        raise ManifestError(f"unsupported manifest version: {manifest_version!r}")

    files = content.get("files")
    if not isinstance(files, list) or not files:
        raise ManifestError("manifest lists no files")
    for f in files:
        if (
            not isinstance(f, dict)
            or not isinstance(f.get("path"), str)
            or not isinstance(f.get("sha256"), str)
            or len(f["sha256"]) != 64
            or not isinstance(f.get("size_bytes"), int)
        ):
            raise ManifestError(f"malformed file entry: {f!r}")

    if not ed25519.verify(canonical_json(content), sig, expected_key):
        raise ManifestError("signature verification FAILED (tampered or wrong key)")
    return content


def hash_file(path: str | Path) -> tuple[str, int]:
    """SHA-256 + size of a file, for building or verifying FileEntries."""
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size
