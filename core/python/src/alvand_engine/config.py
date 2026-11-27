"""Engine configuration and resource limits.

Limits are conservative defaults from the engine threat model; callers may
tighten them but never bypass them entirely.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Limits:
    """Resource limits applied before and during a scan."""

    #: Maximum accepted input file size in bytes (512 MiB).
    max_file_size: int = 512 * 1024 * 1024
    #: Advisory scan time budget in seconds (enforced by the orchestrator).
    max_scan_seconds: int = 600
    #: Maximum nested-archive depth (reserved for archive engines).
    max_archive_depth: int = 5
    #: Maximum decompressed size from archives, in bytes (reserved).
    max_extracted_size: int = 2 * 1024 * 1024 * 1024

    def to_rust_limits(self) -> dict[str, int]:
        """Subset forwarded to the Rust core."""
        return {"max_file_size": self.max_file_size}


@dataclass
class Config:
    """Runtime configuration for a scan session."""

    #: Resource limits.
    limits: Limits = field(default_factory=Limits)
    #: Where the Rust core binary lives (auto-detected when empty).
    rust_core_path: str | None = None
    #: Path to the local intelligence database (Phase 2 schema). When empty,
    #: intelligence engines report "unavailable" honestly.
    db_path: str | None = None
    #: Database version override (auto-read from the DB when available).
    database_version: str | None = None
    #: Directory of YARA rule files (.yar/.yara). None = YARA engine
    #: unavailable (reported honestly).
    yara_rules_dir: str | None = None
