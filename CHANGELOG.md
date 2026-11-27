# Changelog

All notable changes to this project will be documented in this file.
Format based on Keep a Changelog; versions follow Semantic Versioning.

## [0.3.0] — Phase 3: Secure Update System

### Added
- `alvand_engine.updater`:
  - Delta package schema (add/update/remove), versioned, canonical JSON.
  - Strict delta validation incl. version format and monotonic versions.
  - Delta generation from a base record set (add vs update split).
  - Pure-Python Ed25519 (RFC 8032), pinned by the published RFC test vector.
  - Signed manifests with canonical serialization; file SHA-256 + size bound.
  - `apply_signed_package` / `apply_chain`: full verification pipeline,
    version-chain checks, atomic apply with integrity check, complete
    rollback on failure, update-history recording.
  - Production fail-closed: unsigned packages never accepted; dev mode
    records an explicit warning.
- Migration 0002: `meta` table storing the installed database version.
- `docs/UPDATE-SYSTEM.md`: protocol, key management, rotation, recovery.

### Security notes
- Missing delta, replay and rollback (downgrade) attempts are detected and
  rejected before any write.
- Manifests signed by non-pinned keys are rejected even if valid.

## [0.2.0] — Phase 2: Database Foundation

### Added
- SQLite intelligence database (`alvand_engine.db`):
  - Versioned, transactional migrations (tracked via `PRAGMA user_version`).
  - `intel_records` with full provenance (source, source_ref, timestamps,
    license nullable-unreviewed, confidence, JSON metadata).
  - Strict record validation + normalization for sha256/sha1/md5/url/domain/
    ipv4/ipv6 before anything reaches the database.
  - Duplicate handling policies: update (newest wins), skip, reject.
  - JSONL import (strict all-or-nothing or batch with per-line rejection
    reasons) and export.
  - `scan_history` and `update_history` tables.
  - Integrity helpers: `integrity_ok`, `foreign_keys_ok`.
- `database/SCHEMA.md` design document.

### Notes
- Duplicate identity is `(record_type, value, source)`: repeated copies of
  the same indicator can never count as independent evidence in scoring.

## [0.1.0] — Phase 1: Core Foundation

### Added
- Rust core crate `alvand-core` (GPL-3.0):
  - Streaming SHA-256 hashing with constant memory use.
  - Content-based file-type identification (magic bytes).
  - Input validation with configurable size limits.
  - JSON CLI `alvand-core inspect <path>`.
- Python package `alvand-engine` (GPL-3.0):
  - Scanner orchestration pipeline (Phase 1 scope).
  - Standard JSON scan report schema v1 with honest statuses and the
    `NO_KNOWN_MATCH` classification.
  - Rust bridge with automatic, explicitly-reported Python fallback.
  - CLI: `alvand scan`, `alvand hash`, `alvand version`.
- Full GPL-3.0 license text (official SPDX source).
- Project documentation: README, SECURITY, PROJECT_STATUS,
  IMPLEMENTATION_CHECKLIST.
- Tests: 14 Rust unit tests, 32 Python tests — all passing.
