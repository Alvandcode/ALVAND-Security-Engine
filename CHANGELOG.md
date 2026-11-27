# Changelog

All notable changes to this project will be documented in this file.
Format based on Keep a Changelog; versions follow Semantic Versioning.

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
