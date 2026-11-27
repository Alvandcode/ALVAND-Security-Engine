# Changelog

All notable changes to this project will be documented in this file.
Format based on Keep a Changelog; versions follow Semantic Versioning.

## [0.8.0] — Phase 6 CI: Signed Publishing Automation

### Added
- `scripts/publish_feodo_delta.py`: idempotent CI publisher — collect Feodo
  (CC0) → diff vs committed snapshot → signed delta package; no changes →
  no publish; initial run publishes the signed snapshot (once).
- `install_snapshot`: fresh-client bootstrap from a signed JSONL snapshot
  with the same verification pipeline (signature, hash, strict records,
  atomic apply, history) — adversarially tested.
- GitHub Actions: `ci.yml` (Rust+Python tests) and `collect.yml` (12h
  schedule + manual dispatch, fail-closed without the signing secret,
  actions pinned to commit SHAs).
- `database/README.md`: published layout, trust model, bootstrap steps.

### Security
- The publish workflow NEVER publishes unsigned packages: missing
  ALVAND_SIGNING_KEY secret = clean skip, never unsigned publish.
- Full chain verified locally end-to-end: snapshot → delta → client apply
  → version 1.0.1; tamper/unpinned-key/unsigned all rejected.

## [0.7.0] — Phase 6: Threat-Intel Collectors

### Added
- `alvand_engine.intel`: collector framework with honest run reports
  (fetched/accepted/rejected/duplicates), feed timestamp normalization.
- Feodo Tracker collector (CC0, no key) — live-tested end to end: real C2
  IPs collected, then a file containing one scored SUSPICIOUS (60).
- MalwareBazaar / URLhaus / ThreatFox collectors — implemented but
  terms-restricted: `allow_publish=False`, `license=None` (verified terms:
  not-for-profit fair-use; commercial may need Spamhaus subscription).
  Local storage only until redistribution terms are confirmed.
- `alvand collect --source <name> --db <path>` CLI.
- `docs/INTEL-SOURCES.md`: verified license/terms review per source with
  dates and references; documented confidence defaults.

## [0.6.0] — Phase 4 (group 2): YARA & APK Engines

### Added
- YARA engine: rules directory (validated per file — malformed rules are
  skipped and surfaced as warnings, never breaking the pipeline), meta-driven
  confidence/weight, 60s scan timeout.
- APK engine (Androguard): manifest facts recorded as weight-0 evidence
  (package, version, SDKs, permissions, components, native libraries,
  embedded DEX URLs); findings ONLY for dangerous permission combinations —
  a single ordinary permission is never evidence of malware.
- `EngineResult.notes` surfaced as report warnings.
- Optional extras: `pip install alvand-engine[engines]`.
- Real, harmless APK fixtures (Androguard's own test apps) for tests.
- `docs/ENGINES.md`: engine status matrix + dependency license inventory.

## [0.5.0] — Phase 5: Scanning Pipeline Completion

### Added
- Cooperative cancellation (`scanner.CancelToken`): a cancelled scan keeps
  partial evidence and reports status CANCELLED — distinct from failed and
  from clean.
- Scan history: every finalized report (COMPLETED / SCAN_INCOMPLETE /
  CANCELLED) is persisted into the local `scan_history` table through a
  short-lived writable connection; a history failure only warns, never
  breaks the scan.
- Report finalization order fixed: status/timestamps set BEFORE the report
  is saved (regression-tested).

## [0.4.0] — Phase 4 (group 1): Detection Engines

### Added
- `alvand_engine.engines` framework: uniform engine contract with honest
  status values (ok / unavailable / failed / timed_out); engine isolation —
  a crash or timeout in one engine yields SCAN_INCOMPLETE with a warning,
  never a silent clean result.
- Hash intelligence engine: exact sha256/sha1/md5 lookup in the local
  intelligence DB with per-source provenance in every finding.
- IOC intelligence engine: extracts URLs/domains/IPv4 from readable content
  (capped, lossy, never executed) and matches them against the local DB.
- Secret detection engine: 5 high-precision credential patterns (AWS keys,
  PEM private keys, GitHub/Google/Slack tokens); values are ALWAYS masked.
- Explainable risk scoring (`scoring.py`): maximum-group-weight model —
  repeated copies of one indicator never stack into independent evidence;
  small capped bonus for independent groups; `score_breakdown` in every
  report; score 0 + no evidence = NO_KNOWN_MATCH (never "clean").
- Scanner: engine selection, per-engine timeout budget, confidence capped by
  any degradation, `--db` CLI option, database version surfaced in reports.
- Database connections switched to explicit transaction control (autocommit
  mode + BEGIN/COMMIT) fixing a real bug where single `upsert_record` writes
  stayed invisible to other connections until an unrelated commit.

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
