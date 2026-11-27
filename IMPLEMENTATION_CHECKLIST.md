# Implementation Checklist

Labels: `[x]` Completed · `[~]` In Progress · `[ ]` Not Started · `[!]` Blocked

## Phase 1 — Core Foundation

- [x] Rust core crate: SHA-256 streaming hashing
- [x] Rust core: file-type identification via magic bytes (extension spoofing ignored)
- [x] Rust core: input validation with configurable limits
- [x] Rust JSON CLI (`alvand-core inspect`) with documented contract
- [x] Rust unit tests (14 tests) — passing
- [x] Python package `alvand_engine` (scanner, reporting, rust_bridge, config, errors, cli)
- [x] Standard JSON report schema v1 with honest statuses
- [x] `NO_KNOWN_MATCH` classification (never "clean")
- [x] Python hashing fallback with explicit provenance
- [x] Python tests (32 tests) — passing
- [x] CLI (`alvand scan/hash/version`)
- [x] GPL-3.0 LICENSE (full official text)
- [x] README, PROJECT_STATUS, SECURITY, CONTRIBUTING, CHANGELOG
- [ ] CI workflow (GitHub Actions) — repository not on GitHub yet

## Phase 2 — Database Foundation

- [x] SQLite versioned schema (migration 0001, `PRAGMA user_version`)
- [x] Transactional migrations, idempotent on reopen
- [x] JSONL import/export (strict all-or-nothing + batch mode with reasons)
- [x] Provenance storage (source, source_ref, timestamps, license, confidence)
- [x] Record validation & normalization (hashes, domains, IPs, URLs)
- [x] Duplicate detection with update/skip/reject policies
- [x] Integrity checks (`integrity_check`, `foreign_key_check`)
- [x] Scan history + update history tables wired
- [x] 44 database tests passing

## Phase 3 — Secure Update System

- [x] Delta schema + generation (versioned, canonical JSON)
- [x] Delta validation (schema + every record, fail-loud reasons)
- [x] Ed25519 (RFC 8032, pure Python, RFC test vector pinned)
- [x] Manifest build + canonical serialization + signing
- [x] Signature verification with pinned public key (unpinned keys rejected)
- [x] File hash binding inside manifest
- [x] Transactional apply with integrity check
- [x] Rollback on any failure (records + version stamp + history atomic)
- [x] Missing-delta / out-of-order chain detection
- [x] Replay + rollback (version downgrade) rejection
- [x] Unsigned package rejection in production (fail closed)
- [x] Update history recorded
- [x] 48 update-system tests passing
- [ ] Release workflow publishing signed packages (Phase 6 collector work)

## Phase 4 — Detection Engines

- [x] Engine framework: uniform contract, isolation, honest status values
- [x] Hash intelligence (local DB, exact matches, per-source provenance)
- [x] IOC intelligence (URL/domain/IP extraction + local DB lookup)
- [x] Secret detection (built-in high-precision patterns, always masked)
- [x] Explainable scoring: no evidence stacking, capped group bonus,
      score_breakdown in every report
- [x] Engine failure/timeout → SCAN_INCOMPLETE (never silently clean)
- [x] Unavailable engine → explicit warning + confidence capped
- [~] ClamAV integration (external binary — terms review + install needed)
- [x] YARA engine (yara-python; malformed rules skipped+warned; meta-driven weights)
- [x] APK analyzer (Androguard; dangerous permission COMBOS only; real fixtures)
- [~] Source-code analysis (Semgrep — install needed)
- [~] Dependency vulnerabilities (OSV — network policy needed)
- [~] Gitleaks integration (external binary — install needed)
- [ ] URL/IOC online enrichment (offline-only for now, by design)

## Phase 5 — Scanning Pipeline (full)

- [x] Engine selection per input type (applies_to)
- [x] Evidence normalization (Finding → evidence dict)
- [x] Explainable risk scoring + confidence (score_breakdown)
- [x] Per-engine timeout budget
- [x] Engine failure → SCAN_INCOMPLETE (never silently clean)
- [x] Cooperative cancellation (CancelToken) with partial evidence preserved
- [x] Scan history persisted locally (never breaks a scan)
- [x] Standard JSON reporting with honest statuses

## Phase 6 — Threat Intelligence Automation

- [x] Source terms reviewed & documented (docs/INTEL-SOURCES.md, 2026-11-27)
- [x] Feodo Tracker collector (CC0) — live-tested
- [x] MalwareBazaar/URLhaus/ThreatFox collectors (terms-restricted, local-only)
- [x] Provenance + license stored per record; dedup on rerun
- [x] Scheduled collection (GitHub Actions, 12h + manual dispatch)
- [x] Delta generation + Ed25519-signed publishing (fail-closed, secret-gated)
- [x] Snapshot bootstrap for fresh clients (install_snapshot, tested adversarially)
- [ ] Owner adds ALVAND_SIGNING_KEY secret

## Phase 7 — Idol Store Integration

- [ ] Adapter with stable JSON contract

## Phase 8 — Windows Antivirus

- [ ] WPF application (Persian/English, RTL/LTR)

## Phase 9 — Final Validation and Release

- [ ] Full test suite, license audit, versioned releases
