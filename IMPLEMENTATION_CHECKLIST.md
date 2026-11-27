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

- [ ] Delta schema + generation
- [ ] Delta validation + transactional apply
- [ ] Rollback + update history
- [ ] Ed25519 signing + verification
- [ ] Unsigned production update rejection

## Phase 4 — Detection Engines

- [ ] Hash intelligence
- [ ] ClamAV
- [ ] YARA
- [ ] APK analyzer
- [ ] Source-code analysis
- [ ] Dependency vulnerabilities
- [ ] Secret detection
- [ ] URL / IOC

## Phase 5 — Scanning Pipeline (full)

- [ ] Engine selection per input type
- [ ] Evidence normalization
- [ ] Explainable risk scoring + confidence
- [ ] Cancellation / timeouts / partial results

## Phase 6 — Threat Intelligence Automation

- [ ] Collectors (terms reviewed first)
- [ ] Delta generation + signed releases

## Phase 7 — Idol Store Integration

- [ ] Adapter with stable JSON contract

## Phase 8 — Windows Antivirus

- [ ] WPF application (Persian/English, RTL/LTR)

## Phase 9 — Final Validation and Release

- [ ] Full test suite, license audit, versioned releases
