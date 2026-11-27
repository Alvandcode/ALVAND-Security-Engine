# PROJECT STATUS

Last updated: Phase 2 completion.

## Identity

- **Project:** ALVAND Security Engine
- **Version:** 0.2.0
- **Phase:** 2 — Database Foundation (complete)
- **License:** GPL-3.0
- **Repository:** https://github.com/Alvandcode/ALVAND-Security-Engine (public)

## Completed modules

| Module | Notes | Tests |
|---|---|---|
| Rust core (`core/rust`) | SHA-256 (streamed), file-type by magic bytes, input validation | 14/14 `cargo test` |
| Rust JSON CLI (`alvand-core inspect`) | stable interface used by Python | via Python tests |
| Python scanner pipeline | standard report schema v1, rust bridge with honest fallback | 32/32 `pytest` |
| CLI (`alvand scan/hash/version`) | exit codes: 0 ok, 1 failed, 2 usage | tested |
| SQLite database (`db/`) | versioned migrations, provenance, record validation & normalization, duplicate policies (update/skip/reject), JSONL import/export (strict + batch), integrity checks, scan & update history | 44/44 `pytest` |

## In progress

- Nothing partially claimed as done.

## Pending (explicitly NOT implemented)

- Delta update system, Ed25519 manifest signing (Phase 3)
- Detection engines: hash intelligence, ClamAV, YARA, APK, source, dependency,
  secrets, URL/IOC (Phase 4)
- Risk scoring (currently only classification bands implemented + tested)
- Threat-intelligence collectors (Phase 6)
- Idol Store adapter (Phase 7), Windows antivirus (Phase 8)

## Known limitations / security notes

- `NO_KNOWN_MATCH` is not "clean"; reports carry an explicit warning.
- When the Rust binary is missing, hashing falls back to Python hashlib and
  the fallback is recorded in the report (`hasher` field + warning).
- No network access is performed by the engine at this stage.
- Scanned files are never executed.
- The local database stores intelligence records only; no collectors run yet
  and the database ships empty.

## Last successful tests

- `cargo test` — 14 passed
- `python -m pytest` — 76 passed (32 core + 44 database)

## Next step

Phase 3: secure update system — delta schema/generation/validation,
transactional apply with rollback, Ed25519 manifest signing and public-key
verification, update history wiring (uses `store.record_update`).
