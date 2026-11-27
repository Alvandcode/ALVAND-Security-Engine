# PROJECT STATUS

Last updated: Phase 1 completion.

## Identity

- **Project:** ALVAND Security Engine
- **Version:** 0.1.0
- **Phase:** 1 — Core Foundation (in progress → near complete)
- **License:** GPL-3.0
- **Repositories:** this repo (engine). ALVAND-Threat-Database,
  ALVAND-Antivirus, Idol-Store-Security do not exist yet on GitHub.

## Completed modules

| Module | Notes | Tests |
|---|---|---|
| Rust core (`core/rust`) | SHA-256 (streamed), file-type by magic bytes, input validation | 14/14 `cargo test` |
| Rust JSON CLI (`alvand-core inspect`) | stable interface used by Python | via Python tests |
| Python package (`core/python`) | scanner pipeline skeleton, standard report schema v1, rust bridge with honest fallback | 32/32 `pytest` |
| CLI (`alvand scan/hash/version`) | exit codes: 0 ok, 1 failed, 2 usage | tested |

## In progress

- Nothing partially claimed as done.

## Pending (explicitly NOT implemented)

- Threat-intelligence database + SQLite storage (Phase 2)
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

## Last successful tests

- `cargo test` — 14 passed
- `python -m pytest` — 32 passed

## Next step

Phase 2: SQLite schema, migrations, JSONL import/export, provenance,
validation, duplicate detection (repository: ALVAND-Security-Engine `database/`).
