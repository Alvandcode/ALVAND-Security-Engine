# PROJECT STATUS

Last updated: Phase 3 completion.

## Identity

- **Project:** ALVAND Security Engine
- **Version:** 0.4.0
- **Phase:** 4 — Detection Engines (group 1 of 2 complete)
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
| Secure update system (`updater/`) | delta schema + generation + validation, Ed25519 (RFC 8032, pure Python, RFC-vector-pinned) manifests, signature verification with pinned key, hash binding, version-chain checks (missing delta / replay / rollback rejected), atomic apply with integrity check + full rollback, dev-mode unsigned only with explicit warning, update history | 48/48 `pytest` |
| Detection engines, group 1 (`engines/`) | hash intelligence (exact sha256/sha1/md5 lookup), IOC intel (URL/domain/IP in content), secret detection (masked, 5 high-precision patterns), explainable scoring with no-evidence-stacking, engine isolation (fail/timeout → SCAN_INCOMPLETE), unavailable engines reported honestly | tests see below |

## In progress

- Nothing partially claimed as done.

## Pending (explicitly NOT implemented)

- Detection engines, group 2: ClamAV, YARA, APK (Androguard), source analysis
  (Semgrep), dependency vulnerabilities (OSV), Gitleaks integration — each
  needs its external dependency reviewed and installed first
- Threat-intelligence collectors + automated delta publishing (Phase 6)
- Download/transport of update packages over HTTP (Phase 6; current module
  consumes local package paths only)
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
- `python -m pytest` — 143 passed

## Next step

Phase 4 group 2: install and integrate external engines one by one
(ClamAV, YARA, APK/Androguard, Semgrep, OSV, Gitleaks) — each only after its
license/terms check, with unavailable-state handling and tests.
