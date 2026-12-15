# ALVAND Security Engine

Independent, modular, open-source security scanning platform. Hybrid **Rust**
core (hashing, file identification, validation) + **Python** orchestration
(scanner pipeline, reporting, future detection engines).

> **Status: Phase 1 — Core Foundation.** See [PROJECT_STATUS.md](PROJECT_STATUS.md).
> Not yet a production security engine: the threat-intelligence database,
> detection engines and the secure update system are not implemented yet.

## What works today

- SHA-256 hashing of any file (streamed, constant-memory, Rust core).
- Content-based file-type identification (magic bytes; spoofed extensions ignored).
- Pre-scan validation (missing / empty / oversized / unreadable inputs rejected).
- Standard JSON scan report (schema v1) with honest statuses
  (`COMPLETED` / `SCAN_INCOMPLETE` / `SCAN_FAILED` / `CANCELLED`) and the
  `NO_KNOWN_MATCH` classification, which explicitly does **not** mean "clean".
- Python fallback when the Rust binary is unavailable (fallback is reported in
  the report — never hidden).

## Quick start

```bash
# 1. Build the Rust core
cd core/rust
cargo build --release

# 2. Install the Python package (dev extras include pytest)
cd ../python
pip install -e ".[dev]"

# 3. Scan a file
alvand scan C:\path\to\file.exe

# 4. Run the test suite
python -m pytest
```

## Commands

```text
alvand scan <file>    full JSON scan report
alvand hash <file>    SHA-256 of a file
alvand version        engine version
```

## Architecture (Phase 1)

```text
core/
├── rust/      alvand-core: hashing, file_info, validation (JSON CLI)
└── python/    alvand_engine: scanner, reporting, rust_bridge, cli
```

The Rust/Python interface is a documented JSON command line
(`docs/rust-core-cli.md`) — no FFI, stable and auditable.

## Planned repositories (sibling projects)

| Repository | Purpose | Status |
|---|---|---|
| ALVAND-Security-Engine | this engine | Phase 1 |
| ALVAND-Threat-Database | intelligence + delta updates | not started |
| ALVAND-Antivirus | Windows WPF consumer | not started |
| Idol-Store-Security | store integration adapter | not started |

## License

GNU GPL-3.0-only — see [LICENSE](LICENSE).
