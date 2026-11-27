# Security Policy

## Reporting a vulnerability

Please open a GitHub Security Advisory (Security tab) or contact the
maintainer privately. Do not open public issues for vulnerabilities.

## Current security posture (Phase 1)

- Scanned files are **never executed**; all analysis is static.
- All input paths are validated (missing/empty/oversized/invalid control
  characters rejected) before any processing.
- The Rust core enforces a default 512 MiB input limit; the Python layer can
  only tighten limits, never bypass them.
- No network communication is performed by the engine.
- The `NO_KNOWN_MATCH` classification never implies a file is safe, and every
  report carries this warning explicitly.

## Known limitations

- No cryptographic verification of external data yet (update system is
  Phase 3 and not implemented).
- Resource limits are advisory for scan *time*; the orchestrator enforces
  size limits, but memory caps depend on each future engine.
