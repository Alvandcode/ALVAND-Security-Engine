# Secure Update System (Delta Updates)

## Overview

The threat database is updated with small, signed **delta packages** — never
full re-downloads. Every package is cryptographically bound to a manifest
signed with **Ed25519**; clients verify before trusting anything and fail
closed in production.

## Package format

`delta.json` (canonical JSON):

```json
{
  "schema_version": 1,
  "from_version": "1.0.0",
  "to_version": "1.0.1",
  "created_at": "2026-01-01T00:00:00Z",
  "add":    [ /* full validated records */ ],
  "update": [ /* records whose last_seen / metadata refresh */ ],
  "remove": [ { "record_type": "sha256", "value": "…", "source": "…" } ]
}
```

`delta.json.manifest.json` (signed):

```json
{
  "manifest_version": 1,
  "database_version": "1.0.1",
  "created_at": "…",
  "files": [ { "path": "delta.json", "sha256": "…", "size_bytes": 1234 } ],
  "signature": { "algorithm": "ed25519", "public_key": "…", "signature": "…" }
}
```

## Client protocol (`apply_signed_package`)

1. Manifest must exist; **production rejects unsigned manifests outright**.
2. Manifest signature verified against the **pinned** public key.
3. Delta file SHA-256 and size verified against the manifest entry.
4. Delta schema + every record validated (same strict validator as import).
5. Version chain checked:
   - `from_version` must equal the installed version → **missing/out-of-order
     delta detected** (`MissingDeltaError`).
   - `to_version` must be strictly greater → **replay and rollback rejected**.
6. Applied inside one SQLite transaction; `integrity_check` must pass before
   commit. Any failure rolls back — the last known good database survives,
   and nothing (records, version stamp, history) is half-written.
7. New version stamped in `meta`; operation appended to `update_history`.

## Key management

- Private signing key: release infrastructure only (e.g. GitHub Secrets).
  NEVER committed, NEVER logged.
- Clients pin the public key (hex). A manifest signed by any other key is
  rejected even if the signature is mathematically valid.
- **Key rotation**: publish the new public key through a signed, versioned
  distribution channel out of band; during rotation, verify with the union
  of old and new keys, then remove the old key after a full cycle.
- **Recovery**: if the pinned key is lost/compromised, clients fall back to
  the last known good database (offline scanning still works) until the
  operator redistributes a fresh pinned key.

## Ed25519 implementation

Pure Python, RFC 8032, zero dependencies; pinned by the published RFC test
vector in tests (`test_rfc8032_known_public_key`). Not constant-time —
acceptable because clients only hold public keys; secret keys never leave
the release infrastructure.

## Limits (honest scope)

- Scan *time* budgeting and memory caps per engine are NOT part of the
  update system.
- The update channel download itself (HTTP, mirrors) is a Phase 6 concern;
  this module consumes packages from local paths only.
- There is no automatic expiry of old update_history rows yet.
