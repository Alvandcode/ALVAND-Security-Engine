# Database Schema

Source of truth: `core/python/src/alvand_engine/db/migrations/NNNN_name.sql`
(applied in order, tracked with `PRAGMA user_version`).

## Current version: 1

| Table | Purpose |
|---|---|
| `intel_records` | All intelligence records (sha256/sha1/md5/url/domain/ipv4/ipv6) with provenance: source, source_ref, first/last seen, collected_at, license (NULL = not reviewed — never invented), confidence, metadata. Unique triple `(record_type, value, source)`. |
| `update_history` | Every applied/rolled-back/failed update (Phase 3 consumes this). |
| `scan_history` | Every completed scan report (full JSON preserved). |

## Design decisions

- **One unified record table** instead of per-type tables: fewer migration
  steps, identical provenance columns for every type, type-specific
  validation happens in `alvand_engine.db.records` *before* insert.
- **License is nullable**: an unreviewed license is stored as NULL, never as
  a fabricated value.
- **Duplicate identity** is `(record_type, value, source)`: the same indicator
  seen twice from one source is one record with a refreshed `last_seen`, so
  it can never count as independent evidence in risk scoring.

## Guarantees

- Migrations are transactional; a failure leaves the previous schema intact.
- Re-opening a database applies nothing twice (idempotent).
- `PRAGMA foreign_keys = ON`, WAL journaling, `integrity_check` available via
  `alvand_engine.db.connection.integrity_ok()`.
