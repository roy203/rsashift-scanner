# RSAShift JSON Schemas

| File | Describes |
|---|---|
| `report-1.0.json` | The canonical scan report, schema 1.0 |
| `report-1.1.json` | The canonical scan report, schema 1.1 |
| `report-1.2.json` | The canonical scan report, schema 1.2 (current): adds `metadata.provenance_hash` and evidence kind `lockfile-entry` |
| `batch-job-1.json` | One line of the `rsashift batch` NDJSON summary |
| `rule-1.json` | Detection rule files (`ruleset/rules/**/*.yml`) |
| `policy-1.json` | Policy profiles (`policies/<profile>.yml`) |

## Versioning policy

- Every report carries `schema_version` (semantic versioning).
- Minor versions are **additive only**: new optional fields or enum values.
  Consumers must ignore unknown fields.
- A major version change may remove or rename fields. Readers shipped with the
  engine accept the current and the previous major version.
- Deprecations are announced at least one minor version before removal.
- Schema files are generated from the engine's models; a test fails if the
  committed schema drifts from the code.

## Stability (1.x freeze)

From engine 1.0.0 the report schema major version 1 is **frozen**:

- No field present in `report-1.2.json` will be removed, renamed or change
  type or meaning within major version 1. Required fields stay required.
- Later 1.x versions are **additive** only (new optional fields and enum
  values). Each one is published as a new `report-1.<minor>.json`; earlier
  files are kept unchanged.
- `rsashift` reads every 1.x report. A report from a newer 1.x minor loads
  with its unknown fields dropped and a note. A report from major 0 is
  migrated. A report from a newer major is rejected.
- Fingerprint algorithm `rsashift/v1` and the canonical serialisation used for
  `report_hash` and `provenance_hash` are part of the freeze.
- `batch-job-1.json`, `rule-1.json` and `policy-1.json` follow the same rules
  within their major version.

Tests enforce this: the committed schemas must match the models, and
`tests/test_report_load.py` reads 0.9, 1.0 and newer-minor 1.x fixtures.

