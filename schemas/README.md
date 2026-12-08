# RSAShift JSON Schemas

| File | Describes |
|---|---|
| `report-1.0.json` | The canonical scan report (`schema_version` 1.x) |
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
