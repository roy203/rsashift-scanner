# Report schema

`rsashift scan -f json` produces canonical JSON described by
[`schemas/report-1.2.json`](../schemas/report-1.2.json). Export the schema with
`rsashift schema export --kind report`.

- **`metadata`**: generation time, engine, ruleset and policy versions,
  analyzers, target and revision, input hash, limits, `report_hash` and
  `provenance_hash` (schema 1.2).
- **`body`**: deterministic content, hashed into `report_hash`.
  - `inventory`: crypto assets (`asset_type`, `primitive`, `functions`,
    `params`, `library`, classical security level, quantum exposure,
    confidence), each with evidence `occurrences` (path, line, evidence kind,
    context tags).
  - `findings`: `policy_id`, class (`weakness`, `potential-misuse`,
    `pq-migration`, `informational`, `insufficient-evidence`), severity,
    confidence, category, locations, standards, CWE, limitations, dates,
    fingerprints (`rsashift/v1`, `rsashift/v1-pathless`) and suppression
    state.
  - `score`: state, composite, grade, per-category scores with their inputs,
    applied caps, would-be caps, confidence summary and a plain-language
    explanation.
  - `coverage`: files and bytes analysed, files skipped by reason, supported
    share, analysis failures, parse errors, and `partial` with reasons.

The body has stable ordering and no timestamps, so the same input and versions
always give the same `report_hash` (checked in CI on three operating systems).

### Hashes and what they prove

- `report_hash`: SHA-256 of the canonical JSON of `body` (keys sorted, no
  insignificant whitespace, UTF-8). It identifies the findings and inventory.
- `provenance_hash` (schema 1.2): SHA-256 of the canonical JSON of
  `schema_version` together with `report_hash`, `engine_version`,
  `ruleset_version`, `policy`, `fingerprint_algo_version`, `analyzers`,
  `target` (including the scanned revision), `input_hash`, `limits` and
  `rescored_from`. `generated_at` and `notes` are excluded, so identical scans
  give identical values. It binds the findings to what produced them.
- Neither hash is a signature. Anyone who edits a report can recompute both,
  so they detect accidental or naive edits, not forgery. Authenticity needs a
  signature over the report, such as a Sigstore attestation made in CI.
- Reports written with schema 1.0 or 1.1 load with an empty
  `provenance_hash`; it is not invented for them.
Changing the body after the scan changes the hash.

SARIF output follows OASIS SARIF 2.1.0. It contains one run, rules from policy
entries, `security-severity` properties and fingerprints. Snippets are left out
unless `--snippets` is given, and results are capped at 5,000.

## Loading stored reports

`Report.load(path_or_json)` reads a stored JSON report:

- **Same major, same or older minor**: loaded strictly. Unknown fields are an
  error.
- **Newer minor** (e.g. 1.3 read by a 1.0 scanner): fields unknown to this
  version are ignored and listed in `metadata.notes`.
- **Previous major**: migrated step by step through registered shims, noted in
  `metadata.notes`, and given a recomputed `report_hash`.
- **Newer or unsupported major**: rejected with a clear error.

The stored `report_hash` is checked against the stored body before any change;
pass `verify_hash=False` to load a report you know was edited.
