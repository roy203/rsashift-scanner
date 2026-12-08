# Report schema

`rsashift scan -f json` produces canonical JSON described by
[`schemas/report-1.0.json`](../schemas/report-1.0.json). Export the schema with
`rsashift schema export report`.

- **`metadata`**: generation time, engine, ruleset and policy versions,
  analyzers, target and revision, input hash, limits, and `report_hash`.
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
Changing the body after the scan changes the hash.

SARIF output follows OASIS SARIF 2.1.0. It contains one run, rules from policy
entries, `security-severity` properties and fingerprints. Snippets are left out
unless `--snippets` is given, and results are capped at 5,000.
