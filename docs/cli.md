# CLI reference

```
rsashift scan TARGET [options]
rsashift rescore REPORT.json [--policy PROFILE|FILE] [--exceptions .rsashift.yml] [-f FORMAT] [-o FILE] [--fail-on GATE]
rsashift diff OLD.json NEW.json [-f text|json] [-o FILE] [--policy PROFILE|FILE]
rsashift explain POLICY_ID [--policy PROFILE|FILE]
rsashift version [--json]
rsashift rules list | show RULE_ID | validate
rsashift schema export [--kind report|rule|policy] [-o FILE]
```

`TARGET` can be a local directory or a public GitHub repository, written as
`gh:owner/repo[@ref]` or `https://github.com/owner/repo[@ref]`. A GitHub
repository is downloaded as a tarball of the resolved commit. See [Network
behaviour](security-model.md#network-behaviour) for the exact requests.

## `scan` options

| Option | Default | Meaning |
|---|---|---|
| `-f, --format` | `text` | `text`, `json`, `sarif`, `markdown-summary` (bounded PR-comment summary, no snippets; see [GitHub Action](github-action.md)), `cbom` or `openvex` (see [Exports](#exports)) |
| `-o, --output FILE` | stdout | Write the report to a file |
| `--policy` | `nist-2026` | Policy profile name or path to a policy YAML file |
| `--ruleset DIR` | built-in | Alternative ruleset directory |
| `--max-file-size N` | 1 MiB | Skip larger files (recorded in coverage) |
| `--timeout S` | 900 | Wall-clock limit. The report is partial after it |
| `-j, --jobs N` | CPU-based | Parallel analyzer worker processes |
| `--snippets` | off | Include source lines in the report |
| `--no-ignore-defaults` | off | Scan default-ignored paths (e.g. `node_modules`) |
| `--no-color`, `-q/--quiet` | off | Output styling |
| `--log-level`, `--log-format` | `warning`, `console` | Structured logs on stderr. File contents are never logged |
| `--fail-on` | none | Repeatable gates: `severity=high`, `grade=C`, `score=70` |
| `--baseline REPORT.json` | none | Mark each finding `new`, `unchanged` or `updated` relative to an earlier report (JSON `baseline_state`, SARIF `baselineState`) |
| `--respect-opt-out` | off | Stop before analysis if the target's `.rsashift.yml` sets `opt_out: true` (exit 2) |
| `--cache/--no-cache` | `--no-cache` | Reuse results for unchanged files. The cache lives in the user cache directory, is private to the user (0700) and holds source lines of scanned files |

## `rescore`

Re-evaluates a stored JSON report under another policy without rescanning.
The inventory and coverage stay unchanged. Findings and the score are
recomputed, and stored inline ignores (schema 1.1 and later) are re-applied.
Pass `--exceptions` to apply the current `.rsashift.yml`. The report records
`metadata.rescored_from` and a note. A report whose `report_hash` does not
match its body is rejected.

## `diff`

Pairs findings across two reports, first by the `rsashift/v1` fingerprint and
then by the path-independent fingerprint (a renamed file pairs as `updated`).
Each change has a state (`new`, `unchanged`, `updated`, `absent`,
`reclassified`) and a cause:

- `policy-change`: the old code rescored under the new policy shows the same
  change.
- `ruleset-change`: the files involved are byte-identical, so the rules or
  analyzers changed.
- `code-change`: the scanned files changed.
- `unknown`: the new report used a policy file that is not available. Pass
  `--policy` to attribute policy effects.

## `batch`

`rsashift batch JOBS.ndjson --out DIR [-j N]` runs one scan per job line
(schema: `rsashift schema export --kind batch-job`). Each job runs in its own
process with its own limits; a failing or invalid job never stops the others.
Outputs go to `DIR/<id>/` (reports plus `scan.log`) and `DIR/summary.ndjson`
has one line per job in input order. Exit code: 0 all ok, 2 any failed or
invalid job, 4 any partial or cancelled job.

## Exports

`--format cbom` writes a CycloneDX 1.6 CBOM. Every inventory asset becomes
one component:

- algorithms, protocols, certificates and key material become
  `cryptographic-asset` components, with `cryptoProperties` and
  `evidence.occurrences` (path, line, column and evidence kind);
- crypto libraries declared in manifests become `library` components.

RSAShift primitives map onto the CycloneDX enums. A value with no
equivalent maps to `other` or `unknown`. Other RSAShift data, such as
confidence, quantum exposure and parameters, is kept under `rsashift:*`
properties. The serial number is derived from `report_hash`, so the same
report always gives the same BOM.

`--format openvex` writes an OpenVEX v0.2.0 document. It holds one
`not_affected` statement for each finding suppressed by an accepted,
unexpired exception in `.rsashift.yml`. The exception's justification
becomes the statement's `impact_statement`. Expired exceptions and inline
ignores are not exported. The document id and timestamp come from the report.

Both formats also work with `rsashift rescore REPORT.json -f cbom|openvex`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan complete, no gate failed |
| 1 | A `--fail-on` gate failed |
| 2 | Error (unreadable target, internal error) |
| 3 | Usage error (bad option, invalid policy or ruleset) |
| 4 | Partial scan: a limit was reached and the report says which |

A failed gate takes precedence (exit 1). A partial scan with no failed gate
exits with 4, not 0, so that CI cannot mistake incomplete results for a pass.

## Suppressions

Add an inline comment on the reported line:
`# rsashift: ignore WK-005 reason="test vector only"` (several ids may be
comma-separated; `until=YYYY-MM-DD` sets an expiry). A reason is required, and
an ignore without one has no effect. File-level exceptions go
in `.rsashift.yml` at the repository root. Suppressed findings stay in the
report and are marked as suppressed.
