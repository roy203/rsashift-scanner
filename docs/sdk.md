# Python SDK

The public API is everything in `rsashift.__all__`. It is stable from 0.1:
breaking changes need a new major version, and anything removed is first
deprecated for at least one minor release with a `DeprecationWarning`. All
returned objects are frozen pydantic models that mirror the JSON report schema.

```python
>>> import rsashift
>>> report = rsashift.scan(FIXTURE, jobs=1, now="2026-01-01T00:00:00Z")
>>> report.body.score.state.value
'graded'
>>> sorted({f.policy_id for f in report.body.findings})[:3]
['MU-001', 'MU-002', 'MU-003']
>>> rsashift.render(report, "json").startswith('{"body":')
True
>>> report.metadata.report_hash == rsashift.scan(FIXTURE, jobs=2, now="2026-01-01T00:00:00Z").metadata.report_hash
True

```

| Name | Purpose |
|---|---|
| `scan(target, *, policy, ruleset, limits, analyzers, jobs, snippets, no_ignore_defaults, cancel, now, cache, respect_opt_out)` | Scan a local directory or GitHub target and return a `Report`; `cache` reuses results for unchanged files, `respect_opt_out` honours a target's scan opt-out |
| `render(report, format="text", *, color, quiet)` | Render as `text`, `json` (canonical) or `sarif` |
| `load_policy(name_or_path)` | Load and validate a policy profile |
| `score(assets, findings, coverage, policy, today)` | Low-level CRS scorer used by `scan` |
| `diff(old, new)` | Pair findings and attribute changes (`DiffResult`) |
| `Limits`, `CancellationToken` | Resource limits and cooperative cancellation |
| `Report`, `CryptoAsset`, `Finding`, `ScoreResult`, enums | Report models |
| `RSAShiftError` and subclasses | Errors with CLI exit codes |

Errors: `PolicyError` and `UsageError` for invalid configuration,
`TargetError` for an unreadable target. A scan that hits a limit returns a
report with `body.coverage.partial` set instead of raising.

The per-worker memory limit (`Limits`) is enforced with `RLIMIT_AS` on Linux
only; on macOS and Windows it is advisory and only the time and size limits
apply.
