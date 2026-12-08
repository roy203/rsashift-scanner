# Benchmark harness (dev-only)

`uv run python -m bench run [--tier tier1] [--tolerance 0]` scans every case in
`bench/corpus/<tier>/<case>/` and writes `bench/REPORT.md` and
`bench/results.json`. The package is not shipped in the wheel.

## Case format

Each case directory contains source files and `expected.yml`:

```yaml
tolerance: 0            # optional per-case line tolerance
findings:               # every finding the scanner should report
  - {policy_id: WK-001, path: app.py, line: 4}
ambiguous:              # findings excluded from all metrics
  - {policy_id: PQ-004} # path and line optional
```

## Matching rule

A predicted finding location matches an expected item when the policy id and
the repository-relative path are equal and the line differs by at most the
tolerance (default 0, i.e. the exact call line). Each expected item matches at
most one prediction, the closest. Unmatched predictions not covered by an
`ambiguous` marker are false positives; unmatched expected items are false
negatives. Suppressed findings are not predictions.

## Metrics

Precision, recall and F1 per tier and per policy family (`WK`, `MU`, `PQ`,
...); location-exact share of true positives; mean supported-file share; and
calibration of confidence tiers via ECE (one bin per tier) and Brier score
against the declared probabilities in `bench/metrics.py`.

## Tier 3

Real repositories, pinned by commit and labelled by two independent humans.
See [TIER3.md](TIER3.md) for sampling, annotation, agreement and metrics, and
`python -m bench tier3 status|evaluate`. No Tier 3 results exist yet.
