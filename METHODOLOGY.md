# RSAShift Cryptographic Resilience Methodology

**Status: in development. Not yet validated; do not rely on scores until the
first release publishes benchmark results on real repositories.**

This document will describe the Cryptographic Resilience Score (CRS): its
categories, weights, non-compensatory caps, grade bands, coverage and
confidence handling, and versioning. Every report states the policy version
used to produce it.

## Benchmark

The accuracy benchmark lives in `bench/` (development only, not shipped). The
current results are in [`bench/REPORT.md`](bench/REPORT.md), and the case
format and matching rule are in [`bench/README.md`](bench/README.md).

| Tier | Content | Status |
|---|---|---|
| 1 | Rule fixtures with `rsashift-expect` markers (rule-level) | reported |
| 2 | Original Python cases following CryptoAPI-Bench and Juliet CWE patterns | reported |
| 3 | Pinned public repositories, dual-labelled | pending labelling |
| 4 | Gaming cases (crypto in tests, unused PQ dependency, reasonless suppression, vendoring) | reported |

A mutation suite applies five meaning-preserving rewrites (variable
indirection, f-string, kwargs dict, one-hop wrapper, import alias) to every
positive fixture. Each mutated call must still be detected or reported as
unresolved.

### Limitations

- The developers wrote Tiers 1, 2 and 4 alongside the rules. Perfect scores on
  them show that the rules cover the written patterns, not accuracy on real
  code.
- Confidence-tier probabilities (very-high 0.95, high 0.85, medium 0.60, low
  0.30) are declared hypotheses. ECE and Brier are reported against them, but
  synthetic data cannot calibrate them.
- Scoring weights, caps and thresholds are hypotheses until Tier 3 results
  exist. They were reviewed against the synthetic results and left unchanged
  (see CHANGELOG-METHODOLOGY.md).
