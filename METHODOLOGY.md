# RSAShift Cryptographic Resilience Methodology

**Status: CRS v1, policy `nist-2026` 0.1.0, pre-release. Weights, caps and
thresholds are hypotheses until they are validated on real repositories (see
Benchmark below). Do not rely on scores as a compliance statement.**

Every report states the engine, ruleset and policy versions and the
fingerprint algorithm version used to produce it. Score changes caused by
methodology are recorded in [CHANGELOG-METHODOLOGY.md](CHANGELOG-METHODOLOGY.md).

## Pipeline

1. **Discovery** classifies files (Python source, manifests, certificates and
   keys, TLS configuration, unsupported) and applies limits.
2. **Analyzers** emit detections with evidence and context tags (`test`,
   `vendored`, `generated`, `docs`, `example`, `dependency-only`).
3. **Inventory** merges detections into assets. Asset confidence follows the
   evidence ladder: certificate metadata and literal arguments are very-high;
   constant, configuration-directive and wrapper evidence is high; unresolved
   arguments and declared dependencies are medium; string literals and
   comments are low. Context never raises confidence, and an asset seen only
   in non-production contexts drops one rung.
4. **Policy** entries are evaluated with three-valued logic and produce
   findings in five classes: weakness, potential-misuse, pq-migration,
   informational and insufficient-evidence.
5. **Scoring** computes category scores, caps, state and grade.

## Categories and weights

| Category | Weight | Applicable when the inventory has |
|---|---:|---|
| pq-readiness | 0.35 | public-key algorithms (quantum-vulnerable or PQ) |
| classical-security | 0.25 | algorithms or protocols |
| crypto-agility | 0.20 | algorithms or protocols |
| dependency-readiness | 0.10 | declared crypto libraries |
| key-management | 0.10 | certificates or key material |

Assets that exist only as unused declared dependencies make no category
applicable except dependency-readiness.

## Category score

Each category starts at 100. Each unsuppressed weakness, potential-misuse or
pq-migration finding in it subtracts

`base(severity) x confidence factor x context weight x dedupe factor`

- base: critical 40, high 25, medium 10, low 4, info 0
- confidence factor: very-high 1.0, high 0.85, medium 0.6, low 0.3
- context weight: production 1.0, test 0.25, vendored 0.5, generated 0.5,
  dependency-only 0.4, docs 0.1, example 0.1
- dedupe factor for an asset with n occurrences: `1 + min(0.5, 0.1 x log2 n)`

The score is floored at 0. pq-readiness blends the post-quantum share with the
penalties: `0.5 x 100 x share + 0.5 x (100 - penalties)`. The share is the
weighted fraction of public-key usage that is hybrid or post-quantum.

## Composite, caps, states and grades

The composite is the weight-normalised mean of the applicable categories,
rounded half up. Grade bands: A >= 90, B >= 80, C >= 65, D >= 50, otherwise F.

Caps are non-compensatory: a good score elsewhere cannot outweigh them. Entry
caps include KM-001 (committed private key, F) and PQ-001
(quantum-vulnerable key establishment, B, effective 2027-01-01 unless a hybrid
is present). Before its effective date, a cap is reported as `would_cap`. The
policy cap COV-001 limits the grade to B when the supported-file share is
below 0.5.

The state is decided in this order:

1. `insufficient-coverage` when the supported share is below 0.3
2. `no-assets-detected` when no assets exist apart from dependency-only ones
3. `insufficient-coverage` when fewer than two categories are applicable
4. otherwise `scored`, with composite and grade

Only `scored` reports have a grade.

## Versioning

- Policy profiles carry a semantic version. Any change to weights, entries,
  caps or thresholds after the first release bumps it.
- The ruleset carries a calendar version. Fingerprints carry
  `fingerprint_algo_version` (currently 1).
- Identical input bytes and versions produce an identical `report_hash`. CI
  checks this on Linux, macOS and Windows.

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
