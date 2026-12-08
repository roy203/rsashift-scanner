# Policy authoring

A policy profile is a YAML file validated by
[`schemas/policy-1.json`](../schemas/policy-1.json). The built-in profile is
[`src/rsashift/policies/nist-2026.yml`](../src/rsashift/policies/nist-2026.yml).
Use another profile with `--policy path/to/policy.yml`.

## Header

`profile`, `version`, `based_on` (cited standards with revision and date),
`categories` (weights summing to 1), `grade_bands`, `coverage_threshold`,
`context_weights` and policy-level `caps`.

## Entries

```yaml
- id: WK-001
  class: weakness            # weakness | potential-misuse | pq-migration | informational
  severity: high             # critical | high | medium | low | info
  category: classical-security
  title: RSA key between 1024 and 2047 bits
  message: ...
  rationale: ...
  remediation: ...
  standards: ["NIST SP 800-131A Rev. 2, Section 6"]
  cwe: [CWE-326]
  caps: C                    # optional non-compensatory grade cap
  requires: [params.key_size]  # optional; unknown values yield insufficient-evidence
  when:
    all:
      - {field: primitive, op: "==", value: RSA}
      - {field: params.key_size, op: "<", value: 2048}
```

Predicates combine `all`, `any` and `not` over the fields `asset_type`,
`primitive`, `functions`, `library`, `classical_level`, `quantum_exposure`,
`confidence`, `contexts`, `evidence_kinds`, `selector_resolutions` and
`params.<name>`. The operators are `== != < <= > >= in contains exists`.
Predicates are compiled to closures; nothing is evaluated as code. Evaluation
is three-valued. A predicate that is unknown only because of fields listed in
`requires` produces an `insufficient-evidence` finding, not a silent pass.

## Rules for wording and standards

- Every entry cites at least one standard with revision and section.
- Only weaknesses may be described as weak. Post-quantum entries describe a
  future threat and never call classical algorithms broken today. A test
  enforces this.
- Every entry has a positive and a negative fixture in
  `tests/fixtures/policy/<profile>/<ID>.yml`.

`rsashift explain <ID>` prints an entry's rationale, standards and remediation.
