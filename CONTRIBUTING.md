# Contributing to RSAShift Scanner

Thank you for your interest in contributing.

## Developer Certificate of Origin

All contributions are accepted under the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
Every commit must carry a sign-off line certifying that you have the right to
submit it under the project licence:

```
Signed-off-by: Your Name <your.email@example.com>
```

Add it automatically with `git commit -s`. A CI check rejects pull requests
whose commits lack a sign-off.

## Licence

All code, detection rules, policy files, schemas and test fixtures in this
repository are licensed under the Apache License 2.0. We publicly commit not to
relicense rules or methodology under more restrictive terms. Do not contribute
material derived from sources with incompatible licences (for example GPL-only
benchmark suites or rule packs with non-redistribution terms).

## Development setup

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy
```

## Pull requests

- Write tests before or alongside the change. Every detection rule needs at
  least one positive and one negative fixture.
- Keep scanning deterministic: identical input must produce identical reports.
- Never add code that executes, builds or installs anything from a scanned
  repository.
- Methodology changes (weights, caps, thresholds) require a policy version bump
  and an entry in `CHANGELOG-METHODOLOGY.md`.
- Any change to the content of a ruleset YAML file (rules, `algorithms.yml`,
  `libraries.yml`, `aws-elb-policies.yml`, `ignores.yml`) bumps
  `src/rsashift/ruleset/VERSION`, and any change to a policy profile bumps its
  `version`. `tests/test_methodology_versions.py` enforces this. Comments and
  formatting do not count. Record the new version's digest with
  `RSASHIFT_UPDATE_METHODOLOGY_DIGESTS=1 uv run pytest tests/test_methodology_versions.py`,
  then regenerate the committed outputs and review the diff:

  ```bash
  uv run python -m bench run                                  # bench/REPORT.md, results.json
  RSASHIFT_UPDATE_GOLDEN=1 uv run python -m bench.determinism --write
  RSASHIFT_UPDATE_SNAPSHOTS=1 uv run pytest tests/test_render_text.py
  ```
- Library catalogue facts need a source and a check date in their `notes`.
