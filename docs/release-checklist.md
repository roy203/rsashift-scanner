# Release checklist

Each gate is **PASSED** (verified in this repository), **PREPARED** (in place
but not yet exercised by a real release), or **BLOCKED** (needs an action
outside this repository). No release tag may be pushed while any gate is
BLOCKED.

| # | Gate | Status | Evidence / action needed |
|---|---|---|---|
| 1 | Tests, lint, types green on Linux, macOS, Windows | PASSED | `ci.yml` |
| 2 | Report hashes identical across job counts and OSes | PASSED | `ci.yml` determinism job, `tests/data/determinism-hashes.json` |
| 3 | Performance budget (NFR-07) | PASSED locally, CI baseline pending | `bench/PERF.md`; the first CI `perf` run records the runner baseline |
| 4 | Clean wheel install without compilers on three OSes | PASSED locally, CI job prepared | `ci.yml` wheel job |
| 5 | Security suite T1–T9, lints, fuzz smoke | PASSED | `tests/test_security_threats.py`, `tests/test_lints.py`, `fuzz/` |
| 6 | Benchmark report with limitations published | PASSED (synthetic tiers only) | `bench/REPORT.md` |
| 7 | Benchmark Tier 3 on real repositories, dual-labelled | BLOCKED | Needs pinned SHAs and two human labellers (DQ-012) |
| 8 | Documentation describes only implemented behaviour | PASSED | `docs/`, `tests/test_docs.py` |
| 9 | Release workflow: tag-only, protected environment, OIDC only in publish job | PREPARED | `.github/workflows/release.yml`, `tests/test_release.py` |
| 10 | Reproducible distributions (publish job re-verifies hashes) | PASSED locally | `SOURCE_DATE_EPOCH` build gives identical wheel hashes |
| 11 | Exact version pins for `pypi-attestations` and `cyclonedx-bom` | BLOCKED | Pins are ranges. Verify and pin exact versions with network access |
| 12 | PyPI project and trusted publisher configured | BLOCKED | Founder: create the PyPI project and register this workflow as trusted publisher |
| 13 | GitHub `pypi` environment with required reviewers | BLOCKED | Founder: repository settings → Environments |
| 14 | Trademark clearance and formal TRADEMARK.md | BLOCKED | Founder action (DQ-001) |
| 15 | OpenSSF Best Practices submission | BLOCKED | Founder account needed; answers in `docs/best-practices.md` |
| 16 | Founder authorisation to publish | BLOCKED | Explicit approval required before pushing any `v*` tag |

## Dry run (no publishing)

```console
SOURCE_DATE_EPOCH=1700000000 uv build --out-dir dist
uv venv /tmp/clean && VIRTUAL_ENV=/tmp/clean uv pip install --only-binary :all: dist/*.whl
/tmp/clean/bin/rsashift scan tests/fixtures/mixed --format json --output /tmp/r.json
```

`tests/test_release.py` runs the same dry run and checks the wheel metadata.
