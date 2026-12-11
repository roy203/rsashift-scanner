# Release checklist

Version 1.0.0 is prepared in `pyproject.toml` but v1.0.0 has not been released:
no tag, package, image or GitHub release exists.

Each gate is **PASSED** (verified in this repository), **DONE** (an external
setting the founder has confirmed), **PREPARED** (in place but not yet
exercised by a real release), **BLOCKED** (needs an action outside this
repository), or **POST-RELEASE** (a non-blocking improvement after release). No release tag may be pushed while any gate is
BLOCKED.

| # | Gate | Status | Evidence / action needed |
|---|---|---|---|
| 1 | Tests, lint, types green on Linux, macOS, Windows | PASSED | `ci.yml` |
| 2 | Report hashes identical across job counts and OSes | PASSED | `ci.yml` determinism job, `tests/data/determinism-hashes.json` |
| 3 | Performance budget (NFR-07) | PASSED locally, CI baseline pending | `bench/PERF.md`; the first CI `perf` run records the runner baseline |
| 4 | Clean wheel install without compilers on three OSes | PASSED locally, CI job prepared | `ci.yml` wheel job |
| 5 | Security suite T1–T9, lints, fuzz smoke | PASSED | `tests/test_security_threats.py`, `tests/test_lints.py`, `fuzz/` |
| 6 | Benchmark report with limitations published | PASSED (synthetic tiers only) | `bench/REPORT.md` |
| 7 | Benchmark Tier 3 on real repositories, dual-labelled | POST-RELEASE | Non-blocking improvement (founder decision 2026-12-10). Procedure ready (`bench/TIER3.md`); not yet run, so no independent validation is claimed. The README shows an unlabelled spot check on four real repositories |
| 8 | Documentation describes only implemented behaviour | PASSED | `docs/`, `tests/test_docs.py` |
| 9 | Release workflow: tag-only, protected environment, OIDC only in publish job | PREPARED | `.github/workflows/release.yml`, `tests/test_release.py` |
| 10 | Reproducible distributions (publish job re-verifies hashes) | PASSED locally | `SOURCE_DATE_EPOCH` build gives identical wheel hashes |
| 11 | Release tools pinned exactly | PASSED | `pypa/gh-action-pypi-publish` v1.14.3 pinned to commit `7245906fb61fa33a13554f9d5fb856fe61758086` (verified with the GitHub API) with PEP 740 attestations; `cyclonedx-bom==7.6.0` run locally; `tests/test_release.py` |
| 12 | PyPI project and trusted publisher configured | DONE | PyPI *pending* trusted publisher registered by the founder (2026-12-08). The `rsashift` project is created on first publish; no package has been published |
| 13 | GitHub `pypi` environment with required reviewers | DONE | Configured by the founder; environment `pypi` with required reviewers and a custom branch policy (GitHub API, 2026-12-11) |
| 14 | Trademark clearance and formal TRADEMARK.md | BLOCKED | Founder action (DQ-001) |
| 15 | OpenSSF Best Practices | PASSED | Project 17812, Passing badge at 100% (`docs/best-practices.md`) |
| 16 | Founder authorisation to publish | BLOCKED | Explicit approval required before pushing any `v*` tag |
| 17 | Schema 1.x frozen, N-1 reader tests | PASSED | `schemas/README.md` stability section, `tests/test_report_load.py`, `tests/test_v1_readiness.py` |
| 18 | Benchmark covers Python, Java and JavaScript | PASSED (synthetic tiers only) | `bench/REPORT.md` tiers `*-java`, `*-js` |
| 19 | Container image builds and smoke-scans as non-root | PASSED | `Dockerfile`, `.github/workflows/docker.yml`, `tests/test_dockerfile.py` |
| 20 | Publish container image to a registry (GHCR) | BLOCKED | Founder authorisation; no push step exists yet |
| 21 | GitHub Action listed on the Marketplace | BLOCKED | Founder action; needs a published release |
| 22 | Create the v1.0.0 release on GitHub (tag and notes) | BLOCKED | Founder authorisation (gate 16) |
| 23 | Library catalogue facts checked upstream | PASSED | Checked 2026-12-08 against upstream changelogs, READMEs and PyPI/npm metadata; dates in `libraries.yml`; re-check before each ruleset release |
| 24 | Policy citations re-read by a human standards reviewer | POST-RELEASE | Non-blocking improvement (founder decision 2026-12-10). NIST IR 8547 final checked against the October 2026 PDF; the other NIST/RFC citations have not had a human standards review (limitation disclosed here) |

## Dry run (no publishing)

```console
SOURCE_DATE_EPOCH=1700000000 uv build --out-dir dist
uv venv /tmp/clean && VIRTUAL_ENV=/tmp/clean uv pip install --only-binary :all: dist/*.whl
/tmp/clean/bin/rsashift scan tests/fixtures/mixed --format json --output /tmp/r.json
```

`tests/test_release.py` runs the same dry run and checks the wheel metadata.
