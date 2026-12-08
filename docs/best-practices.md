# OpenSSF Best Practices: self-assessment notes

Submission to the OpenSSF Best Practices programme requires a maintainer
account. That step is a **BLOCKED founder action** (see
[release-checklist.md](release-checklist.md)). These notes prepare the answers.

| Criterion area | Status | Evidence |
|---|---|---|
| Basics: description, licence, contribution guide | met | README.md, LICENSE, CONTRIBUTING.md |
| Change control: public repo, version control, DCO | met | GitHub repository, `dco.yml` workflow |
| Reporting: vulnerability process | met | SECURITY.md |
| Quality: automated tests, CI, new tests for new features | met | `ci.yml`, more than 600 tests |
| Quality: warnings and linters | met | ruff, mypy `--strict` |
| Security: secure design, no unsafe parsing | met | docs/security-model.md, lints |
| Security: static analysis and fuzzing | met | ruff security rules, `fuzz/`, nightly `fuzz.yml` |
| Security: signed releases and SBOM | prepared, not yet exercised | `release.yml` (trusted publishing, attestations, CycloneDX SBOM) |
| Release notes | prepared | CHANGELOG.md, CHANGELOG-METHODOLOGY.md |
