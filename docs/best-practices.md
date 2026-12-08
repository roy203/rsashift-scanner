# OpenSSF Best Practices: prepared answers (passing level)

Submitting to the [OpenSSF Best Practices](https://www.bestpractices.dev/)
programme needs a maintainer account, and some answers depend on repository
settings that only the maintainer can change. The submission is a
**BLOCKED founder action** (see [release-checklist.md](release-checklist.md)).
This page prepares the answers. "Met" means the evidence exists in this
repository today.

| Criterion (passing) | Answer | Evidence or action needed |
|---|---|---|
| `description_good`, `interact` | Met | README.md, issues enabled |
| `contribution`, `contribution_requirements` | Met | CONTRIBUTING.md (DCO, tests, rule fixtures) |
| `floss_license`, `license_location` | Met | Apache-2.0, `LICENSE` |
| `documentation_basics`, `documentation_interface` | Met | README.md, `docs/cli.md`, `docs/sdk.md`, `docs/report-schema.md` |
| `sites_https` | Met | GitHub; project site rsashift.com is HTTPS |
| `discussion` | Met | GitHub issues and pull requests |
| `english` | Met | |
| `repo_public`, `repo_track`, `repo_interim`, `repo_distributed` | Met | Public git repository on GitHub |
| `version_unique`, `version_semver`, `version_tags` | Met / Pending | SemVer in `pyproject.toml`; first tag `v1.0.0` awaits authorisation |
| `release_notes`, `release_notes_vulns` | Met | CHANGELOG.md, CHANGELOG-METHODOLOGY.md |
| `report_process`, `report_tracker`, `report_responses` | Met | GitHub issues |
| `vulnerability_report_process` | Met | SECURITY.md |
| `vulnerability_report_private` | **Unmet until enabled** | Founder: enable GitHub private vulnerability reporting (SECURITY.md links to it) |
| `vulnerability_report_response` | Met (policy) | SECURITY.md: acknowledgement within 5 business days |
| `build`, `build_common_tools`, `build_floss_tools` | Met | `uv build` (hatchling) |
| `test`, `test_invocation`, `test_continuous_integration` | Met | `uv run pytest` (1,010 tests), `ci.yml` on Linux, macOS and Windows |
| `test_most` | Met | coverage.py 7.18 with branch coverage, measured 2026-12-08 on macOS / Python 3.13 including the analyzer worker processes: 93.9% of statements (6,092 of 6,489), 85.2% of branches (2,058 of 2,416), 91.5% combined. Every CLI command is exercised; 20 of 23 CLI options are passed in tests, and the remaining three (`--kind`, `--exceptions`, `--respect-opt-out`) are covered only through the SDK or default values. See [test-coverage.md](test-coverage.md) |
| `test_policy`, `tests_are_added`, `tests_documented_added` | Met | CONTRIBUTING.md; regression tests accompany fixes |
| `warnings`, `warnings_fixed`, `warnings_strict` | Met | ruff (including security rules), mypy `strict = true` |
| `know_secure_design`, `know_common_errors` | Met | docs/security-model.md (threats T1–T10), `tests/test_security_threats.py` |
| `crypto_published`, `crypto_floss`, `crypto_keylength`, `crypto_working`, `crypto_weaknesses`, `crypto_pfs`, `crypto_password_storage`, `crypto_random` | N/A | RSAShift does not implement cryptography; it hashes content (SHA-256, git SHA-1 object ids) only for identification |
| `delivery_mitm`, `delivery_unsigned` | Met (prepared) | Trusted publishing over HTTPS, PEP 740 attestations in `release.yml` |
| `vulnerabilities_fixed_60_days`, `vulnerabilities_critical_fixed` | Met | No known vulnerabilities; Dependabot configured |
| `no_leaked_credentials` | Met | Secret scanning and push protection enabled; history audited |
| `static_analysis`, `static_analysis_fixed`, `static_analysis_often` | Met | ruff security rules and mypy on every push; Scorecard workflow |
| `dynamic_analysis` | Met | Fuzzing in `fuzz/` with the nightly `fuzz.yml` workflow |
| Maintainer two-factor authentication (silver) | Founder | Confirm 2FA on the maintainer account |
