# OpenSSF Best Practices: prepared answers (passing level)

Submitting to the [OpenSSF Best Practices](https://www.bestpractices.dev/)
programme needs a maintainer account, and some answers depend on repository
settings that only the maintainer can change. The project entry is
https://www.bestpractices.dev/en/projects/17812. This page records the
answers and their evidence. "Met" means the evidence exists in this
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
| `vulnerability_report_private` | Met | GitHub private vulnerability reporting is enabled (checked through the GitHub API on 2026-12-08); SECURITY.md links to it |
| `vulnerability_report_response` | Met (policy) | SECURITY.md: acknowledgement within 5 business days |
| `build`, `build_common_tools`, `build_floss_tools` | Met | `uv build` (hatchling) |
| `test`, `test_invocation`, `test_continuous_integration` | Met | `uv run pytest` (1,025 tests), `ci.yml` on Linux, macOS and Windows |
| `test_most` | Met | Measured with coverage.py 7.18, branch coverage on, analyzer worker processes included: 93.9% of statements (6,106 of 6,501) and 85.2% of branches (2,059 of 2,416), 91.6% combined. All 8 CLI commands and all 23 CLI options are exercised, as are every output format and every analyzer. Per-module table and gaps: [test-coverage.md](test-coverage.md) |
| `test_policy`, `tests_are_added`, `tests_documented_added` | Met | CONTRIBUTING.md; regression tests accompany fixes |
| `warnings`, `warnings_fixed`, `warnings_strict` | Met | ruff (including security rules), mypy `strict = true` |
| `know_secure_design`, `know_common_errors` | Met | docs/security-model.md (threats T1–T10), `tests/test_security_threats.py` |
| `crypto_published`, `crypto_floss`, `crypto_working`, `crypto_weaknesses`, `crypto_password_storage`, `crypto_random` | N/A | RSAShift implements no cryptographic algorithm and stores no passwords. It hashes content (SHA-256, git object ids) for identity and integrity, not as a security mechanism, and uses Python's `ssl` module (OpenSSL) for HTTPS |
| `crypto_keylength` | Met | The only network security mechanism is the HTTPS client for GitHub targets ([`providers/https.py`](../src/rsashift/providers/https.py)). It requires TLS 1.2 or later and OpenSSL security level 2: at least 112-bit security, so RSA and DH keys of at least 2048 bits and EC keys of at least 224 bits, in certificates and in key exchange. This meets the NIST minimums through 2030 (SP 800-57). Smaller keys are always disabled; there is no option to lower this. `tests/test_tls_client.py` checks that an RSA-1024 server certificate is refused and RSA-2048 accepted |
| `crypto_pfs` | Met | The HTTPS client offers only ephemeral key agreement: TLS 1.2 is limited to ECDHE with AEAD ciphers, and TLS 1.3 key exchange is always ephemeral. Static-RSA key transport is never offered. `tests/test_tls_client.py` checks that a server offering only static-RSA suites is refused and that a compliant TLS 1.2 handshake uses ECDHE |
| `delivery_mitm`, `delivery_unsigned` | Met (prepared) | Trusted publishing over HTTPS, PEP 740 attestations in `release.yml` |
| `vulnerabilities_fixed_60_days`, `vulnerabilities_critical_fixed` | Met | No known vulnerabilities; Dependabot configured |
| `no_leaked_credentials` | Met | Secret scanning and push protection enabled; history audited |
| `static_analysis`, `static_analysis_fixed`, `static_analysis_often` | Met | ruff security rules and mypy on every push; Scorecard workflow |
| `dynamic_analysis` | Met | Fuzzing in `fuzz/` with the nightly `fuzz.yml` workflow |
| Maintainer two-factor authentication (silver) | Founder | Confirm 2FA on the maintainer account |
