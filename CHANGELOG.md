# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - 2026-12-10

First public release: PyPI package and GitHub release. No container image is
published yet. Benchmark results are from synthetic tiers plus an unlabelled
spot check on public repositories; see `bench/REPORT.md` for the limitations.

### Fixed

- Context tags: JS/TS `*.test.*` and `*.spec.*`, Go `*_test.go`, and `e2e`, `testdata`,
  `fixtures` and `__mocks__` directories are tagged `test`; Markdown, MDX, reStructuredText and
  AsciiDoc files are tagged `docs` wherever they are, so their keys are not production findings.
- No `CryptographyDeprecationWarning` on the terminal when a DSA certificate is read.
- Keys and certificates in docs, examples or tests no longer count as production findings when the
  PEM block sits past the file head, or when one asset spans several non-production contexts
  (found on real repositories: example keys in docs capped a score to F).
- SARIF `tool.driver.informationUri` now links the project repository.

### Changed

- The Markdown summary lists production findings first and labels test, docs and example findings.
- Container image runs Python 3.13.

### Added
- Explicit TLS client policy for GitHub targets: TLS 1.2 or later, OpenSSL
  security level 2 (RSA/DH of at least 2048 bits, EC of at least 224 bits)
  and forward-secret key exchange only (ECDHE for TLS 1.2).
- Report schema 1.2 (additive): `metadata.provenance_hash` binds `report_hash`
  to the engine, ruleset and policy versions, analyzers, scanned revision,
  input hash and limits. It is an integrity check, not a signature.
- Evidence kind `lockfile-entry` (schema 1.2) separates lockfile pins (direct
  or transitive) from manifest declarations (`declared-dependency`).
- AWS ELB `ssl_policy` values are assessed with a table of the predefined
  policies from the AWS documentation; unknown names are reported as
  unresolved.
- Static analysis without code execution for Python, Java (JCA, JSSE,
  BouncyCastle) and JavaScript/TypeScript (Node `crypto`, WebCrypto,
  `node:tls`, jsonwebtoken, bcrypt, node-forge, tweetnacl, @noble).
- Dependency manifests: Python (`requirements*.txt`, `pyproject.toml`,
  Pipfile, poetry/uv/pdm lock files, `setup.cfg`, `setup.py` read as text) and
  npm (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`),
  with a library catalogue.
- Configuration: OpenSSL, nginx, Apache mod_ssl, OpenSSH, `java.security`,
  Terraform and Kubernetes TLS attributes; X.509 certificate metadata.
- Policy profile `nist-2026`, Cryptographic Resilience Score v1, inline
  ignores and `.rsashift.yml` exceptions, `rsashift/v1` fingerprints.
- Outputs: text, canonical JSON (schema 1.1) with `report_hash`, SARIF 2.1.0,
  Markdown summary, CycloneDX 1.6 CBOM, OpenVEX.
- `rsashift diff`, `rescore`, `batch`, `explain`, `rules`; a stable Python
  SDK; GitHub tarball provider pinned to the resolved commit.
- Composite GitHub Action and example workflows; container image
  (`Dockerfile`, built locally only).
- Benchmark harness with tiers for Python, Java and JavaScript, mutation
  suites and a published report with limitations.
- Project skeleton, governance documents and CI.
