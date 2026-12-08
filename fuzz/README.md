# Fuzz targets (dev-only)

`uv run python -m fuzz <target|all> [--seconds N] [--seed S]`

Targets cover every parser that reads untrusted repository bytes: `python`
(tree-sitter analyzer), `manifests`, `pem` (PEM/DER), `tls` (nginx and
openssl.cnf) and `suppressions` (inline ignores, `.rsashift.yml`, line
normalisation). Documented rejection errors (`ManifestError`,
`CertificateError`, `PolicyError`) are expected; any other exception is a
crash and prints the input that caused it.

With [atheris](https://github.com/google/atheris) installed, a single target
runs under libFuzzer; otherwise a seeded mutation loop is used. The nightly
`fuzz.yml` workflow runs each target for ten minutes. `tests/test_fuzz_smoke.py`
runs each one briefly on every test run.
