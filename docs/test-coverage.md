# Test coverage

Measured 2026-12-08 at commit `088e1eb` with coverage.py 7.18.0 (branch
coverage on). Platform: macOS, Python 3.13. The suite was the default
`pytest` selection used by CI, which excludes the `perf` and `network`
markers: 1,010 tests passed and 1 was skipped. Analyzer worker processes are
measured too (`concurrency = multiprocessing`). These figures are measured
results, not targets; production code was not changed to raise them.

## Totals

| Measure | Covered | Total | Percent |
|---|---:|---:|---:|
| Statements | 6,092 | 6,489 | 93.9% |
| Branches | 2,058 | 2,416 | 85.2% |
| Combined (coverage.py) | | | 91.5% |

## Reproduce

```console
uv run coverage run -m pytest
uv run coverage combine
uv run coverage report        # add --format=markdown or use coverage html
```

The settings are in `[tool.coverage.*]` in `pyproject.toml`.

## Known gaps

- **Platform-specific code** runs only on the platform it targets, so one
  run cannot cover it all. For example, the Linux `RLIMIT_AS` memory limit in
  `analyzers/pool.py` does not run on macOS.
- **Lower-covered modules:**
  - `fixtures.py` (rule-fixture runner, 74%);
  - `analyzers/python/values.py` (81%);
  - `render/cbom.py` (83%);
  - `analyzers/java/scope.py` (83%);
  - `cli.py` (83%), mostly error paths and rarely used options.
- **CLI options:** all eight commands are exercised. Of 23 options, 20 are
  passed in tests or CI workflows. Three are not passed on the command line
  in any test, although part of what they control is tested in other ways:
  - `schema export --kind` (only the default kind is exported in tests);
  - `rescore --exceptions` (exceptions are tested through the Python API);
  - `scan --respect-opt-out` (opt-out is tested through the GitHub provider).
- **Not measured here:** the `perf` and `network` tests, the fuzz targets
  (`fuzz/`) and the benchmark harness (`bench/`, a separate package).

## Per module

| Module | Statements | Missed | Branches | Missed | Statement % | Branch % |
|---|---:|---:|---:|---:|---:|---:|
| `__init__.py` | 12 | 0 | 0 | 0 | 100.0 | — |
| `_deprecation.py` | 24 | 0 | 4 | 1 | 100.0 | 75.0 |
| `algorithms.py` | 126 | 2 | 50 | 2 | 98.4 | 96.0 |
| `analyzers/base.py` | 18 | 0 | 0 | 0 | 100.0 | — |
| `analyzers/config.py` | 249 | 13 | 118 | 20 | 94.8 | 83.1 |
| `analyzers/java/analyzer.py` | 196 | 10 | 88 | 9 | 94.9 | 89.8 |
| `analyzers/java/scope.py` | 325 | 44 | 194 | 44 | 86.5 | 77.3 |
| `analyzers/javascript/analyzer.py` | 163 | 7 | 76 | 8 | 95.7 | 89.5 |
| `analyzers/javascript/scope.py` | 418 | 44 | 254 | 48 | 89.5 | 81.1 |
| `analyzers/manifest.py` | 30 | 0 | 8 | 0 | 100.0 | 100.0 |
| `analyzers/pool.py` | 147 | 8 | 38 | 3 | 94.6 | 92.1 |
| `analyzers/python/analyzer.py` | 277 | 9 | 150 | 12 | 96.8 | 92.0 |
| `analyzers/python/parse.py` | 36 | 2 | 14 | 1 | 94.4 | 92.9 |
| `analyzers/python/resolve.py` | 163 | 10 | 92 | 14 | 93.9 | 84.8 |
| `analyzers/python/values.py` | 233 | 37 | 126 | 30 | 84.1 | 76.2 |
| `analyzers/registry.py` | 52 | 3 | 14 | 4 | 94.2 | 71.4 |
| `analyzers/tls.py` | 139 | 3 | 66 | 2 | 97.8 | 97.0 |
| `analyzers/x509.py` | 80 | 7 | 26 | 8 | 91.2 | 69.2 |
| `api.py` | 37 | 0 | 12 | 0 | 100.0 | 100.0 |
| `batch.py` | 182 | 13 | 42 | 5 | 92.9 | 88.1 |
| `cache.py` | 132 | 14 | 20 | 7 | 89.4 | 65.0 |
| `cli.py` | 210 | 30 | 60 | 15 | 85.7 | 75.0 |
| `coverage.py` | 82 | 1 | 14 | 0 | 98.8 | 100.0 |
| `dependencies.py` | 81 | 5 | 20 | 3 | 93.8 | 85.0 |
| `diff.py` | 158 | 7 | 44 | 6 | 95.6 | 86.4 |
| `discovery/__init__.py` | 93 | 0 | 40 | 0 | 100.0 | 100.0 |
| `discovery/classify.py` | 90 | 0 | 42 | 1 | 100.0 | 97.6 |
| `engine.py` | 136 | 5 | 30 | 3 | 96.3 | 90.0 |
| `errors.py` | 20 | 0 | 0 | 0 | 100.0 | — |
| `fingerprint.py` | 66 | 1 | 26 | 1 | 98.5 | 96.2 |
| `fixtures.py` | 40 | 8 | 26 | 9 | 80.0 | 65.4 |
| `gate.py` | 74 | 0 | 30 | 0 | 100.0 | 100.0 |
| `inventory.py` | 53 | 0 | 12 | 1 | 100.0 | 91.7 |
| `log.py` | 31 | 3 | 4 | 1 | 90.3 | 75.0 |
| `manifests.py` | 313 | 14 | 136 | 18 | 95.5 | 86.8 |
| `models.py` | 307 | 0 | 0 | 0 | 100.0 | — |
| `policy.py` | 299 | 18 | 110 | 19 | 94.0 | 82.7 |
| `providers/base.py` | 17 | 0 | 0 | 0 | 100.0 | — |
| `providers/github.py` | 162 | 17 | 42 | 11 | 89.5 | 73.8 |
| `providers/local.py` | 138 | 13 | 44 | 7 | 90.6 | 84.1 |
| `providers/tarball.py` | 142 | 11 | 44 | 9 | 92.3 | 79.5 |
| `render/cbom.py` | 137 | 20 | 66 | 15 | 85.4 | 77.3 |
| `render/markdown.py` | 57 | 5 | 18 | 7 | 91.2 | 61.1 |
| `render/openvex.py` | 23 | 1 | 4 | 2 | 95.7 | 50.0 |
| `render/sarif.py` | 61 | 0 | 24 | 2 | 100.0 | 91.7 |
| `render/text.py` | 107 | 3 | 36 | 3 | 97.2 | 91.7 |
| `report_io.py` | 105 | 1 | 34 | 1 | 99.0 | 97.1 |
| `rescore.py` | 19 | 1 | 2 | 1 | 94.7 | 50.0 |
| `rules.py` | 114 | 2 | 20 | 2 | 98.2 | 90.0 |
| `scoring.py` | 159 | 1 | 70 | 1 | 99.4 | 98.6 |
| `serialize.py` | 35 | 0 | 0 | 0 | 100.0 | — |
| `suppressions.py` | 121 | 4 | 26 | 2 | 96.7 | 92.3 |
| **Total** | **6489** | **397** | **2416** | **358** | **93.9** | **85.2** |
