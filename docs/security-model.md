# Security model

RSAShift treats every scanned repository as hostile. The full threat
catalogue is in the design. The table below lists the controls that exist
today and the test that checks each one (`tests/test_security_threats.py`
unless noted).

| Threat | Control | Test |
|---|---|---|
| T1 code execution (hooks, filters, `setup.py`, `conftest.py`) | Never spawns processes or imports target files. `.git/HEAD` is read as text. Manifests are parsed as data | `test_T1_*`: Python audit hook, worker-launch recorder (only analyzer workers), marker files that a payload would create in any process |
| T2 escaping links | Symlinks are never followed and are recorded as skipped | `test_T2_*` |
| T3 resource exhaustion | File, byte, depth and time limits; partial report with exit 4 | `test_T3_*` |
| T4 parser DoS | Worker processes with per-file timeouts; iterative traversal; regex lint | `test_T4_*`, `tests/test_lints.py`, `fuzz/` |
| T5 XXE and deserialisation | `yaml.safe_load`, `tomllib`, no XML parser; lint forbids unsafe loaders | `test_T5_*`, `tests/test_lints.py` |
| T6 secret leakage | Key bodies never read, snippets off by default, logs never include content | `test_T6_*`, `tests/test_x509.py` |
| T7 report tampering | `report_hash` over the canonical body plus version stamps | `test_T7_*` |
| T8 malicious plug-ins | Only built-in analyzers load unless one is named explicitly | `test_T8_*` |
| T9 scanner supply chain | SHA-pinned actions, read-only default permissions, no `pull_request_target` | `test_T9_*`, `tests/test_workflow_policy.py` |
| T10 remote provider (P1) | Not implemented yet. No network code exists | skipped test placeholder |

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
