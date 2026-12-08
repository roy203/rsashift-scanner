# Security model

RSAShift treats every scanned repository as hostile. The full threat
catalogue is in the design. The table below lists the controls that exist
today and the test that checks each one (`tests/test_security_threats.py`
unless noted).

| Threat | Control | Test |
|---|---|---|
| T1 code execution (hooks, filters, `setup.py`, `conftest.py`) | Never spawns processes or imports target files. `.git/HEAD` is read as text. Manifests are parsed as data | `test_T1_*`: Python audit hook, worker-launch recorder (only analyzer workers), marker files that a payload would create in any process |
| T2 escaping links | Symlinks are never followed and are recorded as skipped. Archives: absolute paths, `..` and device entries abort extraction; links are never created | `test_T2_*`, `tests/test_tarball_extract.py` |
| T3 resource exhaustion | File, byte, depth and time limits; partial report with exit 4. Archives: entry-count, total-byte and compression-ratio caps abort extraction with exit 4 | `test_T3_*`, `tests/test_tarball_extract.py` |
| T4 parser DoS | Worker processes with per-file timeouts; iterative traversal; regex lint | `test_T4_*`, `tests/test_lints.py`, `fuzz/` |
| T5 XXE and deserialisation | `yaml.safe_load`, `tomllib`, no XML parser; lint forbids unsafe loaders | `test_T5_*`, `tests/test_lints.py` |
| T6 secret leakage | Key bodies never read, snippets off by default, logs never include content | `test_T6_*`, `tests/test_x509.py` |
| T7 report tampering | `report_hash` is a SHA-256 over the canonical report body; `provenance_hash` (schema 1.2) also binds it to the versions, target revision, input hash and limits. Timestamps and notes are not covered. Both detect accidental or naive edits, not a forger who recomputes them; neither is an authenticity guarantee | `test_T7_*` |
| T8 malicious plug-ins | Only built-in analyzers load unless one is named explicitly | `test_T8_*` |
| T9 scanner supply chain | SHA-pinned actions, read-only default permissions, no `pull_request_target` | `test_T9_*`, `tests/test_workflow_policy.py` |
| T10 remote provider | See "Network behaviour" below | `test_T10_*`, `tests/test_github_provider.py` (loopback mock server, no live network) |

## Network behaviour

RSAShift opens network connections only when the scan target is a GitHub
repository (`gh:owner/repo[@ref]` or `https://github.com/owner/repo[@ref]`).
Local targets never touch the network. For a GitHub target it makes exactly
these requests:

1. `GET https://api.github.com/repos/OWNER/REPO/commits/REF` (`HEAD` when no
   ref is given), which resolves the ref to a commit SHA. The report records
   that SHA as `metadata.target.revision`.
2. `GET https://api.github.com/repos/OWNER/REPO/tarball/SHA`. This must answer
   with one redirect to `codeload.github.com`. RSAShift follows that redirect
   once and refuses any further redirect.

Every URL is checked before connecting. It must use `https`, have no embedded
credentials, and name one of the two hosts above. Anything else fails with exit
code 2.

The TLS settings are fixed in `rsashift.providers.https` and do not depend on
the Python or OpenSSL defaults:
- TLS 1.2 or later; certificates verified and the host name checked.
- OpenSSL security level 2 (at least 112-bit: RSA/DH at least 2048 bits, EC
  at least 224 bits).
- Forward secrecy: ECDHE with AEAD ciphers for TLS 1.2, and the always
  ephemeral TLS 1.3 key exchange.

There is no option to weaken them; `tests/test_tls_client.py` checks them.

The archive is streamed through the hardened extractor into a private
temporary directory. RSAShift deletes that directory when the scan ends, and
never executes anything from the archive.

If `GITHUB_TOKEN` is set, RSAShift sends it as a bearer token to
`api.github.com` only, never to codeload. It never appears in logs, errors or
reports. On a rate limit (HTTP 403 with `X-RateLimit-Remaining: 0`, or 429),
RSAShift waits for `Retry-After` or `X-RateLimit-Reset`, capped at 60 s, and
retries at most 3 times before failing.

RSAShift scans only the repository the user names. It never discovers or
enumerates repositories. `--respect-opt-out` stops the scan before analysis if
the repository's `.rsashift.yml` contains `opt_out: true`.

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
