# RSAShift Scanner

Open-source cryptographic resilience and post-quantum readiness scanner.

> **Status: 1.0.0, open source (Apache-2.0).**
> Install from PyPI (below). Tried on four real open-source repositories (below); the
> scoring benchmark is otherwise synthetic ([bench/REPORT.md](bench/REPORT.md)).
> Scores are a readiness signal, not a compliance or certification statement.

RSAShift statically analyses a repository **without executing any of its
code**. It inventories cryptographic usage, reports findings with evidence and
confidence, and produces a versioned Cryptographic Resilience Score (CRS). The
score separates present-day weaknesses from post-quantum migration needs.

## Install

RSAShift needs Python 3.11 or later.

```console
uvx rsashift scan path/to/repo        # run once, nothing to install but uv
pipx install rsashift                 # or: uv tool install rsashift
uvx --from git+https://github.com/roy203/rsashift-scanner rsashift scan path/to/repo   # from GitHub
rsashift version
```

Or run the container: `docker build -t rsashift . && docker run --rm -v "$PWD:/src:ro" rsashift scan /src`.

## Quick start

```console
rsashift scan path/to/repo                       # human-readable summary
rsashift scan path/to/repo -f json -o report.json
rsashift scan path/to/repo -f sarif -o rsashift.sarif   # GitHub code scanning
rsashift scan path/to/repo --fail-on severity=high --fail-on grade=C
rsashift explain WK-001                          # why a finding matters
rsashift version --json
```

Exit codes: `0` ok, `1` a `--fail-on` gate failed, `2` error, `3` usage
error, `4` partial scan (a limit was hit). See [docs/cli.md](docs/cli.md).

## Example: four real repositories

Scanned with 1.0.0 (policy `nist-2026` 0.2.0), about 2 seconds each, no code executed.
**Production** findings are in shipped code; the rest are in tests, docs or examples
(test keys, sample certificates) and are labelled as such and weighted down.

| Repository (commit) | Grade | All findings | Production findings |
|---|---|---|---|
| pyjwt (`0d231bfe088f`) | B (81) | 6 | 0 (all are example keys in docs and test keys) |
| paramiko (`e93073265bd7`) | C (72) | 16 | 7: MD5 and SHA-1 use, quantum-vulnerable RSA/ECDSA/Ed25519 keys, RSA key-size defaults |
| node-jsonwebtoken (`b924272f2919`) | C (67) | 19 | 0 (test keys and certificates) |
| requests (`76dfda3dbbe3`) | C (78) | 12 | 0 (test certificates and keys) |

Grades top out around B without post-quantum adoption: half of the post-quantum
readiness score rewards using post-quantum or hybrid algorithms, which none of these
projects do yet. Known gap: calls made through some `cryptography` wrapper patterns
(as in pyjwt) are not yet inventoried. Reproduce any row:

```console
git clone https://github.com/paramiko/paramiko && git -C paramiko checkout e93073265bd7
rsashift scan paramiko                         # summary; production findings first
rsashift scan paramiko -f markdown-summary     # the PR-comment view
```

## What it does

- **Python source**: detects calls to `hashlib`, `hmac`, `secrets`, `random`,
  `ssl`, `cryptography`, PyCryptodome, pyOpenSSL, paramiko, PyJWT, PyNaCl and
  liboqs-python. It resolves import aliases, constants, one-hop wrappers and
  keyword dictionaries.
- **Java source**: detects JCA (`Cipher`, `KeyPairGenerator`, `KeyGenerator`,
  `MessageDigest`, `Signature`, `KeyAgreement`, `Mac`, `SecretKeyFactory`,
  `SecureRandom`), JSSE `SSLContext` and BouncyCastle providers. It parses
  transformation strings such as `AES/ECB/PKCS5Padding` and resolves imports,
  `final` constants and key sizes set via `initialize`.
- **JavaScript and TypeScript source** (`.js .mjs .cjs .jsx .ts .mts .cts
  .tsx`): Node `crypto` and `tls`, WebCrypto `subtle`, jsonwebtoken,
  bcrypt, node-forge, tweetnacl and the @noble libraries. It resolves
  `require` and `import`, constants, template strings and option objects.
  Minified bundles are skipped.
- **Dependency manifests**: reads `requirements*.txt`, `pyproject.toml`,
  Pipfile, lock files and `setup.cfg` as data, and parses `setup.py` without
  running it. For npm it reads `package.json`, `package-lock.json`,
  `npm-shrinkwrap.json`, `yarn.lock` and `pnpm-lock.yaml` as data; no install
  scripts run and the registry is never contacted.
- **Certificates and keys**: reads X.509 metadata (key algorithm and size,
  signature hash, expiry). Private keys are flagged from their PEM label only.
  Key bodies are never read.
- **TLS and SSH configuration**: reads `openssl.cnf` and nginx protocol,
  cipher and group directives; Apache mod_ssl (`SSLProtocol`,
  `SSLCipherSuite`, `SSLOpenSSLConfCmd Groups`); OpenSSH `KexAlgorithms`,
  `Ciphers`, `MACs` and host-key algorithm lists (ML-KEM and sntrup761
  hybrids are recognised); `jdk.tls.disabledAlgorithms` in `java.security`;
  and TLS minimum-version and cipher attributes in Terraform (`.tf`) and
  Kubernetes manifests (ingress-nginx, Istio, Traefik).
- **Outputs**: text, canonical JSON with a `report_hash`, SARIF 2.1.0, a
  bounded Markdown summary, CycloneDX 1.6 CBOM and OpenVEX.

## What it does not do

- It never runs target code, build scripts, hooks or installers, and it never
  fetches anything during a local scan.
- It does not observe runtime behaviour or deployed configuration. Findings
  describe what the repository contains.
- It covers Python, Java, JavaScript and TypeScript source only. Other
  languages are counted as unsupported in the coverage section.
- It does not certify compliance or "quantum safety".

See [docs/limitations.md](docs/limitations.md) and
[METHODOLOGY.md](METHODOLOGY.md).

## Documentation

- [CLI reference](docs/cli.md)
- [Python SDK](docs/sdk.md)
- [Report schema](docs/report-schema.md)
- [Policy authoring](docs/policy-authoring.md)
- [Rule authoring](docs/rule-authoring.md)
- [Limitations](docs/limitations.md)
- [GitHub Action](docs/github-action.md)
- [Container image](docs/docker.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security model](docs/security-model.md)
- [OpenSSF Best Practices notes](docs/best-practices.md)
- [Test coverage](docs/test-coverage.md)
- [Release checklist](docs/release-checklist.md)

## Licence

Apache License 2.0. See [LICENSE](LICENSE). Rules, policies and fixtures are
also Apache-2.0. See [CONTRIBUTING.md](CONTRIBUTING.md),
[SECURITY.md](SECURITY.md) and [TRADEMARK.md](TRADEMARK.md).
