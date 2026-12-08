# Methodology Changelog

Changes to detection rules, policy profiles, scoring weights, caps, thresholds
and fingerprint algorithms. Each entry states the affected version identifiers
so that score changes caused by methodology can be told apart from changes in
scanned code.

## Unreleased

- Policy `nist-2026` 0.2.0: NIST IR 8547 is cited as the final publication
  (October 2026) instead of the November 2024 draft. The transition dates are
  unchanged by the final text: quantum-vulnerable signatures (Table 2) and key
  establishment (Table 4) are deprecated after 2030 and disallowed after 2035
  at every classical strength. Section references are now specific (4.1.1,
  4.1.2, 3.2.1).
- Java resolution (ruleset 2026.12.7): private-method parameters resolve when
  every call in the file passes the same constant; constants assigned in a
  branch and both arms of a conditional expression are reported as possible
  values; `PBEKeySpec` iteration counts reach `SecretKeyFactory` through
  `generateSecret`. tier2-java grows to 30 cases (two positive, two negative
  controls added); recall 0.960, with the package-private interprocedural case
  still a counted miss.
- AWS ELB `ssl_policy` values are mapped through a table of the predefined
  policies from the AWS ALB, NLB and Classic ELB documentation (retrieved
  2026-12-08) instead of name patterns. This adds TLS 1.0 findings for
  `ELBSecurityPolicy-FS-2018-06` and TLS 1.1 findings for
  `ELBSecurityPolicy-FS-1-1-2019-08`, which the patterns missed. It also
  reports the documented key-exchange groups (PQ-010 for the `-PQ-` policies,
  TLS-003 for classical-only ones). Unknown names are unresolved. The
  `SecP384r1MLKEM1024` hybrid group is now recognised.
- The PQ-001 cap exemption for hybrid key establishment now needs an
  established association: a finding is exempt only when every one of its
  locations is a statement (same file and line) that also holds the hybrid,
  such as the classical fallback in `Groups = X25519MLKEM768:X25519`.
  Previously one hybrid anywhere in the repository waived the cap for all
  quantum-vulnerable key establishment. Other key exchanges, including those
  on other lines of the same file, keep the cap.
- Policy `nist-2026` and the ruleset are in development and have
  not been published. Ruleset versions: 2026.12.1 added the Java rules,
  2026.12.2 the JavaScript/TypeScript rules and 2026.12.3 the npm library
  catalogue entries and 2026.12.4 the verified catalogue facts (cryptography
  47.0.0, pycryptodome 4.1.0 and paramiko 5.1.0 are PQ-capable; python-rsa is
  archived; passlib releases resumed), and 2026.12.5 records Python's
  `hashlib` `usedforsecurity` argument, 2026.12.6 adds the AWS ELB policy table and the `SecP384r1MLKEM1024` group, and 2026.12.7 the Java `PBEKeySpec` iteration parameter. The ruleset stayed at 2026.12.0 through earlier rule
  changes; from 2026.12.1 every rule or catalogue change bumps it.
- Benchmark extended to three languages: `tier1-java`/`tier2-java` (26 cases)
  and `tier1-js`/`tier2-js` (25 cases) alongside the Python tiers. Each
  language tier labels some misuse the analyzer cannot see (inter-procedural
  values, conditional algorithms, separately configured parameters) so that
  published recall includes those misses.
- WK-005 (MD5/MD4) and MU-005 (SHA-1) no longer apply when the code declares
  a non-security use with `usedforsecurity=False` (Python `hashlib`). The
  asset stays in the inventory with `used_for_security: false`.
- Configuration findings from directives only (OpenSSL, nginx, Apache,
  OpenSSH, `java.security`, Terraform, Kubernetes) always carry the
  limitation "configuration intent; runtime behaviour not assessed".
- Benchmark weight review (first report, `bench/REPORT.md`): weights, caps and
  thresholds were left unchanged. Tiers 1, 2 and 4 are synthetic and contain
  no evidence about the relative harm of categories, so changing weights would
  only tune the scores to the authored cases. The review will be repeated when
  Tier 3 has labelled results.
- Detection changes found by the benchmark: PyCryptodome `DES3` is classified
  as Triple DES (was single DES), PyCryptodome `ARC4`, `MD5` and `SHA1` are
  detected, and static AEAD nonces passed to `AESGCM`/`AESCCM`/
  `ChaCha20Poly1305.encrypt` are reported.
