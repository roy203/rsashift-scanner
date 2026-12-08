# Methodology Changelog

Changes to detection rules, policy profiles, scoring weights, caps, thresholds
and fingerprint algorithms. Each entry states the affected version identifiers
so that score changes caused by methodology can be told apart from changes in
scanned code.

## Unreleased

- Policy `nist-2026` 0.1.0 and ruleset 2026.12.0 are in development and have not
  been published. Changes before the first release do not bump versions.
- Benchmark weight review (first report, `bench/REPORT.md`): weights, caps and
  thresholds were left unchanged. Tiers 1, 2 and 4 are synthetic and contain
  no evidence about the relative harm of categories, so changing weights would
  only tune the scores to the authored cases. The review will be repeated when
  Tier 3 has labelled results.
- Detection changes found by the benchmark: PyCryptodome `DES3` is classified
  as Triple DES (was single DES), PyCryptodome `ARC4`, `MD5` and `SHA1` are
  detected, and static AEAD nonces passed to `AESGCM`/`AESCCM`/
  `ChaCha20Poly1305.encrypt` are reported.
