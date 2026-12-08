# Tier 2 (Java) attribution

The Tier 2 Java cases are original code written for this project. No code
was copied from any benchmark.

- **CryptoAPI-Bench** (Afrose, Rahaman, Yao et al., Virginia Tech), MIT
  licence, served as a checklist of misuse categories: basic cases, field
  constants, inter-procedural values, path-sensitive values and parameter
  objects. All cases are labelled by their true outcome, so the published
  recall includes any misses. `cwe326_rsa_interprocedural` passes a key size
  into a package-private method, which other files in the package could also
  call; RSAShift resolves parameters only for `private` methods, so this case
  stays a miss. `cwe326_rsa_private_helper`, `cwe327_ecb_ternary`,
  `neg_cipher_overwritten` and `neg_pbkdf2_strong_iterations` were added with
  the branch-value, private-parameter and `PBEKeySpec` resolution to check
  that it does not over-report.
- **NIST Juliet Test Suite** CWE groupings (CWE-326, 327, 328, 330, 338, 759)
  were used to choose the weakness classes. The Juliet suite is not
  redistributed here.

Cases prefixed `neg_` are secure counterparts used to measure false
positives. `neg_lookalike_classes` checks that classes with JCA names from
other packages are not matched.
