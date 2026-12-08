# Tier 2 (Java) attribution

The Tier 2 Java cases are original code written for this project. No code
was copied from any benchmark.

- **CryptoAPI-Bench** (Afrose, Rahaman, Yao et al., Virginia Tech), MIT
  licence, served as a checklist of misuse categories: basic cases, field
  constants, inter-procedural values, path-sensitive values and parameter
  objects. Some cases go beyond what RSAShift resolves today:
  `cwe326_rsa_interprocedural`, `cwe327_ecb_path_sensitive` and
  `cwe759_pbkdf2_low_iterations` (the iteration count is set on a separate
  `PBEKeySpec`). They are labelled by their true outcome, so the published
  recall includes these misses.
- **NIST Juliet Test Suite** CWE groupings (CWE-326, 327, 328, 330, 338, 759)
  were used to choose the weakness classes. The Juliet suite is not
  redistributed here.

Cases prefixed `neg_` are secure counterparts used to measure false
positives. `neg_lookalike_classes` checks that classes with JCA names from
other packages are not matched.
