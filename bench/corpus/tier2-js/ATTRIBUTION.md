# Tier 2 (JavaScript/TypeScript) attribution

The Tier 2 JS/TS cases are original code written for this project. No code
was copied from any benchmark or third-party repository.

- No public labelled corpus of JavaScript cryptographic misuse was found, so
  the misuse categories mirror the Java tier (itself modelled on the
  CryptoAPI-Bench categories and NIST Juliet CWE groupings) and are applied
  to Node `crypto`, WebCrypto, `node:tls` and `node-forge`.
- Three cases are labelled with misuse the analyzer cannot see today:
  `cwe326_rsa_interprocedural` (key size passed as a function argument),
  `cwe327_ecb_path_sensitive` (algorithm chosen by a conditional expression)
  and `cwe330_static_iv` (a zero-filled IV from `Buffer.alloc`). They are
  labelled by their true outcome, so the published recall includes these
  misses.

Cases prefixed `neg_` are secure counterparts used to measure false
positives. `neg_lookalike_object` checks that a local object named `crypto`
is not mistaken for the Node module. `neg_ml_kem` marks the informational
"post-quantum algorithm in use" finding (PQ-011) as ambiguous: it is correct
but not a weakness.
