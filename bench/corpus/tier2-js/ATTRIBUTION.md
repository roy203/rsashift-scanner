# Tier 2 (JavaScript/TypeScript) attribution

The Tier 2 JS/TS cases are original code written for this project. No code
was copied from any benchmark or third-party repository.

- No public labelled corpus of JavaScript cryptographic misuse was found, so
  the misuse categories mirror the Java tier (itself modelled on the
  CryptoAPI-Bench categories and NIST Juliet CWE groupings) and are applied
  to Node `crypto`, WebCrypto, `node:tls` and `node-forge`.
- Three cases were first labelled as misuse the analyzer could not see:
  `cwe326_rsa_interprocedural` (key size passed as a function argument),
  `cwe327_ecb_path_sensitive` (algorithm chosen by a conditional expression)
  and `cwe330_static_iv` (a zero-filled IV from `Buffer.alloc`). The analyzer
  now resolves a parameter when every call in the file passes the same
  constant and the function is not exported or passed around, reports each
  constant branch of a conditional, and no longer treats passing an IV to the
  cipher as a write. Six further cases (`cwe330_static_nonce_webcrypto`,
  `cwe327_des_conditional_mode`, `cwe326_rsa_arrow_param` and three `neg_`
  counterparts) were added to test these rules on code shapes other than the
  original three.

Cases prefixed `neg_` are secure counterparts used to measure false
positives. `neg_lookalike_object` checks that a local object named `crypto`
is not mistaken for the Node module. `neg_ml_kem` marks the informational
"post-quantum algorithm in use" finding (PQ-011) as ambiguous: it is correct
but not a weakness.
