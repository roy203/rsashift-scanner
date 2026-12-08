# RSAShift benchmark report

Line tolerance: 0.

## tier1 (26 cases, rule-level matching)

Overall: TP 39, FP 0, FN 0, precision 1.000, recall 1.000, location-exact 1.000, ECE 0.237, Brier 0.092, mean supported share n/a.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| PY-CRYPTOGRAPHY | 13 | 0 | 0 | 1.000 | 1.000 |
| PY-DYNAMIC | 1 | 0 | 0 | 1.000 | 1.000 |
| PY-HASHLIB | 4 | 0 | 0 | 1.000 | 1.000 |
| PY-HMAC | 1 | 0 | 0 | 1.000 | 1.000 |
| PY-NACL | 2 | 0 | 0 | 1.000 | 1.000 |
| PY-OQS | 2 | 0 | 0 | 1.000 | 1.000 |
| PY-PARAMIKO | 2 | 0 | 0 | 1.000 | 1.000 |
| PY-PYCRYPTODOME | 7 | 0 | 0 | 1.000 | 1.000 |
| PY-PYJWT | 1 | 0 | 0 | 1.000 | 1.000 |
| PY-PYOPENSSL | 2 | 0 | 0 | 1.000 | 1.000 |
| PY-RANDOM | 1 | 0 | 0 | 1.000 | 1.000 |
| PY-SECRETS | 1 | 0 | 0 | 1.000 | 1.000 |
| PY-SSL | 2 | 0 | 0 | 1.000 | 1.000 |

## tier1-java (2 cases, rule-level matching)

Overall: TP 14, FP 0, FN 0, precision 1.000, recall 1.000, location-exact 1.000, ECE 0.064, Brier 0.005, mean supported share n/a.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| JAVA-BOUNCYCASTLE | 1 | 0 | 0 | 1.000 | 1.000 |
| JAVA-JCA | 10 | 0 | 0 | 1.000 | 1.000 |
| JAVA-JSSE | 1 | 0 | 0 | 1.000 | 1.000 |
| JAVA-SECURERANDOM | 1 | 0 | 0 | 1.000 | 1.000 |
| JAVA-UTIL | 1 | 0 | 0 | 1.000 | 1.000 |

## tier1-js (6 cases, rule-level matching)

Overall: TP 31, FP 0, FN 0, precision 1.000, recall 1.000, location-exact 1.000, ECE 0.053, Brier 0.003, mean supported share n/a.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| JS-BCRYPT | 1 | 0 | 0 | 1.000 | 1.000 |
| JS-FORGE | 4 | 0 | 0 | 1.000 | 1.000 |
| JS-JSONWEBTOKEN | 1 | 0 | 0 | 1.000 | 1.000 |
| JS-MATH | 1 | 0 | 0 | 1.000 | 1.000 |
| JS-NOBLE | 7 | 0 | 0 | 1.000 | 1.000 |
| JS-NODE | 12 | 0 | 0 | 1.000 | 1.000 |
| JS-TWEETNACL | 2 | 0 | 0 | 1.000 | 1.000 |
| JS-WEBCRYPTO | 3 | 0 | 0 | 1.000 | 1.000 |

## tier2 (33 cases, policy-level matching)

Overall: TP 29, FP 0, FN 0, precision 1.000, recall 1.000, location-exact 1.000, ECE 0.216, Brier 0.072, mean supported share 1.000.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| KM | 2 | 0 | 0 | 1.000 | 1.000 |
| MU | 11 | 0 | 0 | 1.000 | 1.000 |
| TLS | 2 | 0 | 0 | 1.000 | 1.000 |
| WK | 14 | 0 | 0 | 1.000 | 1.000 |

## tier2-java (26 cases, policy-level matching)

Overall: TP 19, FP 0, FN 3, precision 1.000, recall 0.864, location-exact 1.000, ECE 0.076, Brier 0.008, mean supported share 1.000.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MU | 8 | 0 | 2 | 1.000 | 0.800 |
| WK | 11 | 0 | 1 | 1.000 | 0.917 |

## tier2-js (25 cases, policy-level matching)

Overall: TP 16, FP 0, FN 3, precision 1.000, recall 0.842, location-exact 1.000, ECE 0.106, Brier 0.025, mean supported share 1.000.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MU | 5 | 0 | 2 | 1.000 | 0.714 |
| WK | 11 | 0 | 1 | 1.000 | 0.917 |

## tier4 (4 cases, policy-level matching)

Overall: TP 5, FP 0, FN 0, precision 1.000, recall 1.000, location-exact 1.000, ECE 0.410, Brier 0.199, mean supported share 1.000.

| Family | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| PQ | 1 | 0 | 0 | 1.000 | 1.000 |
| WK | 4 | 0 | 0 | 1.000 | 1.000 |

## tier3

Pending: requires human dual labelling.

## Limitations

- Cases were written by the scanner's developers alongside the rules, and detection gaps found while writing them were fixed before this report. Scores here show that rules cover the written patterns; they must not be read as accuracy on real code.
- Tier 1, 2 and 4 cases are synthetic or ported patterns written for this project; they measure rule behaviour, not accuracy on real repositories.
- Tier 3 (pinned real repositories) requires independent dual labelling and is reported as pending until that labelling exists.
- Confidence-tier probabilities are declared hypotheses; ECE and Brier show how far observed accuracy departs from them. On synthetic cases where every prediction is correct, a non-zero ECE indicates under-confidence, not calibration on real code.
- Matching uses exact policy id, path and line (tolerance shown above); findings marked ambiguous in a case are excluded from all metrics.
- Java tiers (tier1-java, tier2-java) cover JCA, JSSE and BouncyCastle patterns only. Three tier2-java cases are labelled with misuse the analyzer cannot see: a key size passed between methods, an algorithm chosen on one branch, and PBKDF2 iterations set on a separate PBEKeySpec. Their misses are counted in recall. One false positive found while writing the cases (a GCM IV filled by SecureRandom) was fixed before this report.
- JavaScript/TypeScript tiers (tier1-js, tier2-js) cover Node crypto, WebCrypto, node:tls and node-forge patterns only. Three tier2-js cases are labelled with misuse the analyzer cannot see: a key size passed as a function argument, an algorithm chosen by a conditional expression, and a zero-filled IV from Buffer.alloc. Their misses are counted in recall.
