# Tier 2 attribution

The Tier 2 cases are original Python code written for this project. Their
*patterns* (which misuse each case exercises and how it is disguised) follow
two public benchmark designs; no code was copied from either.

- **CryptoAPI-Bench** (Afrose, Rahaman, Yao et al., Virginia Tech), MIT
  licence. Basic, inter-procedural, field-sensitive and path-sensitive
  misuse categories were used as a checklist for the Python cases
  (for example constant propagation and one-hop wrappers).
- **NIST Juliet Test Suite** CWE groupings (CWE-321, 326, 327, 328, 330,
  338, 759, 798, 916) were used to choose the weakness classes. The Juliet
  suite itself is not redistributed here.

Each case's `expected.yml` lists its CWE identifiers. Cases prefixed `neg_`
are secure counterparts used to measure false positives.
