# Tier 3: real-repository benchmark procedure

Tier 3 measures precision and recall on real code. It needs **two independent
human labellers per repository**. Labels from a model or a tool do not count,
and `bench/tier3.py` rejects them. No Tier 3 results are published until real
labels exist.

## 1. Sampling

- **Size.** At most 30 repositories in total, about 10 per supported language
  (Python, Java, JavaScript/TypeScript). This is a benchmark, not an
  assessment. Repositories are never scanned in bulk, and maintainers are not
  contacted.
- **Frame.** Public repositories with an OSI-approved licence, at least one
  tagged release, and cryptographic code (TLS configuration, signing, hashing,
  key handling or a crypto library dependency). Exclude archived
  repositories, forks, and repositories whose `.rsashift.yml` sets
  `opt_out: true` (honoured with `--respect-opt-out`).
- **Strata.** Within each language, pick a mix of libraries, applications and
  infrastructure/configuration repositories, and of small (<10k lines) and
  large repositories.
- **Selection.** Write the candidate list and the random seed in the manifest
  **before** any scan, then draw the sample from the candidates in each
  stratum with that seed. Record the reason for every inclusion in `why:`.
  Replacing a repository after seeing its results is not allowed.
- **Pinning.** Pin each repository to the full commit SHA of a release tag.
  Resolve it with `git ls-remote` and confirm it is a commit.
  `python -m bench tier3 status` lists the pins, and unpinned repositories
  are refused.
- **Licences.** Reference repositories by URL and commit only. Never copy
  their code into this repository; GPL-family code in particular is not
  vendored.

## 2. Producing the candidate findings

```sh
rsashift scan gh:owner/repo@<commit> --format json --output repo.json --snippets
```

The scan downloads one tarball and never executes repository code. Give both
labellers the same report.

## 3. Annotation instructions (for each labeller, working alone)

For every finding in the report, open the code at the reported path and line
in the pinned commit and assign one label:

| Label | Use when |
|---|---|
| `tp` | The reported algorithm, parameter or misuse is really there, and the policy's message applies to it. |
| `fp` | The code does not do what the finding says: wrong algorithm, not cryptographic, dead or generated code the finding misreads, or a parameter the scanner got wrong. |
| `unsure` | You cannot decide within 10 minutes. Unsure items are excluded from the metrics and counted separately. |

Rules:

- Judge the finding as reported, not whether you would fix it. A SHA-1 in a
  test file is still `tp` for MU-005. Context tags (`test`, `vendored`) are
  evaluated separately.
- Then spend at most 30 minutes per repository looking for **missed**
  cryptographic misuse: grep for algorithm names, crypto imports and TLS
  settings. List each confirmed miss under `missed:` with the policy id the
  scanner should have reported.
- Do not discuss labels with the other labeller before both files are
  submitted.
- Record the time spent in `minutes:` (optional).

Label file (one per labeller per repository):

```yaml
repository: pyjwt
commit: 3ebbb22f30f2b1b41727b269a08b427e9a85d6bb
labeller: reviewer-a          # pseudonym; no personal data needed
labeller_kind: human
items:
  - {policy_id: WK-005, path: jwt/algorithms.py, line: 120, label: tp, note: "..."}
missed:
  - {policy_id: MU-001, path: jwt/x.py, line: 42}
```

## 4. Agreement and adjudication

`python -m bench tier3 evaluate --labels a.yml b.yml [--adjudication adj.yml]`
checks that the two files cover the same findings at the same commit. It
then reports Cohen's kappa on the items both labellers marked `tp` or `fp`.
Every disagreement needs a decision in the adjudication file, made by a
third person or by both labellers together after discussion:

```yaml
repository: pyjwt
commit: 3ebbb22f30f2b1b41727b269a08b427e9a85d6bb
decisions:
  - {policy_id: WK-005, path: jwt/algorithms.py, line: 120, label: fp, by: reviewer-c}
```

Target agreement is kappa ≥ 0.7. If kappa is lower, revise these
instructions and relabel before publishing results.

## 5. Metrics

Precision = TP / (TP + FP). Recall = TP / (TP + FN), where FN are the
adjudicated `missed` items. Recall is therefore a lower bound on what the
scanner misses: labellers only find the misses they look for. Report
results per language and per policy family, together with kappa and the
number of excluded items.
