# GitHub Action

RSAShift ships a composite action (`action.yml` at the repository root). It
installs RSAShift with `uv`, scans a directory, writes a report, adds a short
summary to the job summary, and uploads SARIF to GitHub code scanning.

> The action is not published on the GitHub Marketplace and RSAShift is not
> on PyPI yet. Until a release exists, pin the action to a full commit SHA of
> this repository. The action then installs RSAShift from its own source.

## Basic use

```yaml
permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload

jobs:
  rsashift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # pinned
        with:
          persist-credentials: false
      - uses: OWNER/rsashift-scanner@<40-hex-sha> # vX.Y.Z
        with:
          policy: nist-2026
          fail-on: severity=high
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan |
| `policy` | `nist-2026` | Policy profile or policy file |
| `fail-on` | empty | Gates separated by commas or spaces, e.g. `severity=high grade=C` |
| `format` | `sarif` | `sarif`, `json` or `text` |
| `output` | `rsashift.sarif` | Report path |
| `version` | empty | RSAShift version. Empty means the version in the action's tag, or the action's own source otherwise |
| `fail` | `true` | Fail the step on a non-zero exit. Set `false` to read the `exit-code` output instead |
| `upload-sarif` | `true` | Upload SARIF to code scanning. Skipped for pull requests from forks |

Outputs: `exit-code` and `report`. By default the last step fails with the
scan's exit code (see [CLI exit codes](cli.md#exit-codes)), so gates fail the
job. GitHub drops the outputs of a composite action that fails. To inspect
`exit-code` yourself, set `fail: "false"`; `continue-on-error` is not
enough.

Inputs reach the shell only through environment variables, never through
`${{ }}` inside a script. `tests/test_workflow_policy.py` enforces this
for `action.yml` and the examples.

## Comments on pull requests

Pull requests from forks get a read-only token, and running fork code in a
privileged workflow is unsafe. Use two workflows instead:

1. [`examples/workflows/rsashift.yml`](../examples/workflows/rsashift.yml)
   runs on `pull_request` with `contents: read`. It scans, renders
   `--format markdown-summary` and uploads the summary plus the PR number as
   an artifact.
2. [`examples/workflows/rsashift-comment.yml`](../examples/workflows/rsashift-comment.yml)
   runs on `workflow_run` with `pull-requests: write`. It never checks out or
   runs PR code. It treats the artifact as untrusted data:
   - the PR number must be numeric;
   - the PR's current head commit must equal the commit that was scanned;
   - the body is capped at 60,000 bytes and is only ever posted as a comment.

Before copying the examples, replace `uses: ./` with a pinned reference to
this action.

The `markdown-summary` format is built for this. It holds the grade, counts
by severity and up to 50 findings, and stays under 60 KB. It never includes
source snippets. It escapes HTML, Markdown links and images, and table pipes
from paths and titles, and it breaks `@` mentions.

## Self-test

`.github/workflows/action-selftest.yml` runs the action from the local path
on `tests/fixtures/misuse` three times. With no gates it expects exit 0 and a
non-empty SARIF file. With `fail-on: severity=low` and `fail: "false"` it
expects the `exit-code` output to be 1. With the same gate and the default
`fail`, it expects the step to fail. SARIF upload is off in the self-test, so it needs only
`contents: read`.
