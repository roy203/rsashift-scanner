# Troubleshooting

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Scan completed, no gate failed | — |
| 1 | A `--fail-on` gate failed | Read the findings; adjust code or exceptions |
| 2 | Error (unreadable target, GitHub error, I/O) | Read the `error:` line on stderr |
| 3 | Usage error (bad option, unknown policy, unreadable baseline) | Check the option syntax in `rsashift scan --help` |
| 4 | Partial scan: a limit was hit | Raise `--timeout` or `--max-file-size`, or narrow the target |

## "No grade" or `insufficient-coverage`

The score needs enough supported code. Languages other than Python, Java and
JavaScript/TypeScript are listed in the coverage section as unsupported.
Files over `--max-file-size` are listed under `skipped` with reason
`too-large`, and minified bundles with reason `minified`. A repository made
mostly of unsupported files receives `insufficient-coverage` instead of a
grade. This is deliberate.

## Many findings in tests, fixtures or vendored code

Findings in test and vendored paths carry the `test` or `vendored` context
tag. To leave paths out entirely, list them in a `.rsashiftignore` file at the
repository root (gitignore syntax). To accept one finding with a reason, add
`# rsashift: ignore <POLICY-ID> reason="..."` on that line. For a file-level
exception, use `.rsashift.yml` (see [cli.md](cli.md)).

## A checksum is reported as MD5/SHA-1 misuse

In Python, pass `usedforsecurity=False` to `hashlib` (for example
`hashlib.sha1(data, usedforsecurity=False)`). The asset stays in the
inventory but is not reported as a weakness. In other languages, use an
inline ignore with a reason.

## GitHub targets

- `gh:owner/repo@ref` and `https://github.com/owner/repo@ref` are accepted.
  The report records the exact commit the ref resolved to.
- HTTP 404 means the repository or ref does not exist or is private. HTTP 403
  or 429 usually means the API rate limit was reached. Set `GITHUB_TOKEN` to
  raise the limit. The token is sent only to `api.github.com`.
- A remote scan writes the downloaded archive to a temporary directory. In a
  read-only container, add `--tmpfs /tmp` (see [docker.md](docker.md)).

## Different results on another machine

Reports are deterministic for the same input, ruleset and policy. Compare
`metadata.ruleset_version`, `metadata.policy` and `metadata.engine_version`
first. On Windows, make sure the checkout does not convert line endings in
the files you compare: `report_hash` covers the content that was scanned.

## A finding looks wrong

Run `rsashift explain <POLICY-ID>` to see the condition and its standards,
and check the `evidence` of the finding in JSON output. `resolved-call+unresolved-args`
means a value could not be resolved statically. Please report false
positives with a minimal snippet in a GitHub issue. Report security problems
in the scanner itself as described in [SECURITY.md](../SECURITY.md).
