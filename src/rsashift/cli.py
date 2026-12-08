"""Command-line interface for RSAShift Scanner."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from rsashift import __version__
from rsashift import api as sdk
from rsashift.batch import SUMMARY, batch_exit_code, batch_job_json_schema, run_batch
from rsashift.cache import FsCache
from rsashift.diff import diff_json, diff_text, with_baseline
from rsashift.errors import EXIT_USAGE, PolicyError, RSAShiftError, TargetError
from rsashift.fingerprint import FINGERPRINT_ALGO_VERSION
from rsashift.fixtures import run_rule_fixtures
from rsashift.gate import evaluate_gates, parse_fail_on
from rsashift.log import configure as configure_logging
from rsashift.models import Limits, Report
from rsashift.policy import load_policy, policy_json_schema
from rsashift.rescore import rescore
from rsashift.rules import Ruleset, load_ruleset, rule_json_schema, validate_ruleset
from rsashift.serialize import SCHEMA_VERSION, report_json_schema


def _map_usage_exit_code() -> None:
    """Make option-parsing errors exit 3 (design 7.3) instead of Click's 2.

    Exit 2 is reserved for errors such as an unreadable target. Typer >= 0.17
    vendors Click as ``typer._click``; older releases use ``click``. The CLI
    test matrix (``--bogus-flag``, ``--jobs 0``) guards this across upgrades.
    """
    try:
        from typer._click.exceptions import UsageError
    except ImportError:  # pragma: no cover - older Typer with external Click
        from click.exceptions import UsageError  # type: ignore[import-not-found,no-redef]
    UsageError.exit_code = EXIT_USAGE


_map_usage_exit_code()

app = typer.Typer(
    name="rsashift",
    help="Static cryptographic resilience and post-quantum readiness scanner.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"rsashift {__version__}")
        raise typer.Exit(0)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = False,
) -> None:
    """RSAShift Scanner."""


schema_app = typer.Typer(help="Work with the published JSON schemas.", no_args_is_help=True)
app.add_typer(schema_app, name="schema")


@schema_app.command("export")
def schema_export(
    kind: Annotated[str, typer.Option("--kind", help="Schema to export.")] = "report",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to FILE instead of stdout.")
    ] = None,
) -> None:
    """Export a published JSON Schema (report, rule, policy or batch-job)."""
    schemas = {
        "report": report_json_schema,
        "rule": rule_json_schema,
        "policy": policy_json_schema,
        "batch-job": batch_job_json_schema,
    }
    if kind not in schemas:
        raise _usage(f"unknown schema kind '{kind}' (available: {', '.join(schemas)})")
    text = json.dumps(schemas[kind](), indent=2, sort_keys=True) + "\n"
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


FORMATS = ("text", "json", "sarif", "markdown-summary", "cbom", "openvex")
LOG_LEVELS = ("debug", "info", "warning", "error")
LOG_FORMATS = ("json", "console")


@app.command("scan")
def scan_cmd(
    target: Annotated[
        str,
        typer.Argument(
            help="Local path, or gh:owner/repo[@ref] / https://github.com/owner/repo[@ref]."
        ),
    ],
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: text, json, sarif, markdown-summary, cbom or openvex.",
        ),
    ] = "text",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to FILE.")
    ] = None,
    policy: Annotated[
        str, typer.Option("--policy", help="Policy profile name or path to a policy file.")
    ] = "nist-2026",
    ruleset: Annotated[
        Path | None, typer.Option("--ruleset", help="Directory of an alternative ruleset.")
    ] = None,
    max_file_size: Annotated[
        int | None, typer.Option("--max-file-size", min=1, help="Skip files larger than N bytes.")
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", min=0.001, help="Wall-clock limit in seconds (partial after)."),
    ] = None,
    jobs: Annotated[
        int | None, typer.Option("--jobs", "-j", min=1, help="Parallel analyzer processes.")
    ] = None,
    snippets: Annotated[
        bool, typer.Option("--snippets", help="Include source line snippets in the report.")
    ] = False,
    no_ignore_defaults: Annotated[
        bool, typer.Option("--no-ignore-defaults", help="Do not apply the default ignore list.")
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable colour output.")] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Print only the one-line result.")
    ] = False,
    log_level: Annotated[
        str, typer.Option("--log-level", help="debug, info, warning or error (stderr).")
    ] = "warning",
    log_format: Annotated[
        str, typer.Option("--log-format", help="Log format: json or console.")
    ] = "console",
    fail_on: Annotated[
        list[str] | None,
        typer.Option(
            "--fail-on",
            help="Exit 1 when severity=LEVEL, grade=LETTER or score=N is not met (repeatable).",
        ),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline", help="Earlier JSON report: mark findings new/unchanged/updated."
        ),
    ] = None,
    use_cache: Annotated[
        bool,
        typer.Option(
            "--cache/--no-cache",
            help="Reuse analysis results for unchanged files from the user cache directory.",
        ),
    ] = False,
    respect_opt_out: Annotated[
        bool,
        typer.Option(
            "--respect-opt-out",
            help="Stop before analysis if the target's .rsashift.yml sets opt_out: true.",
        ),
    ] = False,
) -> None:
    """Scan a repository and report its cryptographic inventory and resilience."""
    if output_format not in FORMATS:
        raise _usage(f"unsupported --format '{output_format}' (available: {', '.join(FORMATS)})")
    if log_level not in LOG_LEVELS:
        raise _usage(f"unsupported --log-level '{log_level}' (available: {', '.join(LOG_LEVELS)})")
    if log_format not in LOG_FORMATS:
        raise _usage(f"unsupported --log-format '{log_format}' (available: json, console)")
    try:
        gates = parse_fail_on(fail_on or [])
    except RSAShiftError as exc:
        raise _usage(str(exc)) from exc
    configure_logging("error" if quiet else log_level, log_format)  # type: ignore[arg-type]
    limits = Limits()
    updates: dict[str, object] = {}
    if max_file_size is not None:
        updates["max_file_bytes"] = max_file_size
    if timeout is not None:
        updates["wall_clock_seconds"] = timeout
    if updates:
        limits = Limits.model_validate({**limits.model_dump(), **updates})
    try:
        report = sdk.scan(
            target,
            policy=policy,
            ruleset=str(ruleset) if ruleset else None,
            limits=limits,
            jobs=jobs,
            snippets=snippets,
            no_ignore_defaults=no_ignore_defaults,
            cache=FsCache() if use_cache else None,
            respect_opt_out=respect_opt_out,
        )
    except RSAShiftError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    except OSError as exc:  # unreadable target or no writable temporary directory
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(TargetError.exit_code) from exc
    if baseline is not None:
        try:
            report = with_baseline(report, Report.load(baseline))
        except OSError as exc:
            raise _usage(f"cannot read baseline: {exc}") from exc
        except RSAShiftError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(exc.exit_code) from exc
    color = not no_color and output is None and "NO_COLOR" not in os.environ
    color = color and sys.stdout.isatty()
    text = sdk.render(report, output_format, color=color, quiet=quiet)  # type: ignore[arg-type]
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")
    result = evaluate_gates(report, gates)
    for msg in result.messages:
        typer.echo(msg, err=True)
    if result.exit_code:
        raise typer.Exit(result.exit_code)


@app.command("rescore")
def rescore_cmd(
    report_path: Annotated[Path, typer.Argument(help="Stored JSON report.")],
    policy: Annotated[
        str, typer.Option("--policy", help="Policy profile name or path to a policy file.")
    ] = "nist-2026",
    exceptions: Annotated[
        Path | None,
        typer.Option("--exceptions", help="Current .rsashift.yml to apply file exceptions."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: text, json, sarif, markdown-summary, cbom or openvex.",
        ),
    ] = "text",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to FILE.")] = None,
    fail_on: Annotated[
        list[str] | None, typer.Option("--fail-on", help="Gates as for scan (repeatable).")
    ] = None,
) -> None:
    """Re-evaluate a stored report under another policy without rescanning."""
    if output_format not in FORMATS:
        raise _usage(f"unsupported --format '{output_format}' (available: {', '.join(FORMATS)})")
    try:
        gates = parse_fail_on(fail_on or [])
        stored = Report.load(report_path)
        exc_bytes = exceptions.read_bytes() if exceptions is not None else None
        report = rescore(stored, policy, exceptions=exc_bytes)
    except OSError as exc:
        raise _usage(f"cannot read input: {exc}") from exc
    except RSAShiftError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    text = sdk.render(report, output_format)  # type: ignore[arg-type]
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")
    result = evaluate_gates(report, gates)
    for msg in result.messages:
        typer.echo(msg, err=True)
    if result.exit_code:
        raise typer.Exit(result.exit_code)


@app.command("diff")
def diff_cmd(
    old: Annotated[Path, typer.Argument(help="Earlier JSON report.")],
    new: Annotated[Path, typer.Argument(help="Later JSON report.")],
    output_format: Annotated[
        str, typer.Option("--format", "-f", help="Output format: text or json.")
    ] = "text",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write to FILE.")] = None,
    policy: Annotated[
        str | None,
        typer.Option("--policy", help="Policy that produced NEW, if not the built-in profile."),
    ] = None,
) -> None:
    """Compare two reports: pair findings and attribute changes to code, ruleset or policy."""
    if output_format not in ("text", "json"):
        raise _usage(f"unsupported --format '{output_format}' (available: text, json)")
    try:
        result = sdk.diff(Report.load(old), Report.load(new), policy)
    except OSError as exc:
        raise _usage(f"cannot read input: {exc}") from exc
    except RSAShiftError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    text = diff_json(result) if output_format == "json" else diff_text(result)
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


@app.command("batch")
def batch_cmd(
    jobs_file: Annotated[Path, typer.Argument(help="NDJSON file, one job per line.")],
    out: Annotated[Path, typer.Option("--out", help="Output directory.")],
    jobs: Annotated[int, typer.Option("--jobs", "-j", min=1, help="Concurrent jobs.")] = 2,
) -> None:
    """Run many scans, each in its own process, and write summary.ndjson."""
    try:
        text = jobs_file.read_text(encoding="utf-8")
    except OSError as exc:
        raise _usage(f"cannot read jobs file: {exc}") from exc
    lines = run_batch(text, out, jobs=jobs)
    counts: dict[str, int] = {}
    for line in lines:
        counts[line.status] = counts.get(line.status, 0) + 1
    typer.echo(", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + f" -> {out / SUMMARY}")
    code = batch_exit_code(lines)
    if code:
        raise typer.Exit(code)


@app.command("version")
def version_cmd(
    as_json: Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")] = False,
) -> None:
    """Print engine, ruleset, policy, schema and fingerprint versions."""
    pol = load_policy("nist-2026")
    info = {
        "engine": __version__,
        "ruleset": load_ruleset().version,
        "policy": {"profile": pol.profile, "version": pol.version},
        "report_schema": SCHEMA_VERSION,
        "fingerprint_algo_version": FINGERPRINT_ALGO_VERSION,
        "methodology": "CRS v1",
    }
    if as_json:
        typer.echo(json.dumps(info, indent=2, sort_keys=True))
        return
    typer.echo(
        f"rsashift {info['engine']} (ruleset {info['ruleset']}, policy "
        f"{pol.profile} {pol.version}, report schema {SCHEMA_VERSION}, "
        f"fingerprint v{FINGERPRINT_ALGO_VERSION})"
    )


@app.command("explain")
def explain_cmd(
    policy_id: Annotated[str, typer.Argument(help="Policy entry id, e.g. WK-001.")],
    policy: Annotated[
        str, typer.Option("--policy", help="Policy profile name or path to a policy file.")
    ] = "nist-2026",
) -> None:
    """Explain a policy entry: rationale, standards and remediation."""
    try:
        loaded = load_policy(policy)
    except RSAShiftError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    entry = next((e for e in loaded.policy.entries if e.id == policy_id), None)
    if entry is None:
        raise _usage(f"unknown policy id '{policy_id}' in {loaded.profile} {loaded.version}")
    lines = [
        f"{entry.id}: {entry.title}",
        f"policy: {loaded.profile} {loaded.version}",
        f"class: {entry.finding_class.value}   severity: {entry.severity.value}   "
        f"category: {entry.category}" + (f"   caps grade at: {entry.caps}" if entry.caps else ""),
        "",
        entry.message,
        "",
        "Rationale:",
        f"  {entry.rationale or '(none)'}",
        "",
        "Standards:",
        *(f"  - {s}" for s in entry.standards),
        "",
        "Remediation:",
        f"  {entry.remediation or '(none)'}",
    ]
    if entry.cwe:
        lines += ["", "CWE: " + ", ".join(entry.cwe)]
    if entry.dates and (entry.dates.deprecated_after or entry.dates.disallowed_after):
        lines += [
            "",
            f"Deprecated after: {entry.dates.deprecated_after or '-'}   "
            f"Disallowed after: {entry.dates.disallowed_after or '-'}",
        ]
    if entry.limitations:
        lines += ["", "Limitations:", *(f"  - {x}" for x in entry.limitations)]
    typer.echo("\n".join(lines))


def _usage(message: str) -> typer.Exit:
    typer.echo(f"usage error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


rules_app = typer.Typer(help="Inspect and validate the detection ruleset.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
RulesetOpt = Annotated[
    Path | None,
    typer.Option("--ruleset", help="Use the ruleset in DIR instead of the built-in one."),
]


def _load_rules(ruleset: Path | None) -> Ruleset:
    try:
        return load_ruleset(ruleset)
    except PolicyError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc


@rules_app.command("list")
def rules_list(ruleset: RulesetOpt = None) -> None:
    """List rule ids and titles."""
    rs = _load_rules(ruleset)
    typer.echo(f"ruleset {rs.version}: {len(rs.rules)} rules")
    for r in rs.rules:
        typer.echo(f"{r.id}\t{r.title}")


@rules_app.command("show")
def rules_show(rule_id: str, ruleset: RulesetOpt = None) -> None:
    """Show one rule as JSON."""
    rule = _load_rules(ruleset).by_id(rule_id)
    if rule is None:
        raise _usage(f"unknown rule id {rule_id}")
    typer.echo(rule.model_dump_json(indent=2, exclude_defaults=True))


@rules_app.command("validate")
def rules_validate(
    ruleset: RulesetOpt = None,
    fixtures_root: Annotated[
        Path, typer.Option("--fixtures-root", help="Root that fixture paths are relative to.")
    ] = Path("."),
) -> None:
    """Validate rule files and run their fixtures."""
    rs = _load_rules(ruleset)
    errors = validate_ruleset(rs, fixtures_root if fixtures_root.is_dir() else None)
    errors += run_rule_fixtures(rs, fixtures_root)
    for e in errors:
        typer.echo(f"error: {e}", err=True)
    if errors:
        raise typer.Exit(EXIT_USAGE)
    typer.echo(f"ruleset {rs.version}: {len(rs.rules)} rules valid")


def main() -> None:
    app()
