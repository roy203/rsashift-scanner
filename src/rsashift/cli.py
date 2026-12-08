"""Command-line interface for RSAShift Scanner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from rsashift import __version__
from rsashift.engine import ScanConfig, scan
from rsashift.errors import EXIT_USAGE, PolicyError, RSAShiftError
from rsashift.fixtures import run_rule_fixtures
from rsashift.policy import load_policy, policy_json_schema
from rsashift.rules import Ruleset, load_ruleset, rule_json_schema, validate_ruleset
from rsashift.serialize import canonical_json, report_json_schema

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
    """Export a published JSON Schema (report or rule)."""
    schemas = {
        "report": report_json_schema,
        "rule": rule_json_schema,
        "policy": policy_json_schema,
    }
    if kind not in schemas:
        raise _usage(f"unknown schema kind '{kind}' (available: {', '.join(schemas)})")
    text = json.dumps(schemas[kind](), indent=2, sort_keys=True) + "\n"
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


@app.command("scan")
def scan_cmd(
    target: Annotated[str, typer.Argument(help="Path of the repository to scan.")],
    output_format: Annotated[
        str, typer.Option("--format", "-f", help="Output format: json.")
    ] = "json",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to FILE.")
    ] = None,
) -> None:
    """Scan a repository and report its cryptographic inventory and resilience."""
    if output_format != "json":
        raise _usage(f"unsupported --format '{output_format}' (available: json)")
    try:
        report = scan(target, ScanConfig(output_format="json"))
    except RSAShiftError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from exc
    text = canonical_json(report)
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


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
