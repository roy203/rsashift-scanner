"""Command-line interface for RSAShift Scanner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from rsashift import __version__
from rsashift.engine import ScanConfig, scan
from rsashift.errors import EXIT_USAGE, RSAShiftError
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
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write to FILE instead of stdout.")
    ] = None,
) -> None:
    """Export the report JSON Schema."""
    text = json.dumps(report_json_schema(), indent=2, sort_keys=True) + "\n"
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


def _usage(message: str) -> typer.Exit:
    typer.echo(f"usage error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


def main() -> None:
    app()
