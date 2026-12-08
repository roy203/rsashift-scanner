"""Command-line interface for RSAShift Scanner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from rsashift import __version__
from rsashift.serialize import report_json_schema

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


def main() -> None:
    app()
