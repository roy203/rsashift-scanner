"""Command-line interface for RSAShift Scanner."""

from __future__ import annotations

import typer

from rsashift import __version__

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
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """RSAShift Scanner."""


def main() -> None:
    app()
