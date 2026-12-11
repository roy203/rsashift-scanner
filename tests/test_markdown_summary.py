"""Bounded markdown summary for PR comments (step26 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from rsashift import render, scan
from rsashift.cli import app
from rsashift.models import Location, Report
from rsashift.render.markdown import MAX_BYTES, render_markdown_summary

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def report() -> Report:
    r = scan(str(FIX / "misuse"), now="2026-01-01T00:00:00Z", snippets=True)
    assert r.body.findings
    return r


def _many(report: Report, n: int, *, path: str | None = None, title: str | None = None) -> Report:
    f0 = report.body.findings[0]
    upd: dict[str, object] = {}
    if path is not None:
        upd["locations"] = (Location(path=path, line=3),)
    if title is not None:
        upd["title"] = title
    f0 = f0.model_copy(update=upd)
    body = report.body.model_copy(update={"findings": tuple([f0] * n)})
    return report.model_copy(update={"body": body})


def test_summary_has_score_counts_and_findings(report: Report) -> None:
    md = render_markdown_summary(report)
    assert md.startswith("## RSAShift")
    assert "| Severity |" in md and report.body.findings[0].policy_id in md
    assert md == render(report, "markdown-summary")


def test_bounded_and_no_snippets(report: Report) -> None:
    big = _many(report, 20_000, title="T" * 300)
    md = render_markdown_summary(big)
    assert len(md.encode()) < MAX_BYTES <= 60_000
    assert "more findings not shown" in md
    snippets = {
        o.evidence.snippet
        for a in report.body.inventory
        for o in a.occurrences
        if o.evidence.snippet
    }
    assert snippets and not any(s in md for s in snippets)


def test_untrusted_text_is_neutralised(report: Report) -> None:
    evil = _many(
        report, 1, path="a|b/<img src=x onerror=1>`x`.py", title="@octocat ![x](http://e) <b>"
    )
    md = render_markdown_summary(evil)
    assert "<img" not in md and "<b>" not in md
    assert "@octocat" not in md  # no mentions
    assert "![x](" not in md  # no remote images
    row = next(line for line in md.splitlines() if "a\\|b" in line)
    assert row.count("|") - row.count("\\|") == 5  # 4 columns: structure intact


def test_cli_format(report: Report, tmp_path: Path) -> None:
    out = tmp_path / "s.md"
    res = CliRunner().invoke(
        app, ["scan", str(FIX / "misuse"), "-f", "markdown-summary", "-o", str(out)]
    )
    assert res.exit_code in (0, 1), res.output
    assert out.read_text().startswith("## RSAShift")


def test_production_findings_first_and_context_labelled(report: Report) -> None:
    from rsashift.models import ContextTag

    f0 = report.body.findings[0]
    test_f = f0.model_copy(update={"context_tags": (ContextTag.TEST,), "title": "TEST-ONLY"})
    prod_f = f0.model_copy(update={"context_tags": (), "title": "PROD-ONLY"})
    body = report.body.model_copy(update={"findings": (test_f, prod_f)})
    md = render_markdown_summary(report.model_copy(update={"body": body}))
    assert md.index("PROD-ONLY") < md.index("TEST-ONLY")
    assert f"| {f0.severity} (test) |" in md
