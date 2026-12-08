"""Human-readable report renderer (design section 4.7).

``render`` is a pure function of the report. It prints only what the report
contains: no source snippets are read or shown.
"""

from __future__ import annotations

import io

from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from rsashift.models import Finding, FindingClass, Report, ScoreState, Severity, severity_rank

WIDTH = 100
CLASS_ORDER = (
    FindingClass.WEAKNESS,
    FindingClass.POTENTIAL_MISUSE,
    FindingClass.PQ_MIGRATION,
    FindingClass.INSUFFICIENT_EVIDENCE,
    FindingClass.INFORMATIONAL,
)
CLASS_TITLE = {
    FindingClass.WEAKNESS: "Weaknesses",
    FindingClass.POTENTIAL_MISUSE: "Potential misuse",
    FindingClass.PQ_MIGRATION: "Post-quantum migration (future risk)",
    FindingClass.INSUFFICIENT_EVIDENCE: "Insufficient evidence (review manually)",
    FindingClass.INFORMATIONAL: "Informational",
}
SEVERITY_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
GRADE_STYLE = {"A": "bold green", "B": "green", "C": "yellow", "D": "red", "F": "bold red"}


def _console(buf: io.StringIO, color: bool) -> Console:
    return Console(
        file=buf,
        width=WIDTH,
        force_terminal=color,
        color_system="standard" if color else None,
        no_color=not color,
        highlight=False,
        emoji=False,
        legacy_windows=False,
        soft_wrap=True,
    )


def _banner(report: Report) -> Text:
    s = report.body.score
    if s.state is ScoreState.GRADED and s.grade is not None:
        t = Text("Grade ", style="bold")
        t.append(s.grade, style=GRADE_STYLE.get(s.grade, "bold"))
        t.append(f"  (composite {s.composite}/100)")
        return t
    if s.state is ScoreState.INSUFFICIENT_COVERAGE:
        return Text(
            "No grade: insufficient coverage to score this repository.", style="bold yellow"
        )
    return Text("No grade: no cryptographic assets detected in supported files.", style="bold")


def _location(f: Finding) -> str:
    if not f.locations:
        return ""
    first = f.locations[0]
    more = len(f.locations) - 1
    return f"{first.path}:{first.line}" + (f" (+{more} more)" if more else "")


def _sort_key(f: Finding) -> tuple[int, int, str, str]:
    return (
        CLASS_ORDER.index(f.finding_class),
        -severity_rank(f.severity),
        f.policy_id,
        f.finding_id,
    )


def render(report: Report, color: bool = False, max_findings: int = 20) -> str:
    buf = io.StringIO()
    con = _console(buf, color)
    m, body = report.metadata, report.body
    score = body.score

    con.print(Text("RSAShift report", style="bold"))
    con.print(
        f"engine {m.engine_version} · ruleset {m.ruleset_version} · "
        f"policy {m.policy.profile} {m.policy.version} · schema {report.schema_version}",
        markup=False,
    )
    rev = f" @ {m.target.revision}" if m.target.revision else ""
    con.print(f"target: {m.target.path_or_url}{rev}", markup=False)
    con.print(f"generated: {m.generated_at}", markup=False)
    con.print()
    con.print(_banner(report))
    for c in score.caps_applied:
        con.print(f"  capped at {c.cap} by {c.policy_id}: {c.reason}", markup=False)
    for c in score.would_cap:
        con.print(f"  would cap at {c.cap} if confirmed: {c.policy_id} {c.reason}", markup=False)
    if score.confidence.overall is not None:
        con.print(f"  confidence: {score.confidence.overall.value}", markup=False)

    con.print()
    con.print(Text("Categories", style="bold"))
    table = Table(show_edge=False, box=None, pad_edge=False, header_style="bold")
    table.add_column("category")
    table.add_column("weight", justify="right")
    table.add_column("score", justify="right")
    table.add_column("status")
    for cat in score.categories:
        table.add_row(
            cat.id,
            f"{cat.weight:.2f}",
            "-" if cat.score is None else str(cat.score),
            "applicable" if cat.applicable else "not applicable",
        )
    con.print(table)

    con.print()
    findings = sorted(body.findings, key=_sort_key)
    con.print(Text(f"Findings ({len(findings)}, {body.suppressed_count} suppressed)", style="bold"))
    shown = findings[:max_findings]
    for cls in CLASS_ORDER:
        group = [f for f in shown if f.finding_class is cls]
        if not group:
            continue
        con.print(Text(f"  {CLASS_TITLE[cls]}", style="bold"))
        for f in group:
            line = Text("    ")
            line.append(f"[{f.severity.value}]", style=SEVERITY_STYLE[f.severity])
            line.append(f" {f.policy_id} {f.title} — {_location(f)}")
            line.append(f"  confidence {f.confidence.value}", style="dim")
            if f.context_tags:
                line.append(f"  context {','.join(t.value for t in f.context_tags)}", style="dim")
            if f.suppression is not None:
                line.append(
                    f"  suppressed ({f.suppression.kind}, {f.suppression.status})", style="dim"
                )
            con.print(line)
    if len(findings) > len(shown):
        con.print(
            f"  … and {len(findings) - len(shown)} more findings (see --format json)", markup=False
        )
    if not findings:
        con.print("  none")

    con.print()
    con.print(Text("Inventory", style="bold"))
    inv = body.inventory
    vulnerable = sum(1 for a in inv if a.quantum_exposure.value == "vulnerable")
    con.print(f"  {len(inv)} assets, {vulnerable} quantum-vulnerable", markup=False)

    con.print()
    cov = body.coverage
    con.print(Text("Coverage", style="bold"))
    con.print(
        f"  files analysed {cov.files_analyzed}/{cov.files_total}, "
        f"bytes {cov.bytes_analyzed}, supported share {cov.supported_share:.0%}",
        markup=False,
    )
    for sk in cov.skipped:
        con.print(f"  skipped {sk.files} file(s): {sk.reason}", markup=False)
    if cov.analysis_failures or cov.parse_errors:
        con.print(
            f"  analysis failures {cov.analysis_failures}, parse errors {cov.parse_errors}",
            markup=False,
        )
    if cov.partial:
        con.print(f"  PARTIAL scan: {', '.join(cov.partial_reasons)}", markup=False)

    con.print()
    con.print(Text("Limitations", style="bold"))
    for lim in body.limitations:
        con.print(f"  - {escape(lim)}")
    return buf.getvalue()


def render_summary(report: Report) -> str:
    """One line for --quiet: grade or state plus counts."""
    head = _banner(report).plain
    n = len(report.body.findings)
    return f"{head}  [{n} findings, {report.body.suppressed_count} suppressed]"
