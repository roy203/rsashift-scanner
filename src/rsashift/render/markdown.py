"""Bounded Markdown summary for pull-request comments (``--format markdown-summary``).

The output is meant to be posted by a privileged workflow, so every field
taken from the report (paths, titles, ids) is treated as untrusted: HTML is
escaped, table pipes and Markdown link/image syntax are neutralised, ``@``
mentions are broken, and source snippets are never included. The whole body
stays below :data:`MAX_BYTES`, comfortably under GitHub's 65,536-character
comment limit.
"""

from __future__ import annotations

import html
import re
from collections import Counter

from rsashift.models import Finding, Report, ScoreState
from rsashift.render.text import _sort_key

MAX_BYTES = 60_000
MAX_ROWS = 50
_FIELD_MAX = 160
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~])")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _cell(value: str, limit: int = _FIELD_MAX) -> str:
    """Make untrusted text inert inside a Markdown table cell."""
    value = " ".join(value.split())
    if len(value) > limit:
        value = value[: limit - 1] + "…"
    value = html.escape(value, quote=True)
    value = _MD_SPECIAL.sub(r"\\\1", value)
    return value.replace("@", "@​")


def _headline(report: Report) -> str:
    s = report.body.score
    if s.state is ScoreState.GRADED and s.grade is not None:
        return f"**Grade {_cell(s.grade)}** (composite {s.composite}/100)"
    if s.state is ScoreState.INSUFFICIENT_COVERAGE:
        return "**No grade:** insufficient coverage to score this repository."
    return "**No grade:** no cryptographic assets detected in supported files."


def _row(f: Finding) -> str:
    loc = ""
    if f.locations:
        first = f.locations[0]
        more = len(f.locations) - 1
        loc = f"{_cell(first.path)}:{first.line}" + (f" (+{more})" if more else "")
    state = f" ({f.baseline_state.value})" if f.baseline_state is not None else ""
    tags = ", ".join(t.value for t in f.context_tags)
    ctx = f" ({_cell(tags)})" if tags else ""
    return (
        f"| {_cell(str(f.severity))}{ctx} | {_cell(f.policy_id)}{_cell(state)} "
        f"| {loc} | {_cell(f.title)} |"
    )


def render_markdown_summary(report: Report) -> str:
    m, body = report.metadata, report.body
    active = [
        f for f in body.findings if f.suppression is None or f.suppression.status != "accepted"
    ]
    counts = Counter(str(f.severity) for f in active)
    rev = m.target.revision or ""
    lines = [
        "## RSAShift cryptographic readiness",
        "",
        _headline(report),
        "",
        f"Policy `{_cell(m.policy.profile)}` {_cell(m.policy.version)} · engine "
        f"{_cell(m.engine_version)} · revision `{_cell(rev[:12])}`",
        "",
        "| Severity | Findings |",
        "|---|---|",
        *(f"| {sev} | {counts.get(sev, 0)} |" for sev in SEVERITIES if counts.get(sev)),
        f"| **total** | {len(active)} |",
        "",
    ]
    if body.suppressed_count:
        lines += [f"{body.suppressed_count} finding(s) suppressed with a reason.", ""]
    footer = [
        "",
        "Static source assessment only; not a security certification. "
        "Full details are in the SARIF and JSON reports.",
    ]
    if active:
        lines += ["| Severity | Policy | Location | Title |", "|---|---|---|---|"]
        used = len("\n".join(lines + footer).encode()) + 200
        shown = 0
        for f in sorted(active, key=lambda f: (bool(f.context_tags), *_sort_key(f)))[:MAX_ROWS]:
            row = _row(f)
            size = len(row.encode()) + 1
            if used + size > MAX_BYTES - 200:
                break
            lines.append(row)
            used += size
            shown += 1
        if shown < len(active):
            lines += ["", f"_{len(active) - shown} more findings not shown._"]
    return "\n".join(lines + footer) + "\n"
