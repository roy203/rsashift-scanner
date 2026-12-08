"""CI gates for ``--fail-on`` and the exit-code contract (design 4.8, 7.3).

Exit codes: 0 completed; 1 a gate triggered; 2 scan error; 3 usage error;
4 partial scan (limits or cancellation) when no gate triggered. Errors (2, 3)
are raised before gates are evaluated, so they always take precedence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from rsashift.errors import EXIT_FINDINGS, EXIT_OK, EXIT_PARTIAL, UsageError
from rsashift.models import FindingClass, Report, ScoreState, Severity, severity_rank

_GRADES = ("A", "B", "C", "D", "F")
_EXPR = re.compile(r"^(?P<key>severity|grade|score)=(?P<value>[A-Za-z0-9-]+)$")
#: Classes that never trigger a severity gate.
_NON_GATING = {FindingClass.INFORMATIONAL, FindingClass.INSUFFICIENT_EVIDENCE}


@dataclass(frozen=True)
class FailOn:
    key: Literal["severity", "grade", "score"]
    severity: Severity | None = None
    grade: str | None = None
    score: int | None = None

    def __str__(self) -> str:
        value = self.severity.value if self.severity else self.grade or self.score
        return f"{self.key}={value}"


@dataclass(frozen=True)
class GateResult:
    exit_code: int
    messages: tuple[str, ...]


def parse_fail_on(exprs: list[str] | tuple[str, ...]) -> tuple[FailOn, ...]:
    out: list[FailOn] = []
    for raw in exprs:
        m = _EXPR.match(raw.strip())
        if m is None:
            raise UsageError(
                f"invalid --fail-on '{raw}' (use severity=LEVEL, grade=A..F or score=0..100)"
            )
        key, value = m.group("key"), m.group("value")
        if key == "severity":
            try:
                out.append(FailOn("severity", severity=Severity(value.lower())))
            except ValueError as exc:
                levels = ", ".join(s.value for s in Severity)
                raise UsageError(f"invalid severity '{value}' (one of: {levels})") from exc
        elif key == "grade":
            if value.upper() not in _GRADES:
                raise UsageError(f"invalid grade '{value}' (one of: A, B, C, D, F)")
            out.append(FailOn("grade", grade=value.upper()))
        else:
            if not value.isdigit() or not 0 <= int(value) <= 100:
                raise UsageError(f"invalid score '{value}' (an integer 0..100)")
            out.append(FailOn("score", score=int(value)))
    return tuple(out)


def _check(report: Report, gate: FailOn) -> str | None:
    s = report.body.score
    if gate.key == "severity":
        assert gate.severity is not None
        hits = [
            f
            for f in report.body.findings
            if f.finding_class not in _NON_GATING
            and not (f.suppression is not None and f.suppression.status == "accepted")
            and severity_rank(f.severity) >= severity_rank(gate.severity)
        ]
        if hits:
            ids = ", ".join(sorted({f.policy_id for f in hits}))
            level = gate.severity.value
            return f"--fail-on {gate}: {len(hits)} finding(s) at or above {level} ({ids})"
        return None
    # grade / score gates
    if s.state is ScoreState.NO_ASSETS_DETECTED:
        return None  # sufficient coverage and nothing to grade
    if s.state is not ScoreState.GRADED or s.composite is None or s.grade is None:
        return f"--fail-on {gate}: grade withheld ({s.state.value}); cannot confirm the threshold"
    if gate.key == "grade":
        assert gate.grade is not None
        if _GRADES.index(s.grade) > _GRADES.index(gate.grade):
            return f"--fail-on {gate}: grade {s.grade} is below {gate.grade}"
        return None
    assert gate.score is not None
    if s.composite < gate.score:
        return f"--fail-on {gate}: composite {s.composite} is below {gate.score}"
    return None


def evaluate_gates(report: Report, gates: tuple[FailOn, ...]) -> GateResult:
    messages = tuple(m for g in gates if (m := _check(report, g)) is not None)
    if messages:
        return GateResult(EXIT_FINDINGS, messages)
    if report.body.coverage.partial:
        reasons = ", ".join(report.body.coverage.partial_reasons) or "limits"
        return GateResult(EXIT_PARTIAL, (f"partial scan ({reasons})",))
    return GateResult(EXIT_OK, ())
