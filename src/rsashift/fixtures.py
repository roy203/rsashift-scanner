"""Run rule fixtures: positive files must yield each expected rule, negatives none.

Expected detections are marked in positive fixtures with a trailing comment
``# rsashift-expect: RULE-ID`` (or ``// rsashift-expect:`` for C-like syntax)
on the line where the detection must be reported.
"""

from __future__ import annotations

import re
from pathlib import Path

from rsashift.rules import Ruleset

EXPECT_RE = re.compile(r"rsashift-expect:\s*([A-Z0-9-]+(?:\s*,\s*[A-Z0-9-]+)*)")


def expected_markers(text: str) -> set[tuple[int, str]]:
    out: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        m = EXPECT_RE.search(line)
        if m:
            out.update((lineno, rid.strip()) for rid in m.group(1).split(","))
    return out


def run_rule_fixtures(ruleset: Ruleset, fixtures_root: Path) -> list[str]:
    """Return fixture failures. Rules whose analyzers are not installed are skipped."""
    from rsashift.analyzers.registry import detect_file

    errors: list[str] = []
    for rule in ruleset.rules:
        for rel in rule.tests.positive:
            path = fixtures_root / rel
            if not path.is_file():
                continue
            got = detect_file(path, rel, ruleset)
            if got is None:
                continue
            found = {(d.location.line, d.rule_id) for d in got}
            want = {
                m for m in expected_markers(path.read_text(errors="replace")) if m[1] == rule.id
            }
            if not want:
                errors.append(f"{rule.id}: positive fixture {rel} has no expect marker for it")
            for line, rid in sorted(want - found):
                errors.append(f"{rid}: expected detection at {rel}:{line} not found")
        for rel in rule.tests.negative:
            path = fixtures_root / rel
            if not path.is_file():
                continue
            got = detect_file(path, rel, ruleset)
            if got is None:
                continue
            for d in got:
                if d.rule_id == rule.id:
                    errors.append(
                        f"{rule.id}: false positive in negative fixture {rel}:{d.location.line}"
                    )
    return errors
