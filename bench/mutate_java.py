"""Mutation operators for Java rule fixtures (step 28).

Each operator rewrites the first string literal on a line that carries an
``rsashift-expect`` marker, in a way that keeps its meaning and its line
number:

* ``variable-indirection``: ``String v = "X"; ... call(v) ...`` on the same line;
* ``field-constant``: a ``static final String`` field appended to the closing
  brace of the class;
* ``concat-split``: ``"AE" + "S"``.

The scanner must still report the rule on that line ("detected") or report
an unresolved detection there ("unresolved"); anything else is "missed".
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable
from pathlib import Path

from bench.mutate import _UNRESOLVED, Outcome
from rsashift.analyzers.registry import detect_file
from rsashift.fixtures import expected_markers
from rsashift.rules import load_ruleset

_LIT = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _split(lines: list[str], line: int) -> tuple[str, re.Match[str]] | None:
    code = lines[line - 1].split("//", 1)[0]
    m = _LIT.search(code)
    return (code, m) if m else None


def _variable(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None:
        return None
    code, m = found
    indent = len(code) - len(code.lstrip())
    rewritten = code[: m.start()] + "rsm0" + code[m.end() :]
    lines[line - 1] = f'{code[:indent]}String rsm0 = "{m.group(1)}"; {rewritten[indent:]}'
    return "\n".join(lines) + "\n"


def _field(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None:
        return None
    code, m = found
    last = max(i for i, x in enumerate(lines) if x.strip() == "}")
    lines[line - 1] = code[: m.start()] + "RSM_F0" + code[m.end() :]
    lines[last] = f'    static final String RSM_F0 = "{m.group(1)}"; }}'
    return "\n".join(lines) + "\n"


def _concat(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None or len(found[1].group(1)) < 2:
        return None
    code, m = found
    v = m.group(1)
    lines[line - 1] = code[: m.start()] + f'"{v[:1]}" + "{v[1:]}"' + code[m.end() :]
    return "\n".join(lines) + "\n"


OPERATORS: dict[str, Callable[[list[str], int], str | None]] = {
    "variable-indirection": _variable,
    "field-constant": _field,
    "concat-split": _concat,
}


def apply_operator(op: str, text: str, line: int) -> str | None:
    return OPERATORS[op](text.splitlines(), line)


def mutation_outcomes(fixture: Path) -> list[Outcome]:
    ruleset = load_ruleset()
    text = fixture.read_text(encoding="utf-8")
    out: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp:
        for line, rid in sorted(expected_markers(text)):
            for op in OPERATORS:
                new_text = apply_operator(op, text, line)
                if new_text is None:
                    out.append(Outcome(fixture.name, line, rid, op, "not-applicable"))
                    continue
                p = Path(tmp) / fixture.name
                p.write_text(new_text, encoding="utf-8")
                dets = [
                    d
                    for d in detect_file(p, fixture.name, ruleset) or []
                    if d.location.line == line
                ]
                if any(d.rule_id == rid for d in dets):
                    res = "detected"
                elif any(d.evidence.kind in _UNRESOLVED for d in dets):
                    res = "unresolved"
                else:
                    res = "missed"
                out.append(Outcome(fixture.name, line, rid, op, res))
    return out
