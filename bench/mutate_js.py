"""Mutation operators for JavaScript/TypeScript rule fixtures (step 29).

Each operator rewrites the first string literal on a line that carries an
``rsashift-expect`` marker, keeping its meaning and its line number:

* ``variable-indirection``: ``const rsm0 = 'X'; ... call(rsm0) ...`` on the same line;
* ``module-constant``: a top-level ``const`` appended to the last line;
* ``template-literal``: ``'X'`` becomes `` `X` `` (no substitutions);
* ``concat-split``: ``'AE' + 'S'``.

The scanner must still report the rule on that line ("detected") or report
an unresolved detection there ("unresolved"); anything else is "missed".
Operators are not applied to lines that begin with ``import`` (a module
specifier must stay a literal) or whose first literal is a ``require`` path.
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

_LIT = re.compile(r"""(?P<q>['"])(?P<v>(?:(?!(?P=q))[^\\\n]|\\.)*)(?P=q)""")


def _split(lines: list[str], line: int) -> tuple[str, re.Match[str]] | None:
    code = lines[line - 1].split("//", 1)[0].rstrip()
    if code.lstrip().startswith(("import ", "export ")):
        return None
    m = _LIT.search(code)
    if m is None or re.search(r"require\(\s*$", code[: m.start()]):
        return None
    return code, m


def _variable(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None:
        return None
    code, m = found
    indent = len(code) - len(code.lstrip())
    rewritten = code[: m.start()] + "rsm0" + code[m.end() :]
    lines[line - 1] = f"{code[:indent]}const rsm0 = {m.group(0)}; {rewritten[indent:]}"
    return "\n".join(lines) + "\n"


def _module_constant(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None:
        return None
    code, m = found
    lines[line - 1] = code[: m.start()] + "RSM_C0" + code[m.end() :]
    lines[-1] = f"{lines[-1]} const RSM_C0 = {m.group(0)};"
    return "\n".join(lines) + "\n"


def _template(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None or "`" in found[1].group("v") or "${" in found[1].group("v"):
        return None
    code, m = found
    lines[line - 1] = code[: m.start()] + f"`{m.group('v')}`" + code[m.end() :]
    return "\n".join(lines) + "\n"


def _concat(lines: list[str], line: int) -> str | None:
    found = _split(lines, line)
    if found is None or len(found[1].group("v")) < 2:
        return None
    code, m = found
    q, v = m.group("q"), m.group("v")
    if v[0] == "\\":
        return None
    lines[line - 1] = code[: m.start()] + f"{q}{v[:1]}{q} + {q}{v[1:]}{q}" + code[m.end() :]
    return "\n".join(lines) + "\n"


OPERATORS: dict[str, Callable[[list[str], int], str | None]] = {
    "variable-indirection": _variable,
    "module-constant": _module_constant,
    "template-literal": _template,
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
