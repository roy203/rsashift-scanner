"""MASC-style mutation generator over positive rule fixtures.

Each operator rewrites the call on a marked line in a way that preserves its
meaning. The scanner must then either still report the rule in the mutated
statement ("detected") or report an explicitly unresolved detection there
("unresolved"); anything else is "missed".
"""

from __future__ import annotations

import ast
import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from rsashift.analyzers.registry import detect_file
from rsashift.fixtures import expected_markers
from rsashift.models import EvidenceKind
from rsashift.rules import load_ruleset

Mutation = tuple[str, int]  # (new source, new line of the mutated call)
_UNRESOLVED = {EvidenceKind.RESOLVED_CALL_UNRESOLVED, EvidenceKind.WRAPPER_CALL}


class _Src:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines(keepends=True)
        self.starts = [0]
        for ln in self.lines:
            self.starts.append(self.starts[-1] + len(ln))
        self.text = text

    def off(self, line: int, col: int) -> int:
        return self.starts[line - 1] + col

    def span(self, node: ast.AST) -> tuple[int, int]:
        return (
            self.off(node.lineno, node.col_offset),  # type: ignore[attr-defined]
            self.off(node.end_lineno, node.end_col_offset),  # type: ignore[attr-defined]
        )

    def seg(self, node: ast.AST) -> str:
        a, b = self.span(node)
        return self.text[a:b]


def _call_on(tree: ast.AST, line: int) -> ast.Call | None:
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line]
    return min(calls, key=lambda c: c.col_offset) if calls else None


_COMPOUND = (
    ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.While, ast.With,
    ast.Try,
)  # fmt: skip


def _stmt_line(tree: ast.AST, line: int) -> int:
    best = line
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.stmt)
            and not isinstance(n, _COMPOUND)
            and n.lineno <= line <= (n.end_lineno or n.lineno)
        ):
            best = n.lineno
    return best


def _insert_before(
    src: _Src, tree: ast.AST, line: int, new: str, edits: list[tuple[int, int, str]]
) -> Mutation:
    stmt = _stmt_line(tree, line)
    indent = src.lines[stmt - 1][: len(src.lines[stmt - 1]) - len(src.lines[stmt - 1].lstrip())]
    text = src.text
    for a, b, rep in sorted(edits, reverse=True):
        text = text[:a] + rep + text[b:]
    block = "".join(indent + ln + "\n" for ln in new.splitlines())
    pos = src.starts[stmt - 1]
    return text[:pos] + block + text[pos:], line + block.count("\n")


def _literal_args(call: ast.Call) -> list[ast.Constant]:
    vals = [*call.args, *(k.value for k in call.keywords if k.arg is not None)]
    return [
        v
        for v in vals
        if isinstance(v, ast.Constant)
        and isinstance(v.value, (str, bytes, int))
        and not isinstance(v.value, bool)
    ]


def _variable(src: _Src, tree: ast.AST, call: ast.Call, line: int) -> Mutation | None:
    lits = _literal_args(call)
    if not lits:
        return None
    lit = lits[0]
    a, b = src.span(lit)
    return _insert_before(src, tree, line, f"_rs_v = {src.seg(lit)}", [(a, b, "_rs_v")])


def _fstring(src: _Src, tree: ast.AST, call: ast.Call, line: int) -> Mutation | None:
    lits = [x for x in _literal_args(call) if isinstance(x.value, str)]
    if not lits:
        return None
    lit = lits[0]
    a, b = src.span(lit)
    return _insert_before(src, tree, line, f"_rs_p = {src.seg(lit)}", [(a, b, 'f"{_rs_p}"')])


def _kwargs(src: _Src, tree: ast.AST, call: ast.Call, line: int) -> Mutation | None:
    kws = [k for k in call.keywords if k.arg is not None]
    if not kws:
        return None
    a = src.off(kws[0].lineno, kws[0].col_offset)
    b = src.off(kws[-1].end_lineno or kws[-1].lineno, kws[-1].end_col_offset or 0)
    if any(k.arg is None for k in call.keywords) or src.text[a:b].count("=") < len(kws):
        return None
    body = ", ".join(f"{k.arg!r}: {src.seg(k.value)}" for k in kws)
    _ = tree
    text = src.text[:a] + "**{" + body.replace("'", '"') + "}" + src.text[b:]
    return text, line


def _wrapper(src: _Src, tree: ast.AST, call: ast.Call, line: int) -> Mutation | None:
    a, b = src.span(call.func)
    fn = src.seg(call.func)
    return _insert_before(
        src, tree, line, f"def _rs_w(*a, **k):\n    return {fn}(*a, **k)", [(a, b, "_rs_w")]
    )


def _root(node: ast.expr) -> ast.Name | None:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node if isinstance(node, ast.Name) else None


def _alias(src: _Src, tree: ast.AST, call: ast.Call, line: int) -> Mutation | None:
    root = _root(call.func)
    if root is None:
        return None
    name = root.id
    imp = None
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                if (al.asname or al.name.split(".")[0]) == name and al.name != "*":
                    imp = (n, al)
    if imp is None or (isinstance(imp[0], ast.Import) and "." in imp[1].name and not imp[1].asname):
        return None
    stmt, al = imp
    new = "_rs_alias"
    edits: list[tuple[int, int, str]] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id == name:
            a, b = src.span(n)
            edits.append((a, b, new))
    a, b = src.span(stmt)
    seg = src.text[a:b]
    target = f"{al.name} as {al.asname}" if al.asname else al.name
    m = re.search(rf"(?<![\w.]){re.escape(target)}(?![\w.])", seg)
    if m is None:
        return None
    edits.append((a + m.start(), a + m.end(), f"{al.name} as {new}"))
    text = src.text
    for x, y, rep in sorted(edits, reverse=True):
        text = text[:x] + rep + text[y:]
    return text, line


OPERATORS: dict[str, Callable[[_Src, ast.AST, ast.Call, int], Mutation | None]] = {
    "variable-indirection": _variable,
    "f-string": _fstring,
    "kwargs-dict": _kwargs,
    "wrapper": _wrapper,
    "alias-import": _alias,
}


def apply_operator(op: str, text: str, line: int) -> Mutation | None:
    tree = ast.parse(text)
    call = _call_on(tree, line)
    if call is None:
        return None
    out = OPERATORS[op](_Src(text), tree, call, line)
    if out is not None:
        ast.parse(out[0])
    return out


@dataclass(frozen=True)
class Outcome:
    fixture: str
    line: int
    rule_id: str
    operator: str
    outcome: str  # detected | unresolved | missed | not-applicable


def mutation_outcomes(fixture: Path) -> list[Outcome]:
    ruleset = load_ruleset()
    text = fixture.read_text(encoding="utf-8")
    out: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp:
        for line, rid in sorted(expected_markers(text)):
            for op in OPERATORS:
                mut = apply_operator(op, text, line)
                if mut is None:
                    out.append(Outcome(fixture.name, line, rid, op, "not-applicable"))
                    continue
                new_text, new_line = mut
                p = Path(tmp) / fixture.name
                p.write_text(new_text, encoding="utf-8")
                dets = detect_file(p, fixture.name, ruleset) or []
                lo, hi = line, new_line
                region = [d for d in dets if lo <= d.location.line <= hi]
                if any(d.rule_id == rid for d in region):
                    res = "detected"
                elif any(d.evidence.kind in _UNRESOLVED or d.rule_id.endswith("DYNAMIC-ACCESS")
                         for d in region):  # fmt: skip
                    res = "unresolved"
                else:
                    res = "missed"
                out.append(Outcome(fixture.name, line, rid, op, res))
    return out
