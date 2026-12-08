"""Intra-file constant propagation for call arguments (design section 4.3, step 2).

Resolves an argument expression to a value and a resolution status:

* ``literal``: the argument itself is a literal, literal arithmetic, or an
  imported constructor/constant reference (e.g. ``hashes.SHA1()``).
* ``constant``: reached through a name bound exactly once (or to one value)
  in the enclosing function or at module level.
* ``unresolved``: anything else, including conflicting or non-assignment
  bindings. The resolver never guesses.
"""

from __future__ import annotations

import operator
from collections.abc import Callable
from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.python.parse import iter_nodes, string_value, text
from rsashift.analyzers.python.resolve import _SCOPE_TYPES, ModuleScope, _enclosing_scope
from rsashift.models import ParamResolution


class Ref(str):
    """A resolved qualified name (import, constructor or constant reference).

    Distinct from a string literal: a reference is only meaningful through a
    rule's canonical-name map, never as an algorithm-identifier string.
    """

    __slots__ = ()


Value = str | int | float | bool | None
Result = tuple[Value, ParamResolution]

_L, _C, _U = ParamResolution.LITERAL, ParamResolution.CONSTANT, ParamResolution.UNRESOLVED
_RANK = {_U: 0, _C: 1, _L: 2}
UNRESOLVED: Result = (None, _U)
_MAX_DEPTH = 16
_MAX_INT_BITS = 8192
_MAX_STR = 4096

_INT_OPS: dict[str, Callable[[int, int], int]] = {
    "+": operator.add,
    "-": operator.sub,
    "*": operator.mul,
    "//": operator.floordiv,
    "%": operator.mod,
    "<<": operator.lshift,
    ">>": operator.rshift,
    "|": operator.or_,
    "&": operator.and_,
    "^": operator.xor,
    "**": operator.pow,
}


def worst(*statuses: ParamResolution) -> ParamResolution:
    return min(statuses, key=_RANK.__getitem__)


@dataclass(frozen=True)
class _Bind:
    kind: str  # "assign" | "default" | "other"
    value: ts.Node | None
    start: int


class ValueResolver:
    def __init__(self, root: ts.Node, scope: ModuleScope) -> None:
        self._root = root
        self._scope = scope
        self._binds: dict[tuple[str, tuple[int, int]], list[_Bind]] = {}
        self._collect()

    # ------------------------------------------------------------------ bindings
    def _add(self, name: str, scope: tuple[int, int], bind: _Bind) -> None:
        self._binds.setdefault((name, scope), []).append(bind)

    def _collect(self) -> None:
        root = self._root
        for node in iter_nodes(root):
            t = node.type
            if t == "assignment":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                sc = _enclosing_scope(node, root)
                if left is not None and left.type == "identifier":
                    kind = "assign" if right is not None else "other"
                    self._add(text(left), sc, _Bind(kind, right, node.start_byte))
                else:
                    for ident in _idents(left):
                        self._add(ident, sc, _Bind("other", None, node.start_byte))
            elif t in {"augmented_assignment", "for_statement", "for_in_clause", "as_pattern"}:
                field = "alias" if t == "as_pattern" else "left"
                sc = _enclosing_scope(node, root)
                for ident in _idents(node.child_by_field_name(field)):
                    self._add(ident, sc, _Bind("other", None, node.start_byte))
            elif t in {"function_definition", "class_definition"}:
                name = node.child_by_field_name("name")
                if name is not None:
                    sc = _enclosing_scope(node, root)
                    self._add(text(name), sc, _Bind("other", None, node.start_byte))
                if t == "function_definition":
                    self._collect_params(node)
            elif t in {"global_statement", "nonlocal_statement"}:
                # Cross-scope writes are not modelled: poison the name everywhere.
                sc = _enclosing_scope(node, root)
                for ident in _idents(node):
                    self._add(ident, sc, _Bind("other", None, node.start_byte))
                    self._add(ident, (root.start_byte, root.end_byte + 1), _Bind("other", None, 0))

    def _collect_params(self, fn: ts.Node) -> None:
        params = fn.child_by_field_name("parameters")
        body = fn.child_by_field_name("body")
        sc = (fn.start_byte, (body or fn).end_byte)
        for p in params.named_children if params is not None else []:
            if p.type in {"default_parameter", "typed_default_parameter"}:
                name = p.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    value = p.child_by_field_name("value")
                    self._add(text(name), sc, _Bind("default", value, fn.start_byte))
                continue
            ident = p if p.type == "identifier" else None
            if ident is None:
                ident = next((c for c in p.named_children if c.type == "identifier"), None)
            if ident is not None:
                self._add(text(ident), sc, _Bind("other", None, fn.start_byte))

    def _scopes_at(self, at: int) -> list[tuple[int, int]]:
        """Enclosing scopes of byte offset ``at``, innermost first.

        As in Python, a class body is visible only to code directly inside it,
        not to functions nested within the class.
        """
        out: list[tuple[int, int]] = []
        p = self._root.descendant_for_byte_range(at, at)
        while p is not None:
            if p.type in _SCOPE_TYPES and (p.type != "class_definition" or not out):
                body = p.child_by_field_name("body")
                out.append((p.start_byte, (body or p).end_byte))
            p = p.parent
        out.append((self._root.start_byte, self._root.end_byte + 1))
        return out

    # ------------------------------------------------------------------ values
    def resolve(self, node: ts.Node | None) -> Result:
        return self._eval(node, 0, frozenset())

    def _eval(self, node: ts.Node | None, depth: int, seen: frozenset[tuple[str, int]]) -> Result:
        if node is None or depth > _MAX_DEPTH:
            return UNRESOLVED
        t = node.type
        if t == "integer":
            try:
                return int(text(node).replace("_", ""), 0), _L
            except ValueError:
                return UNRESOLVED
        if t == "float":
            try:
                return float(text(node).replace("_", "")), _L
            except ValueError:
                return UNRESOLVED
        if t == "string":
            s = string_value(node)
            return (s, _L) if s is not None else UNRESOLVED
        if t == "true":
            return True, _L
        if t == "false":
            return False, _L
        if t == "none":
            return None, _L
        if t == "parenthesized_expression":
            inner = next((c for c in node.named_children if c.type != "comment"), None)
            return self._eval(inner, depth + 1, seen)
        if t == "unary_operator":
            v, s = self._eval(node.child_by_field_name("argument"), depth + 1, seen)
            op = text(node.child_by_field_name("operator"))
            if s is _U or isinstance(v, bool) or not isinstance(v, int | float):
                return UNRESOLVED
            if op == "-":
                return -v, s
            if op == "+":
                return v, s
            return UNRESOLVED
        if t == "binary_operator":
            return self._binop(node, depth, seen)
        if t == "identifier":
            return self._name(node, depth, seen)
        if t in {"attribute", "call"}:
            target = node.child_by_field_name("function") if t == "call" else node
            res = self._scope.resolve(target)
            if res is None or res.dynamic or res.instance:
                return UNRESOLVED
            return Ref(res.qualname), _L
        return UNRESOLVED

    def dict_entries(self, node: ts.Node | None, depth: int = 0) -> dict[str, ts.Node] | None:
        """Entries of a dict literal with string keys, directly or via a once-bound name."""
        if node is None or depth > _MAX_DEPTH:
            return None
        if node.type == "parenthesized_expression":
            inner = next((c for c in node.named_children if c.type != "comment"), None)
            return self.dict_entries(inner, depth + 1)
        if node.type == "identifier":
            for sc in self._scopes_at(node.start_byte):
                binds = self._binds.get((text(node), sc))
                if not binds:
                    continue
                if len(binds) != 1 or binds[0].kind != "assign":
                    return None
                return self.dict_entries(binds[0].value, depth + 1)
            return None
        if node.type != "dictionary":
            return None
        out: dict[str, ts.Node] = {}
        for pair in node.named_children:
            if pair.type == "comment":
                continue
            if pair.type != "pair":
                return None  # ** expansion inside the literal: unknown keys
            key = string_value(pair.child_by_field_name("key"))
            value = pair.child_by_field_name("value")
            if key is None or value is None:
                return None
            out[key] = value
        return out

    def _binop(self, node: ts.Node, depth: int, seen: frozenset[tuple[str, int]]) -> Result:
        lv, ls = self._eval(node.child_by_field_name("left"), depth + 1, seen)
        rv, rs = self._eval(node.child_by_field_name("right"), depth + 1, seen)
        op = text(node.child_by_field_name("operator"))
        if _U in (ls, rs):
            return UNRESOLVED
        status = worst(ls, rs)
        if isinstance(lv, Ref) or isinstance(rv, Ref):
            return UNRESOLVED
        if isinstance(lv, str) and isinstance(rv, str) and op == "+":
            joined = lv + rv
            return (joined, status) if len(joined) <= _MAX_STR else UNRESOLVED
        if op == "*" and isinstance(lv, str) != isinstance(rv, str):
            text_part, count = (lv, rv) if isinstance(lv, str) else (rv, lv)
            ok = (
                isinstance(text_part, str)
                and isinstance(count, int)
                and not isinstance(count, bool)
                and count >= 0
                and len(text_part) * count <= _MAX_STR
            )
            if ok:
                assert isinstance(text_part, str) and isinstance(count, int)
                return text_part * count, status
            return UNRESOLVED
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (lv, rv)):
            return UNRESOLVED
        assert isinstance(lv, int) and isinstance(rv, int)
        fn = _INT_OPS.get(op)
        if fn is None:
            return UNRESOLVED
        if op == "**" and (rv < 0 or rv > 64 or abs(lv).bit_length() * rv > _MAX_INT_BITS):
            return UNRESOLVED
        if op == "<<" and (rv < 0 or rv > _MAX_INT_BITS):
            return UNRESOLVED
        try:
            out = fn(lv, rv)
        except (ZeroDivisionError, ValueError):
            return UNRESOLVED
        if out.bit_length() > _MAX_INT_BITS:
            return UNRESOLVED
        return out, status

    def _name(self, node: ts.Node, depth: int, seen: frozenset[tuple[str, int]]) -> Result:
        name = text(node)
        at = node.start_byte
        scopes = self._scopes_at(at)
        for sc in scopes:
            binds = self._binds.get((name, sc))
            if not binds:
                continue
            key = (name, sc[0])
            # A parameter default is not a constant: any caller may override it.
            # (Wrapper call sites that omit the argument resolve the default
            # directly; see analyzer._wrapper_lookup.)
            if key in seen or any(b.kind in {"other", "default"} for b in binds):
                return UNRESOLVED
            innermost = sc == scopes[0]
            if innermost and sc[0] != self._root.start_byte and all(b.start > at for b in binds):
                return UNRESOLVED
            values = {self._eval(b.value, depth + 1, seen | {key}) for b in binds}
            if len(values) != 1:
                return UNRESOLVED
            ((v, s),) = values
            return (v, _C) if s is not _U else UNRESOLVED
        res = self._scope.resolve(node)
        if res is not None and not res.dynamic and not res.instance:
            return Ref(res.qualname), _L
        return UNRESOLVED


def _idents(node: ts.Node | None) -> list[str]:
    if node is None:
        return []
    if node.type == "identifier":
        return [text(node)]
    return [text(n) for n in iter_nodes(node) if n.type == "identifier"]
