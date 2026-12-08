"""Import alias resolution with simple lexical scoping (design section 4.3, step 1).

Bindings are recorded with the scope they live in (module, function or class
body range) and the line they take effect. A name resolves to the most recent
binding visible at the use site. Local rebinding (assignment, parameter, def,
class, for/with/except targets) shadows an import.
"""

from __future__ import annotations

from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.python.parse import iter_nodes, string_value, text

_SCOPE_TYPES = {"function_definition", "class_definition", "lambda"}


@dataclass(frozen=True)
class Resolved:
    qualname: str
    via_wildcard: bool = False
    dynamic: bool = False
    #: The value is an instance returned by calling ``qualname`` (``X(...)`` or a
    #: name bound once to it). Only attribute access on it is meaningful
    #: (``X(...).method`` resolves to ``X.method``); the instance itself never
    #: matches a rule for ``X``.
    instance: bool = False


@dataclass(frozen=True)
class _Binding:
    name: str
    target: str | None  # qualified import target, or None for a local rebinding
    start: int  # byte offset where it takes effect
    scope: tuple[int, int]  # byte range of the enclosing scope
    wildcard: bool = False
    value: ts.Node | None = None  # call expression for `name = call(...)`


def _enclosing_scope(node: ts.Node, root: ts.Node) -> tuple[int, int]:
    p = node.parent
    while p is not None:
        if p.type in _SCOPE_TYPES:
            body = p.child_by_field_name("body")
            # Parameters belong to the function scope too.
            return (p.start_byte, (body or p).end_byte)
        p = p.parent
    return (root.start_byte, root.end_byte + 1)


def _dotted(node: ts.Node | None) -> str:
    return text(node).replace(" ", "") if node is not None else ""


def _relative_module(node: ts.Node) -> str:
    # relative_import: import_prefix ("." / "..") + optional dotted_name
    return "".join(text(c) for c in node.children)


class ModuleScope:
    def __init__(self, root: ts.Node, bindings: list[_Binding], wildcards: list[_Binding]) -> None:
        self.root = root
        self._bindings = bindings
        self._wildcards = wildcards

    @classmethod
    def build(cls, root: ts.Node) -> ModuleScope:
        b: list[_Binding] = []
        wild: list[_Binding] = []
        for node in iter_nodes(root):
            t = node.type
            if t == "import_statement":
                scope = _enclosing_scope(node, root)
                for child in node.named_children:
                    if child.type == "aliased_import":
                        target = _dotted(child.child_by_field_name("name"))
                        alias = text(child.child_by_field_name("alias"))
                        b.append(_Binding(alias, target, node.end_byte, scope))
                    elif child.type == "dotted_name":
                        full = _dotted(child)
                        head = full.split(".")[0]
                        b.append(_Binding(head, head, node.end_byte, scope))
            elif t == "import_from_statement":
                scope = _enclosing_scope(node, root)
                mod_node = node.child_by_field_name("module_name")
                if mod_node is None:
                    continue
                module = (
                    _relative_module(mod_node)
                    if mod_node.type == "relative_import"
                    else _dotted(mod_node)
                )
                if any(c.type == "wildcard_import" for c in node.children):
                    wild.append(_Binding("*", module, node.end_byte, scope, wildcard=True))
                    continue
                for child in node.children_by_field_name("name"):
                    if child.type == "aliased_import":
                        name = _dotted(child.child_by_field_name("name"))
                        alias = text(child.child_by_field_name("alias"))
                    else:
                        name = _dotted(child)
                        alias = name.split(".")[-1]
                    sep = "" if module.endswith(".") else "."
                    b.append(_Binding(alias, f"{module}{sep}{name}", node.end_byte, scope))
            elif t in {"function_definition", "class_definition"}:
                name_node = node.child_by_field_name("name")
                if name_node is not None:
                    b.append(
                        _Binding(
                            text(name_node), None, node.start_byte, _enclosing_scope(node, root)
                        )
                    )
                if t == "function_definition":
                    params = node.child_by_field_name("parameters")
                    body = node.child_by_field_name("body")
                    fscope = (node.start_byte, (body or node).end_byte)
                    for p in params.named_children if params is not None else []:
                        ident = p if p.type == "identifier" else p.child_by_field_name("name")
                        if ident is None:
                            ident = next(
                                (c for c in p.named_children if c.type == "identifier"), None
                            )
                        if ident is not None and ident.type == "identifier":
                            b.append(_Binding(text(ident), None, node.start_byte, fscope))
            elif t in {"assignment", "augmented_assignment"}:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                value = (
                    right
                    if t == "assignment"
                    and left is not None
                    and left.type == "identifier"
                    and right is not None
                    and right.type == "call"
                    else None
                )
                for tname in _target_names(left):
                    b.append(
                        _Binding(
                            tname, None, node.end_byte, _enclosing_scope(node, root), value=value
                        )
                    )
            elif t in {"for_statement", "for_in_clause"}:
                left = node.child_by_field_name("left")
                for tname in _target_names(left):
                    b.append(_Binding(tname, None, node.start_byte, _enclosing_scope(node, root)))
            elif t in {"as_pattern"}:
                alias_node = node.child_by_field_name("alias")
                for tname in _target_names(alias_node):
                    b.append(_Binding(tname, None, node.start_byte, _enclosing_scope(node, root)))
        return cls(root, b, wild)

    def _lookup(self, name: str, at: int) -> _Binding | None:
        best: _Binding | None = None
        best_key: tuple[int, int] | None = None
        for bd in self._bindings:
            if bd.name != name or not (bd.scope[0] <= at < bd.scope[1]) or bd.start > at:
                continue
            # Innermost scope first, then latest binding.
            key = (bd.scope[0], bd.start)
            if best_key is None or key > best_key:
                best, best_key = bd, key
        return best

    def _instance_of(self, call: ts.Node, depth: int) -> Resolved | None:
        callee = self.resolve(call.child_by_field_name("function"), depth + 1)
        if callee is None or callee.dynamic or callee.instance:
            return None
        return Resolved(callee.qualname, callee.via_wildcard, instance=True)

    def resolve(self, node: ts.Node | None, _depth: int = 0) -> Resolved | None:
        if node is None or _depth > 8:
            return None
        at = node.start_byte
        if node.type == "identifier":
            name = text(node)
            bd = self._lookup(name, at)
            if bd is not None:
                if bd.target:
                    return Resolved(bd.target)
                if bd.value is not None:
                    return self._instance_of(bd.value, _depth)
                return None
            for w in self._wildcards:
                if w.target and w.scope[0] <= at < w.scope[1] and w.start <= at:
                    return Resolved(f"{w.target}.{name}", via_wildcard=True)
            return None
        if node.type == "attribute":
            base = self.resolve(node.child_by_field_name("object"), _depth + 1)
            attr = text(node.child_by_field_name("attribute"))
            if base is None or base.dynamic:
                return None
            return Resolved(f"{base.qualname}.{attr}", base.via_wildcard)
        if node.type == "call":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "identifier" and text(fn) == "getattr":
                args = node.child_by_field_name("arguments")
                pos = [a for a in (args.named_children if args else []) if a.type != "comment"]
                if len(pos) >= 2:
                    base = self.resolve(pos[0])
                    if base is None:
                        return None
                    lit = string_value(pos[1])
                    if lit is None:
                        return Resolved(f"{base.qualname}.*", base.via_wildcard, dynamic=True)
                    return Resolved(f"{base.qualname}.{lit}", base.via_wildcard)
            return self._instance_of(node, _depth)
        return None


def _target_names(node: ts.Node | None) -> list[str]:
    if node is None:
        return []
    if node.type == "identifier":
        return [text(node)]
    if node.type in {"pattern_list", "tuple_pattern", "list_pattern", "expression_list", "tuple"}:
        out: list[str] = []
        for c in node.named_children:
            out.extend(_target_names(c))
        return out
    return []
