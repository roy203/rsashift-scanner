"""Name and constant resolution for one JavaScript or TypeScript module.

Bindings come from ``import`` (default, namespace and named, with aliases),
``require('m')``, destructuring of either, and ``const`` aliases of resolved
names. Module specifiers drop a ``node:`` prefix and a ``.js`` suffix; relative
specifiers never resolve. Unbound ``crypto``, ``Math`` and ``Buffer`` are
globals, and ``window.``, ``globalThis.`` and ``self.`` prefixes are dropped,
so ``window.crypto.subtle.digest`` resolves to ``crypto.subtle.digest``.
Parameters shadow globals.

Values: string, template and number literals (``LITERAL``); ``const``
bindings, and ``let``/``var`` bindings never reassigned, with ``+``
concatenation, template substitution and property access on constant object
literals (``CONSTANT``). Declarations are scoped to the nearest function, not
the nearest block.
"""

from __future__ import annotations

from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.python.parse import iter_nodes, text
from rsashift.models import ParamResolution

Value = str | int | None
Result = tuple[Value, ParamResolution]

_L, _C, _U = ParamResolution.LITERAL, ParamResolution.CONSTANT, ParamResolution.UNRESOLVED
UNRESOLVED: Result = (None, _U)
_RANK = {_U: 0, _C: 1, _L: 2}
_MAX_DEPTH = 32
_FUNCTIONS = {
    "function_declaration",
    "function_expression",
    "function",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
}
_WRAPPERS = {
    "parenthesized_expression",
    "as_expression",
    "satisfies_expression",
    "non_null_expression",
    "type_assertion",
    "await_expression",
}
GLOBALS = frozenset({"crypto", "Math", "Buffer", "tls", "process"})
_GLOBAL_PREFIXES = ("window.", "globalThis.", "self.", "global.")
LITERAL_BYTES = "<literal-bytes>"
#: Calls that only read an IV/nonce buffer; passing a buffer to them is not a write.
_IV_READERS = frozenset({"createCipheriv", "createDecipheriv", "encrypt", "decrypt"})
#: Buffer methods that write into the receiver.
_BUFFER_WRITERS = ("fill", "set", "write")
ZERO_BYTES = "<zero-bytes>"


def worst(*statuses: ParamResolution) -> ParamResolution:
    return min(statuses, key=_RANK.__getitem__) if statuses else _U


def normalize_module(spec: str) -> str | None:
    if not spec or spec.startswith((".", "/")):
        return None
    spec = spec.removeprefix("node:")
    for ext in (".js", ".mjs", ".cjs"):
        spec = spec.removesuffix(ext)
    return spec


def _normalize_qualname(qn: str) -> str:
    for p in _GLOBAL_PREFIXES:
        if qn.startswith(p):
            qn = qn[len(p) :]
    if qn.startswith("crypto.webcrypto."):
        qn = "crypto." + qn[len("crypto.webcrypto.") :]
    return qn


def unwrap(node: ts.Node | None) -> ts.Node | None:
    while node is not None and node.type in _WRAPPERS:
        inner = [c for c in node.named_children if not c.type.endswith("type")]
        node = (
            inner[-1]
            if node.type == "await_expression" and inner
            else (inner[0] if inner else None)
        )
    return node


def string_value(node: ts.Node) -> str | None:
    if node.type != "string":
        return None
    return "".join(
        text(c) for c in node.named_children if c.type in {"string_fragment", "escape_sequence"}
    )


@dataclass(frozen=True)
class Decl:
    scope: int
    kind: str  # const | let | var | param | import
    value: ts.Node | None = None
    member: str | None = None  # destructured property name
    qualname: str | None = None  # for imports
    index: int | None = None  # positional index for a plain parameter


def _scope_of(node: ts.Node) -> int:
    cur = node.parent
    while cur is not None:
        if cur.type in _FUNCTIONS:
            return cur.id
        cur = cur.parent
    return -1


def _ancestor_scopes(node: ts.Node) -> list[int]:
    out = []
    cur = node.parent
    while cur is not None:
        if cur.type in _FUNCTIONS:
            out.append(cur.id)
        cur = cur.parent
    return [*out, -1]


class JsScope:
    def __init__(self, root: ts.Node) -> None:
        self.decls: dict[tuple[int, str], list[Decl]] = {}
        self.assigned: set[str] = set()
        #: Names passed to a call that may write them, or written through.
        self.escaped: set[str] = set()
        #: function node id -> its binding name (declarations and const arrows).
        self.fn_names: dict[int, str] = {}
        #: name -> argument lists of direct calls ``name(...)``.
        self.calls: dict[str, list[list[ts.Node]]] = {}
        #: names used other than as a direct callee or at their declaration.
        self.other_uses: set[str] = set()
        #: names bound in more than one place, or exported.
        self.unsafe_fns: set[str] = set()
        for node in iter_nodes(root):
            t = node.type
            if t == "import_statement":
                self._import(node)
            elif t == "variable_declarator":
                self._declarator(node)
            elif t in _FUNCTIONS:
                self._params(node)
            elif t in {"assignment_expression", "augmented_assignment_expression"}:
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.assigned.add(text(left))
                elif left is not None and left.type in {
                    "subscript_expression",
                    "member_expression",
                }:
                    obj = left.child_by_field_name("object")
                    if obj is not None and obj.type == "identifier":
                        self.escaped.add(text(obj))
            elif t == "update_expression":
                arg = node.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier":
                    self.assigned.add(text(arg))
            elif t == "arguments":
                self._arguments(node)
            elif t == "identifier":
                self._use(node)

    # ------------------------------------------------------------------ build
    def _arguments(self, node: ts.Node) -> None:
        call = node.parent
        callee = call.child_by_field_name("function") if call is not None else None
        last = text(callee).rsplit(".", 1)[-1] if callee is not None else ""
        if call is not None and call.type == "call_expression" and last in _IV_READERS:
            return  # cipher constructors read the IV; they do not fill it
        self.escaped.update(text(a) for a in node.named_children if a.type == "identifier")

    def _use(self, node: ts.Node) -> None:
        name = text(node)
        parent = node.parent
        if parent is None:
            return
        pt = parent.type
        if pt == "call_expression" and parent.child_by_field_name("function") == node:
            args = parent.child_by_field_name("arguments")
            argv = [a for a in args.named_children if a.type != "comment"] if args else []
            self.calls.setdefault(name, []).append(argv)
            return
        if pt == "member_expression" and parent.child_by_field_name("object") == node:
            prop = parent.child_by_field_name("property")
            grand = parent.parent
            if (
                prop is not None
                and text(prop).startswith(_BUFFER_WRITERS)
                and grand is not None
                and grand.type == "call_expression"
            ):
                self.escaped.add(name)
        if pt in {"function_declaration", "generator_function_declaration"} and (
            parent.child_by_field_name("name") == node
        ):
            return
        if pt == "variable_declarator" and parent.child_by_field_name("name") == node:
            return
        self.other_uses.add(name)

    def _fn_binding(self, fn: ts.Node) -> None:
        name: ts.Node | None = None
        if fn.type in {"function_declaration", "generator_function_declaration"}:
            name = fn.child_by_field_name("name")
        elif fn.type in {"arrow_function", "function_expression", "function"}:
            parent = fn.parent
            if parent is not None and parent.type == "variable_declarator":
                cand = parent.child_by_field_name("name")
                decl = parent.parent
                if (
                    cand is not None
                    and cand.type == "identifier"
                    and decl is not None
                    and (decl.type == "lexical_declaration" and text(decl).startswith("const"))
                ):
                    name = cand
        if name is None:
            return
        n = text(name)
        if n in self.fn_names.values():
            self.unsafe_fns.add(n)
        self.fn_names[fn.id] = n
        cur = fn.parent
        while cur is not None:
            if cur.type == "export_statement":
                self.unsafe_fns.add(n)
            cur = cur.parent

    def _add(self, scope: int, name: str, decl: Decl) -> None:
        self.decls.setdefault((scope, name), []).append(decl)

    def _import(self, node: ts.Node) -> None:
        src = node.child_by_field_name("source")
        module = normalize_module(string_value(src) or "") if src is not None else None
        if module is None:
            return
        clause = next((c for c in node.children if c.type == "import_clause"), None)
        if clause is None:
            return
        for c in clause.named_children:
            if c.type == "identifier":
                self._add(-1, text(c), Decl(-1, "import", qualname=module))
            elif c.type == "namespace_import":
                ident = next((x for x in c.named_children if x.type == "identifier"), None)
                if ident is not None:
                    self._add(-1, text(ident), Decl(-1, "import", qualname=module))
            elif c.type == "named_imports":
                for spec in c.named_children:
                    if spec.type != "import_specifier":
                        continue
                    name = spec.child_by_field_name("name")
                    alias = spec.child_by_field_name("alias") or name
                    if name is not None and alias is not None:
                        self._add(
                            -1, text(alias), Decl(-1, "import", qualname=f"{module}.{text(name)}")
                        )

    def _declarator(self, node: ts.Node) -> None:
        parent = node.parent
        kind = "var"
        if parent is not None and parent.type == "lexical_declaration":
            kind = text(parent.children[0]) if parent.children else "let"
        scope = _scope_of(node)
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None:
            return
        if name.type == "identifier":
            self._add(scope, text(name), Decl(scope, kind, value))
        elif name.type == "object_pattern":
            for p in name.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    self._add(scope, text(p), Decl(scope, kind, value, member=text(p)))
                elif p.type == "pair_pattern":
                    key, val = p.child_by_field_name("key"), p.child_by_field_name("value")
                    if key is not None and val is not None and val.type == "identifier":
                        self._add(scope, text(val), Decl(scope, kind, value, member=text(key)))

    def _params(self, fn: ts.Node) -> None:
        self._fn_binding(fn)
        params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if params is None:
            return
        if params.type == "formal_parameters":
            plain: dict[int, int] = {}
            for i, c in enumerate(x for x in params.named_children if x.type != "comment"):
                target = c
                if c.type in {"required_parameter", "optional_parameter"}:
                    target = c.child_by_field_name("pattern") or c
                if target.type == "identifier" and c.type != "optional_parameter":
                    plain[target.id] = i
        else:
            plain = {params.id: 0} if params.type == "identifier" else {}
        idents = (
            [params]
            if params.type == "identifier"
            else [
                n
                for n in iter_nodes(params)
                if n.type in {"identifier", "shorthand_property_identifier_pattern"}
            ]
        )
        for ident in idents:
            self._add(fn.id, text(ident), Decl(fn.id, "param", index=plain.get(ident.id)))

    # ------------------------------------------------------------------ lookup
    def lookup(self, name: str, at: ts.Node) -> list[Decl] | None:
        for scope in _ancestor_scopes(at):
            found = self.decls.get((scope, name))
            if found:
                return found
        return None

    def qualname(self, node: ts.Node | None, depth: int = 0) -> str | None:
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return None
        if node.type == "identifier":
            name = text(node)
            decls = self.lookup(name, node)
            if decls is None:
                return _normalize_qualname(name) if name in GLOBALS else None
            if len(decls) != 1:
                return None
            d = decls[0]
            if d.kind == "import":
                return d.qualname
            if d.kind == "param" or d.value is None:
                return None
            if d.kind != "const" and name in self.assigned:
                return None
            base = self.qualname(d.value, depth + 1)
            if base is None:
                return None
            return _normalize_qualname(f"{base}.{d.member}" if d.member else base)
        if node.type == "member_expression":
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            if (
                obj is not None
                and obj.type == "identifier"
                and text(obj) in {"window", "globalThis", "self", "global"}
                and self.lookup(text(obj), node) is None
                and prop is not None
            ):
                return _normalize_qualname(text(prop)) if text(prop) in GLOBALS else None
            base = self.qualname(obj, depth + 1)
            if base is None or prop is None:
                return None
            return _normalize_qualname(f"{base}.{text(prop)}")
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            if (
                fn is not None
                and fn.type == "identifier"
                and text(fn) == "require"
                and self.lookup("require", node) is None
            ):
                args = node.child_by_field_name("arguments")
                first = args.named_children[0] if args is not None and args.named_children else None
                spec = string_value(first) if first is not None else None
                return normalize_module(spec) if spec else None
        return None

    # ------------------------------------------------------------------ values
    def props(self, node: ts.Node | None, depth: int = 0) -> dict[str, ts.Node] | None:
        """Properties of an object literal, directly or through a constant binding."""
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return None
        if node.type == "object":
            out: dict[str, ts.Node] = {}
            for p in node.named_children:
                if p.type == "pair":
                    key = p.child_by_field_name("key")
                    val = p.child_by_field_name("value")
                    if key is None or val is None:
                        continue
                    k = string_value(key) if key.type == "string" else text(key)
                    if k is not None:
                        out[k] = val
                elif p.type == "shorthand_property_identifier":
                    out[text(p)] = p
            return out
        if node.type in {"identifier", "shorthand_property_identifier"}:
            d = self._constant_decl(text(node), node)
            if d is not None and d.value is not None and d.member is None:
                return self.props(d.value, depth + 1)
        return None

    def _constant_decl(self, name: str, at: ts.Node) -> Decl | None:
        decls = self.lookup(name, at)
        if not decls or len(decls) != 1:
            return None
        d = decls[0]
        if d.kind in {"param", "import"} or (d.kind != "const" and name in self.assigned):
            return None
        return d

    def _param_value(self, name: str, at: ts.Node, depth: int, seen: frozenset[str]) -> Result:
        """A parameter's value when every direct call in this file passes the same constant.

        Only for functions bound once, never exported and never used other than
        by direct calls, so no caller can exist outside the calls seen here.
        """
        decls = self.lookup(name, at)
        if not decls or len(decls) != 1 or decls[0].kind != "param" or decls[0].index is None:
            return UNRESOLVED
        d = decls[0]
        index = d.index
        assert index is not None
        fn = self.fn_names.get(d.scope)
        if fn is None or fn in self.unsafe_fns or fn in self.other_uses or name in self.assigned:
            return UNRESOLVED
        key = f"{fn}#{index}"
        calls = self.calls.get(fn)
        if not calls or key in seen:
            return UNRESOLVED
        found: set[str | int] = set()
        for argv in calls:
            if index >= len(argv):
                return UNRESOLVED
            v, s = self.value(argv[index], depth + 1, seen | {key})
            if s is _U or v is None or v in (ZERO_BYTES, LITERAL_BYTES):
                return UNRESOLVED
            found.add(v)
        if len(found) != 1:
            return UNRESOLVED
        return found.pop(), _C

    def alternatives(self, node: ts.Node | None, depth: int = 0) -> list[Result] | None:
        """Each constant branch of a conditional expression (directly or via a const)."""
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return None
        if node.type == "identifier":
            d = self._constant_decl(text(node), node)
            if d is None or d.value is None or d.member is not None:
                return None
            return self.alternatives(d.value, depth + 1)
        if node.type != "ternary_expression":
            return None
        out: list[Result] = []
        for field in ("consequence", "alternative"):
            branch = node.child_by_field_name(field)
            nested = self.alternatives(branch, depth + 1)
            if nested is not None:
                out.extend(nested)
                continue
            v, st = self.value(branch, depth + 1)
            out.append((v, _C) if st is not _U else UNRESOLVED)
        return out

    def value(
        self, node: ts.Node | None, depth: int = 0, seen: frozenset[str] = frozenset()
    ) -> Result:
        node = unwrap(node)
        if node is None or depth > _MAX_DEPTH:
            return UNRESOLVED
        t = node.type
        if t == "string":
            return string_value(node), _L
        if t == "number":
            raw = text(node).replace("_", "")
            try:
                return int(raw, 0), _L
            except ValueError:
                return UNRESOLVED
        if t in {"null", "undefined"}:
            return None, _L
        if t == "template_string":
            parts: list[str] = []
            status = _L
            for c in node.named_children:
                if c.type in {"string_fragment", "escape_sequence"}:
                    parts.append(text(c))
                elif c.type == "template_substitution":
                    inner = c.named_children[0] if c.named_children else None
                    v, s = self.value(inner, depth + 1, seen)
                    if s is _U or not isinstance(v, (str, int)):
                        return UNRESOLVED
                    parts.append(str(v))
                    status = worst(status, s)
            return "".join(parts), status
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is None or text(op) != "+":
                return UNRESOLVED
            (lv, ls), (rv, rs) = (
                self.value(node.child_by_field_name("left"), depth + 1, seen),
                self.value(node.child_by_field_name("right"), depth + 1, seen),
            )
            if ls is _U or rs is _U or not isinstance(lv, str) or not isinstance(rv, str):
                return UNRESOLVED
            return lv + rv, worst(ls, rs)
        if t in {"identifier", "shorthand_property_identifier"}:
            name = text(node)
            if name == "undefined" and self.lookup(name, node) is None:
                return None, _L
            if name in seen:
                return UNRESOLVED
            d = self._constant_decl(name, node)
            if d is None:
                return self._param_value(name, node, depth, seen)
            if d.value is None:
                return UNRESOLVED
            if d.member is not None:
                props = self.props(d.value, depth + 1)
                target = props.get(d.member) if props else None
                v, s = self.value(target, depth + 1, seen | {name})
            else:
                v, s = self.value(d.value, depth + 1, seen | {name})
            if v == ZERO_BYTES and name in self.escaped:
                return UNRESOLVED
            return (v, _C) if s is not _U else UNRESOLVED
        if t == "member_expression":
            props = self.props(node.child_by_field_name("object"), depth + 1)
            prop = node.child_by_field_name("property")
            if props is None or prop is None or text(prop) not in props:
                return UNRESOLVED
            v, s = self.value(props[text(prop)], depth + 1, seen)
            return (v, _C) if s is not _U else UNRESOLVED
        if t in {"call_expression", "new_expression"}:
            return self._bytes_ctor(node, depth, seen)
        if t == "array":
            vals = [self.value(c, depth + 1, seen) for c in node.named_children]
            ok = vals and all(s is not _U and isinstance(v, int) for v, s in vals)
            return (LITERAL_BYTES, _L) if ok else UNRESOLVED
        return UNRESOLVED

    def _bytes_ctor(self, node: ts.Node, depth: int, seen: frozenset[str]) -> Result:
        """``Buffer.from('..')``, ``Buffer.alloc(n)``, ``new Uint8Array(n | [..])``."""
        callee = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        qn = (
            self.qualname(callee)
            if callee is not None and callee.type != "identifier"
            else (text(callee) if callee is not None else None)
        )
        args = node.child_by_field_name("arguments")
        first = args.named_children[0] if args is not None and args.named_children else None
        if qn in {"Buffer.from"} and first is not None:
            v, s = self.value(first, depth + 1, seen)
            return (LITERAL_BYTES, s) if s is not _U and v is not None else UNRESOLVED
        if qn in {"Buffer.alloc", "Uint8Array", "Buffer"} and first is not None:
            v, s = self.value(first, depth + 1, seen)
            if s is _U:
                return UNRESOLVED
            return (ZERO_BYTES, s) if isinstance(v, int) else (LITERAL_BYTES, s)
        return UNRESOLVED
