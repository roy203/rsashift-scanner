"""Java name and constant resolution over one compilation unit.

Imports: single-type (``import javax.crypto.Cipher;``), on-demand
(``import javax.crypto.*;``, resolved only against classes some rule names,
so unrelated classes are never guessed), fully qualified references, and the
implicit ``java.lang`` package.

Values: literals (``LITERAL``); ``final`` fields and locals assigned exactly
once in their method, ``+`` concatenations of those, ``Outer.FIELD`` and
``this.FIELD`` references (``CONSTANT``). ``new XParameterSpec(a, ...)``
evaluates to its first argument, so key sizes and curve names pass through
standard parameter-spec objects (``SPEC_VALUE_ARG``). Byte arrays built from
literals evaluate to an opaque marker that only ever feeds ``presence``
parameters; a zero-filled ``new byte[n]`` counts as fixed only if the
variable is never passed to a method (``nextBytes(iv)`` fills it).

Parameters of ``private`` methods resolve when every call in the file passes
the same constant and the method is never used as a method reference
(``CONSTANT``); other methods may be called from other files. ``alternatives``
lists the possible constant values of a conditional expression or of a local
whose later assignments all sit inside a branch (``if``/``switch``/``catch``)
before the use; an unconditional overwrite makes the local unresolved.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

import tree_sitter as ts

from rsashift.analyzers.python.parse import iter_nodes, text
from rsashift.models import ParamResolution

Value = str | int | None
Result = tuple[Value, ParamResolution]

_L, _C, _U = ParamResolution.LITERAL, ParamResolution.CONSTANT, ParamResolution.UNRESOLVED
UNRESOLVED: Result = (None, _U)
_RANK = {_U: 0, _C: 1, _L: 2}
_MAX_DEPTH = 32
_METHOD_TYPES = {"method_declaration", "constructor_declaration", "lambda_expression"}
LITERAL_BYTES = "<literal-bytes>"
#: An array created without an initializer: fixed (all zeros) only while
#: nothing in the file passes the variable to a method that could fill it.
ZERO_BYTES = "<zero-bytes>"
#: Standard parameter-spec classes -> index of the argument that carries the
#: value (IV, nonce, key size or curve name). Other specs are unresolved.
SPEC_VALUE_ARG = {
    "IvParameterSpec": 0,
    "GCMParameterSpec": 1,
    "ChaCha20ParameterSpec": 0,
    "RC2ParameterSpec": 1,
    "RC5ParameterSpec": 3,
    "RSAKeyGenParameterSpec": 0,
    "ECGenParameterSpec": 0,
    "NamedParameterSpec": 0,
    "DSAGenParameterSpec": 0,
    "PBEKeySpec": 2,  # (password, salt, iterationCount, keyLength)
}
#: Statements whose body may or may not run: an assignment inside one is a
#: possible value, not an overwrite.
_BRANCH_TYPES = frozenset(
    {
        "if_statement",
        "switch_expression",
        "switch_block_statement_group",
        "switch_rule",
        "catch_clause",
        "ternary_expression",
    }
)


def worst(*statuses: ParamResolution) -> ParamResolution:
    return min(statuses, key=_RANK.__getitem__) if statuses else _U


def enclosing_method(node: ts.Node) -> ts.Node | None:
    cur = node.parent
    while cur is not None:
        if cur.type in _METHOD_TYPES:
            return cur
        cur = cur.parent
    return None


def dotted(node: ts.Node | None) -> str | None:
    """``a.b.C`` for identifier / scoped_identifier / field_access chains."""
    if node is None:
        return None
    if node.type in {"identifier", "type_identifier"}:
        return text(node)
    if node.type in {"scoped_identifier", "scoped_type_identifier"}:
        return "".join(text(node).split())
    if node.type == "field_access":
        obj = dotted(node.child_by_field_name("object"))
        fld = node.child_by_field_name("field")
        return f"{obj}.{text(fld)}" if obj and fld is not None else None
    if node.type == "generic_type":
        return dotted(node.named_children[0]) if node.named_children else None
    return None


@dataclass
class _Locals:
    values: dict[str, list[ts.Node | None]] = field(default_factory=dict)
    decls: dict[str, ts.Node] = field(default_factory=dict)


class JavaScope:
    def __init__(self, root: ts.Node, known_classes: frozenset[str]) -> None:
        self.root = root
        self.known = known_classes
        self.single: dict[str, str] = {}
        self.on_demand: list[str] = ["java.lang"]
        self.fields: dict[str, list[ts.Node | None]] = {}
        self.final_fields: set[str] = set()
        #: Names passed directly as a method argument somewhere in the file.
        self.escaped: set[str] = set()
        self._locals: dict[int, _Locals] = {}
        #: Method name -> argument lists of unqualified or ``this.`` calls.
        self.calls: dict[str, list[list[ts.Node]]] = {}
        #: Method name -> declarations; names used as method references.
        self.methods: dict[str, list[ts.Node]] = {}
        self.referenced: set[str] = set()
        self._build()

    # ------------------------------------------------------------------ build
    def _build(self) -> None:
        for node in iter_nodes(self.root):
            t = node.type
            if t == "import_declaration":
                self._import(node)
            elif t == "method_declaration":
                self.methods.setdefault(text(node.child_by_field_name("name")), []).append(node)
            elif t == "method_reference" and node.named_children:
                self.referenced.add(text(node.named_children[-1]))
            elif t == "method_invocation":
                obj = node.child_by_field_name("object")
                args = node.child_by_field_name("arguments")
                if (obj is None or obj.type == "this") and args is not None:
                    name = text(node.child_by_field_name("name"))
                    self.calls.setdefault(name, []).append(list(args.named_children))
            elif (
                t == "argument_list"
                and node.parent is not None
                and node.parent.type == "method_invocation"
            ):
                self.escaped.update(text(a) for a in node.named_children if a.type == "identifier")
            elif t == "field_declaration":
                final = any(
                    c.type == "modifiers" and "final" in text(c).split() for c in node.children
                )
                for name, value in _declarators(node):
                    self.fields.setdefault(name, []).append(value)
                    if final:
                        self.final_fields.add(name)
            elif t == "local_variable_declaration":
                loc = self._method_locals(node)
                for name, value in _declarators(node):
                    loc.values.setdefault(name, []).append(value)
                    loc.decls.setdefault(name, node)
            elif t in {"assignment_expression", "update_expression"}:
                target = node.child_by_field_name("left") or (
                    node.named_children[0] if node.named_children else None
                )
                assigned = _assigned_name(target)
                if assigned is None:
                    continue
                value = node.child_by_field_name("right") if t == "assignment_expression" else None
                op = node.child_by_field_name("operator")
                if op is not None and text(op) != "=":
                    value = None  # compound assignment: not a single literal value
                loc = self._method_locals(node)
                if assigned in loc.values:
                    loc.values[assigned].append(value)
                else:
                    self.fields.setdefault(assigned, []).append(value)

    def _method_locals(self, node: ts.Node) -> _Locals:
        m = enclosing_method(node)
        key = m.id if m is not None else -1
        return self._locals.setdefault(key, _Locals())

    def _import(self, node: ts.Node) -> None:
        if any(c.type == "static" for c in node.children):
            return
        name_node = next(
            (c for c in node.children if c.type in {"scoped_identifier", "identifier"}), None
        )
        name = dotted(name_node)
        if not name:
            return
        if any(c.type == "asterisk" for c in node.children):
            self.on_demand.append(name)
        else:
            self.single[name.rsplit(".", 1)[-1]] = name

    # ------------------------------------------------------------------ types
    def resolve_type(self, name: str | None, at: ts.Node | None = None) -> str | None:
        """Fully qualified class name for a type or class reference, if known."""
        if not name:
            return None
        if "." in name:
            first, rest = name.split(".", 1)
            if first in self.single:  # Outer.Inner via an imported outer class
                return f"{self.single[first]}.{rest}"
            return name if first[:1].islower() else None
        if at is not None and self.is_variable(name, at):
            return None
        if name in self.single:
            return self.single[name]
        for pkg in self.on_demand:
            cand = f"{pkg}.{name}"
            if cand in self.known:
                return cand
        return None

    def is_variable(self, name: str, at: ts.Node) -> bool:
        m = enclosing_method(at)
        loc = self._locals.get(m.id if m is not None else -1)
        if loc is not None and name in loc.values:
            return True
        if m is not None:
            params = m.child_by_field_name("parameters")
            if params is not None and any(
                text(p.child_by_field_name("name")) == name for p in params.named_children
            ):
                return True
        return name in self.fields

    # ------------------------------------------------------------------ values
    def value(
        self, node: ts.Node | None, depth: int = 0, seen: frozenset[str] = frozenset()
    ) -> Result:
        if node is None or depth > _MAX_DEPTH:
            return UNRESOLVED
        t = node.type
        if t == "string_literal":
            if any(
                c.type not in {'"', "string_fragment", "escape_sequence"} for c in node.children
            ):
                return UNRESOLVED  # text block or template
            return "".join(
                text(c) for c in node.children if c.type in {"string_fragment", "escape_sequence"}
            ), _L
        if t in {"decimal_integer_literal", "hex_integer_literal", "octal_integer_literal"}:
            raw = text(node).replace("_", "").rstrip("lL")
            try:
                return int(raw, 8) if t == "octal_integer_literal" else int(raw, 0), _L
            except ValueError:
                return UNRESOLVED
        if t == "parenthesized_expression":
            return self.value(
                node.named_children[0] if node.named_children else None, depth + 1, seen
            )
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
        if t == "identifier":
            return self._name(text(node), node, depth, seen)
        if t == "field_access":
            obj = node.child_by_field_name("object")
            fld = text(node.child_by_field_name("field"))
            if obj is not None and (
                obj.type == "this" or (obj.type == "identifier" and text(obj)[:1].isupper())
            ):
                return self._field(fld, depth, seen)
            return UNRESOLVED
        if t == "object_creation_expression":
            typ = (dotted(node.child_by_field_name("type")) or "").rsplit(".", 1)[-1]
            args = node.child_by_field_name("arguments")
            pos = SPEC_VALUE_ARG.get(typ)
            if pos is not None and args is not None and pos < len(args.named_children):
                return self.value(args.named_children[pos], depth + 1, seen)
            return UNRESOLVED
        if t in {"array_creation_expression", "array_initializer"}:
            init = node if t == "array_initializer" else node.child_by_field_name("value")
            if init is None:  # new byte[16]: all zeros unless something fills it
                return ZERO_BYTES, _L
            vals = [self.value(c, depth + 1, seen) for c in init.named_children]
            return (LITERAL_BYTES, _L) if all(s is not _U for _, s in vals) else UNRESOLVED
        if t == "method_invocation":
            name = text(node.child_by_field_name("name"))
            obj = node.child_by_field_name("object")
            if name == "getBytes" and obj is not None:
                _, s = self.value(obj, depth + 1, seen)
                return (LITERAL_BYTES, s) if s is not _U else UNRESOLVED
        return UNRESOLVED

    def _name(self, name: str, at: ts.Node, depth: int, seen: frozenset[str]) -> Result:
        if name in seen:
            return UNRESOLVED
        m = enclosing_method(at)
        loc = self._locals.get(m.id if m is not None else -1)
        if loc is not None and name in loc.values:
            vals = loc.values[name]
            if len(vals) != 1 or vals[0] is None:
                return UNRESOLVED
            v, s = self.value(vals[0], depth + 1, seen | {name})
            if v == ZERO_BYTES and name in self.escaped:
                return UNRESOLVED
            return (v, _C) if s is not _U else UNRESOLVED
        if m is not None and m.type == "method_declaration":
            index = _param_index(m, name)
            if index is not None:
                return self._param(m, index, depth, seen | {name})
        return self._field(name, depth, seen)

    def _param(self, method: ts.Node, index: int, depth: int, seen: frozenset[str]) -> Result:
        """A private method's parameter, when every call in the file agrees."""
        mods = next((c for c in method.children if c.type == "modifiers"), None)
        if mods is None or "private" not in text(mods).split():
            return UNRESOLVED
        name = text(method.child_by_field_name("name"))
        arity = _arity(method)
        if arity is None or name in self.referenced:
            return UNRESOLVED
        if sum(1 for d in self.methods.get(name, ()) if _arity(d) == arity) != 1:
            return UNRESOLVED  # overloads of the same arity: calls are ambiguous
        sites = [a for a in self.calls.get(name, ()) if len(a) == arity]
        if not sites:
            return UNRESOLVED
        found: set[Value] = set()
        for argv in sites:
            v, s = self.value(argv[index], depth + 1, seen)
            if s is _U or v == ZERO_BYTES:
                return UNRESOLVED
            found.add(v)
        return (found.pop(), _C) if len(found) == 1 else UNRESOLVED

    def alternatives(self, node: ts.Node | None, depth: int = 0) -> list[Value]:
        """Possible constant values when ``value`` cannot pick one; [] when unknown."""
        if node is None or depth > _MAX_DEPTH:
            return []
        if node.type == "parenthesized_expression" and node.named_children:
            return self.alternatives(node.named_children[0], depth + 1)
        if node.type == "ternary_expression":
            out: list[Value] = []
            for part in ("consequence", "alternative"):
                branch = node.child_by_field_name(part)
                v, s = self.value(branch, depth + 1)
                vals = [v] if s is not _U else self.alternatives(branch, depth + 1)
                if not vals:
                    return []
                out.extend(x for x in vals if x not in out)
            return out
        if node.type != "identifier":
            return []
        name = text(node)
        m = enclosing_method(node)
        loc = self._locals.get(m.id if m is not None else -1)
        if loc is None or name not in loc.values or name not in loc.decls:
            return []
        decl = loc.decls[name]
        out = []
        for i, val in enumerate(loc.values[name]):
            if val is None:
                if i == 0:
                    continue  # declared without an initializer
                return []  # compound assignment or increment
            if val.start_byte > node.start_byte:
                if _shared_loop(val, node):
                    return []  # a later assignment reaches the use on the next iteration
                continue  # assigned after this use
            if i > 0 and not _inside_branch(val, decl):
                return []  # unconditional overwrite: needs flow analysis
            v, s = self.value(val, depth + 1, frozenset({name}))
            if s is _U or v == ZERO_BYTES:
                return []
            if v not in out:
                out.append(v)
        return out

    def _field(self, name: str, depth: int, seen: frozenset[str]) -> Result:
        vals = self.fields.get(name)
        if name in seen or not vals or len(vals) != 1 or vals[0] is None:
            return UNRESOLVED
        if name not in self.final_fields:
            return UNRESOLVED
        v, s = self.value(vals[0], depth + 1, seen | {name})
        if v == ZERO_BYTES and name in self.escaped:
            return UNRESOLVED
        return (v, _C) if s is not _U else UNRESOLVED


def _param_index(method: ts.Node, name: str) -> int | None:
    params = method.child_by_field_name("parameters")
    if params is None:
        return None
    for i, p in enumerate(c for c in params.named_children if c.type == "formal_parameter"):
        if text(p.child_by_field_name("name")) == name:
            return i
    return None


def _arity(method: ts.Node) -> int | None:
    """Number of formal parameters; None for varargs (calls cannot be matched)."""
    params = method.child_by_field_name("parameters")
    if params is None:
        return 0
    if any(c.type == "spread_parameter" for c in params.named_children):
        return None
    return sum(1 for c in params.named_children if c.type == "formal_parameter")


_LOOP_TYPES = frozenset(
    {"for_statement", "enhanced_for_statement", "while_statement", "do_statement"}
)


def _shared_loop(a: ts.Node, b: ts.Node) -> bool:
    cur = a.parent
    while cur is not None:
        if cur.type in _LOOP_TYPES and cur.start_byte <= b.start_byte < cur.end_byte:
            return True
        cur = cur.parent
    return False


def _inside_branch(node: ts.Node, decl: ts.Node) -> bool:
    """True when a branch statement lies between ``node`` and the declaration's block."""
    stop = decl.parent
    cur = node.parent
    while cur is not None and cur != stop:
        if cur.type in _BRANCH_TYPES:
            return True
        cur = cur.parent
    return False


def _declarators(node: ts.Node) -> Iterator[tuple[str, ts.Node | None]]:
    for d in node.children_by_field_name("declarator"):
        yield text(d.child_by_field_name("name")), d.child_by_field_name("value")


def _assigned_name(target: ts.Node | None) -> str | None:
    if target is None:
        return None
    if target.type == "identifier":
        return text(target)
    if target.type == "field_access":
        obj = target.child_by_field_name("object")
        if obj is not None and obj.type == "this":
            return text(target.child_by_field_name("field"))
    return None
