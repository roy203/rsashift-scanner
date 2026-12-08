"""Python analyzer: API-signature matching over resolved call targets (design 4.3).

Passes over one module's CST:

1. Import/alias resolution (``resolve.ModuleScope``).
2. Direct matches: calls and attribute references whose resolved qualified
   name appears in a rule. Arguments are resolved by ``values.ValueResolver``.
3. One-hop wrappers: a module-level function that forwards one of its
   parameters into a matched call. Its call sites are reported with evidence
   ``wrapper-call`` and arguments resolved at the call site.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.analyzers.python.parse import count_errors, iter_nodes, parse, text
from rsashift.analyzers.python.resolve import ModuleScope, Resolved
from rsashift.analyzers.python.values import (
    UNRESOLVED,
    Ref,
    Result,
    Value,
    ValueResolver,
    worst,
)
from rsashift.models import (
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Location,
    ParamResolution,
    ParamValue,
    Primitive,
    RawDetection,
    ScanUnit,
)
from rsashift.rules import Rule
from rsashift.suppressions import inline_from_tree

DYNAMIC_RULE_ID = "RS-PY-DYNAMIC-ACCESS"
_DEF_TYPES = {"function_definition", "class_definition"}
_U = ParamResolution.UNRESOLVED

#: Look up an argument slot by (position, keyword): a resolved value, or None
#: when the argument is definitely absent.
Lookup = Callable[[int | None, str | None], Result | None]


class _Absent:
    pass


class _Unknown:
    pass


ABSENT = _Absent()
UNKNOWN = _Unknown()
ArgNode = ts.Node | _Absent | _Unknown


@dataclass(frozen=True)
class _Index:
    calls: dict[str, tuple[Rule, ...]]
    attributes: dict[str, tuple[Rule, ...]]
    #: Module prefixes that any rule targets, for dynamic-access detection.
    prefixes: frozenset[str]
    dynamic: Rule | None


@dataclass(frozen=True)
class _Wrapper:
    name: str
    #: Parameter names; position in the tuple is the positional index, or None
    #: for keyword-only parameters.
    params: tuple[tuple[str, int | None, ts.Node | None], ...]
    rule: Rule
    inner: ts.Node
    resolved: Resolved


def _index(rules: tuple[Rule, ...]) -> _Index:
    calls: dict[str, list[Rule]] = {}
    attrs: dict[str, list[Rule]] = {}
    prefixes: set[str] = set()
    dynamic = None
    for r in rules:
        if r.id == DYNAMIC_RULE_ID:
            dynamic = r
        for c in r.match.calls:
            calls.setdefault(c, []).append(r)
        for a in r.match.attributes:
            attrs.setdefault(a, []).append(r)
        for q in (*r.match.calls, *r.match.attributes):
            parts = q.split(".")
            prefixes.update(".".join(parts[:i]) for i in range(1, len(parts)))
    return _Index(
        {k: tuple(v) for k, v in calls.items()},
        {k: tuple(v) for k, v in attrs.items()},
        frozenset(prefixes),
        dynamic,
    )


def _symbol(node: ts.Node) -> str | None:
    names: list[str] = []
    p = node.parent
    while p is not None:
        if p.type in _DEF_TYPES:
            names.append(text(p.child_by_field_name("name")))
        p = p.parent
    return ".".join(reversed(names)) or None


def find_arg(
    call: ts.Node, position: int | None, keyword: str | None, values: ValueResolver
) -> ArgNode:
    """Locate an argument; UNKNOWN when ``*``/``**`` expansion hides it."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return ABSENT
    positional: list[ts.Node] = []
    positional_open = True
    hidden = False
    for a in args.named_children:
        if a.type == "keyword_argument":
            if keyword and text(a.child_by_field_name("name")) == keyword:
                return a.child_by_field_name("value") or UNKNOWN
        elif a.type == "dictionary_splat":
            inner = next((c for c in a.named_children if c.type != "comment"), None)
            entries = values.dict_entries(inner)
            if entries is None:
                hidden = True
            elif keyword and keyword in entries:
                return entries[keyword]
        elif a.type == "list_splat":
            positional_open = False
            hidden = True
        elif a.type != "comment" and positional_open:
            positional.append(a)
    if position is not None and position < len(positional):
        return positional[position]
    return UNKNOWN if hidden else ABSENT


def _apply_map(value: Value, mapping: dict[str, ParamValue]) -> ParamValue | None:
    """Map a resolved value through a rule's canonical-name table.

    Keys match a qualified name on its trailing dotted segments
    (``hashes.SHA1`` matches ``cryptography...hashes.SHA1``) or a literal
    string case-insensitively.
    """
    if not isinstance(value, str):
        return None
    low = value.lower()
    for key, out in mapping.items():
        k = key.lower()
        if low == k or low.endswith("." + k):
            return out
    return None


_EVIDENCE_FOR = {
    ParamResolution.LITERAL: EvidenceKind.RESOLVED_CALL_LITERAL,
    ParamResolution.CONSTANT: EvidenceKind.RESOLVED_CALL_CONSTANT,
    ParamResolution.UNRESOLVED: EvidenceKind.RESOLVED_CALL_UNRESOLVED,
}


def _direct_lookup(call: ts.Node, values: ValueResolver) -> Lookup:
    def look(position: int | None, keyword: str | None) -> Result | None:
        found = find_arg(call, position, keyword, values)
        if isinstance(found, _Absent):
            return None
        if isinstance(found, _Unknown):
            return UNRESOLVED
        return values.resolve(found)

    return look


def _wrapper_lookup(w: _Wrapper, site: ts.Node, values: ValueResolver) -> Lookup:
    names = {n: (pos, default) for n, pos, default in w.params}

    def look(position: int | None, keyword: str | None) -> Result | None:
        inner = find_arg(w.inner, position, keyword, values)
        if isinstance(inner, _Absent):
            return None
        if isinstance(inner, _Unknown):
            return UNRESOLVED
        if inner.type == "identifier" and text(inner) in names:
            pname = text(inner)
            pos, default = names[pname]
            at_site = find_arg(site, pos, pname, values)
            if isinstance(at_site, _Unknown):
                return UNRESOLVED
            if isinstance(at_site, _Absent):
                return values.resolve(default) if default is not None else UNRESOLVED
            return values.resolve(at_site)
        return values.resolve(inner)

    return look


def _function_params(fn: ts.Node) -> tuple[tuple[str, int | None, ts.Node | None], ...]:
    out: list[tuple[str, int | None, ts.Node | None]] = []
    params = fn.child_by_field_name("parameters")
    pos: int | None = 0
    for p in params.named_children if params is not None else []:
        if p.type in {"list_splat_pattern", "dictionary_splat_pattern", "keyword_separator"}:
            pos = None  # following parameters are keyword-only
            continue
        if p.type == "positional_separator":
            continue
        default = p.child_by_field_name("value")
        ident = p if p.type == "identifier" else p.child_by_field_name("name")
        if ident is None:
            ident = next((c for c in p.named_children if c.type == "identifier"), None)
        if ident is None or ident.type != "identifier":
            continue
        out.append((text(ident), pos, default))
        if pos is not None:
            pos += 1
    return tuple(out)


def _module_functions(root: ts.Node) -> Iterator[ts.Node]:
    for child in root.named_children:
        if child.type == "decorated_definition":
            child = child.child_by_field_name("definition") or child
        if child.type == "function_definition":
            yield child


def _forwarded_slots(rule: Rule) -> list[tuple[int | None, str | None]]:
    slots: list[tuple[int | None, str | None]] = []
    if rule.match.arg_values is not None:
        slots.append((rule.match.arg_values.position, rule.match.arg_values.keyword))
    slots.extend((ps.position, ps.keyword) for ps in rule.params)
    return slots


class PythonAnalyzer:
    id = "python"
    version = "0.1.0"
    kinds = frozenset({"source:python"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        tree = parse(content)
        root = tree.root_node
        scope = ModuleScope.build(root)
        values = ValueResolver(root, scope)
        idx = _index(ctx.ruleset.for_analyzer(self.id))
        lines = content.splitlines()
        out: list[RawDetection] = []
        for node in iter_nodes(root):
            out.extend(self._match_node(node, scope, values, idx, unit, lines))
        out.extend(self._wrapper_sites(root, scope, values, idx, unit, lines))
        sups = inline_from_tree(root, lines, unit.path)
        if sups:
            out = [
                d.model_copy(
                    update={"suppress": tuple(x for x in sups if x.line == d.location.line)}
                )
                for d in out
            ]
        return AnalysisResult(detections=tuple(out), parse_errors=count_errors(root))

    # ------------------------------------------------------------------ direct
    def _match_node(
        self,
        node: ts.Node,
        scope: ModuleScope,
        values: ValueResolver,
        idx: _Index,
        unit: ScanUnit,
        lines: list[bytes],
    ) -> Iterator[RawDetection]:
        if node.type == "call":
            res = scope.resolve(node.child_by_field_name("function"))
            if res is None or res.instance:
                return
            if res.dynamic:
                base = res.qualname.removesuffix(".*")
                if idx.dynamic is not None and base in idx.prefixes:
                    yield self._detect(
                        idx.dynamic, node, res, unit, lines, EvidenceKind.STRING_LITERAL
                    )
                return
            look = _direct_lookup(node, values)
            for rule in idx.calls.get(res.qualname, ()):
                det = self._call_detection(rule, node, res, look, unit, lines, None)
                if det is not None:
                    yield det
        elif node.type in {"attribute", "identifier"} and idx.attributes:
            parent = node.parent
            # Only the outermost attribute chain, and never a call target.
            if parent is not None and (
                (parent.type == "attribute" and parent.child_by_field_name("object") == node)
                or (parent.type == "call" and parent.child_by_field_name("function") == node)
            ):
                return
            if (
                node.type == "identifier"
                and parent is not None
                and parent.type
                in {"dotted_name", "aliased_import", "import_from_statement", "keyword_argument"}
            ):
                return
            res = scope.resolve(node)
            if res is None or res.dynamic or res.instance:
                return
            for rule in idx.attributes.get(res.qualname, ()):
                yield self._detect(
                    rule, node, res, unit, lines, EvidenceKind.RESOLVED_CALL_UNRESOLVED
                )

    # ------------------------------------------------------------------ wrappers
    def _wrappers(
        self, root: ts.Node, scope: ModuleScope, values: ValueResolver, idx: _Index
    ) -> dict[str, list[_Wrapper]]:
        out: dict[str, list[_Wrapper]] = {}
        for fn in _module_functions(root):
            params = _function_params(fn)
            pnames = {n for n, _, _ in params}
            body = fn.child_by_field_name("body")
            if not pnames or body is None:
                continue
            name = text(fn.child_by_field_name("name"))
            for node in iter_nodes(body):
                if node.type != "call":
                    continue
                res = scope.resolve(node.child_by_field_name("function"))
                if res is None or res.dynamic or res.instance:
                    continue
                for rule in idx.calls.get(res.qualname, ()):
                    forwards = any(
                        isinstance(a, ts.Node) and a.type == "identifier" and text(a) in pnames
                        for a in (find_arg(node, p, k, values) for p, k in _forwarded_slots(rule))
                    )
                    if forwards:
                        out.setdefault(name, []).append(_Wrapper(name, params, rule, node, res))
        return out

    def _wrapper_sites(
        self,
        root: ts.Node,
        scope: ModuleScope,
        values: ValueResolver,
        idx: _Index,
        unit: ScanUnit,
        lines: list[bytes],
    ) -> Iterator[RawDetection]:
        wrappers = self._wrappers(root, scope, values, idx)
        if not wrappers:
            return
        for node in iter_nodes(root):
            if node.type != "call":
                continue
            fn = node.child_by_field_name("function")
            if fn is None or fn.type != "identifier" or text(fn) not in wrappers:
                continue
            if scope.resolve(fn) is not None:
                continue  # the name is an import here, not the local wrapper
            for w in wrappers[text(fn)]:
                det = self._call_detection(
                    w.rule,
                    node,
                    w.resolved,
                    _wrapper_lookup(w, node, values),
                    unit,
                    lines,
                    EvidenceKind.WRAPPER_CALL,
                )
                if det is not None:
                    yield det

    # ------------------------------------------------------------------ build
    def _call_detection(
        self,
        rule: Rule,
        call: ts.Node,
        res: Resolved,
        look: Lookup,
        unit: ScanUnit,
        lines: list[bytes],
        kind: EvidenceKind | None,
    ) -> RawDetection | None:
        params: dict[str, ParamValue] = {}
        resolution: dict[str, ParamResolution] = {}
        primitive = None
        functions = None
        spec = rule.match.arg_values
        if spec is not None:
            sel_val, sel_status = look(spec.position, spec.keyword) or UNRESOLVED
            if sel_status is _U or not isinstance(sel_val, str) or isinstance(sel_val, Ref):
                # Selector unknown: report the call without guessing the primitive.
                resolution["selector"] = _U
            else:
                ov = {k.lower(): v for k, v in spec.values.items()}.get(sel_val.lower())
                if ov is None:
                    return None
                primitive, functions = ov.primitive, ov.functions
                params.update(ov.params)
                resolution["selector"] = sel_status
        for ps in rule.params:
            found = look(ps.position, ps.keyword)
            if found is None:
                continue
            value, status = found
            if status is not _U and ps.map:
                mapped = _apply_map(value, ps.map)
                value, status = (mapped, status) if mapped is not None else UNRESOLVED
            elif isinstance(value, Ref):
                value, status = UNRESOLVED  # a reference is not a parameter value
            if status is not _U and ps.presence is not None:
                value = ps.presence
            if ps.name in resolution and status is _U:
                continue  # an alternative slot for this name already decided it
            resolution[ps.name] = status
            if status is not _U:
                params[ps.name] = value
        if kind is None:
            kind = (
                _EVIDENCE_FOR[worst(*resolution.values())]
                if resolution
                else EvidenceKind.RESOLVED_CALL_UNRESOLVED
            )
        return self._detect(
            rule,
            call,
            res,
            unit,
            lines,
            kind,
            primitive=primitive,
            functions=functions,
            extra_params=params,
            resolution=resolution,
        )

    def _detect(
        self,
        rule: Rule,
        node: ts.Node,
        res: Resolved,
        unit: ScanUnit,
        lines: list[bytes],
        kind: EvidenceKind,
        *,
        primitive: Primitive | None = None,
        functions: tuple[CryptoFunction, ...] | None = None,
        extra_params: dict[str, ParamValue] | None = None,
        resolution: dict[str, ParamResolution] | None = None,
    ) -> RawDetection:
        line = node.start_point[0] + 1
        raw = lines[line - 1] if line - 1 < len(lines) else b""
        snippet = raw.decode("utf-8", "replace").strip()[:160] or None
        return RawDetection(
            analyzer_id=self.id,
            rule_id=rule.id,
            asset_type=rule.asset.asset_type,
            primitive=primitive or rule.asset.primitive,
            functions=functions if functions is not None else rule.asset.functions,
            params={**rule.asset.params, **(extra_params or {})},
            library=rule.asset.library,
            location=Location(
                path=unit.path,
                line=line,
                column=node.start_point[1] + 1,
                end_line=node.end_point[0] + 1,
                end_column=node.end_point[1] + 1,
            ),
            symbol=_symbol(node),
            evidence=Evidence(
                kind=kind,
                api=res.qualname,
                rule_id=rule.id,
                resolution=resolution or {},
                snippet=snippet,
            ),
            context_tags=unit.tags,
            blob_sha=unit.blob_sha,
        )
