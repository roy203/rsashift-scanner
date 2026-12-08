"""Java analyzer: JCA, JSSE and BouncyCastle API matching (design 4.3, FR-22).

Rules name Java APIs by fully qualified class plus member:

* ``javax.crypto.Cipher.getInstance``: a static factory call;
* ``java.security.SecureRandom.<init>``: a constructor (``new``).

The algorithm string selects the asset through ``match.arg_values``. A
three-part JCA transformation such as ``AES/ECB/PKCS5Padding`` is split:
the algorithm selects the asset, the mode is recorded for block ciphers only,
and the padding is normalised. A parameter whose ``keyword`` is set names an
instance method on the object the factory returned (for example
``initialize`` or ``init``). Calls to that method on the same variable fill
in the parameter at ``position``, e.g.
``KeyPairGenerator kpg = ...getInstance("RSA"); kpg.initialize(SIZE)``.
Numeric parameters (``key_size``, ``iterations``) accept only integers;
other parameters accept only strings.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache

import tree_sitter as ts
import tree_sitter_java as tsj

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.analyzers.java.scope import (
    UNRESOLVED,
    JavaScope,
    dotted,
    enclosing_method,
    worst,
)
from rsashift.analyzers.python.parse import count_errors, iter_nodes, text
from rsashift.models import (
    Evidence,
    EvidenceKind,
    Location,
    ParamResolution,
    ParamValue,
    Primitive,
    RawDetection,
    ScanUnit,
)
from rsashift.rules import ParamSpec, Rule
from rsashift.suppressions import inline_from_tree

_U = ParamResolution.UNRESOLVED
_C = ParamResolution.CONSTANT
_CTOR = "<init>"
_NUMERIC = {"key_size", "iterations"}
_BLOCK = {Primitive.AES, Primitive.DES, Primitive.TDEA, Primitive.BLOWFISH}
_EVIDENCE_FOR = {
    ParamResolution.LITERAL: EvidenceKind.RESOLVED_CALL_LITERAL,
    ParamResolution.CONSTANT: EvidenceKind.RESOLVED_CALL_CONSTANT,
    ParamResolution.UNRESOLVED: EvidenceKind.RESOLVED_CALL_UNRESOLVED,
}
_PADDING = {
    "nopadding": "none",
    "pkcs5padding": "PKCS5",
    "pkcs7padding": "PKCS7",
    "pkcs1padding": "PKCS1v15",
    "iso10126padding": "ISO10126",
}
COMMENT_TYPES = frozenset({"line_comment", "block_comment"})


@cache
def _parser() -> ts.Parser:
    return ts.Parser(ts.Language(tsj.language()))


def parse(content: bytes) -> ts.Tree:
    return _parser().parse(content)


def _padding(seg: str) -> str:
    low = seg.lower()
    if low.startswith("oaep"):
        return "OAEP"
    return _PADDING.get(low, seg)


@dataclass
class _Pending:
    rule: Rule
    node: ts.Node
    api: str
    primitive: Primitive | None
    functions: tuple[str, ...] | None
    params: dict[str, ParamValue] = field(default_factory=dict)
    resolution: dict[str, ParamResolution] = field(default_factory=dict)


def _accepts(ps: ParamSpec, value: object) -> bool:
    if ps.presence is not None:
        return True
    if ps.name in _NUMERIC:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str)


class JavaAnalyzer:
    id = "java"
    version = "0.1.0"
    kinds = frozenset({"source:java"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        tree = parse(content)
        root = tree.root_node
        rules = ctx.ruleset.for_analyzer(self.id)
        index: dict[str, list[Rule]] = {}
        for r in rules:
            for c in r.match.calls:
                index.setdefault(c, []).append(r)
        known = frozenset(c.rsplit(".", 1)[0] for c in index)
        scope = JavaScope(root, known)
        pending: list[_Pending] = []
        #: (method id or -1, variable name) -> detections created by its initializer
        bound: dict[tuple[int, str], list[_Pending]] = {}
        for node in iter_nodes(root):
            if node.type in {"method_invocation", "object_creation_expression"}:
                made = list(self._match(node, scope, index))
                pending.extend(made)
                if made:
                    var = _bound_variable(node)
                    if var is not None:
                        bound[_key(node, var, scope)] = made
                elif node.type == "method_invocation":
                    self._update(node, scope, bound)
        lines = content.splitlines()
        out = [self._finish(p, unit, lines) for p in pending]
        sups = inline_from_tree(root, lines, unit.path, comment_types=COMMENT_TYPES)
        if sups:
            out = [
                d.model_copy(
                    update={"suppress": tuple(x for x in sups if x.line == d.location.line)}
                )
                for d in out
            ]
        return AnalysisResult(detections=tuple(out), parse_errors=count_errors(root))

    # ------------------------------------------------------------------ match
    def _match(
        self, node: ts.Node, scope: JavaScope, index: dict[str, list[Rule]]
    ) -> Iterator[_Pending]:
        if node.type == "object_creation_expression":
            cls = scope.resolve_type(dotted(node.child_by_field_name("type")))
            api = f"{cls}.{_CTOR}" if cls else None
        else:
            obj = node.child_by_field_name("object")
            if obj is None:
                return
            cls = scope.resolve_type(dotted(obj), node)
            api = f"{cls}.{text(node.child_by_field_name('name'))}" if cls else None
        if api is None:
            return
        args = node.child_by_field_name("arguments")
        argv = list(args.named_children) if args is not None else []
        for rule in index.get(api, ()):
            for p in self._selectors(rule, node, api, argv, scope):
                for ps in rule.params:
                    if ps.keyword is None:
                        self._apply(p, ps, argv, scope)
                yield p

    def _selectors(
        self, rule: Rule, node: ts.Node, api: str, argv: list[ts.Node], scope: JavaScope
    ) -> list[_Pending]:
        """One detection per possible selector value (each branch of a conditional)."""
        spec = rule.match.arg_values
        pos = (spec.position or 0) if spec is not None else 0
        if spec is not None and pos < len(argv) and scope.value(argv[pos])[1] is _U:
            alts = [a for a in scope.alternatives(argv[pos]) if isinstance(a, str)]
            if alts:
                made = (self._selector(rule, node, api, argv, scope, (a, _C)) for a in alts)
                return [p for p in made if p is not None]
        p = self._selector(rule, node, api, argv, scope)
        return [p] if p is not None else []

    def _selector(
        self,
        rule: Rule,
        node: ts.Node,
        api: str,
        argv: list[ts.Node],
        scope: JavaScope,
        given: tuple[object, ParamResolution] | None = None,
    ) -> _Pending | None:
        p = _Pending(rule, node, api, None, None)
        spec = rule.match.arg_values
        if spec is None:
            return p
        pos = spec.position or 0
        if given is not None:
            value, status = given
        else:
            value, status = scope.value(argv[pos]) if pos < len(argv) else UNRESOLVED
        if status is _U or not isinstance(value, str):
            p.resolution["selector"] = _U
            return p
        parts = value.split("/")
        alg = parts[0] if len(parts) == 3 else value
        ov = {k.lower(): v for k, v in spec.values.items()}.get(alg.lower())
        if ov is None:
            return None
        p.primitive, p.functions = ov.primitive, ov.functions
        p.params.update(ov.params)
        p.resolution["selector"] = status
        primitive = ov.primitive or rule.asset.primitive
        if len(parts) == 3:
            p.params.pop("mode", None)  # an explicit transformation replaces the provider default
            if primitive in _BLOCK:
                p.params["mode"] = parts[1].upper()
            p.params["padding"] = _padding(parts[2])
        return p

    def _apply(self, p: _Pending, ps: ParamSpec, argv: list[ts.Node], scope: JavaScope) -> None:
        pos = ps.position or 0
        if pos >= len(argv):
            return
        value: ParamValue | None
        value, status = scope.value(argv[pos])
        if status is not _U and not _accepts(ps, value):
            return  # e.g. a curve name offered to key_size: not this parameter
        if status is not _U and ps.map:
            mapped = next(
                (
                    out
                    for k, out in ps.map.items()
                    if isinstance(value, str) and value.lower() == k.lower()
                ),
                None,
            )
            value, status = (mapped, status) if mapped is not None else UNRESOLVED
        if status is not _U and ps.presence is not None:
            value = ps.presence
        if ps.name in p.resolution and status is _U:
            return
        p.resolution[ps.name] = status
        if status is not _U and value is not None:
            p.params[ps.name] = value

    def _update(
        self, node: ts.Node, scope: JavaScope, bound: dict[tuple[int, str], list[_Pending]]
    ) -> None:
        obj = node.child_by_field_name("object")
        var = _variable_name(obj)
        if var is None:
            return
        made = bound.get(_key(node, var, scope))
        if not made:
            return
        method = text(node.child_by_field_name("name"))
        args = node.child_by_field_name("arguments")
        argv = list(args.named_children) if args is not None else []
        for p in made:
            for ps in p.rule.params:
                if ps.keyword == method:
                    self._apply(p, ps, argv, scope)

    # ------------------------------------------------------------------ build
    def _finish(self, p: _Pending, unit: ScanUnit, lines: list[bytes]) -> RawDetection:
        node = p.node
        line = node.start_point[0] + 1
        raw = lines[line - 1] if line - 1 < len(lines) else b""
        snippet = raw.decode("utf-8", "replace").strip()[:160] or None
        kind = (
            _EVIDENCE_FOR[worst(*p.resolution.values())]
            if p.resolution
            else (
                EvidenceKind.RESOLVED_CALL_LITERAL
                if p.rule.match.arg_values is None and not p.rule.params
                else EvidenceKind.RESOLVED_CALL_UNRESOLVED
            )
        )
        rule = p.rule
        return RawDetection(
            analyzer_id=self.id,
            rule_id=rule.id,
            asset_type=rule.asset.asset_type,
            primitive=p.primitive or rule.asset.primitive,
            functions=tuple(p.functions) if p.functions is not None else rule.asset.functions,
            params={**rule.asset.params, **p.params},
            library=rule.asset.library,
            location=Location(
                path=unit.path,
                line=line,
                column=node.start_point[1] + 1,
                end_line=node.end_point[0] + 1,
                end_column=node.end_point[1] + 1,
            ),
            symbol=p.api.rsplit(".", 2)[-2] if p.api.endswith(_CTOR) else p.api.rsplit(".", 1)[-1],
            evidence=Evidence(
                kind=kind, api=p.api, rule_id=rule.id, resolution=p.resolution, snippet=snippet
            ),
            context_tags=unit.tags,
            blob_sha=unit.blob_sha,
        )


def _variable_name(node: ts.Node | None) -> str | None:
    if node is None:
        return None
    if node.type == "identifier":
        return text(node)
    if node.type == "field_access":
        obj = node.child_by_field_name("object")
        if obj is not None and obj.type == "this":
            return text(node.child_by_field_name("field"))
    return None


def _bound_variable(call: ts.Node) -> str | None:
    """The variable a factory result is stored in: ``T x = call`` or ``x = call``."""
    parent = call.parent
    if parent is None:
        return None
    if parent.type == "variable_declarator" and parent.child_by_field_name("value") == call:
        return text(parent.child_by_field_name("name"))
    if parent.type == "assignment_expression" and parent.child_by_field_name("right") == call:
        return _variable_name(parent.child_by_field_name("left"))
    return None


def _key(node: ts.Node, var: str, scope: JavaScope) -> tuple[int, str]:
    m = enclosing_method(node)
    local = m is not None and scope.is_variable(var, node) and var not in scope.fields
    return (m.id if local and m is not None else -1, var)
