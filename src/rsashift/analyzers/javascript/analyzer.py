"""JavaScript/TypeScript analyzer: Node crypto, WebCrypto, tls and npm crypto libraries.

Rules name APIs by module plus member path, e.g. ``crypto.createCipheriv``,
``crypto.subtle.generateKey``, ``node-forge.pki.rsa.generateKeyPair`` or
``@noble/curves/ed25519.ed25519.sign``. An argument slot is
``(position, keyword)``. If the argument at ``position`` is an object literal
(directly or through a constant), ``keyword`` names its property; otherwise the
argument itself is the value. So WebCrypto ``{name: 'RSA-OAEP',
modulusLength: 2048}`` and a plain ``'SHA-256'`` both work. A property whose
value is ``{name: '...'}`` (WebCrypto ``hash``) evaluates to that name.
Numeric parameters accept only integers; other parameters accept only strings.
``null``/``undefined`` count as absent.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache

import tree_sitter as ts
import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.analyzers.javascript.scope import UNRESOLVED, JsScope, Result, unwrap, worst
from rsashift.analyzers.python.parse import count_errors, iter_nodes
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
from rsashift.rules import ParamSpec, Rule
from rsashift.suppressions import inline_from_tree

_U = ParamResolution.UNRESOLVED
_C = ParamResolution.CONSTANT
_NUMERIC = {"key_size", "iterations"}
_EVIDENCE_FOR = {
    ParamResolution.LITERAL: EvidenceKind.RESOLVED_CALL_LITERAL,
    ParamResolution.CONSTANT: EvidenceKind.RESOLVED_CALL_CONSTANT,
    ParamResolution.UNRESOLVED: EvidenceKind.RESOLVED_CALL_UNRESOLVED,
}


@cache
def _parser(lang: str) -> ts.Parser:
    if lang == "tsx":
        return ts.Parser(ts.Language(tsts.language_tsx()))
    if lang == "typescript":
        return ts.Parser(ts.Language(tsts.language_typescript()))
    return ts.Parser(ts.Language(tsjs.language()))


def grammar_for(path: str) -> str:
    low = path.lower()
    if low.endswith(".tsx"):
        return "tsx"
    if low.endswith((".ts", ".mts", ".cts")):
        return "typescript"
    return "javascript"


@dataclass
class _Pending:
    rule: Rule
    node: ts.Node
    api: str
    primitive: Primitive | None = None
    functions: tuple[CryptoFunction, ...] | None = None
    params: dict[str, ParamValue] = field(default_factory=dict)
    resolution: dict[str, ParamResolution] = field(default_factory=dict)


def _accepts(ps: ParamSpec, value: object) -> bool:
    if value is None:
        return False
    if ps.presence is not None:
        return True
    if ps.name in _NUMERIC:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str)


class JsAnalyzer:
    id = "javascript"
    version = "0.1.0"
    kinds = frozenset({"source:javascript", "source:typescript"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        root = _parser(grammar_for(unit.path)).parse(content).root_node
        index: dict[str, list[Rule]] = {}
        for r in ctx.ruleset.for_analyzer(self.id):
            for c in r.match.calls:
                index.setdefault(c, []).append(r)
        scope = JsScope(root)
        lines = content.splitlines()
        out = [self._finish(p, unit, lines) for p in self._matches(root, scope, index)]
        sups = inline_from_tree(root, lines, unit.path)
        if sups:
            out = [
                d.model_copy(
                    update={"suppress": tuple(x for x in sups if x.line == d.location.line)}
                )
                for d in out
            ]
        return AnalysisResult(detections=tuple(out), parse_errors=count_errors(root))

    def _matches(
        self, root: ts.Node, scope: JsScope, index: dict[str, list[Rule]]
    ) -> Iterator[_Pending]:
        for node in iter_nodes(root):
            if node.type != "call_expression":
                continue
            api = scope.qualname(node.child_by_field_name("function"))
            if api is None or api not in index:
                continue
            args = node.child_by_field_name("arguments")
            argv = (
                [a for a in args.named_children if a.type != "comment"] if args is not None else []
            )
            for rule in index[api]:
                for p in self._selectors(rule, node, api, argv, scope):
                    for ps in rule.params:
                        self._apply(p, ps, argv, scope)
                    yield p

    def _slot(
        self, argv: list[ts.Node], position: int | None, keyword: str | None, scope: JsScope
    ) -> Result | None:
        """Resolve an argument slot; None when the argument or property is absent."""
        pos = position or 0
        if pos >= len(argv):
            return None
        arg = argv[pos]
        props = scope.props(arg)
        if props is not None:
            if keyword is None:
                return UNRESOLVED
            if keyword not in props:
                return None
            target = props[keyword]
            nested = scope.props(target)
            if nested is not None:
                return scope.value(nested["name"]) if "name" in nested else UNRESOLVED
            return scope.value(target)
        inner = unwrap(arg)
        if inner is not None and inner.type in {
            "arrow_function",
            "function_expression",
            "function",
        }:
            return None  # a callback in an optional slot
        return scope.value(arg)

    def _selectors(
        self, rule: Rule, node: ts.Node, api: str, argv: list[ts.Node], scope: JsScope
    ) -> list[_Pending]:
        """One pending detection, or one per constant branch of a conditional selector."""
        spec = rule.match.arg_values
        if spec is None:
            return [_Pending(rule, node, api)]
        found = self._slot(argv, spec.position, spec.keyword, scope)
        value, status = found if found is not None else UNRESOLVED
        if status is _U and spec.keyword is None and (spec.position or 0) < len(argv):
            alts = scope.alternatives(argv[spec.position or 0])
            if alts and all(s is not _U and isinstance(v, str) for v, s in alts):
                out: list[_Pending] = []
                for v in dict.fromkeys(str(v).lower() for v, _ in alts):
                    p = self._selector(rule, node, api, (v, _C))
                    if p is not None:
                        out.append(p)
                return out
        p = self._selector(rule, node, api, (value, status))
        return [p] if p is not None else []

    def _selector(self, rule: Rule, node: ts.Node, api: str, found: Result) -> _Pending | None:
        p = _Pending(rule, node, api)
        spec = rule.match.arg_values
        assert spec is not None
        value, status = found
        if status is _U or not isinstance(value, str):
            p.resolution["selector"] = _U
            return p
        ov = {k.lower(): v for k, v in spec.values.items()}.get(value.lower())
        if ov is None:
            return None
        p.primitive, p.functions = ov.primitive, ov.functions
        p.params.update(ov.params)
        p.resolution["selector"] = status
        return p

    def _apply(self, p: _Pending, ps: ParamSpec, argv: list[ts.Node], scope: JsScope) -> None:
        found = self._slot(argv, ps.position, ps.keyword, scope)
        if found is None:
            return
        value: ParamValue | None
        value, status = found
        if status is not _U and value is None:
            return  # null / undefined: absent
        if status is not _U and not _accepts(ps, value):
            return
        if status is not _U and ps.map:
            low = str(value).lower()
            mapped = next((out for k, out in ps.map.items() if k.lower() == low), None)
            value, status = (mapped, status) if mapped is not None else UNRESOLVED
        if status is not _U and ps.presence is not None:
            value = ps.presence
        if ps.name in p.resolution and status is _U:
            return
        p.resolution[ps.name] = status
        if status is not _U and value is not None:
            p.params[ps.name] = value

    def _finish(self, p: _Pending, unit: ScanUnit, lines: list[bytes]) -> RawDetection:
        node = p.node
        line = node.start_point[0] + 1
        raw = lines[line - 1] if line - 1 < len(lines) else b""
        snippet = raw.decode("utf-8", "replace").strip()[:160] or None
        if p.resolution:
            kind = _EVIDENCE_FOR[worst(*p.resolution.values())]
        elif p.rule.match.arg_values is None and not p.rule.params:
            kind = EvidenceKind.RESOLVED_CALL_LITERAL
        else:
            kind = EvidenceKind.RESOLVED_CALL_UNRESOLVED
        rule = p.rule
        return RawDetection(
            analyzer_id=self.id,
            rule_id=rule.id,
            asset_type=rule.asset.asset_type,
            primitive=p.primitive or rule.asset.primitive,
            functions=p.functions if p.functions is not None else rule.asset.functions,
            params={**rule.asset.params, **p.params},
            library=rule.asset.library,
            location=Location(
                path=unit.path,
                line=line,
                column=node.start_point[1] + 1,
                end_line=node.end_point[0] + 1,
                end_column=node.end_point[1] + 1,
            ),
            symbol=p.api.rsplit(".", 1)[-1],
            evidence=Evidence(
                kind=kind, api=p.api, rule_id=rule.id, resolution=p.resolution, snippet=snippet
            ),
            context_tags=unit.tags,
            blob_sha=unit.blob_sha,
        )
