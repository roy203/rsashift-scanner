"""Python analyzer: API-signature matching over resolved call targets (design 4.3)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.analyzers.python.parse import count_errors, iter_nodes, parse, text
from rsashift.analyzers.python.resolve import ModuleScope, Resolved
from rsashift.analyzers.python.values import UNRESOLVED, Value, ValueResolver, worst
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

DYNAMIC_RULE_ID = "RS-PY-DYNAMIC-ACCESS"
_DEF_TYPES = {"function_definition", "class_definition"}


@dataclass(frozen=True)
class _Index:
    calls: dict[str, tuple[Rule, ...]]
    attributes: dict[str, tuple[Rule, ...]]
    #: Module prefixes that any rule targets, for dynamic-access detection.
    prefixes: frozenset[str]
    dynamic: Rule | None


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


def _arg(call: ts.Node, position: int | None, keyword: str | None) -> ts.Node | None:
    args = call.child_by_field_name("arguments")
    if args is None:
        return None
    positional: list[ts.Node] = []
    for a in args.named_children:
        if a.type == "keyword_argument":
            if keyword and text(a.child_by_field_name("name")) == keyword:
                return a.child_by_field_name("value")
        elif a.type in {"list_splat", "dictionary_splat"}:
            # *args/**kwargs make later positions unknowable.
            break
        elif a.type != "comment":
            positional.append(a)
    if position is not None and position < len(positional):
        return positional[position]
    return None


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


class PythonAnalyzer:
    id = "python"
    version = "0.1.0"
    kinds = frozenset({"source:python"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        tree = parse(content)
        root = tree.root_node
        scope = ModuleScope.build(root)
        idx = _index(ctx.ruleset.for_analyzer(self.id))
        values = ValueResolver(root, scope)
        lines = content.splitlines()
        out: list[RawDetection] = []
        for node in iter_nodes(root):
            out.extend(self._match_node(node, scope, values, idx, unit, lines))
        return AnalysisResult(detections=tuple(out), parse_errors=count_errors(root))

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
            fn = node.child_by_field_name("function")
            res = scope.resolve(fn)
            if res is None:
                return
            if res.dynamic:
                base = res.qualname.removesuffix(".*")
                if idx.dynamic is not None and base in idx.prefixes:
                    yield self._detect(
                        idx.dynamic, node, res, unit, lines, EvidenceKind.STRING_LITERAL
                    )
                return
            for rule in idx.calls.get(res.qualname, ()):
                det = self._call_detection(rule, node, res, values, unit, lines)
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
                in {
                    "dotted_name",
                    "aliased_import",
                    "import_from_statement",
                    "keyword_argument",
                }
            ):
                return
            res = scope.resolve(node)
            if res is None or res.dynamic:
                return
            for rule in idx.attributes.get(res.qualname, ()):
                yield self._detect(
                    rule, node, res, unit, lines, EvidenceKind.RESOLVED_CALL_UNRESOLVED
                )

    def _call_detection(
        self,
        rule: Rule,
        call: ts.Node,
        res: Resolved,
        values: ValueResolver,
        unit: ScanUnit,
        lines: list[bytes],
    ) -> RawDetection | None:
        params: dict[str, ParamValue] = {}
        resolution: dict[str, ParamResolution] = {}
        primitive = None
        functions = None
        spec = rule.match.arg_values
        if spec is not None:
            sel_val, sel_status = values.resolve(_arg(call, spec.position, spec.keyword))
            if sel_status is ParamResolution.UNRESOLVED or not isinstance(sel_val, str):
                # Selector unknown: report the call without guessing the primitive.
                resolution["selector"] = ParamResolution.UNRESOLVED
            else:
                ov = {k.lower(): v for k, v in spec.values.items()}.get(sel_val.lower())
                if ov is None:
                    return None
                primitive, functions = ov.primitive, ov.functions
                params.update(ov.params)
                resolution["selector"] = sel_status
        for ps in rule.params:
            node = _arg(call, ps.position, ps.keyword)
            if node is None:
                continue
            value, status = values.resolve(node)
            if status is not ParamResolution.UNRESOLVED and ps.map:
                mapped = _apply_map(value, ps.map)
                value, status = (mapped, status) if mapped is not None else UNRESOLVED
            resolution[ps.name] = status
            if status is not ParamResolution.UNRESOLVED:
                params[ps.name] = value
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
