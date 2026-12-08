"""Python analyzer: API-signature matching over resolved call targets (design 4.3)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import tree_sitter as ts

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.analyzers.python.parse import count_errors, iter_nodes, parse, string_value, text
from rsashift.analyzers.python.resolve import ModuleScope, Resolved
from rsashift.models import (
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Location,
    ParamResolution,
    Primitive,
    RawDetection,
    ScanUnit,
)
from rsashift.rules import ArgValues, Rule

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


def _arg(call: ts.Node, spec: ArgValues) -> ts.Node | None:
    args = call.child_by_field_name("arguments")
    if args is None:
        return None
    positional: list[ts.Node] = []
    for a in args.named_children:
        if a.type == "keyword_argument":
            if spec.keyword and text(a.child_by_field_name("name")) == spec.keyword:
                return a.child_by_field_name("value")
        elif a.type not in {"comment", "list_splat", "dictionary_splat"}:
            positional.append(a)
    if spec.position is not None and spec.position < len(positional):
        return positional[spec.position]
    return None


class PythonAnalyzer:
    id = "python"
    version = "0.1.0"
    kinds = frozenset({"source:python"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        tree = parse(content)
        root = tree.root_node
        scope = ModuleScope.build(root)
        idx = _index(ctx.ruleset.for_analyzer(self.id))
        lines = content.splitlines()
        out: list[RawDetection] = []
        for node in iter_nodes(root):
            out.extend(self._match_node(node, scope, idx, unit, lines))
        return AnalysisResult(detections=tuple(out), parse_errors=count_errors(root))

    def _match_node(
        self,
        node: ts.Node,
        scope: ModuleScope,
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
                det = self._call_detection(rule, node, res, unit, lines)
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
        self, rule: Rule, call: ts.Node, res: Resolved, unit: ScanUnit, lines: list[bytes]
    ) -> RawDetection | None:
        spec = rule.match.arg_values
        if spec is None:
            return self._detect(rule, call, res, unit, lines, EvidenceKind.RESOLVED_CALL_UNRESOLVED)
        arg = _arg(call, spec)
        lit = string_value(arg) if arg is not None else None
        if lit is None:
            # Selector is not a literal: report the call without guessing the primitive.
            return self._detect(rule, call, res, unit, lines, EvidenceKind.RESOLVED_CALL_UNRESOLVED)
        lowered = {k.lower(): v for k, v in spec.values.items()}
        ov = lowered.get(lit.lower())
        if ov is None:
            return None
        return self._detect(
            rule,
            call,
            res,
            unit,
            lines,
            EvidenceKind.RESOLVED_CALL_LITERAL,
            primitive=ov.primitive,
            functions=ov.functions,
            extra_params=dict(ov.params),
            resolution={"selector": ParamResolution.LITERAL},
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
        extra_params: dict[str, str | int | float | bool | None] | None = None,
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
