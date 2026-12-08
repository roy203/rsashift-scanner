"""Normalise raw detections into the cryptographic inventory (design 4.4, 6.3)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable

from rsashift.algorithms import classical_level, quantum_exposure
from rsashift.fingerprint import line_digest
from rsashift.models import (
    Confidence,
    CryptoAsset,
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Occurrence,
    RawDetection,
    confidence_rank,
    evidence_rank,
)

_LADDER: dict[EvidenceKind, Confidence] = {
    EvidenceKind.RESOLVED_CALL_LITERAL: Confidence.VERY_HIGH,
    EvidenceKind.CERT_METADATA: Confidence.VERY_HIGH,
    EvidenceKind.RESOLVED_CALL_CONSTANT: Confidence.HIGH,
    EvidenceKind.CONFIG_DIRECTIVE: Confidence.HIGH,
    EvidenceKind.WRAPPER_CALL: Confidence.HIGH,
    EvidenceKind.RESOLVED_CALL_UNRESOLVED: Confidence.MEDIUM,
    EvidenceKind.DECLARED_DEPENDENCY: Confidence.MEDIUM,
    EvidenceKind.LOCKFILE_ENTRY: Confidence.MEDIUM,
    EvidenceKind.STRING_LITERAL: Confidence.LOW,
    EvidenceKind.COMMENT_OR_DOC: Confidence.LOW,
}
_BY_RANK = sorted(Confidence, key=confidence_rank)
_FUNCTION_ORDER = {f: i for i, f in enumerate(CryptoFunction)}


def confidence_for(kind: EvidenceKind) -> Confidence:
    return _LADDER[kind]


def _downgrade(conf: Confidence) -> Confidence:
    return _BY_RANK[max(0, confidence_rank(conf) - 1)]


def _with_line_hash(ev: Evidence, path: str) -> Evidence:
    if ev.line_hash is not None or ev.snippet is None:
        return ev
    return ev.model_copy(update={"line_hash": line_digest(ev.snippet, path)})


def asset_id(d: RawDetection) -> str:
    params = json.dumps(d.params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = f"{d.asset_type.value}|{d.primitive.value}|{params}|{d.library or ''}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _occ_key(o: Occurrence) -> tuple[str, int, int, str, str]:
    return (
        o.location.path,
        o.location.line,
        o.location.column,
        o.evidence.api or "",
        o.analyzer_id,
    )


def normalize(detections: Iterable[RawDetection]) -> tuple[CryptoAsset, ...]:
    """Merge detections into assets; output is independent of input order."""
    groups: dict[str, list[RawDetection]] = {}
    for d in detections:
        groups.setdefault(asset_id(d), []).append(d)
    assets: list[CryptoAsset] = []
    for aid in sorted(groups):
        dets = groups[aid]
        first = dets[0]
        occs: dict[tuple[str, int, int, str, str], Occurrence] = {}
        for d in dets:
            occ = Occurrence(
                location=d.location,
                symbol=d.symbol,
                evidence=_with_line_hash(d.evidence, d.location.path),
                context_tags=d.context_tags,
                analyzer_id=d.analyzer_id,
                blob_sha=d.blob_sha,
            )
            k = _occ_key(occ)
            prev = occs.get(k)
            if prev is None or _stronger(occ, prev):
                occs[k] = occ
        ordered = tuple(sorted(occs.values(), key=_occ_key))
        functions = sorted({f for d in dets for f in d.functions}, key=_FUNCTION_ORDER.__getitem__)
        assets.append(
            CryptoAsset(
                asset_id=aid,
                asset_type=first.asset_type,
                primitive=first.primitive,
                functions=tuple(functions),
                params=dict(first.params),
                library=first.library,
                classical_level=classical_level(first.primitive, first.params),
                quantum_exposure=quantum_exposure(first.primitive),
                confidence=_asset_confidence(ordered),
                occurrences=ordered,
            )
        )
    return tuple(assets)


def _stronger(a: Occurrence, b: Occurrence) -> bool:
    ka = (evidence_rank(a.evidence.kind), a.evidence.rule_id)
    kb = (evidence_rank(b.evidence.kind), b.evidence.rule_id)
    return ka > kb


def _asset_confidence(occs: tuple[Occurrence, ...]) -> Confidence:
    """Max over occurrences; context-tagged occurrences never raise it.

    When every occurrence carries a context tag (test, docs, example, ...),
    the best of them is downgraded one rung.
    """
    plain = [confidence_for(o.evidence.kind) for o in occs if not o.context_tags]
    if plain:
        return max(plain, key=confidence_rank)
    tagged = max((confidence_for(o.evidence.kind) for o in occs), key=confidence_rank)
    return _downgrade(tagged)
