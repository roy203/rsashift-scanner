"""Inventory normalisation (step08 task-02)."""

from __future__ import annotations

import json
from pathlib import Path

from rsashift.engine import ScanConfig, scan
from rsashift.inventory import confidence_for, normalize
from rsashift.models import (
    AssetType,
    Confidence,
    ContextTag,
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Location,
    Primitive,
    QuantumExposure,
    RawDetection,
)
from rsashift.serialize import canonical_json

FIX = Path(__file__).parent / "fixtures"
K = EvidenceKind


def _det(
    line: int,
    kind: EvidenceKind = K.RESOLVED_CALL_LITERAL,
    *,
    path: str = "a.py",
    primitive: Primitive = Primitive.RSA,
    params: dict[str, object] | None = None,
    tags: tuple[ContextTag, ...] = (),
    functions: tuple[CryptoFunction, ...] = (CryptoFunction.SIGN,),
    column: int = 1,
) -> RawDetection:
    return RawDetection(
        analyzer_id="python",
        rule_id="RS-PY-X",
        asset_type=AssetType.ALGORITHM,
        primitive=primitive,
        functions=functions,
        params={"key_size": 2048} if params is None else params,  # type: ignore[arg-type]
        library="lib",
        location=Location(path=path, line=line, column=column),
        evidence=Evidence(kind=kind, api="x.y", rule_id="RS-PY-X"),
        context_tags=tags,
        blob_sha="b",
    )


def test_confidence_ladder() -> None:
    assert confidence_for(K.RESOLVED_CALL_LITERAL) is Confidence.VERY_HIGH
    assert confidence_for(K.CERT_METADATA) is Confidence.VERY_HIGH
    assert confidence_for(K.RESOLVED_CALL_CONSTANT) is Confidence.HIGH
    assert confidence_for(K.CONFIG_DIRECTIVE) is Confidence.HIGH
    assert confidence_for(K.WRAPPER_CALL) is Confidence.HIGH
    assert confidence_for(K.RESOLVED_CALL_UNRESOLVED) is Confidence.MEDIUM
    assert confidence_for(K.DECLARED_DEPENDENCY) is Confidence.MEDIUM
    assert confidence_for(K.STRING_LITERAL) is Confidence.LOW
    assert confidence_for(K.COMMENT_OR_DOC) is Confidence.LOW


def test_merge_two_call_sites() -> None:
    (a,) = normalize([_det(9), _det(3)])
    assert [o.location.line for o in a.occurrences] == [3, 9]
    assert a.primitive is Primitive.RSA
    assert a.classical_level == 112
    assert a.quantum_exposure is QuantumExposure.VULNERABLE
    assert len(a.asset_id) == 16


def test_distinct_params_are_distinct_assets_sorted_by_id() -> None:
    assets = normalize([_det(1), _det(2, params={"key_size": 4096})])
    assert len(assets) == 2
    assert [a.asset_id for a in assets] == sorted(a.asset_id for a in assets)


def test_asset_id_deterministic_and_order_independent() -> None:
    d = [_det(1), _det(2, path="b.py"), _det(5, primitive=Primitive.MD5, params={})]
    assert normalize(d) == normalize(list(reversed(d)))


def test_literal_vs_string_literal_confidence() -> None:
    (lit,) = normalize([_det(1)])
    (weak,) = normalize([_det(1, K.STRING_LITERAL, primitive=Primitive.AES, params={})])
    assert lit.confidence is Confidence.VERY_HIGH
    assert weak.confidence is Confidence.LOW


def test_context_tag_never_raises_confidence() -> None:
    prod = _det(1, K.RESOLVED_CALL_UNRESOLVED)
    test = _det(2, K.RESOLVED_CALL_LITERAL, path="tests/t.py", tags=(ContextTag.TEST,))
    (a,) = normalize([prod, test])
    assert a.confidence is Confidence.MEDIUM


def test_context_only_asset_is_downgraded() -> None:
    (a,) = normalize([_det(1, tags=(ContextTag.TEST,))])
    assert a.confidence is Confidence.HIGH
    (b,) = normalize([_det(1, K.STRING_LITERAL, tags=(ContextTag.DOCS,))])
    assert b.confidence is Confidence.LOW


def test_functions_union_in_enum_order() -> None:
    d1 = _det(1, functions=(CryptoFunction.VERIFY,))
    d2 = _det(2, functions=(CryptoFunction.SIGN, CryptoFunction.VERIFY))
    (a,) = normalize([d1, d2])
    assert a.functions == (CryptoFunction.SIGN, CryptoFunction.VERIFY)


def test_duplicate_occurrence_collapsed_to_strongest() -> None:
    (a,) = normalize([_det(1, K.RESOLVED_CALL_UNRESOLVED), _det(1, K.RESOLVED_CALL_LITERAL)])
    assert len(a.occurrences) == 1
    assert a.occurrences[0].evidence.kind is K.RESOLVED_CALL_LITERAL


def test_demo_inventory_fixture() -> None:
    rep = scan(str(FIX / "inventory"), ScanConfig(jobs=1))
    inv = rep.body.inventory
    summary = {
        (a.primitive, tuple(sorted(f.value for f in a.functions)), tuple(sorted(a.params.items())))
        for a in inv
    }
    assert (Primitive.RSA, ("sign",), (("key_size", 2048),)) in summary
    assert (Primitive.AES, ("decrypt", "encrypt"), (("key_size", 256), ("mode", "GCM"))) in summary
    (rsa,) = [a for a in inv if a.primitive is Primitive.RSA]
    assert len(rsa.occurrences) == 2
    (md5,) = [a for a in inv if a.primitive is Primitive.MD5]
    assert all(ContextTag.TEST in o.context_tags for o in md5.occurrences)
    # JSON output contains the inventory deterministically.
    body = json.loads(canonical_json(rep))["body"]
    assert len(body["inventory"]) == len(inv)
