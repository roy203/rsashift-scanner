"""Policy schema, safe predicates and evaluation (step09 task-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.errors import PolicyError
from rsashift.inventory import normalize
from rsashift.models import (
    AssetType,
    Confidence,
    ContextTag,
    Coverage,
    CryptoAsset,
    CryptoFunction,
    Evidence,
    EvidenceKind,
    FindingClass,
    Location,
    Primitive,
    RawDetection,
)
from rsashift.policy import Truth, compile_predicate, evaluate, load_policy, policy_json_schema

MINI = Path(__file__).parent / "fixtures" / "policy" / "mini.yml"


def _asset(
    primitive: Primitive = Primitive.RSA, params: dict | None = None, tags=()
) -> CryptoAsset:  # type: ignore[no-untyped-def,type-arg]
    d = RawDetection(
        analyzer_id="python",
        rule_id="RS-PY-X",
        asset_type=AssetType.ALGORITHM,
        primitive=primitive,
        functions=(CryptoFunction.SIGN,),
        params=params or {},
        location=Location(path="a.py", line=3),
        evidence=Evidence(kind=EvidenceKind.RESOLVED_CALL_LITERAL, api="x", rule_id="RS-PY-X"),
        context_tags=tuple(tags),
    )
    (a,) = normalize([d])
    return a


# --------------------------------------------------------------------- predicates
@pytest.mark.parametrize(
    ("pred", "expected"),
    [
        ({"field": "primitive", "op": "==", "value": "RSA"}, Truth.TRUE),
        ({"field": "primitive", "op": "!=", "value": "RSA"}, Truth.FALSE),
        ({"field": "params.key_size", "op": "<", "value": 2048}, Truth.TRUE),
        ({"field": "params.key_size", "op": "<=", "value": 1024}, Truth.TRUE),
        ({"field": "params.key_size", "op": ">", "value": 1024}, Truth.FALSE),
        ({"field": "params.key_size", "op": ">=", "value": 1024}, Truth.TRUE),
        ({"field": "primitive", "op": "in", "value": ["EC", "RSA"]}, Truth.TRUE),
        ({"field": "functions", "op": "contains", "value": "sign"}, Truth.TRUE),
        ({"field": "functions", "op": "contains", "value": "encrypt"}, Truth.FALSE),
        ({"field": "params.key_size", "op": "exists"}, Truth.TRUE),
        ({"field": "params.curve", "op": "exists"}, Truth.FALSE),
        ({"field": "params.curve", "op": "==", "value": "P-256"}, Truth.UNKNOWN),
        ({"not": {"field": "primitive", "op": "==", "value": "RSA"}}, Truth.FALSE),
        ({"not": {"field": "params.curve", "op": "==", "value": "x"}}, Truth.UNKNOWN),
        (
            {
                "all": [
                    {"field": "primitive", "op": "==", "value": "EC"},
                    {"field": "params.curve", "op": "==", "value": "x"},
                ]
            },
            Truth.FALSE,
        ),
        (
            {
                "any": [
                    {"field": "primitive", "op": "==", "value": "RSA"},
                    {"field": "params.curve", "op": "==", "value": "x"},
                ]
            },
            Truth.TRUE,
        ),
        (
            {
                "any": [
                    {"field": "primitive", "op": "==", "value": "EC"},
                    {"field": "params.curve", "op": "==", "value": "x"},
                ]
            },
            Truth.UNKNOWN,
        ),
        ({"field": "contexts", "op": "contains", "value": "production"}, Truth.TRUE),
        ({"field": "params.key_size", "op": "<", "value": "big"}, Truth.FALSE),
    ],
)
def test_predicate_operators(pred: dict, expected: Truth) -> None:  # type: ignore[type-arg]
    a = _asset(params={"key_size": 1024})
    assert compile_predicate(pred, "T-1").evaluate(a).truth is expected


@pytest.mark.parametrize(
    "pred",
    [
        {"field": "primitive", "op": "matches", "value": "R.*"},
        {"field": "__class__", "op": "==", "value": 1},
        {"field": "params", "op": "==", "value": 1},
        {"all": "not-a-list"},
        {"field": "primitive", "op": "=="},
        {"bogus": []},
        "primitive == RSA",
    ],
)
def test_unsafe_or_malformed_predicates_rejected(pred: object) -> None:
    with pytest.raises(PolicyError, match="T-9"):
        compile_predicate(pred, "T-9")


def test_unknown_operator_names_entry_at_load(tmp_path: Path) -> None:
    bad = MINI.read_text().replace('op: "<", value: 2048', 'op: "~=", value: 2048')
    p = tmp_path / "bad.yml"
    p.write_text(bad)
    with pytest.raises(PolicyError, match="CL-001"):
        load_policy(p)


def test_category_must_be_declared(tmp_path: Path) -> None:
    p = tmp_path / "bad.yml"
    p.write_text(
        MINI.read_text().replace("category: pq-readiness\n    title", "category: nope\n    title")
    )
    with pytest.raises(PolicyError, match="PQ-001"):
        load_policy(p)


def test_weights_must_sum_to_one(tmp_path: Path) -> None:
    p = tmp_path / "bad.yml"
    p.write_text(MINI.read_text().replace("pq-readiness: 0.35", "pq-readiness: 0.9"))
    with pytest.raises(PolicyError, match="weights"):
        load_policy(p)


def test_schema_exported() -> None:
    s = policy_json_schema()
    assert s["$id"].endswith("policy-1.json")
    assert "entries" in s["properties"]


# --------------------------------------------------------------------- evaluation
def test_rsa_1024_produces_finding() -> None:
    pol = load_policy(MINI)
    fs = evaluate((_asset(params={"key_size": 1024}),), Coverage(), pol)
    ids = sorted(f.policy_id for f in fs)
    assert ids == ["CL-001", "PQ-001"]
    cl = next(f for f in fs if f.policy_id == "CL-001")
    assert cl.finding_class is FindingClass.WEAKNESS
    assert cl.rule_ids == ("RS-PY-X",)
    assert cl.locations[0].line == 3
    assert cl.confidence is Confidence.VERY_HIGH
    assert cl.standards == ("NIST SP 800-131A Rev. 2",)


def test_rsa_4096_no_size_finding() -> None:
    fs = evaluate((_asset(params={"key_size": 4096}),), Coverage(), load_policy(MINI))
    assert [f.policy_id for f in fs] == ["PQ-001"]


def test_unresolved_key_size_is_insufficient_evidence() -> None:
    fs = evaluate((_asset(params={}),), Coverage(), load_policy(MINI))
    cl = next(f for f in fs if f.policy_id == "CL-001")
    assert cl.finding_class is FindingClass.INSUFFICIENT_EVIDENCE
    assert "params.key_size" in cl.message


def test_non_rsa_asset_not_insufficient() -> None:
    fs = evaluate((_asset(primitive=Primitive.MD5),), Coverage(), load_policy(MINI))
    assert fs == ()


def test_findings_deterministic_and_carry_dates_and_context() -> None:
    pol = load_policy(MINI)
    assets = (_asset(params={"key_size": 1024}, tags=(ContextTag.TEST,)),)
    a, b = evaluate(assets, Coverage(), pol), evaluate(assets, Coverage(), pol)
    assert a == b
    pq = next(f for f in a if f.policy_id == "PQ-001")
    assert pq.dates is not None and pq.dates.disallowed_after == "2035-12-31"
    assert pq.context_tags == (ContextTag.TEST,)
    assert len({f.finding_id for f in a}) == len(a)


def test_engine_stamps_policy_and_emits_findings() -> None:
    from rsashift.engine import ScanConfig, scan

    rep = scan(
        str(Path(__file__).parent / "fixtures" / "inventory"), ScanConfig(jobs=1, policy=str(MINI))
    )
    assert (rep.metadata.policy.profile, rep.metadata.policy.version) == ("mini", "0.1.0")
    assert {f.policy_id for f in rep.body.findings} == {"PQ-001"}


def test_unknown_policy_profile_is_policy_error() -> None:
    with pytest.raises(PolicyError, match="not found"):
        load_policy("no-such-profile")


def test_policy_schema_committed() -> None:
    import json

    root = Path(__file__).resolve().parents[1]
    committed = (root / "schemas" / "policy-1.json").read_text()
    assert committed == json.dumps(policy_json_schema(), indent=2, sort_keys=True) + "\n"


# --------------------------------------------------------------------------- QA review: weights
_NIST = Path(__file__).parent.parent / "src" / "rsashift" / "policies" / "nist-2026.yml"


def _variant(tmp_path: Path, **override: object) -> Path:
    import yaml

    data = yaml.safe_load(_NIST.read_text(encoding="utf-8"))
    data.update(override)
    p = tmp_path / "variant.yml"
    p.write_text(yaml.safe_dump(data))
    return p


@pytest.mark.parametrize(
    "override",
    [
        {"categories": {"key-management": 1.0}},  # undeclared categories get weight 0
        {
            "categories": {
                "pq-readiness": 2.0,
                "classical-security": -1.0,
                "crypto-agility": 0.0,
                "dependency-readiness": 0.0,
                "key-management": 0.0,
            }
        },
        {"grade_bands": {"A": 50, "B": 80, "C": 65, "D": 90}},  # not descending
        {"grade_bands": {"A": 120, "B": 80, "C": 65, "D": 50}},  # out of range
        {"context_weights": {"production": 1.0, "test": -0.5}},  # negative
        {"context_weights": {"production": 1.0, "test": 1.5}},  # above 1
    ],
)
def test_invalid_weights_rejected(tmp_path: Path, override: dict[str, object]) -> None:
    with pytest.raises(PolicyError):
        load_policy(_variant(tmp_path, **override))


def test_bundled_policy_still_valid() -> None:
    assert load_policy("nist-2026").policy.categories


# ------------------------------------------------- mixed non-production contexts
def test_common_tags_mixed_nonproduction_contexts_stay_nonproduction() -> None:
    # A key found in docs/ and in tests/ (one asset, two occurrences) is not a production finding.
    from types import SimpleNamespace as NS

    from rsashift.policy import _common_tags

    def asset(*tag_sets):  # type: ignore[no-untyped-def]
        return NS(occurrences=[NS(context_tags=tuple(t)) for t in tag_sets])

    assert _common_tags(asset({ContextTag.DOCS}, {ContextTag.TEST})) == (
        ContextTag.TEST,
        ContextTag.DOCS,
    )
    assert _common_tags(asset({ContextTag.TEST}, {ContextTag.TEST})) == (ContextTag.TEST,)
    assert (
        _common_tags(asset({ContextTag.DOCS}, set())) == ()
    )  # any production occurrence keeps it production
