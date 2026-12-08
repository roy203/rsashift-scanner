"""Category scoring, composite, caps and state gate (step12)."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rsashift.engine import ScanConfig, scan
from rsashift.models import (
    AssetType,
    Confidence,
    ContextTag,
    Coverage,
    CryptoAsset,
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Finding,
    FindingClass,
    Location,
    Occurrence,
    Primitive,
    QuantumExposure,
    ScoreState,
    Severity,
    Suppression,
)
from rsashift.policy import load_policy
from rsashift.scoring import category_scores, dedupe_factor, penalty, score

FIX = Path(__file__).parent / "fixtures"
POL = load_policy("nist-2026")
TODAY = "2026-12-08"
COV = Coverage(files_total=10, files_analyzed=10, supported_share=1.0)


def _asset(
    aid: str,
    prim: Primitive,
    fns: tuple[CryptoFunction, ...] = (),
    n: int = 1,
    exposure: QuantumExposure = QuantumExposure.NOT_APPLICABLE,
    atype: AssetType = AssetType.ALGORITHM,
    tags: tuple[ContextTag, ...] = (),
) -> CryptoAsset:
    occs = tuple(
        Occurrence(
            location=Location(path="a.py", line=i + 1),
            evidence=Evidence(kind=EvidenceKind.RESOLVED_CALL_LITERAL, rule_id="R"),
            analyzer_id="python",
            blob_sha="b",
            context_tags=tags,
        )
        for i in range(n)
    )
    return CryptoAsset(
        asset_id=aid,
        asset_type=atype,
        primitive=prim,
        functions=fns,
        quantum_exposure=exposure,
        confidence=Confidence.VERY_HIGH,
        occurrences=occs,
    )


def _finding(
    pid: str,
    aid: str,
    cat: str = "classical-security",
    sev: Severity = Severity.HIGH,
    conf: Confidence = Confidence.VERY_HIGH,
    cls: FindingClass = FindingClass.WEAKNESS,
    n: int = 1,
    tags: tuple[ContextTag, ...] = (),
    suppression: Suppression | None = None,
) -> Finding:
    return Finding(
        finding_id=f"{pid}-{aid}",
        policy_id=pid,
        finding_class=cls,
        severity=sev,
        confidence=conf,
        category=cat,
        asset_id=aid,
        locations=tuple(Location(path="a.py", line=i + 1) for i in range(n)),
        title="t",
        message="m",
        context_tags=tags,
        suppression=suppression,
    )


RSA = _asset(
    "rsa", Primitive.RSA, (CryptoFunction.KEY_ESTABLISHMENT,), exposure=QuantumExposure.VULNERABLE
)
MLKEM = _asset(
    "mlkem",
    Primitive.ML_KEM,
    (CryptoFunction.KEY_ESTABLISHMENT,),
    exposure=QuantumExposure.RESISTANT,
)
AES = _asset("aes", Primitive.AES, (CryptoFunction.ENCRYPT,))


# ------------------------------------------------------------------ primitives
def test_dedupe_factor() -> None:
    assert dedupe_factor(1) == 1.0
    assert dedupe_factor(2) == 1.1
    assert dedupe_factor(8) == 1.3
    assert dedupe_factor(10_000) == 1.5


def test_penalty_formula() -> None:
    f = _finding(
        "WK-001", "rsa", sev=Severity.HIGH, conf=Confidence.HIGH, n=4, tags=(ContextTag.TEST,)
    )
    # 25 x 0.85 x 0.25 x 1.2
    assert abs(penalty(f, POL) - 6.375) < 1e-9


def test_no_penalty_classes_and_accepted_suppression() -> None:
    assert penalty(_finding("X-001", "a", cls=FindingClass.INFORMATIONAL), POL) == 0
    assert penalty(_finding("X-001", "a", cls=FindingClass.INSUFFICIENT_EVIDENCE), POL) == 0
    ok = Suppression(kind="file", justification="j", expires="2027-01-01", status="accepted")
    old = Suppression(kind="file", justification="j", expires="2025-01-01", status="expired")
    assert penalty(_finding("X-001", "a", suppression=ok), POL) == 0
    assert penalty(_finding("X-001", "a", suppression=old), POL) == 25


# ------------------------------------------------------------------ golden
def test_golden_classical() -> None:
    fs = (
        _finding("WK-001", "aes", sev=Severity.HIGH),  # 25
        _finding(
            "MU-001", "aes", sev=Severity.MEDIUM, conf=Confidence.MEDIUM, n=2
        ),  # 10*.6*1.1=6.6
    )
    cats = {c.id: c for c in category_scores((AES,), fs, POL)}
    assert cats["classical-security"].score == 68  # 100 - 31.6 = 68.4
    assert cats["classical-security"].applicable


def test_golden_pq_blend() -> None:
    fs = (
        _finding(
            "PQ-001", "rsa", cat="pq-readiness", sev=Severity.HIGH, cls=FindingClass.PQ_MIGRATION
        ),
    )
    cats = {c.id: c for c in category_scores((RSA, MLKEM), fs, POL)}
    # share = 1/2 -> 50; penalties 100-25 = 75; blend 0.5*50 + 0.5*75 = 62.5 -> 63
    assert cats["pq-readiness"].score == 63
    assert cats["pq-readiness"].inputs["pq_share"] == 0.5


def test_pq_not_applicable_without_public_key() -> None:
    cats = {c.id: c for c in category_scores((AES,), (), POL)}
    assert cats["pq-readiness"].applicable is False
    assert cats["pq-readiness"].score is None


def test_dependency_only_public_key_does_not_make_pq_applicable() -> None:
    dep = _asset(
        "d", Primitive.RSA, exposure=QuantumExposure.VULNERABLE, tags=(ContextTag.DEPENDENCY_ONLY,)
    )
    cats = {c.id: c for c in category_scores((dep, AES), (), POL)}
    assert cats["pq-readiness"].applicable is False


_SEV = st.sampled_from(list(Severity))
_CONF = st.sampled_from(list(Confidence))
_CLS = st.sampled_from(list(FindingClass))
_CAT = st.sampled_from(["pq-readiness", "classical-security", "crypto-agility"])
_F = st.builds(
    lambda i, sev, conf, cls, cat, n: _finding(f"X-{i:03d}", "rsa", cat, sev, conf, cls, n),
    st.integers(0, 999),
    _SEV,
    _CONF,
    _CLS,
    _CAT,
    st.integers(1, 50),
)


@settings(max_examples=200, deadline=None)
@given(st.lists(_F, max_size=12), _F)
def test_adding_a_finding_never_raises_a_category(base: list[Finding], extra: Finding) -> None:
    before = {c.id: c.score for c in category_scores((RSA, MLKEM, AES), tuple(base), POL)}
    after = {c.id: c.score for c in category_scores((RSA, MLKEM, AES), (*base, extra), POL)}
    for k, v in before.items():
        if v is not None:
            assert after[k] is not None and after[k] <= v


# ------------------------------------------------------------------ composite, caps, states
def test_composite_and_grade() -> None:
    r = score((AES,), (), COV, POL, today=TODAY)
    assert r.state is ScoreState.GRADED
    assert r.composite == 100 and r.grade == "A"


def test_private_key_caps_at_f_despite_perfect_categories() -> None:
    key = _asset("key", Primitive.UNKNOWN, atype=AssetType.RELATED_CRYPTO_MATERIAL)
    f = _finding("KM-001", "key", cat="key-management", sev=Severity.CRITICAL)
    r = score((AES, key), (f,), COV, POL, today=TODAY)
    assert r.grade == "F"
    assert [(c.policy_id, c.cap) for c in r.caps_applied] == [("KM-001", "F")]


def test_strictest_cap_wins_and_low_confidence_only_would_cap() -> None:
    fs = (
        _finding("WK-001", "aes", sev=Severity.LOW),  # caps D
        _finding("WK-006", "aes", sev=Severity.LOW, conf=Confidence.MEDIUM),  # F, but medium
    )
    r = score((AES,), fs, COV, POL, today=TODAY)
    assert r.grade == "D"
    assert [c.policy_id for c in r.would_cap] == ["WK-006"]


def test_test_context_and_suppressed_findings_do_not_cap() -> None:
    ok = Suppression(kind="inline", justification="j", status="accepted")
    fs = (
        _finding("WK-006", "aes", sev=Severity.LOW, tags=(ContextTag.TEST,)),
        _finding("WK-008", "aes", sev=Severity.LOW, suppression=ok),
    )
    r = score((AES,), fs, COV, POL, today=TODAY)
    assert r.caps_applied == ()


def test_pq_cap_effective_date_and_hybrid_exemption() -> None:
    f = _finding(
        "PQ-001", "rsa", cat="pq-readiness", sev=Severity.LOW, cls=FindingClass.PQ_MIGRATION
    )
    before = score((RSA, AES), (f,), COV, POL, today="2026-12-31")
    assert before.caps_applied == () and [c.policy_id for c in before.would_cap] == ["PQ-001"]
    after = score((RSA, AES), (f,), COV, POL, today="2027-01-01")
    assert [(c.policy_id, c.cap) for c in after.caps_applied] == [("PQ-001", "B")]
    hyb = _asset(
        "h",
        Primitive.HYBRID_KEM,
        (CryptoFunction.KEY_ESTABLISHMENT,),
        exposure=QuantumExposure.HYBRID,
    )
    assert score((RSA, AES, hyb), (f,), COV, POL, today="2027-01-01").caps_applied == ()


def test_hybrid_exempts_only_findings_in_the_same_file() -> None:
    """DQ-008: one hybrid must not conceal unrelated quantum-vulnerable key exchange."""
    f = _finding(
        "PQ-001", "rsa", cat="pq-readiness", sev=Severity.LOW, cls=FindingClass.PQ_MIGRATION
    )
    hyb = _asset(
        "h",
        Primitive.HYBRID_KEM,
        (CryptoFunction.KEY_ESTABLISHMENT,),
        exposure=QuantumExposure.HYBRID,
    )
    elsewhere = hyb.model_copy(
        update={
            "occurrences": tuple(
                o.model_copy(update={"location": Location(path="other/tls.conf", line=1)})
                for o in hyb.occurrences
            )
        }
    )
    r = score((RSA, AES, elsewhere), (f,), COV, POL, today="2027-01-01")
    assert [(c.policy_id, c.cap) for c in r.caps_applied] == [("PQ-001", "B")]


def test_hybrid_in_same_file_does_not_exempt_unrelated_key_exchange() -> None:
    """Only a classical group listed in the same statement as the hybrid is exempt.

    A hybrid on another line of the same file has no established association
    with the finding, so the finding keeps its cap.
    """
    f = _finding(
        "PQ-001", "rsa", cat="pq-readiness", sev=Severity.LOW, cls=FindingClass.PQ_MIGRATION
    )
    hyb = _asset(
        "h",
        Primitive.HYBRID_KEM,
        (CryptoFunction.KEY_ESTABLISHMENT,),
        exposure=QuantumExposure.HYBRID,
    )
    other_line = hyb.model_copy(
        update={
            "occurrences": tuple(
                o.model_copy(update={"location": Location(path="a.py", line=40)})
                for o in hyb.occurrences
            )
        }
    )
    r = score((RSA, AES, other_line), (f,), COV, POL, today="2027-01-01")
    assert [(c.policy_id, c.cap) for c in r.caps_applied] == [("PQ-001", "B")]


def test_tls_group_list_with_hybrid_and_classical_fallback_is_exempt(tmp_path: Path) -> None:
    """End to end: `X25519MLKEM768:X25519` on one line is a transition posture,
    while an RSA key exchange in code in the same directory keeps PQ-001's cap."""
    from rsashift.engine import ScanConfig, scan

    (tmp_path / "openssl.cnf").write_text("[system_default_sect]\nGroups = X25519MLKEM768:X25519\n")
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import dh\n"
        "params = dh.generate_parameters(generator=2, key_size=3072)\n"
    )
    rep = scan(str(tmp_path), ScanConfig(jobs=1, now="2027-06-01T00:00:00Z"))
    pq1 = [f for f in rep.body.findings if f.policy_id == "PQ-001"]
    assert {loc.path for f in pq1 for loc in f.locations} >= {"app.py", "openssl.cnf"}
    capped = [c.policy_id for c in rep.body.score.caps_applied + rep.body.score.would_cap]
    assert "PQ-001" in capped  # from app.py; the openssl.cnf fallback alone is exempt
    only_cnf = tmp_path / "cnf-only"
    only_cnf.mkdir()
    (only_cnf / "openssl.cnf").write_text((tmp_path / "openssl.cnf").read_text())
    rep2 = scan(str(only_cnf), ScanConfig(jobs=1, now="2027-06-01T00:00:00Z"))
    assert [f.policy_id for f in rep2.body.findings if f.policy_id == "PQ-001"] == ["PQ-001"]
    assert "PQ-001" not in [
        c.policy_id for c in rep2.body.score.caps_applied + rep2.body.score.would_cap
    ]


def test_merged_asset_with_an_occurrence_away_from_the_hybrid_keeps_the_cap() -> None:
    """A finding is exempt only if every one of its locations sits on a hybrid statement."""
    f = _finding(
        "PQ-001", "rsa", cat="pq-readiness", sev=Severity.LOW, cls=FindingClass.PQ_MIGRATION, n=2
    )  # locations a.py:1 and a.py:2
    hyb = _asset(
        "h",
        Primitive.HYBRID_KEM,
        (CryptoFunction.KEY_ESTABLISHMENT,),
        exposure=QuantumExposure.HYBRID,
    )  # a.py:1 only
    r = score((RSA, AES, hyb), (f,), COV, POL, today="2027-01-01")
    assert [(c.policy_id, c.cap) for c in r.caps_applied] == [("PQ-001", "B")]


def test_coverage_cap_between_threshold_and_half() -> None:
    cov = Coverage(files_total=10, files_analyzed=4, supported_share=0.4)
    r = score((AES,), (), cov, POL, today=TODAY)
    assert r.state is ScoreState.GRADED and r.grade == "B"
    assert [c.policy_id for c in r.caps_applied] == ["COV-001"]


def test_state_gates() -> None:
    low = Coverage(supported_share=0.1)
    assert score((AES,), (), low, POL, today=TODAY).state is ScoreState.INSUFFICIENT_COVERAGE
    assert score((), (), low, POL, today=TODAY).state is ScoreState.INSUFFICIENT_COVERAGE
    assert score((), (), COV, POL, today=TODAY).state is ScoreState.NO_ASSETS_DETECTED
    partial = Coverage(supported_share=1.0, partial=True)
    r = score((AES,), (), partial, POL, today=TODAY)
    assert r.state is ScoreState.INSUFFICIENT_COVERAGE and r.composite is None and r.grade is None
    assert any(c.score is not None for c in r.categories)


def test_single_applicable_category_is_insufficient() -> None:
    lib = _asset("lib", Primitive.UNKNOWN, atype=AssetType.LIBRARY)
    r = score((lib,), (), COV, POL, today=TODAY)
    assert r.state is ScoreState.INSUFFICIENT_COVERAGE


def test_explanation_reproduces_composite() -> None:
    fs = (
        _finding("WK-001", "aes"),
        _finding("PQ-001", "rsa", cat="pq-readiness", cls=FindingClass.PQ_MIGRATION),
    )
    r = score((RSA, AES), fs, COV, POL, today=TODAY)
    applicable = [c for c in r.categories if c.applicable]
    by_hand = sum(c.weight * (c.score or 0) for c in applicable) / sum(c.weight for c in applicable)
    assert r.composite == int(by_hand + 0.5)
    assert any(line.startswith("composite") for line in r.explanation)
    assert r == score((RSA, AES), tuple(reversed(fs)), COV, POL, today=TODAY)


# ------------------------------------------------------------------ end to end
def test_go_only_repo_insufficient_coverage() -> None:
    rep = scan(str(FIX / "go_only"), ScanConfig(jobs=1))
    assert rep.body.score.state is ScoreState.INSUFFICIENT_COVERAGE
    assert rep.body.score.grade is None


def test_python_without_crypto_no_assets() -> None:
    rep = scan(str(FIX / "no_crypto"), ScanConfig(jobs=1))
    assert rep.body.score.state is ScoreState.NO_ASSETS_DETECTED


def test_misuse_fixture_is_graded_and_capped() -> None:
    rep = scan(str(FIX / "misuse"), ScanConfig(jobs=1, now="2026-12-08T00:00:00Z"))
    s = rep.body.score
    assert s.state is ScoreState.GRADED
    assert s.grade == "F" and any(c.policy_id == "WK-006" for c in s.caps_applied)
