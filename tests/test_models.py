import pydantic
import pytest

from rsashift import models as m


def _location() -> m.Location:
    return m.Location(path="src/a.py", line=3, column=1, end_line=3, end_column=20)


def _evidence() -> m.Evidence:
    return m.Evidence(
        kind=m.EvidenceKind.RESOLVED_CALL_LITERAL,
        api="hashlib.md5",
        rule_id="RS-PY-HASH-MD5",
        resolution={"data": m.ParamResolution.UNRESOLVED},
    )


def _asset() -> m.CryptoAsset:
    occ = m.Occurrence(
        location=_location(),
        symbol="main",
        evidence=_evidence(),
        context_tags=(m.ContextTag.TEST,),
        analyzer_id="python",
        blob_sha="0" * 40,
    )
    return m.CryptoAsset(
        asset_id="abc",
        asset_type=m.AssetType.ALGORITHM,
        primitive=m.Primitive.MD5,
        functions=(m.CryptoFunction.HASH,),
        params={},
        quantum_exposure=m.QuantumExposure.NOT_APPLICABLE,
        confidence=m.Confidence.VERY_HIGH,
        occurrences=(occ,),
    )


def _finding() -> m.Finding:
    return m.Finding(
        finding_id="f" * 32,
        fingerprints={"rsashift/v1": "f" * 32},
        policy_id="WK-001",
        rule_ids=("RS-PY-HASH-MD5",),
        finding_class=m.FindingClass.WEAKNESS,
        severity=m.Severity.HIGH,
        confidence=m.Confidence.HIGH,
        category="classical-security",
        asset_id="abc",
        locations=(_location(),),
        title="MD5",
        message="msg",
        rationale="why",
        remediation="fix",
    )


def _report() -> m.Report:
    meta = m.Metadata(
        generated_at="2026-12-07T00:00:00Z",
        engine_version="0.1.0",
        ruleset_version="2026.12.0",
        policy=m.PolicyRef(profile="nist-2026", version="1.0.0"),
        fingerprint_algo_version=1,
        analyzers=(m.AnalyzerInfo(id="python", version="0.1.0"),),
        target=m.Target(kind="local", path_or_url=".", revision="worktree:x"),
        input_hash="h",
        limits=m.Limits(),
        report_hash="r",
    )
    body = m.ReportBody(
        coverage=m.Coverage(),
        inventory=(_asset(),),
        findings=(_finding(),),
        score=m.ScoreResult(state=m.ScoreState.NO_ASSETS_DETECTED),
    )
    return m.Report(schema_version="1.0.0", metadata=meta, body=body)


@pytest.mark.parametrize(
    "obj",
    [m.Limits(), _location(), _evidence(), _asset(), _finding(), _report(), m.Coverage()],
    ids=lambda o: type(o).__name__,
)
def test_round_trip(obj: pydantic.BaseModel) -> None:
    assert type(obj).model_validate_json(obj.model_dump_json(by_alias=True)) == obj


def test_finding_class_serialised_as_class() -> None:
    assert '"class":"weakness"' in _finding().model_dump_json(by_alias=True)


def test_unknown_field_rejected() -> None:
    with pytest.raises(pydantic.ValidationError):
        m.Limits.model_validate({"max_file_bytes": 1, "bogus": 2})


def test_models_are_frozen() -> None:
    lim = m.Limits()
    with pytest.raises(pydantic.ValidationError):
        lim.max_files = 3  # type: ignore[misc]


def test_limit_defaults() -> None:
    lim = m.Limits()
    assert lim.max_file_bytes == 1024 * 1024
    assert lim.max_total_bytes == 2 * 1024**3
    assert lim.max_files == 200_000
    assert lim.max_depth == 64
    assert lim.wall_clock_seconds == 900
    assert lim.per_file_seconds == 10


def test_evidence_ladder_ordering() -> None:
    order = m.EVIDENCE_LADDER
    assert order[0] is m.EvidenceKind.RESOLVED_CALL_LITERAL
    assert order[-1] is m.EvidenceKind.COMMENT_OR_DOC
    assert m.evidence_rank(m.EvidenceKind.RESOLVED_CALL_LITERAL) > m.evidence_rank(
        m.EvidenceKind.STRING_LITERAL
    )


def test_confidence_and_severity_ranks() -> None:
    assert m.confidence_rank(m.Confidence.VERY_HIGH) > m.confidence_rank(m.Confidence.LOW)
    assert m.severity_rank(m.Severity.CRITICAL) > m.severity_rank(m.Severity.INFO)
