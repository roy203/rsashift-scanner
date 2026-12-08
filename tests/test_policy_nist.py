"""nist-2026 classical, key-management and agility entries (step09 task-02)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from rsashift.algorithms import classical_level, quantum_exposure
from rsashift.cli import app
from rsashift.engine import ScanConfig, scan
from rsashift.models import (
    AssetType,
    Confidence,
    ContextTag,
    Coverage,
    CryptoAsset,
    Evidence,
    EvidenceKind,
    FindingClass,
    Location,
    Occurrence,
    ParamResolution,
    Primitive,
)
from rsashift.policy import default_policy_dir, evaluate, load_policy

FIX = Path(__file__).parent / "fixtures"
PFIX = FIX / "policy" / "nist-2026"
POLICY = load_policy("nist-2026")
ENTRIES = list(POLICY.policy.entries)
CLASSICAL = [e for e in ENTRIES if e.id.split("-")[0] in {"WK", "MU", "KM", "AG"}]


def _asset(spec: dict[str, Any]) -> CryptoAsset:
    resolution = {}
    if "selector" in spec:
        resolution["selector"] = ParamResolution(spec["selector"])
    occ = Occurrence(
        location=Location(path="src/a.py", line=1),
        evidence=Evidence(
            kind=EvidenceKind.RESOLVED_CALL_LITERAL,
            api="x",
            rule_id="RS-TEST",
            resolution=resolution,
        ),
        analyzer_id="test",
        blob_sha="b",
        context_tags=tuple(ContextTag(c) for c in spec.get("contexts", ())),
    )
    return CryptoAsset(
        asset_id="0" * 16,
        asset_type=AssetType(spec.get("asset_type", "algorithm")),
        primitive=Primitive(spec["primitive"]),
        functions=tuple(spec.get("functions", ())),
        params=spec.get("params", {}),
        classical_level=classical_level(Primitive(spec["primitive"]), spec.get("params", {})),
        quantum_exposure=quantum_exposure(Primitive(spec["primitive"])),
        confidence=Confidence.HIGH,
        occurrences=(occ,),
    )


def _fired(entry_id: str, spec: dict[str, Any]) -> bool:
    fs = evaluate((_asset(spec),), Coverage(), POLICY)
    return any(
        f.policy_id == entry_id and f.finding_class is not FindingClass.INSUFFICIENT_EVIDENCE
        for f in fs
    )


def test_expected_entry_families_present() -> None:
    ids = {e.id for e in CLASSICAL}
    for want in (
        "WK-001",
        "WK-003",
        "WK-004",
        "WK-005",
        "WK-006",
        "WK-007",
        "WK-008",
        "MU-001",
        "MU-002",
        "MU-003",
        "MU-004",
        "KM-001",
        "AG-001",
    ):
        assert want in ids


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_entry_fixtures(entry: Any) -> None:
    path = PFIX / f"{entry.id}.yml"
    assert path.is_file(), f"missing fixture for {entry.id}"
    fx = yaml.safe_load(path.read_text())
    assert fx["positive"] and fx["negative"]
    for spec in fx["positive"]:
        assert _fired(entry.id, spec), (entry.id, "positive", spec)
    for spec in fx["negative"]:
        assert not _fired(entry.id, spec), (entry.id, "negative", spec)


@pytest.mark.parametrize("entry", ENTRIES, ids=lambda e: e.id)
def test_entries_cite_standards_with_revision_and_section(entry: Any) -> None:
    assert entry.standards, entry.id
    assert any(
        re.search(r"(Rev\.|RFC|§|Section|FIPS|OWASP|CWE|draft)", s) for s in entry.standards
    ), entry.id


def test_wording_lint() -> None:
    """Honest language: only weaknesses may be called broken; PQ threats are future."""
    banned = re.compile(r"\b(compromised|broken|insecure)\b", re.I)
    for path in default_policy_dir().glob("*.yml"):
        for e in load_policy(path).policy.entries:
            text = " ".join((e.title, e.message, e.rationale))
            if e.finding_class is not FindingClass.WEAKNESS:
                assert not banned.search(text), (path.name, e.id)
            if e.finding_class is FindingClass.PQ_MIGRATION:
                assert re.search(r"\bfuture\b", e.message, re.I), (path.name, e.id)
                assert re.search(r"\bclassical\b", e.message, re.I), (path.name, e.id)
            if e.id.startswith("PQ-"):
                assert not banned.search(text), (path.name, e.id)


def test_rsa_2048_signing_is_not_a_weakness() -> None:
    fs = evaluate(
        (_asset({"primitive": "RSA", "functions": ["sign"], "params": {"key_size": 2048}}),),
        Coverage(),
        POLICY,
    )
    assert not [f for f in fs if f.finding_class is FindingClass.WEAKNESS]


def test_misuse_fixture_end_to_end() -> None:
    rep = scan(str(FIX / "misuse"), ScanConfig(jobs=1))
    assert rep.metadata.policy.profile == "nist-2026"
    ids = {
        f.policy_id
        for f in rep.body.findings
        if f.finding_class is not FindingClass.INSUFFICIENT_EVIDENCE
    }
    for want in ("WK-001", "WK-005", "WK-006", "WK-009", "MU-001", "MU-002", "MU-003", "MU-004"):
        assert want in ids, (want, sorted(ids))
    wk = [f for f in rep.body.findings if f.policy_id.startswith("WK-")]
    assert all(any("NIST" in s or "RFC" in s for s in f.standards) for f in wk)
    # The RSA-2048 key in the same file yields no weakness.
    strong = [f for f in rep.body.findings if f.policy_id in {"WK-001", "WK-002"}]
    src = (FIX / "misuse" / "app.py").read_text().splitlines()
    weak_line = next(i for i, ln in enumerate(src, 1) if "65537, 1024" in ln)
    assert strong and all(loc.line == weak_line for f in strong for loc in f.locations)


def test_explain_prints_rationale_standards_remediation() -> None:
    r = CliRunner().invoke(app, ["explain", "WK-001"])
    assert r.exit_code == 0, r.output
    e = POLICY.policy.entries[[x.id for x in POLICY.policy.entries].index("WK-001")]
    assert e.rationale and e.rationale[:30] in r.output
    assert e.remediation[:30] in r.output
    assert e.standards[0] in r.output


def test_explain_unknown_id_is_usage_error() -> None:
    r = CliRunner().invoke(app, ["explain", "XX-999"])
    assert r.exit_code == 3


def _ids(spec: dict[str, Any]) -> dict[str, Any]:
    return {f.policy_id: f for f in evaluate((_asset(spec),), Coverage(), POLICY)}


def test_pq_key_size_irrelevant() -> None:
    small = _ids(
        {"primitive": "RSA", "functions": ["key-establishment"], "params": {"key_size": 2048}}
    )
    big = _ids(
        {"primitive": "RSA", "functions": ["key-establishment"], "params": {"key_size": 4096}}
    )
    assert small["PQ-001"].severity == big["PQ-001"].severity
    assert small["PQ-001"].finding_class is FindingClass.PQ_MIGRATION
    d = small["PQ-001"].dates
    assert d is not None and (d.deprecated_after, d.disallowed_after) == (
        "2030-12-31",
        "2035-12-31",
    )


def test_hybrid_is_transition_ready_not_migration() -> None:
    got = _ids(
        {
            "primitive": "Hybrid-KEM",
            "functions": ["key-establishment"],
            "params": {"parameter_set": "X25519MLKEM768"},
        }
    )
    assert "PQ-001" not in got
    assert got["PQ-010"].finding_class is FindingClass.INFORMATIONAL


def test_pq_priority_ordering() -> None:
    from rsashift.models import severity_rank

    kex = _ids({"primitive": "EC", "functions": ["key-establishment"]})["PQ-001"]
    sig = _ids({"primitive": "EdDSA", "functions": ["sign"]})["PQ-002"]
    assert severity_rank(kex.severity) > severity_rank(sig.severity)


def test_every_quantum_vulnerable_asset_gets_a_pq_finding() -> None:
    for prim in ("RSA", "EC", "DH", "DSA", "EdDSA"):
        for fns in ([], ["keygen"], ["sign"], ["key-establishment"], ["encrypt"]):
            got = _ids({"primitive": prim, "functions": fns})
            assert any(k in got for k in ("PQ-001", "PQ-002", "PQ-004")), (prim, fns)
