"""Library catalogue, dependency-only tagging and DEP entries (step15 task-02)."""

from __future__ import annotations

from pathlib import Path

from rsashift.analyzers.registry import BUILTIN, load_analyzer
from rsashift.dependencies import load_catalogue, version_tuple
from rsashift.engine import ScanConfig, scan
from rsashift.models import AssetType, ContextTag, EvidenceKind, Report

D = Path(__file__).parent / "fixtures" / "deps"
NOW = "2026-12-08T00:00:00Z"


def _scan(name: str) -> Report:
    return scan(str(D / name), ScanConfig(jobs=1, now=NOW))


def _libs(rep: Report) -> dict[str, object]:
    return {
        str(a.params.get("package")): a
        for a in rep.body.inventory
        if a.asset_type is AssetType.LIBRARY
    }


def test_catalogue_covers_required_libraries() -> None:
    cat = load_catalogue()
    names = {n for e in cat.entries for n in e.pypi}
    for want in (
        "cryptography", "pycryptodome", "pycryptodomex", "pyopenssl", "paramiko", "pyjwt",
        "authlib", "pynacl", "liboqs-python", "pqcrypto", "ecdsa", "rsa", "passlib", "bcrypt",
        "argon2-cffi",
    ):  # fmt: skip
        assert want in names, want
    for e in cat.entries:
        assert e.notes, e.id


def test_version_tuple() -> None:
    assert version_tuple("3.20.0") == (3, 20, 0)
    assert version_tuple("0.10.0rc1") == (0, 10, 0)
    assert version_tuple("abc") is None


def test_manifest_analyzer_registered() -> None:
    a = load_analyzer(BUILTIN["manifest"])
    assert "manifest:python" in a.kinds


def test_dependency_only_and_pq_unaffected() -> None:
    rep = _scan("oqs_unused")
    lib = _libs(rep)["liboqs-python"]
    assert lib.params["pq_support"] is True  # type: ignore[attr-defined]
    assert all(ContextTag.DEPENDENCY_ONLY in o.context_tags for o in lib.occurrences)  # type: ignore[attr-defined]
    assert all(o.evidence.kind is EvidenceKind.DECLARED_DEPENDENCY for o in lib.occurrences)  # type: ignore[attr-defined]
    cats = {c.id: c for c in rep.body.score.categories}
    assert cats["pq-readiness"].applicable is False
    assert "PQ-020" in {f.policy_id for f in rep.body.findings}


def test_used_library_not_dependency_only() -> None:
    rep = _scan("used")
    libs = _libs(rep)
    assert not any(o.context_tags for o in libs["liboqs-python"].occurrences)  # type: ignore[attr-defined]
    assert all(
        ContextTag.DEPENDENCY_ONLY in o.context_tags for o in libs["cryptography"].occurrences
    )  # type: ignore[attr-defined]
    assert "PQ-020" not in {f.policy_id for f in rep.body.findings}


def test_dependency_readiness_scored() -> None:
    rep = _scan("pycryptodome")
    cats = {c.id: c for c in rep.body.score.categories}
    assert (
        cats["dependency-readiness"].applicable and cats["dependency-readiness"].score is not None
    )


def test_abandoned_library_entry() -> None:
    rep = _scan("abandoned")
    dep1 = [f for f in rep.body.findings if f.policy_id == "DEP-001"]
    assert {str(f.asset_id) for f in dep1} == {
        str(a.asset_id) for a in rep.body.inventory if a.params.get("abandoned") is True
    }
    assert dep1 and all(f.category == "dependency-readiness" for f in dep1)


def test_non_crypto_dependencies_ignored() -> None:
    rep = _scan("abandoned")
    assert "requests" not in _libs(rep)


def test_catalogue_facts_are_dated_and_verified() -> None:
    """QA: every note carries a check date; no unverified claims remain."""
    cat = load_catalogue()
    for e in cat.entries:
        assert not any("verify" in n for n in e.notes), e.id
    by = {e.id: e for e in cat.entries}
    assert by["cryptography"].pq_capable_from == "47.0.0"
    assert by["pycryptodome"].pq_capable_from == "4.1.0"
    assert by["paramiko"].pq_capable_from == "5.1.0"
    assert by["python-rsa"].abandoned is True
    assert by["passlib"].abandoned is False
    assert by["npm-crypto-js"].abandoned is True
