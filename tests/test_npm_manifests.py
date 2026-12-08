"""npm manifests, lockfiles and catalogue entries (step29 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.dependencies import load_catalogue
from rsashift.discovery.classify import classify
from rsashift.engine import ScanConfig, scan
from rsashift.manifests import Dependency, ManifestError, parse_manifest
from rsashift.models import AssetType, ContextTag, EvidenceKind, Report

M = Path(__file__).parent / "fixtures" / "manifests" / "npm"
D = Path(__file__).parent / "fixtures" / "deps"
NOW = "2026-12-08T00:00:00Z"


def _deps(name: str) -> dict[str, Dependency]:
    path = M / name
    return {d.name: d for d in parse_manifest(path.name, path.read_bytes(), name)}


def _libs(rep: Report) -> dict[str, object]:
    return {
        str(a.params.get("package")): a
        for a in rep.body.inventory
        if a.asset_type is AssetType.LIBRARY
    }


def test_package_json_sections_and_scopes() -> None:
    deps = _deps("package.json")
    assert set(deps) == {"node-forge", "express", "@noble/curves", "bcrypt"}
    assert all(d.ecosystem == "npm" for d in deps.values())
    assert deps["node-forge"].scope == "main" and deps["node-forge"].spec == "^1.3.1"
    assert deps["node-forge"].version is None
    assert deps["express"].version == "4.19.2"
    assert deps["@noble/curves"].scope == "dev"
    assert deps["bcrypt"].scope == "optional"
    assert deps["node-forge"].line == 5


def test_package_lock_v3() -> None:
    deps = _deps("package-lock.json")
    assert set(deps) == {"node-forge", "express", "@noble/hashes"}  # root and workspace skipped
    assert deps["node-forge"].version == "1.3.1" and deps["node-forge"].scope == "lock"
    assert deps["@noble/hashes"].version == "1.3.3"


def test_package_lock_v1_dependencies() -> None:
    text = b'{"lockfileVersion": 1, "dependencies": {"node-forge": {"version": "0.10.0"}}}'
    (dep,) = parse_manifest("package-lock.json", text, "package-lock.json")
    assert (dep.name, dep.version) == ("node-forge", "0.10.0")


def test_yarn_lock() -> None:
    deps = _deps("yarn.lock")
    assert set(deps) == {"jsonwebtoken", "@noble/post-quantum", "tweetnacl"}
    assert deps["@noble/post-quantum"].version == "0.2.1"
    assert deps["jsonwebtoken"].line == 5


def test_pnpm_lock() -> None:
    deps = _deps("pnpm-lock.yaml")
    assert {"crypto-js", "@noble/ciphers", "bcryptjs"} <= set(deps)
    assert deps["@noble/ciphers"].version == "0.5.3"
    assert deps["bcryptjs"].version == "2.4.3"


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("package.json", b"{not json"),
        ("package.json", b"[1, 2]"),
        ("pnpm-lock.yaml", b"packages: [unclosed"),
        ("package-lock.json", b'{"packages": 3}'),
    ],
)
def test_malformed_npm_manifests(name: str, content: bytes) -> None:
    with pytest.raises(ManifestError):
        parse_manifest(name, content, name)


def test_pnpm_yaml_aliases_not_expanded() -> None:
    bomb = b"a: &a [x, x]\nb: &b [*a, *a]\npackages: {}\n"
    with pytest.raises(ManifestError, match="aliases"):
        parse_manifest("pnpm-lock.yaml", bomb, "pnpm-lock.yaml")


def test_classified_as_javascript_manifest() -> None:
    for name in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        assert classify(f"web/{name}", b"{}").kind == "manifest:javascript"


def test_catalogue_npm_entries() -> None:
    by_npm = load_catalogue().by_npm()
    for pkg in (
        "node-forge", "jsonwebtoken", "bcrypt", "bcryptjs", "tweetnacl",
        "@noble/curves", "@noble/hashes", "@noble/post-quantum", "crypto-js",
    ):  # fmt: skip
        assert pkg in by_npm, pkg
    assert by_npm["@noble/post-quantum"].pq_capable_from == "0"
    assert "node-forge" in by_npm["node-forge"].code_libraries


def test_package_json_and_lock_report_library_asset() -> None:
    rep = scan(str(D / "npm_forge"), ScanConfig(jobs=1, now=NOW))
    lib = _libs(rep)["npm-node-forge"]
    assert lib.asset_type is AssetType.LIBRARY  # type: ignore[attr-defined]
    paths = {o.location.path for o in lib.occurrences}  # type: ignore[attr-defined]
    assert paths == {"package.json", "package-lock.json"}
    kinds = {o.location.path: o.evidence.kind for o in lib.occurrences}  # type: ignore[attr-defined]
    assert kinds == {
        "package.json": EvidenceKind.DECLARED_DEPENDENCY,  # direct
        "package-lock.json": EvidenceKind.LOCKFILE_ENTRY,  # direct or transitive
    }
    assert all(ContextTag.DEPENDENCY_ONLY in o.context_tags for o in lib.occurrences)  # type: ignore[attr-defined]
    assert "express" not in _libs(rep)


def test_lockfile_only_library_is_inventory_not_usage() -> None:
    """DQ-019: a transitive lockfile entry is inventory evidence, never usage."""
    rep = scan(str(D / "npm_forge"), ScanConfig(jobs=1, now=NOW))
    lib = _libs(rep)["npm-noble-hashes"]
    assert {o.evidence.kind for o in lib.occurrences} == {EvidenceKind.LOCKFILE_ENTRY}  # type: ignore[attr-defined]
    assert all(ContextTag.DEPENDENCY_ONLY in o.context_tags for o in lib.occurrences)  # type: ignore[attr-defined]
    assert lib.functions == ()  # type: ignore[attr-defined]


def test_used_npm_library_not_dependency_only() -> None:
    rep = scan(str(D / "npm_used"), ScanConfig(jobs=1, now=NOW))
    libs = _libs(rep)
    assert not any(o.context_tags for o in libs["npm-node-forge"].occurrences)  # type: ignore[attr-defined]
    assert libs["npm-noble-post-quantum"].params["pq_support"] is True  # type: ignore[attr-defined]


def test_key_line_index_is_linear_on_long_whitespace() -> None:
    """QA review: a lazy key group plus greedy whitespace was quadratic."""
    import time

    head = '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}},\n"x": [\n'
    text = head + "1" + " " * 80_000 + ",2]}\n"
    start = time.perf_counter()
    deps = parse_manifest("package-lock.json", text.encode(), "p")
    assert time.perf_counter() - start < 1.0
    assert [d.name for d in deps] == ["a"]
