"""hashlib ``usedforsecurity=False`` marks a non-security use (QA self-scan finding)."""

from __future__ import annotations

from pathlib import Path

from rsashift.engine import ScanConfig, scan

NOW = "2026-12-08T00:00:00Z"


def _policies(tmp_path: Path, src: str) -> dict[str, list[int]]:
    (tmp_path / "a.py").write_text("import hashlib\n" + src)
    rep = scan(str(tmp_path), ScanConfig(jobs=1, now=NOW))
    out: dict[str, list[int]] = {}
    for f in rep.body.findings:
        out.setdefault(f.policy_id, []).extend(loc.line for loc in f.locations)
    return out


def test_declared_non_security_hashes_are_not_weaknesses(tmp_path: Path) -> None:
    ids = _policies(
        tmp_path,
        "hashlib.sha1(b'x', usedforsecurity=False)\n"
        "hashlib.md5(usedforsecurity=False)\n"
        "hashlib.new('md5', usedforsecurity=False)\n",
    )
    assert "MU-005" not in ids and "WK-005" not in ids


def test_security_or_default_hashes_still_reported(tmp_path: Path) -> None:
    ids = _policies(
        tmp_path,
        "hashlib.sha1(b'x')\nhashlib.md5(usedforsecurity=True)\nhashlib.new('md5', b'x')\n",
    )
    assert ids["MU-005"] == [2]
    assert sorted(ids["WK-005"]) == [3, 4]


def test_non_security_flag_recorded_on_asset(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.sha1(usedforsecurity=False)\n")
    rep = scan(str(tmp_path), ScanConfig(jobs=1, now=NOW))
    (asset,) = [a for a in rep.body.inventory if a.primitive == "SHA-1"]
    assert asset.params["used_for_security"] is False
