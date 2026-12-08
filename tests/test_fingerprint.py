"""Finding fingerprints rsashift/v1 and v1-pathless (step11 task-01)."""

from __future__ import annotations

import shutil
from pathlib import Path

from rsashift.engine import ScanConfig, scan
from rsashift.fingerprint import (
    PATHLESS,
    V1,
    finding_fingerprints,
    normalize_line,
    normalize_path,
)
from rsashift.models import Report

SRC = """import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa


def weak():
    return rsa.generate_private_key(65537, 1024)


def digest(data):
    return hashlib.md5(data).hexdigest()
"""
REFORMATTED = """import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa

# a new comment block that shifts every line down
# by several lines


def weak():
        return rsa.generate_private_key( 65537,   1024 )


def digest(data):
    return   hashlib.md5(data).hexdigest()  # rsashift: ignore WK-005 reason="checksum"
"""


def _ids(rep: Report, key: str = "finding_id") -> set[tuple[str, str]]:
    out = set()
    for f in rep.body.findings:
        val = f.finding_id if key == "finding_id" else f.fingerprints[key]
        out.add((f.policy_id, val))
    return out


def _scan(root: Path) -> Report:
    return scan(str(root), ScanConfig(jobs=1))


def test_normalize_line() -> None:
    a = normalize_line("    return rsa.generate_private_key(65537,  1024)  # comment", "a.py")
    b = normalize_line("return rsa.generate_private_key( 65537, 1024 )", "a.py")
    assert a == b
    assert normalize_line("x('md5')", "a.py") == normalize_line('x("md5")', "a.py")
    assert normalize_line("x('md5')", "a.py") != normalize_line("x('sha1')", "a.py")
    assert "md5" not in normalize_line("x('md5')", "a.py")
    assert normalize_line("x('a # b')", "a.py") != normalize_line("x('a')", "a.py")
    assert normalize_line("call(1) // c", "a.js") == normalize_line("call(1)", "a.js")
    assert normalize_line("a // b", "a.py") != normalize_line("a", "a.py")


def test_normalize_path_cross_os() -> None:
    assert normalize_path("src\\pkg\\a.py") == "src/pkg/a.py"
    assert normalize_path("./src/a.py") == "src/a.py"


def test_fingerprint_format() -> None:
    fp = finding_fingerprints("WK-001", "a" * 16, "src\\a.py", "f", "x.y", "call(1)")
    assert set(fp) == {V1, PATHLESS}
    assert all(len(v) == 32 and int(v, 16) >= 0 for v in fp.values())
    posix = finding_fingerprints("WK-001", "a" * 16, "src/a.py", "f", "x.y", "call(1)")
    assert fp == posix


def test_stable_across_reformat_and_line_shift(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "pkg").mkdir(parents=True)
    (b / "pkg").mkdir(parents=True)
    (a / "pkg" / "m.py").write_text(SRC)
    (b / "pkg" / "m.py").write_text(REFORMATTED)
    ra, rb = _scan(a), _scan(b)
    assert ra.body.findings
    assert _ids(ra) == _ids(rb)
    assert ra.metadata.fingerprint_algo_version == 1


def test_rename_changes_v1_not_pathless(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "pkg").mkdir(parents=True)
    (b / "pkg").mkdir(parents=True)
    (a / "pkg" / "m.py").write_text(SRC)
    (b / "pkg" / "renamed.py").write_text(SRC)
    ra, rb = _scan(a), _scan(b)
    assert _ids(ra, V1).isdisjoint(_ids(rb, V1))
    assert _ids(ra, PATHLESS) == _ids(rb, PATHLESS)
    for f in ra.body.findings:
        assert f.finding_id == f.fingerprints[V1]


def test_ids_unique_and_independent_of_extra_occurrence_order(tmp_path: Path) -> None:
    root = tmp_path / "r"
    root.mkdir()
    (root / "m.py").write_text(SRC)
    rep = _scan(root)
    ids = [f.finding_id for f in rep.body.findings]
    assert len(ids) == len(set(ids))
    shutil.copy(root / "m.py", root / "n.py")
    rep2 = _scan(root)
    assert len(rep2.body.findings) == len(rep.body.findings)
