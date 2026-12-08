"""Inline ignores and .rsashift.yml exceptions (step11 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.engine import ScanConfig, scan
from rsashift.errors import PolicyError
from rsashift.models import Finding, Report
from rsashift.suppressions import load_exceptions, parse_inline

NOW = "2026-12-08T00:00:00Z"


def _exc(body: str) -> str:
    return "exceptions:\n  - {" + body + "}\n"


CODE = "import hashlib\n\n\ndef digest(data):\n    return hashlib.md5(data).hexdigest(){c}\n"


def _scan(root: Path) -> Report:
    return scan(str(root), ScanConfig(jobs=1, now=NOW))


def _md5(rep: Report) -> Finding:
    return next(f for f in rep.body.findings if f.policy_id == "WK-005")


def _repo(tmp_path: Path, comment: str = "", above: str = "", config: str | None = None) -> Path:
    src = CODE.replace("{c}", comment)
    if above:
        src = src.replace("    return hashlib", f"    {above}\n    return hashlib")
    (tmp_path / "app.py").write_text(src)
    if config is not None:
        (tmp_path / ".rsashift.yml").write_text(config)
    return tmp_path


# ------------------------------------------------------------------ parser
def test_parse_inline_forms() -> None:
    src = (
        'x = 1  # rsashift: ignore WK-005 reason="checksum only"\n'
        "# rsashift: ignore RS-PY-HASHLIB-MD5, MU-005 reason='legacy' until=2027-01-31\n"
        "y = 2\n"
        "z = 3  # rsashift: ignore WK-001\n"
        "w = 4  # unrelated comment\n"
    )
    got = parse_inline(src, "a.py")
    assert [(s.target_id, s.line, s.reason, s.until) for s in got] == [
        ("WK-005", 1, "checksum only", None),
        ("RS-PY-HASHLIB-MD5", 3, "legacy", "2027-01-31"),
        ("MU-005", 3, "legacy", "2027-01-31"),
        ("WK-001", 4, None, None),
    ]


def test_parse_ignores_string_contents() -> None:
    assert parse_inline('s = "# rsashift: ignore WK-005 reason=\\"x\\""\n', "a.py") == []


# ------------------------------------------------------------------ inline
def test_inline_ignore_with_reason_is_visible_and_accepted(tmp_path: Path) -> None:
    rep = _scan(_repo(tmp_path, '  # rsashift: ignore WK-005 reason="checksum only"'))
    f = _md5(rep)
    assert f.suppression is not None
    assert (f.suppression.kind, f.suppression.status) == ("inline", "accepted")
    assert f.suppression.justification == "checksum only"
    assert rep.body.suppressed_count == 1


def test_ignore_on_preceding_line_applies(tmp_path: Path) -> None:
    rep = _scan(_repo(tmp_path, above='# rsashift: ignore RS-PY-HASHLIB-MD5 reason="ok"'))
    assert _md5(rep).suppression is not None


def test_ignore_without_reason_not_applied_and_noted(tmp_path: Path) -> None:
    rep = _scan(_repo(tmp_path, "  # rsashift: ignore WK-005"))
    assert _md5(rep).suppression is None
    assert rep.body.suppressed_count == 0
    assert any("no reason" in x and "app.py:5" in x for x in rep.body.limitations)


def test_inline_until_in_past_is_expired(tmp_path: Path) -> None:
    rep = _scan(_repo(tmp_path, '  # rsashift: ignore WK-005 reason="x" until=2026-01-01'))
    f = _md5(rep)
    assert f.suppression is not None and f.suppression.status == "expired"
    assert rep.body.suppressed_count == 0


def test_partial_coverage_does_not_suppress(tmp_path: Path) -> None:
    root = _repo(tmp_path, '  # rsashift: ignore WK-005 reason="x"')
    (root / "other.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    rep = _scan(root)
    assert _md5(rep).suppression is None


def test_other_finding_unaffected(tmp_path: Path) -> None:
    rep = _scan(_repo(tmp_path, '  # rsashift: ignore WK-005 reason="x"'))
    assert all(f.suppression is None for f in rep.body.findings if f.policy_id != "WK-005")


# ------------------------------------------------------------------ file exceptions
def test_file_exception_accepted(tmp_path: Path) -> None:
    cfg = _exc('id: WK-005, path: "*.py", justification: "checksums", expires: "2027-06-30"')
    rep = _scan(_repo(tmp_path, config=cfg))
    f = _md5(rep)
    assert f.suppression is not None
    assert (f.suppression.kind, f.suppression.status, f.suppression.expires) == (
        "file",
        "accepted",
        "2027-06-30",
    )


def test_file_exception_expired(tmp_path: Path) -> None:
    cfg = "exceptions:\n  - {id: WK-005, justification: old, expires: '2025-01-01'}\n"
    rep = _scan(_repo(tmp_path, config=cfg))
    f = _md5(rep)
    assert f.suppression is not None and f.suppression.status == "expired"
    assert rep.body.suppressed_count == 0


def test_file_exception_by_fingerprint(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    fid = _md5(_scan(root)).finding_id
    (root / ".rsashift.yml").write_text(
        _exc(f"id: WK-005, fingerprint: {fid}, justification: j, expires: '2027-01-01'")
    )
    assert _md5(_scan(root)).suppression is not None
    (root / ".rsashift.yml").write_text(
        _exc("id: WK-005, fingerprint: deadbeef, justification: j, expires: '2027-01-01'")
    )
    assert _md5(_scan(root)).suppression is None


def test_path_glob_must_match(tmp_path: Path) -> None:
    cfg = _exc('id: WK-005, path: "vendor/**", justification: j, expires: "2027-01-01"')
    assert _md5(_scan(_repo(tmp_path, config=cfg))).suppression is None


@pytest.mark.parametrize(
    "cfg",
    [
        "exceptions:\n  - {id: WK-005, expires: '2027-01-01'}\n",
        "exceptions:\n  - {id: WK-005, justification: j}\n",
        "exceptions:\n  - {id: WK-005, justification: j, expires: soon}\n",
        "exceptions: !!python/object/apply:os.system ['true']\n",
        "unknown_key: 1\n",
    ],
)
def test_invalid_exception_files_rejected(tmp_path: Path, cfg: str) -> None:
    (tmp_path / ".rsashift.yml").write_text(cfg)
    with pytest.raises(PolicyError):
        load_exceptions((tmp_path / ".rsashift.yml").read_bytes())


def test_suppression_never_hides_finding(tmp_path: Path) -> None:
    plain_root, ignored_root = tmp_path / "a", tmp_path / "b"
    plain_root.mkdir()
    ignored_root.mkdir()
    plain = _scan(_repo(plain_root))
    ignored = _scan(_repo(ignored_root, '  # rsashift: ignore WK-005 reason="x"'))
    assert {f.policy_id for f in plain.body.findings} == {
        f.policy_id for f in ignored.body.findings
    }
