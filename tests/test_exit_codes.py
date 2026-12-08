"""--fail-on and the exit-code contract (step14 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.engine import ScanConfig, scan
from rsashift.errors import UsageError
from rsashift.gate import evaluate_gates, parse_fail_on

FIX = Path(__file__).parent / "fixtures"


def code(*args: str) -> tuple[int, str]:
    r = CliRunner().invoke(app, ["scan", *args, "--format", "json"])
    return r.exit_code, r.stderr


def test_default_zero_with_weaknesses() -> None:
    assert code(str(FIX / "misuse"))[0] == 0


@pytest.mark.parametrize(
    ("expr", "expected"),
    [
        ("severity=high", 1),
        ("severity=critical", 1),
        ("grade=C", 1),
        ("grade=F", 0),
        ("score=30", 0),
        ("score=70", 1),
    ],
)
def test_thresholds_on_misuse(expr: str, expected: int) -> None:
    assert code(str(FIX / "misuse"), "--fail-on", expr)[0] == expected


def test_multiple_fail_on_any_triggers() -> None:
    assert code(str(FIX / "misuse"), "--fail-on", "grade=F", "--fail-on", "severity=high")[0] == 1


def test_withheld_grade_fails_with_message() -> None:
    rc, err = code(str(FIX / "go_only"), "--fail-on", "grade=C")
    assert rc == 1
    assert "withheld" in err and "insufficient-coverage" in err


def test_no_assets_passes_grade_gate() -> None:
    assert code(str(FIX / "no_crypto"), "--fail-on", "grade=C")[0] == 0


def test_severity_ignores_accepted_suppression(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "import hashlib\nhashlib.md5(b'x')  # rsashift: ignore WK-005 reason=\"checksum\"\n"
    )
    assert code(str(tmp_path), "--fail-on", "severity=medium")[0] == 0
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    assert code(str(tmp_path), "--fail-on", "severity=medium")[0] == 1


def test_informational_does_not_trigger_severity(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import oqs\noqs.KeyEncapsulation('ML-KEM-768')\n")
    assert code(str(tmp_path), "--fail-on", "severity=info")[0] == 0


def test_partial_exit_4_but_not_over_1(tmp_path: Path) -> None:
    for i in range(3):
        (tmp_path / f"m{i}.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    # files beyond the limit make the scan partial
    r = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", "json", "--max-file-size", "5"])
    assert r.exit_code == 0  # oversized files are skipped, not partial
    from rsashift.models import Limits

    rep = scan(str(tmp_path), ScanConfig(jobs=1, limits=Limits(max_files=1)))
    assert rep.body.coverage.partial
    assert evaluate_gates(rep, ()).exit_code == 4
    assert evaluate_gates(rep, parse_fail_on(["severity=low"])).exit_code == 1


@pytest.mark.parametrize(
    "bad", ["severity=urgent", "grade=Z", "score=101", "score=x", "colour=red", "high"]
)
def test_invalid_fail_on_exit_3(bad: str) -> None:
    assert code(str(FIX / "misuse"), "--fail-on", bad)[0] == 3
    with pytest.raises(UsageError):
        parse_fail_on([bad])


def test_errors_take_precedence() -> None:
    assert code(str(FIX / "nope"), "--fail-on", "severity=high")[0] == 2


def test_file_count_limit_still_analyses_admitted_files(tmp_path: Path) -> None:
    """Regression: stopping intake must not cancel analysis of admitted files."""
    from rsashift.models import Limits

    for i in range(3):
        (tmp_path / f"m{i}.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    rep = scan(str(tmp_path), ScanConfig(jobs=1, limits=Limits(max_files=2)))
    cov = rep.body.coverage
    assert cov.files_analyzed == 2
    assert cov.partial and cov.partial_reasons == ("file-count-limit",)
