"""Text renderer (step13 task-01)."""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from rsashift.engine import ScanConfig, scan
from rsashift.models import Report
from rsashift.render.text import render

FIX = Path(__file__).parent / "fixtures"
SNAP = Path(__file__).parent / "snapshots"
ANSI = re.compile(r"\x1b\[[0-9;]*m")
NOW = "2026-12-08T00:00:00Z"


def _report(name: str) -> Report:
    return scan(str(FIX / name), ScanConfig(jobs=1, now=NOW))


def _stable(text: str, name: str) -> str:
    return text.replace(str(FIX / name), f"<fixtures>/{name}")


@pytest.mark.parametrize("name", ["mixed", "misuse"])
def test_sections_present(name: str) -> None:
    out = render(_report(name), color=False, max_findings=20)
    for heading in ("RSAShift", "Categories", "Findings", "Coverage", "Limitations"):
        assert heading in out, heading
    assert "nist-2026 0.1.0" in out
    assert f"ruleset {(_report(name)).metadata.ruleset_version}" in out


def test_banner_states() -> None:
    assert "Grade F" in render(_report("misuse"), color=False, max_findings=5)
    assert (
        "insufficient coverage" in render(_report("go_only"), color=False, max_findings=5).lower()
    )
    assert (
        "no cryptographic assets"
        in render(_report("no_crypto"), color=False, max_findings=5).lower()
    )


def test_caps_and_top_n() -> None:
    out = render(_report("misuse"), color=False, max_findings=3)
    assert "WK-006" in out and "capped" in out.lower()
    assert re.search(r"and \d+ more finding", out)


def test_no_color_has_no_ansi_and_color_does() -> None:
    rep = _report("misuse")
    assert not ANSI.search(render(rep, color=False, max_findings=10))
    assert ANSI.search(render(rep, color=True, max_findings=10))


def test_never_prints_snippets_absent_from_report() -> None:
    rep = _report("misuse")
    out = render(rep, color=False, max_findings=50)
    assert 'b"8bytekey"' not in out


@pytest.mark.parametrize("name", ["mixed", "misuse"])
def test_snapshot(name: str) -> None:
    out = _stable(render(_report(name), color=False, max_findings=20), name)
    snap = SNAP / f"{name}.txt"
    if os.environ.get("RSASHIFT_UPDATE_SNAPSHOTS") == "1":
        snap.write_text(out, encoding="utf-8")
    assert snap.is_file(), "run with RSASHIFT_UPDATE_SNAPSHOTS=1 and review the snapshot"
    assert out == snap.read_text(encoding="utf-8")
