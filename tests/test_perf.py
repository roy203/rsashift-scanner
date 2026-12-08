"""Performance budget and corpus generator (step19 task-02)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from bench.perf import BASELINE, BUDGET_SECONDS, check, generate, measure


def _digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*.py")):
        h.update(p.relative_to(root).as_posix().encode() + p.read_bytes())
    return h.hexdigest()


def test_generator_is_deterministic(tmp_path: Path) -> None:
    a = generate(tmp_path / "a", lines=3000)
    b = generate(tmp_path / "b", lines=3000)
    assert a == b and a[1] >= 3000
    assert _digest(tmp_path / "a") == _digest(tmp_path / "b")


def test_check_flags_budget_and_regression() -> None:
    ok = {"platform": "p", "seconds": 10.0, "peak_rss_mib": 100.0, "partial": False}
    assert check(ok) == []
    assert check({**ok, "seconds": BUDGET_SECONDS + 1})
    assert check({**ok, "peak_rss_mib": 2048.0})
    assert check({**ok, "partial": True})
    assert check({**ok, "seconds": 12.5}, {"p": {"seconds": 10.0}})  # +25%
    assert not check({**ok, "seconds": 11.5}, {"p": {"seconds": 10.0}})  # +15%


def test_baseline_recorded() -> None:
    data = json.loads(BASELINE.read_text())
    assert data and all(v["lines"] >= 50_000 for v in data.values())


@pytest.mark.perf
def test_perf_budget_50k_lines() -> None:
    result = measure(50_000, jobs=2)
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    assert not check(result, baseline), result
