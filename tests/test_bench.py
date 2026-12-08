"""Benchmark harness: matching and metric arithmetic (step17 task-01)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from bench.harness import Expected, Predicted, evaluate_case, run
from bench.metrics import TIER_PROBABILITY, Counts, brier, ece

TOY = Path(__file__).parent / "fixtures" / "bench" / "toy"


def test_counts_precision_recall() -> None:
    c = Counts(tp=3, fp=1, fn=2)
    assert c.precision == pytest.approx(0.75)
    assert c.recall == pytest.approx(0.6)
    assert c.f1 == pytest.approx(2 * 0.75 * 0.6 / 1.35)
    assert Counts().precision is None and Counts().recall is None


def test_brier_and_ece_precomputed() -> None:
    # high=0.85 x2 (1 correct), low=0.30 x2 (0 correct)
    pairs = [(0.85, 1), (0.85, 0), (0.30, 0), (0.30, 0)]
    assert brier(pairs) == pytest.approx((0.15**2 + 0.85**2 + 0.09 + 0.09) / 4)
    # bins: high acc .5 vs .85 -> .35*2/4; low acc 0 vs .3 -> .3*2/4
    assert ece(pairs) == pytest.approx(0.35 * 0.5 + 0.30 * 0.5)
    assert brier([]) is None and ece([]) is None


def test_tier_probabilities_monotonic() -> None:
    p = [TIER_PROBABILITY[t] for t in ("very-high", "high", "medium", "low")]
    assert p == sorted(p, reverse=True)


def test_matching_rule() -> None:
    exp = [Expected("WK-001", "a.py", 4), Expected("WK-006", "a.py", 9)]
    amb = [Expected("PQ-001", None, None)]
    pred = [
        Predicted("WK-001", "a.py", 4, "very-high"),  # TP
        Predicted("WK-006", "a.py", 10, "high"),  # off by one -> FP at tolerance 0
        Predicted("PQ-001", "a.py", 4, "very-high"),  # ambiguous -> ignored
        Predicted("MU-001", "b.py", 1, "low"),  # FP
    ]
    r = evaluate_case(exp, amb, pred, tolerance=0)
    assert (r.total.tp, r.total.fp, r.total.fn) == (1, 2, 1)
    assert r.families["WK"].tp == 1 and r.families["MU"].fp == 1
    r1 = evaluate_case(exp, amb, pred, tolerance=1)
    assert (r1.total.tp, r1.total.fp, r1.total.fn) == (2, 1, 0)
    assert r1.location_exact == pytest.approx(0.5)


def test_run_writes_reports(tmp_path: Path) -> None:
    res = run(TOY, out_dir=tmp_path)
    data = json.loads((tmp_path / "results.json").read_text())
    md = (tmp_path / "REPORT.md").read_text()
    t1 = data["tiers"]["tier1"]
    assert t1["cases"] == 2
    assert t1["total"]["tp"] == 1 and t1["total"]["fn"] == 1
    assert "Precision" in md and "Limitations" in md
    assert res["tiers"]["tier1"]["families"]["WK"]["recall"] == pytest.approx(0.5)


def test_run_tier_filter(tmp_path: Path) -> None:
    res = run(TOY, out_dir=tmp_path, tiers=["tier9"])
    assert res["tiers"] == {}
