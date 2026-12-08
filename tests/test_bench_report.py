"""Published benchmark report (step17 task-03)."""

from __future__ import annotations

import json
from pathlib import Path

from bench.harness import run

BENCH = Path(__file__).parent.parent / "bench"


def test_report_has_per_family_metrics_and_limitations() -> None:
    md = (BENCH / "REPORT.md").read_text(encoding="utf-8")
    assert "| Family | TP | FP | FN | Precision | Recall |" in md
    for tier in ("tier1", "tier1-java", "tier1-js", "tier2", "tier2-java", "tier2-js", "tier4"):
        assert f"## {tier} (" in md
    assert "## tier3" in md and "Pending" in md
    assert "## Limitations" in md and "must not be" in md


def test_committed_results_are_current(tmp_path: Path) -> None:
    """bench/results.json must be regenerated whenever rules, policy or corpus change."""
    fresh = run(BENCH / "corpus", out_dir=tmp_path)
    committed = json.loads((BENCH / "results.json").read_text(encoding="utf-8"))
    assert json.loads(json.dumps(fresh, sort_keys=True)) == committed, (
        "stale benchmark: run `uv run python -m bench run` and commit the output"
    )
    assert (tmp_path / "REPORT.md").read_text() == (BENCH / "REPORT.md").read_text()
