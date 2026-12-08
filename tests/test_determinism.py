"""Determinism: same input -> same report hash, across job counts and OSes (step19 task-01)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from bench.determinism import GOLDEN, fixture_targets, report_hashes

ROOT = Path(__file__).parent.parent


def test_targets_found() -> None:
    names = [n for n, _ in fixture_targets(ROOT)]
    assert len(names) >= 40 and "mixed" in names and "misuse" in names


@pytest.fixture(scope="module")
def serial() -> dict[str, str]:
    return report_hashes(ROOT, jobs=1)


def test_hash_identical_across_job_counts(serial: dict[str, str]) -> None:
    assert report_hashes(ROOT, jobs=4) == serial


@pytest.mark.skipif(
    os.environ.get("RSASHIFT_UPDATE_GOLDEN") == "1", reason="regenerating golden hashes"
)
def test_hashes_match_committed_golden(serial: dict[str, str]) -> None:
    """Every OS must produce the hashes committed from any other OS (a second scan)."""
    golden = json.loads((ROOT / GOLDEN).read_text(encoding="utf-8"))
    assert serial == golden, (
        "report hashes changed: if intended, run "
        "`RSASHIFT_UPDATE_GOLDEN=1 uv run python -m bench.determinism --write`"
    )
