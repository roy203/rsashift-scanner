"""Analyzer registry (completed in step 05 task 02)."""

from __future__ import annotations

from pathlib import Path

from rsashift.models import RawDetection
from rsashift.rules import Ruleset


def detect_file(path: Path, rel: str, ruleset: Ruleset) -> list[RawDetection] | None:
    """Analyse one fixture file in-process; None when no analyzer handles it."""
    return None
