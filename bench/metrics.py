"""Precision/recall and confidence-calibration metrics (NFR-08)."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

#: Probability each confidence tier claims, used for ECE and Brier. These are
#: declared hypotheses that the benchmark tests, not measured values.
TIER_PROBABILITY: dict[str, float] = {
    "very-high": 0.95,
    "high": 0.85,
    "medium": 0.60,
    "low": 0.30,
}


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def add(self, other: Counts) -> None:
        self.tp += other.tp
        self.fp += other.fp
        self.fn += other.fn

    @property
    def precision(self) -> float | None:
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> float | None:
        d = self.tp + self.fn
        return self.tp / d if d else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or p + r == 0:
            return None
        return 2 * p * r / (p + r)

    def as_dict(self) -> dict[str, float | int | None]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
        }


Pair = tuple[float, int]


def brier(pairs: Sequence[Pair]) -> float | None:
    if not pairs:
        return None
    return math.fsum((p - y) ** 2 for p, y in pairs) / len(pairs)


def ece(pairs: Sequence[Pair]) -> float | None:
    """Expected calibration error with one bin per declared probability."""
    if not pairs:
        return None
    bins: dict[float, list[int]] = {}
    for p, y in pairs:
        bins.setdefault(p, []).append(y)
    n = len(pairs)
    return math.fsum(abs(math.fsum(ys) / len(ys) - p) * len(ys) / n for p, ys in bins.items())
