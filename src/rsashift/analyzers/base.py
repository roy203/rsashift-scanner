"""Analyzer protocol (design section 4.3). Analyzers are pure functions of one unit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from rsashift.models import RawDetection, ScanUnit
from rsashift.rules import Ruleset


@dataclass(frozen=True)
class AnalysisContext:
    ruleset: Ruleset


@dataclass(frozen=True)
class AnalysisResult:
    detections: tuple[RawDetection, ...] = ()
    parse_errors: int = 0
    notes: tuple[str, ...] = field(default=())


@runtime_checkable
class Analyzer(Protocol):
    id: str
    version: str
    #: ScanUnit kinds this analyzer handles, e.g. {"source:python"}.
    kinds: frozenset[str]

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult: ...
