"""Fault-injection analyzers used only by tests (imported in worker processes)."""

from __future__ import annotations

import os
import time

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.models import (
    AssetType,
    Evidence,
    EvidenceKind,
    Location,
    Primitive,
    RawDetection,
    ScanUnit,
)


class _Base:
    version = "0"
    kinds = frozenset({"source:python"})


class EchoAnalyzer(_Base):
    """Emits one detection per unit whose content contains 'md5'."""

    id = "echo"

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        dets = []
        if b"md5" in content:
            dets.append(
                RawDetection(
                    analyzer_id=self.id,
                    rule_id="RS-TEST-ECHO",
                    asset_type=AssetType.ALGORITHM,
                    primitive=Primitive.MD5,
                    location=Location(path=unit.path, line=1),
                    evidence=Evidence(kind=EvidenceKind.STRING_LITERAL, rule_id="RS-TEST-ECHO"),
                    blob_sha=unit.blob_sha,
                )
            )
        return AnalysisResult(detections=tuple(dets))


class SleepAnalyzer(_Base):
    id = "sleep"

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        if b"sleep" in content:
            time.sleep(60)
        return AnalysisResult()


class CrashAnalyzer(_Base):
    id = "crash"

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        if b"raise" in content:
            raise RuntimeError("boom")
        if b"exit" in content:
            os._exit(17)
        return AnalysisResult()
