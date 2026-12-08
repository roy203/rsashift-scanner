"""Manifest analyzer: declared cryptographic dependencies (step 15)."""

from __future__ import annotations

from pathlib import PurePosixPath

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.dependencies import MANIFEST_ANALYZER_ID, load_catalogue, pq_support
from rsashift.manifests import parse_manifest
from rsashift.models import (
    AssetType,
    Evidence,
    EvidenceKind,
    Location,
    ParamValue,
    Primitive,
    RawDetection,
    ScanUnit,
)


class ManifestAnalyzer:
    id = MANIFEST_ANALYZER_ID
    version = "0.1.0"
    kinds = frozenset({"manifest:python"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        del ctx
        catalogue = load_catalogue().by_pypi()
        deps = parse_manifest(PurePosixPath(unit.path).name, content, unit.path)
        out: list[RawDetection] = []
        for dep in deps:
            entry = catalogue.get(dep.name)
            if entry is None:
                continue
            rule_id = "RS-PYDEP-" + entry.id.upper().replace("_", "-")
            params: dict[str, ParamValue] = {"package": entry.id, "abandoned": entry.abandoned}
            support = pq_support(entry, dep.version)
            if support is not None:
                params["pq_support"] = support
            if entry.pq_capable_from not in (None, "0") and support is False:
                params["pq_upgrade_available"] = True
            out.append(
                RawDetection(
                    analyzer_id=self.id,
                    rule_id=rule_id,
                    asset_type=AssetType.LIBRARY,
                    primitive=Primitive.UNKNOWN,
                    params=params,
                    library=entry.id,
                    location=Location(path=unit.path, line=dep.line),
                    evidence=Evidence(
                        kind=EvidenceKind.DECLARED_DEPENDENCY,
                        api=f"{dep.name}{dep.spec}",
                        rule_id=rule_id,
                    ),
                    context_tags=unit.tags,
                    blob_sha=unit.blob_sha,
                )
            )
        return AnalysisResult(detections=tuple(out))
