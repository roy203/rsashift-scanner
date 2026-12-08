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
    kinds = frozenset({"manifest:python", "manifest:javascript"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        del ctx
        cat = load_catalogue()
        catalogues = {"pypi": cat.by_pypi(), "npm": cat.by_npm()}
        deps = parse_manifest(PurePosixPath(unit.path).name, content, unit.path)
        out: list[RawDetection] = []
        for dep in deps:
            entry = catalogues[dep.ecosystem].get(dep.name)
            if entry is None:
                continue
            prefix = "RS-NPMDEP-" if dep.ecosystem == "npm" else "RS-PYDEP-"
            rule_id = prefix + entry.id.removeprefix("npm-").upper().replace("_", "-")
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
                        kind=EvidenceKind.LOCKFILE_ENTRY
                        if dep.scope == "lock"
                        else EvidenceKind.DECLARED_DEPENDENCY,
                        api=f"{dep.name}{dep.spec}",
                        rule_id=rule_id,
                    ),
                    context_tags=unit.tags,
                    blob_sha=unit.blob_sha,
                )
            )
        return AnalysisResult(detections=tuple(out))
