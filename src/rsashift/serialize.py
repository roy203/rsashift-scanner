"""Canonical, deterministic JSON serialisation and the published report schema."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from rsashift.models import (
    FindingClass,
    Report,
    severity_rank,
)

SCHEMA_VERSION = "1.2.0"
REPORT_SCHEMA_ID = "https://rsashift.com/schemas/report-1.2.json"
_CLASS_ORDER = {c: i for i, c in enumerate(FindingClass)}


def _dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def body_hash(report: Report) -> str:
    body = report.body.model_dump(mode="json", by_alias=True)
    return hashlib.sha256(_dumps(body).encode("utf-8")).hexdigest()


def finalize(report: Report) -> Report:
    """Return a copy with deterministic ordering and the body hash set."""
    body = report.body
    findings = tuple(
        sorted(
            body.findings,
            key=lambda f: (
                _CLASS_ORDER[f.finding_class],
                -severity_rank(f.severity),
                f.locations[0].path if f.locations else "",
                f.locations[0].line if f.locations else 0,
                f.finding_id,
            ),
        )
    )
    inventory = tuple(sorted(body.inventory, key=lambda a: a.asset_id))
    body = body.model_copy(update={"findings": findings, "inventory": inventory})
    report = report.model_copy(update={"body": body})
    meta = report.metadata.model_copy(update={"report_hash": body_hash(report)})
    report = report.model_copy(update={"metadata": meta})
    meta = meta.model_copy(update={"provenance_hash": provenance_hash(report)})
    return report.model_copy(update={"metadata": meta})


#: Metadata fields bound by `provenance_hash`. `generated_at` and `notes` are
#: excluded so that identical scans give identical hashes.
PROVENANCE_FIELDS = (
    "report_hash",
    "engine_version",
    "ruleset_version",
    "policy",
    "fingerprint_algo_version",
    "analyzers",
    "target",
    "input_hash",
    "limits",
    "rescored_from",
)


def provenance_hash(report: Report) -> str:
    """SHA-256 of the canonical JSON of `schema_version` and PROVENANCE_FIELDS."""
    meta = report.metadata.model_dump(mode="json", by_alias=True)
    bound = {k: meta.get(k) for k in PROVENANCE_FIELDS}
    bound["schema_version"] = report.schema_version
    return hashlib.sha256(_dumps(bound).encode("utf-8")).hexdigest()


def canonical_json(report: Report) -> str:
    return _dumps(report.model_dump(mode="json", by_alias=True)) + "\n"


def report_json_schema() -> dict[str, Any]:
    schema = Report.model_json_schema(by_alias=True, mode="serialization")
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": REPORT_SCHEMA_ID,
        "title": "RSAShift Scanner report",
        **{k: v for k, v in schema.items() if k != "title"},
    }
    return schema
