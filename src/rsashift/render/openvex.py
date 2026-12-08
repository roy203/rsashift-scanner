"""OpenVEX v0.2.0 export of accepted exceptions (``--format openvex``, FR-14).

Each finding suppressed by an accepted, unexpired file exception
(``.rsashift.yml``) becomes one ``not_affected`` statement. The exception's
justification is free text, so it is carried as ``impact_statement``, which
OpenVEX accepts in place of an enumerated ``justification``. Expired
exceptions and inline ignores are not exported. The document id and
timestamp come from the report, so output is deterministic.
"""

from __future__ import annotations

import json
from typing import Any

from rsashift.models import Finding, Report

CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _product_id(report: Report) -> str:
    t = report.metadata.target
    if t.kind == "github":
        return f"{t.path_or_url}@{t.revision}" if t.revision else t.path_or_url
    return f"urn:rsashift:target:{report.metadata.input_hash}"


def _statement(f: Finding, product: str, timestamp: str) -> dict[str, Any]:
    assert f.suppression is not None
    subs = sorted({f"{loc.path}#L{loc.line}" for loc in f.locations}) or [f.finding_id]
    notes = [f"finding {f.finding_id}"]
    if f.suppression.expires:
        notes.append(f"exception expires {f.suppression.expires}")
    return {
        "vulnerability": {"name": f.policy_id, "description": f.title},
        "products": [{"@id": product, "subcomponents": [{"@id": s} for s in subs]}],
        "status": "not_affected",
        "impact_statement": f.suppression.justification,
        "status_notes": "; ".join(notes),
        "timestamp": timestamp,
    }


def render_openvex(report: Report) -> str:
    m = report.metadata
    product = _product_id(report)
    accepted = sorted(
        (
            f
            for f in report.body.findings
            if f.suppression is not None
            and f.suppression.kind == "file"
            and f.suppression.status == "accepted"
        ),
        key=lambda f: (f.policy_id, f.finding_id),
    )
    doc = {
        "@context": CONTEXT,
        "@id": f"urn:rsashift:vex:{m.report_hash or m.input_hash}",
        "author": "rsashift",
        "role": "Document Creator",
        "timestamp": m.generated_at,
        "version": 1,
        "tooling": f"rsashift {m.engine_version}",
        "statements": [_statement(f, product, m.generated_at) for f in accepted],
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
