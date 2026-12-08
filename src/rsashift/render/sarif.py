"""SARIF 2.1.0 renderer, GitHub code-scanning subset (design section 4.7).

``primaryLocationLineHash`` is deliberately not emitted: GitHub computes it
from the checked-out source with its own rolling-hash algorithm when the
field is absent, and an approximation would mis-pair alerts. Results carry
the ``rsashift/v1`` fingerprint instead.
"""

from __future__ import annotations

import json
from typing import Any

from rsashift.fingerprint import V1, normalize_path
from rsashift.models import Finding, FindingClass, Report, Severity, severity_rank

SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/rsashift/rsashift-scanner"
MAX_RESULTS = 5000
MAX_RELATED = 10
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
#: GitHub bands: >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
_NO_LEVEL = {FindingClass.INFORMATIONAL, FindingClass.INSUFFICIENT_EVIDENCE}
_BASELINE = {
    "new": "new",
    "unchanged": "unchanged",
    "updated": "updated",
    "absent": "absent",
    "reclassified": "updated",
}


def _level(f: Finding) -> str:
    return "note" if f.finding_class in _NO_LEVEL else LEVEL[f.severity]


def _rule(f: Finding) -> dict[str, Any]:
    help_parts = [f.rationale, f"Remediation: {f.remediation}" if f.remediation else ""]
    if f.standards:
        help_parts.append("Standards: " + "; ".join(f.standards))
    tags = [f.finding_class.value, f.category, "cryptography", *f.cwe]
    return {
        "id": f.policy_id,
        "name": f.policy_id.replace("-", ""),
        "shortDescription": {"text": f.title},
        "fullDescription": {"text": f.message},
        "help": {"text": "\n\n".join(p for p in help_parts if p)},
        "defaultConfiguration": {"level": _level(f)},
        "properties": {
            "tags": sorted(set(tags)),
            "security-severity": SECURITY_SEVERITY[f.severity],
            "precision": "high",
        },
    }


def _snippets(report: Report) -> dict[tuple[str, str, int], str]:
    out: dict[tuple[str, str, int], str] = {}
    for a in report.body.inventory:
        for o in a.occurrences:
            if o.evidence.snippet:
                out[(a.asset_id, normalize_path(o.location.path), o.location.line)] = (
                    o.evidence.snippet
                )
    return out


def _physical(path: str, line: int, column: int, snippet: str | None) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": line, "startColumn": max(1, column)}
    if snippet:
        region["snippet"] = {"text": snippet}
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": normalize_path(path), "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }


def render(report: Report) -> str:
    findings = sorted(
        report.body.findings,
        key=lambda f: (-severity_rank(f.severity), f.policy_id, f.finding_id),
    )
    rules_src: dict[str, Finding] = {}
    for f in findings:
        cur = rules_src.get(f.policy_id)
        if cur is None or severity_rank(f.severity) > severity_rank(cur.severity):
            rules_src[f.policy_id] = f
    rule_ids = sorted(rules_src)
    index = {rid: i for i, rid in enumerate(rule_ids)}
    snippets = _snippets(report)

    results: list[dict[str, Any]] = []
    for f in findings[:MAX_RESULTS]:
        locs = f.locations or ()
        res: dict[str, Any] = {
            "ruleId": f.policy_id,
            "ruleIndex": index[f.policy_id],
            "level": _level(f),
            "message": {"text": f.message},
            "partialFingerprints": {V1: f.fingerprints.get(V1, f.finding_id)},
            "properties": {
                "class": f.finding_class.value,
                "confidence": f.confidence.value,
                "security-severity": SECURITY_SEVERITY[f.severity],
                "asset_id": f.asset_id,
            },
        }
        if locs:
            first = locs[0]
            res["locations"] = [
                _physical(
                    first.path,
                    first.line,
                    first.column,
                    snippets.get((f.asset_id or "", normalize_path(first.path), first.line)),
                )
            ]
            if len(locs) > 1:
                res["relatedLocations"] = [
                    {"id": i, **_physical(loc.path, loc.line, loc.column, None)}
                    for i, loc in enumerate(locs[1 : MAX_RELATED + 1], start=1)
                ]
        if f.suppression is not None and f.suppression.status == "accepted":
            res["suppressions"] = [
                {
                    "kind": "inSource" if f.suppression.kind == "inline" else "external",
                    "status": "accepted",
                    "justification": f.suppression.justification,
                }
            ]
        if f.baseline_state is not None:
            res["baselineState"] = _BASELINE[f.baseline_state.value]
        results.append(res)

    m = report.metadata
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "RSAShift",
                "version": m.engine_version,
                "semanticVersion": m.engine_version,
                "informationUri": INFORMATION_URI,
                "rules": [_rule(rules_src[r]) for r in rule_ids],
            }
        },
        "automationDetails": {"id": f"rsashift/{m.policy.profile}/"},
        "columnKind": "unicodeCodePoints",
        "results": results,
        "invocations": [{"executionSuccessful": not report.body.coverage.partial}],
        "properties": {
            "ruleset_version": m.ruleset_version,
            "policy": f"{m.policy.profile} {m.policy.version}",
            "report_hash": m.report_hash,
            "score_state": report.body.score.state.value,
            "grade": report.body.score.grade,
            "truncated": len(findings) > MAX_RESULTS,
            "results_total": len(findings),
        },
    }
    doc = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
