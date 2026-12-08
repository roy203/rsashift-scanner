"""Re-evaluate a stored report under another policy without rescanning (FR-25).

The inventory and coverage are reused unchanged. Findings are re-evaluated
from the stored inline suppressions (schema 1.1+) and, if given, the current
`.rsashift.yml` exceptions. The policy date defaults to the original scan date
so that only the policy changes, not the calendar.
"""

from __future__ import annotations

from rsashift.models import PolicyRef, Report
from rsashift.policy import LoadedPolicy, evaluate, load_policy
from rsashift.scoring import score
from rsashift.serialize import finalize
from rsashift.suppressions import Suppressions, load_exceptions


def rescore(
    report: Report,
    policy: str | LoadedPolicy,
    *,
    exceptions: bytes | None = None,
    today: str | None = None,
) -> Report:
    loaded = load_policy(policy) if isinstance(policy, str) else policy
    day = (today or report.metadata.generated_at)[:10]
    body = report.body
    sup = Suppressions(
        inline=body.inline_suppressions,
        exceptions=load_exceptions(exceptions) if exceptions is not None else (),
    )
    findings = evaluate(body.inventory, body.coverage, loaded, sup, today=day)
    new_body = body.model_copy(
        update={
            "findings": findings,
            "suppressed_count": sum(
                1
                for f in findings
                if f.suppression is not None and f.suppression.status == "accepted"
            ),
            "score": score(body.inventory, findings, body.coverage, loaded, today=day),
        }
    )
    old = report.metadata.policy
    notes = [f"rescored: policy {old.profile} {old.version} -> {loaded.profile} {loaded.version}"]
    if report.schema_version.startswith("1.0."):
        notes.append(
            "schema 1.0 report: inline suppressions were not stored and are not re-applied"
        )
    meta = report.metadata.model_copy(
        update={
            "policy": PolicyRef(profile=loaded.profile, version=loaded.version),
            "rescored_from": report.metadata.rescored_from or old,
            "notes": (*report.metadata.notes, *notes),
        }
    )
    return finalize(report.model_copy(update={"metadata": meta, "body": new_body}))
