"""Compare two reports and attribute each change (FR-15, design 6.6).

Findings pair by the ``rsashift/v1`` fingerprint, then by
``rsashift/v1-pathless`` (so a renamed file pairs as *updated*). Each delta is
attributed by rescoring the old inventory under the new policy:

- the change already appears under the new policy -> ``policy-change``;
- otherwise, the files involved have the same content in both reports ->
  ``ruleset-change`` (rules or analyzers changed what they detect);
- otherwise -> ``code-change``.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from rsashift.errors import RSAShiftError
from rsashift.fingerprint import PATHLESS, V1
from rsashift.models import BaselineState, Finding, Report
from rsashift.policy import LoadedPolicy, load_policy
from rsashift.rescore import rescore
from rsashift.serialize import _dumps, finalize

Cause = Literal["code-change", "ruleset-change", "policy-change", "unknown", "none"]


class Delta(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    state: BaselineState
    cause: Cause
    policy_id: str
    old_id: str | None = None
    new_id: str | None = None
    path: str | None = None
    line: int | None = None
    old_severity: str | None = None
    new_severity: str | None = None


class DiffResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    old_report_hash: str
    new_report_hash: str
    versions: dict[str, list[str]]
    score: dict[str, Any]
    deltas: tuple[Delta, ...]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for d in self.deltas:
            out[d.state.value] = out.get(d.state.value, 0) + 1
        return out


def _key(f: Finding, kind: str) -> str | None:
    fp = f.fingerprints.get(kind)
    return f"{f.policy_id}|{fp}" if fp else None


def pair(
    old: Iterable[Finding], new: Iterable[Finding]
) -> tuple[list[tuple[Finding, Finding]], list[Finding], list[Finding]]:
    """Return (pairs, absent_old, new_only)."""
    old_left = list(old)
    new_left = list(new)
    pairs: list[tuple[Finding, Finding]] = []
    for kind in (V1, PATHLESS):
        index: dict[str, list[Finding]] = {}
        for f in old_left:
            if (k := _key(f, kind)) is not None:
                index.setdefault(k, []).append(f)
        rest: list[Finding] = []
        for f in new_left:
            cands = index.get(_key(f, kind) or "")
            if cands:
                o = cands.pop(0)
                old_left.remove(o)
                pairs.append((o, f))
            else:
                rest.append(f)
        new_left = rest
    return pairs, old_left, new_left


def _loc(f: Finding) -> tuple[str | None, int | None]:
    return (f.locations[0].path, f.locations[0].line) if f.locations else (None, None)


def _locs(f: Finding) -> tuple[tuple[str, int], ...]:
    return tuple(sorted((loc.path, loc.line) for loc in f.locations))


def _blobs(report: Report) -> dict[str, str]:
    return {
        o.location.path: o.blob_sha
        for a in report.body.inventory
        for o in a.occurrences
        if o.blob_sha
    }


@dataclass
class _Ctx:
    policy_known: bool
    old_blobs: dict[str, str]
    new_blobs: dict[str, str]
    under_new: dict[str, Finding]  # v1 key -> finding of old inventory under new policy
    under_new_pathless: dict[str, Finding]

    def same_code(self, f: Finding) -> bool:
        paths = {loc.path for loc in f.locations}
        return bool(paths) and all(
            self.old_blobs.get(p) is not None and self.old_blobs.get(p) == self.new_blobs.get(p)
            for p in paths
        )

    def in_old_under_new(self, f: Finding) -> Finding | None:
        return self.under_new.get(_key(f, V1) or "") or self.under_new_pathless.get(
            _key(f, PATHLESS) or ""
        )


def _code_or_rules(f: Finding, ctx: _Ctx) -> Cause:
    if ctx.same_code(f):
        return "ruleset-change" if ctx.policy_known else "unknown"
    return "code-change"


def _cause_new(f: Finding, ctx: _Ctx) -> Cause:
    if ctx.policy_known and ctx.in_old_under_new(f) is not None:
        return "policy-change"
    return _code_or_rules(f, ctx)


def _cause_absent(o: Finding, ctx: _Ctx) -> Cause:
    if ctx.policy_known and ctx.in_old_under_new(o) is None:
        return "policy-change"
    return _code_or_rules(o, ctx)


def _cause_reclassified(o: Finding, n: Finding, ctx: _Ctx) -> Cause:
    u = ctx.in_old_under_new(o)
    if not ctx.policy_known:
        return "unknown"
    if u is not None and (u.finding_class, u.severity) == (n.finding_class, n.severity):
        return "policy-change"
    return _code_or_rules(n, ctx)


def _resolve_policy(new: Report, policy: str | LoadedPolicy | None) -> LoadedPolicy | None:
    """The policy that produced ``new``: given explicitly, or the matching built-in profile."""
    if policy is not None:
        loaded = load_policy(policy) if isinstance(policy, str) else policy
    else:
        try:
            loaded = load_policy(new.metadata.policy.profile)
        except RSAShiftError:
            return None
    ref = new.metadata.policy
    return loaded if (loaded.profile, loaded.version) == (ref.profile, ref.version) else None


def diff(old: Report, new: Report, policy: str | LoadedPolicy | None = None) -> DiffResult:
    """Compare reports. ``policy`` is the policy that produced ``new`` when it is
    not the built-in profile of that name and version; without it, deltas that
    depend on the policy are attributed ``unknown``."""
    known = True
    if old.metadata.policy == new.metadata.policy:
        old_new_policy = old
    else:
        resolved = _resolve_policy(new, policy)
        known = resolved is not None
        old_new_policy = rescore(old, resolved) if resolved is not None else old
    ctx = _Ctx(
        known,
        _blobs(old),
        _blobs(new),
        {k: f for f in old_new_policy.body.findings if (k := _key(f, V1))},
        {k: f for f in old_new_policy.body.findings if (k := _key(f, PATHLESS))},
    )
    pairs, absent, added = pair(old.body.findings, new.body.findings)
    deltas: list[Delta] = []
    for o, n in pairs:
        path, line = _loc(n)
        common = {
            "policy_id": n.policy_id,
            "old_id": o.finding_id,
            "new_id": n.finding_id,
            "path": path,
            "line": line,
            "old_severity": o.severity.value,
            "new_severity": n.severity.value,
        }
        if (o.finding_class, o.severity) != (n.finding_class, n.severity):
            deltas.append(
                Delta(
                    state=BaselineState.RECLASSIFIED, cause=_cause_reclassified(o, n, ctx), **common
                )
            )
        elif _locs(o) != _locs(n) or o.fingerprints.get(V1) != n.fingerprints.get(V1):
            cause: Cause = "code-change" if not ctx.same_code(n) else "none"
            deltas.append(Delta(state=BaselineState.UPDATED, cause=cause, **common))
        else:
            deltas.append(Delta(state=BaselineState.UNCHANGED, cause="none", **common))
    for f in added:
        path, line = _loc(f)
        deltas.append(
            Delta(
                state=BaselineState.NEW,
                cause=_cause_new(f, ctx),
                policy_id=f.policy_id,
                new_id=f.finding_id,
                path=path,
                line=line,
                new_severity=f.severity.value,
            )
        )
    for f in absent:
        path, line = _loc(f)
        deltas.append(
            Delta(
                state=BaselineState.ABSENT,
                cause=_cause_absent(f, ctx),
                policy_id=f.policy_id,
                old_id=f.finding_id,
                path=path,
                line=line,
                old_severity=f.severity.value,
            )
        )
    deltas.sort(
        key=lambda d: (
            d.state.value,
            d.path or "",
            d.line or 0,
            d.policy_id,
            d.old_id or "",
            d.new_id or "",
        )
    )
    om, nm = old.metadata, new.metadata
    return DiffResult(
        old_report_hash=om.report_hash,
        new_report_hash=nm.report_hash,
        versions={
            "engine": [om.engine_version, nm.engine_version],
            "ruleset": [om.ruleset_version, nm.ruleset_version],
            "policy": [
                f"{om.policy.profile} {om.policy.version}",
                f"{nm.policy.profile} {nm.policy.version}",
            ],
        },
        score={
            "old": {
                "state": old.body.score.state.value,
                "composite": old.body.score.composite,
                "grade": old.body.score.grade,
            },
            "new": {
                "state": new.body.score.state.value,
                "composite": new.body.score.composite,
                "grade": new.body.score.grade,
            },
            "old_under_new_policy": {
                "composite": old_new_policy.body.score.composite,
                "grade": old_new_policy.body.score.grade,
            },
        },
        deltas=tuple(deltas),
    )


def diff_json(result: DiffResult) -> str:
    return _dumps(result.model_dump(mode="json")) + "\n"


def diff_text(result: DiffResult) -> str:
    c = result.counts()
    s = result.score
    lines = [
        "RSAShift diff",
        f"score: {s['old']['composite']} ({s['old']['grade']}) -> {s['new']['composite']} "
        f"({s['new']['grade']}); old code under new policy: "
        f"{s['old_under_new_policy']['composite']} ({s['old_under_new_policy']['grade']})",
        "versions: " + "; ".join(f"{k} {a} -> {b}" for k, (a, b) in result.versions.items()),
        "changes: " + (", ".join(f"{k} {v}" for k, v in sorted(c.items())) or "none"),
        "",
    ]
    for d in result.deltas:
        if d.state is BaselineState.UNCHANGED:
            continue
        where = f"{d.path}:{d.line}" if d.path else "-"
        sev = f"{d.old_severity or '-'} -> {d.new_severity or '-'}"
        lines.append(f"  [{d.state.value}] {d.policy_id} {where} ({sev}) cause: {d.cause}")
    return "\n".join(lines) + "\n"


def with_baseline(report: Report, baseline: Report) -> Report:
    """Set ``baseline_state`` on each current finding relative to ``baseline``."""
    pairs, absent, added = pair(baseline.body.findings, report.body.findings)
    state: dict[str, BaselineState] = {f.finding_id: BaselineState.NEW for f in added}
    for o, n in pairs:
        same_class = (o.finding_class, o.severity) == (n.finding_class, n.severity)
        same_place = _locs(o) == _locs(n) and o.fingerprints.get(V1) == n.fingerprints.get(V1)
        if not (same_class and same_place):
            state[n.finding_id] = BaselineState.UPDATED
        else:
            state[n.finding_id] = BaselineState.UNCHANGED
    findings = tuple(
        f.model_copy(update={"baseline_state": state.get(f.finding_id)})
        for f in report.body.findings
    )
    note = (
        f"baseline {baseline.metadata.report_hash[:16]}: {len(added)} new, "
        f"{len(absent)} absent since baseline"
    )
    meta = report.metadata.model_copy(update={"notes": (*report.metadata.notes, note)})
    body = report.body.model_copy(update={"findings": findings})
    return finalize(report.model_copy(update={"metadata": meta, "body": body}))
