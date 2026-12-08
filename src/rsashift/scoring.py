"""Cryptographic Resilience Score, methodology CRS v1 (design section 6).

Pure functions of (inventory, findings, coverage, policy, date). Every number
in the result can be recomputed by hand from ``explanation``.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Sequence

from rsashift.models import (
    AssetType,
    CapApplied,
    CategoryScore,
    Confidence,
    ConfidenceSummary,
    ContextTag,
    Coverage,
    CryptoAsset,
    Finding,
    FindingClass,
    QuantumExposure,
    ScoreResult,
    ScoreState,
    Severity,
    confidence_rank,
)
from rsashift.policy import CATEGORY_IDS, PRODUCTION, LoadedPolicy, PolicyEntry

BASE: dict[Severity, float] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 4,
    Severity.INFO: 0,
}
CONFIDENCE_FACTOR: dict[Confidence, float] = {
    Confidence.VERY_HIGH: 1.0,
    Confidence.HIGH: 0.85,
    Confidence.MEDIUM: 0.6,
    Confidence.LOW: 0.3,
}
PENALISED = {FindingClass.WEAKNESS, FindingClass.POTENTIAL_MISUSE, FindingClass.PQ_MIGRATION}
PUBLIC_KEY_EXPOSURE = {
    QuantumExposure.VULNERABLE,
    QuantumExposure.RESISTANT,
    QuantumExposure.HYBRID,
}
PQ_GOOD = {QuantumExposure.RESISTANT, QuantumExposure.HYBRID}
#: Weight of the positive migration share in pq-readiness (rest: penalties).
PQ_SHARE_WEIGHT = 0.5
_GRADE_ORDER = ("A", "B", "C", "D", "F")


def _round(x: float) -> int:
    """Round half up (not banker's rounding), documented in the methodology."""
    return math.floor(x + 0.5)


def dedupe_factor(n: int) -> float:
    if n <= 1:
        return 1.0
    return round(1.0 + min(0.5, 0.1 * math.log2(n)), 10)


def _is_accepted(f: Finding) -> bool:
    return f.suppression is not None and f.suppression.status == "accepted"


def context_factor(f: Finding, policy: LoadedPolicy) -> float:
    weights = policy.policy.context_weights
    if not f.context_tags:
        return weights.get(PRODUCTION, 1.0)
    return min(weights.get(t.value, 1.0) for t in f.context_tags)


def penalty(f: Finding, policy: LoadedPolicy) -> float:
    if f.finding_class not in PENALISED or _is_accepted(f):
        return 0.0
    return (
        BASE[f.severity]
        * CONFIDENCE_FACTOR[f.confidence]
        * context_factor(f, policy)
        * dedupe_factor(max(1, len(f.locations)))
    )


def _dependency_only(a: CryptoAsset) -> bool:
    return bool(a.occurrences) and all(
        ContextTag.DEPENDENCY_ONLY in o.context_tags for o in a.occurrences
    )


def _applicable(cat: str, assets: Sequence[CryptoAsset]) -> bool:
    live = [a for a in assets if not _dependency_only(a)]
    if cat == "pq-readiness":
        return any(a.quantum_exposure in PUBLIC_KEY_EXPOSURE for a in live)
    if cat in {"classical-security", "crypto-agility"}:
        return any(a.asset_type in {AssetType.ALGORITHM, AssetType.PROTOCOL} for a in live)
    if cat == "dependency-readiness":
        return any(a.asset_type is AssetType.LIBRARY for a in assets)
    if cat == "key-management":
        return any(
            a.asset_type in {AssetType.RELATED_CRYPTO_MATERIAL, AssetType.CERTIFICATE} for a in live
        )
    return False


def _pq_share(assets: Sequence[CryptoAsset]) -> float | None:
    total = good = 0
    for a in assets:
        if _dependency_only(a) or a.quantum_exposure not in PUBLIC_KEY_EXPOSURE:
            continue
        weight = max(1, len(a.occurrences)) * max(1, len(a.functions))
        total += weight
        if a.quantum_exposure in PQ_GOOD:
            good += weight
    return good / total if total else None


def category_scores(
    assets: Sequence[CryptoAsset], findings: Sequence[Finding], policy: LoadedPolicy
) -> tuple[CategoryScore, ...]:
    out: list[CategoryScore] = []
    for cat in CATEGORY_IDS:
        weight = policy.policy.categories.get(cat, 0.0)
        if not _applicable(cat, assets):
            out.append(CategoryScore(id=cat, score=None, weight=weight, applicable=False))
            continue
        # fsum is correctly rounded on every Python version (sum() changed in
        # 3.12). An empty total stays the int 0, as sum() gives, so the
        # explanation text and report hashes are unchanged.
        penalties = [penalty(f, policy) for f in findings if f.category == cat]
        total: float = math.fsum(penalties) if penalties else 0
        base = max(0.0, 100.0 - total)
        inputs: dict[str, str | int | float | bool | None] = {
            "penalty_total": round(total, 4),
            "findings": sum(1 for f in findings if f.category == cat),
        }
        raw = base
        if cat == "pq-readiness":
            share = _pq_share(assets) or 0.0
            raw = PQ_SHARE_WEIGHT * 100.0 * share + (1 - PQ_SHARE_WEIGHT) * base
            inputs["pq_share"] = round(share, 4)
        out.append(
            CategoryScore(id=cat, score=_round(raw), weight=weight, applicable=True, inputs=inputs)
        )
    return tuple(out)


# --------------------------------------------------------------------------- caps
def _entry(policy: LoadedPolicy, pid: str) -> PolicyEntry | None:
    return next((e for e in policy.policy.entries if e.id == pid), None)


def _caps(
    assets: Sequence[CryptoAsset],
    findings: Sequence[Finding],
    coverage: Coverage,
    policy: LoadedPolicy,
    today: str,
) -> tuple[list[CapApplied], list[CapApplied]]:
    applied: dict[str, CapApplied] = {}
    would: dict[str, CapApplied] = {}
    # A hybrid exempts a finding only when the association is established: every
    # location of the finding is a statement that also holds the hybrid (a
    # classical fallback group listed beside X25519MLKEM768). Anything else,
    # including other lines of the same file, keeps the cap.
    hybrid_sites = {
        (o.location.path, o.location.line)
        for a in assets
        if a.quantum_exposure is QuantumExposure.HYBRID
        for o in a.occurrences
    }
    for f in findings:
        e = _entry(policy, f.policy_id)
        if e is None or e.caps is None or f.finding_class not in PENALISED or _is_accepted(f):
            continue
        if f.context_tags:
            continue  # caps apply to production context only
        if (
            e.cap_unless_hybrid
            and f.locations
            and all((loc.path, loc.line) in hybrid_sites for loc in f.locations)
        ):
            continue
        cap = CapApplied(policy_id=e.id, cap=e.caps, reason=e.title)
        strong = confidence_rank(f.confidence) >= confidence_rank(Confidence.HIGH)
        effective = e.cap_effective is None or today >= e.cap_effective
        if strong and effective:
            applied.setdefault(e.id, cap)
        else:
            why = "confidence below high" if not strong else f"effective from {e.cap_effective}"
            would.setdefault(
                e.id, CapApplied(policy_id=e.id, cap=e.caps, reason=f"{e.title} ({why})")
            )
    threshold = policy.policy.coverage_threshold
    for rule in policy.policy.caps:
        if rule.trigger == "coverage-below" and threshold <= coverage.supported_share < rule.value:
            applied.setdefault(
                rule.id, CapApplied(policy_id=rule.id, cap=rule.cap, reason=rule.reason)
            )

    def order(c: CapApplied) -> tuple[int, str]:
        return (-_GRADE_ORDER.index(c.cap), c.policy_id)

    would_only = [c for k, c in would.items() if k not in applied]
    return sorted(applied.values(), key=order), sorted(would_only, key=order)


def _band(composite: int, policy: LoadedPolicy) -> str:
    bands = policy.policy.grade_bands
    for g in ("A", "B", "C", "D"):
        if composite >= bands[g]:
            return g
    return "F"


def _confidence_summary(assets: Sequence[CryptoAsset]) -> ConfidenceSummary:
    if not assets:
        return ConfidenceSummary()
    dist = Counter(a.confidence for a in assets)
    top = max(dist.values())
    overall = min((c for c, n in dist.items() if n == top), key=confidence_rank)
    return ConfidenceSummary(
        overall=overall,
        distribution={c.value: dist.get(c, 0) for c in Confidence},
    )


def score(
    assets: Sequence[CryptoAsset],
    findings: Sequence[Finding],
    coverage: Coverage,
    policy: LoadedPolicy,
    today: str,
) -> ScoreResult:
    findings = sorted(findings, key=lambda f: (f.category, f.policy_id, f.finding_id))
    cats = category_scores(assets, findings, policy)
    applicable = [c for c in cats if c.applicable]
    caps, would = _caps(assets, findings, coverage, policy, today)
    expl: list[str] = [
        f"policy {policy.profile} {policy.version}; methodology CRS v1; evaluated {today}",
        "penalty = base(severity) x confidence_factor x context_factor x dedupe_factor",
    ]
    for f in findings:
        p = penalty(f, policy)
        if p:
            expl.append(
                f"{f.category}: {f.policy_id} asset {f.asset_id} -{p:.4f} "
                f"({BASE[f.severity]:g} x {CONFIDENCE_FACTOR[f.confidence]:g} x "
                f"{context_factor(f, policy):g} x {dedupe_factor(max(1, len(f.locations))):g})"
            )
    for c in cats:
        if not c.applicable:
            expl.append(f"{c.id}: not applicable (no evidence); excluded from the composite")
        elif c.id == "pq-readiness":
            expl.append(
                f"{c.id}: {PQ_SHARE_WEIGHT:g} x 100 x share {c.inputs.get('pq_share')} + "
                f"{1 - PQ_SHARE_WEIGHT:g} x max(0, 100 - {c.inputs.get('penalty_total')}) "
                f"= {c.score}"
            )
        else:
            expl.append(f"{c.id}: max(0, 100 - {c.inputs.get('penalty_total')}) = {c.score}")

    live_assets = [a for a in assets if not _dependency_only(a)]
    threshold = policy.policy.coverage_threshold
    state = ScoreState.GRADED
    if coverage.supported_share < threshold or coverage.partial:
        state = ScoreState.INSUFFICIENT_COVERAGE
        expl.append(
            f"state insufficient-coverage: supported_share {coverage.supported_share} "
            f"(threshold {threshold}), partial={coverage.partial}"
        )
    elif not live_assets:
        state = ScoreState.NO_ASSETS_DETECTED
        expl.append("state no-assets-detected: inventory is empty outside dependency-only assets")
    elif len(applicable) < 2:
        state = ScoreState.INSUFFICIENT_COVERAGE
        expl.append(f"state insufficient-coverage: {len(applicable)} applicable category (< 2)")

    composite: int | None = None
    grade: str | None = None
    if state is ScoreState.GRADED:
        wsum = math.fsum(c.weight for c in applicable)
        raw = math.fsum(c.weight * (c.score or 0) for c in applicable) / wsum
        composite = _round(raw)
        terms = " + ".join(f"{c.weight:g} x {c.score}" for c in applicable)
        expl.append(f"composite = ({terms}) / {wsum:g} = {raw:.4f} -> {composite}")
        grade = _band(composite, policy)
        expl.append(f"grade band: {grade}")
        for cap in caps:
            if _GRADE_ORDER.index(cap.cap) > _GRADE_ORDER.index(grade):
                grade = cap.cap
            expl.append(f"cap {cap.cap} by {cap.policy_id}: {cap.reason}")
        expl.append(f"grade: {grade}")
    for wc in would:
        expl.append(f"would cap at {wc.cap} if confirmed: {wc.policy_id} {wc.reason}")

    return ScoreResult(
        state=state,
        composite=composite,
        grade=grade,
        categories=cats,
        caps_applied=tuple(caps) if state is ScoreState.GRADED else (),
        would_cap=tuple(would),
        confidence=_confidence_summary(assets),
        explanation=tuple(expl),
    )
