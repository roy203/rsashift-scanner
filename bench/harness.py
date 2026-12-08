"""Corpus loading, finding matching and report generation.

Matching rule (documented in bench/README.md): a predicted finding location
matches an expected one when the policy id and the repository-relative path
are equal and the line differs by at most ``tolerance`` (default 0). Each
expected item matches at most one prediction. Predictions matching an
``ambiguous`` marker (policy id, optionally path and line) are excluded from
precision, recall and calibration.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from bench.metrics import TIER_PROBABILITY, Counts, Pair, brier, ece
from rsashift.analyzers.registry import detect_file
from rsashift.engine import ScanConfig, scan
from rsashift.fixtures import expected_markers
from rsashift.inventory import confidence_for
from rsashift.models import FindingClass
from rsashift.rules import load_ruleset

FIXED_NOW = "2026-01-01T00:00:00Z"


@dataclass(frozen=True)
class Expected:
    policy_id: str
    path: str | None
    line: int | None


@dataclass(frozen=True)
class Predicted:
    policy_id: str
    path: str
    line: int
    confidence: str


@dataclass
class CaseResult:
    total: Counts = field(default_factory=Counts)
    families: dict[str, Counts] = field(default_factory=dict)
    pairs: list[Pair] = field(default_factory=list)
    exact: int = 0

    @property
    def location_exact(self) -> float | None:
        return self.exact / self.total.tp if self.total.tp else None

    def merge(self, other: CaseResult) -> None:
        self.total.add(other.total)
        for fam, c in other.families.items():
            self.families.setdefault(fam, Counts()).add(c)
        self.pairs.extend(other.pairs)
        self.exact += other.exact


def family(policy_id: str) -> str:
    """Policy family (``WK``) or, for rule ids, the rule family (``PY-HASHLIB``)."""
    if policy_id.startswith("RS-"):
        return "-".join(policy_id.split("-")[1:3])
    return policy_id.split("-", 1)[0]


@dataclass(frozen=True)
class RuleCase:
    """A Tier 1 case derived from a rule fixture's ``rsashift-expect`` markers."""

    path: Path
    expected: tuple[Expected, ...]


_POS = re.compile(r"(_pos\.\w+|Positive\.\w+)$")
_NEG = re.compile(r"(_neg\.\w+|Negative\.\w+)$")


def tier1_rule_cases(fixtures: Path) -> list[RuleCase]:
    """Rule fixtures: ``x_pos.py``/``x_neg.py`` or ``XPositive.java``/``XNegative.java``."""
    files = sorted(f for f in fixtures.iterdir() if f.is_file())
    cases = []
    for f in [f for f in files if _POS.search(f.name)] + [f for f in files if _NEG.search(f.name)]:
        marks = expected_markers(f.read_text(encoding="utf-8"))
        cases.append(RuleCase(f, tuple(Expected(r, f.name, ln) for ln, r in sorted(marks))))
    return cases


def rule_predictions(path: Path) -> list[Predicted]:
    dets = detect_file(path, path.name, load_ruleset()) or []
    return [
        Predicted(
            d.rule_id, d.location.path, d.location.line, confidence_for(d.evidence.kind).value
        )
        for d in dets
    ]


def _run_rule_tier(src: Path, tolerance: int) -> tuple[CaseResult, int]:
    agg = CaseResult()
    cases = tier1_rule_cases(src)
    for c in cases:
        agg.merge(evaluate_case(c.expected, (), rule_predictions(c.path), tolerance))
    return agg, len(cases)


def _ambiguous(p: Predicted, amb: Sequence[Expected]) -> bool:
    return any(
        a.policy_id == p.policy_id
        and (a.path is None or a.path == p.path)
        and (a.line is None or a.line == p.line)
        for a in amb
    )


def evaluate_case(
    expected: Sequence[Expected],
    ambiguous: Sequence[Expected],
    predicted: Sequence[Predicted],
    tolerance: int = 0,
) -> CaseResult:
    res = CaseResult()
    open_exp = list(expected)

    def fam(pid: str) -> Counts:
        return res.families.setdefault(family(pid), Counts())

    for p in sorted(predicted, key=lambda x: (x.path, x.line, x.policy_id)):
        hit = None
        best = tolerance + 1
        for e in open_exp:
            if e.policy_id == p.policy_id and e.path == p.path and e.line is not None:
                d = abs(e.line - p.line)
                if d < best:
                    hit, best = e, d
        prob = TIER_PROBABILITY.get(p.confidence, 0.5)
        if hit is not None:
            open_exp.remove(hit)
            res.total.tp += 1
            fam(p.policy_id).tp += 1
            res.exact += best == 0
            res.pairs.append((prob, 1))
        elif not _ambiguous(p, ambiguous):
            res.total.fp += 1
            fam(p.policy_id).fp += 1
            res.pairs.append((prob, 0))
    for e in open_exp:
        res.total.fn += 1
        fam(e.policy_id).fn += 1
    return res


def _items(raw: Iterable[dict[str, Any]] | None) -> list[Expected]:
    return [Expected(str(x["policy_id"]), x.get("path"), x.get("line")) for x in raw or ()]


def predictions(case_dir: Path) -> tuple[list[Predicted], float]:
    rep = scan(str(case_dir), ScanConfig(jobs=1, now=FIXED_NOW))
    out = [
        Predicted(f.policy_id, loc.path, loc.line, f.confidence.value)
        for f in rep.body.findings
        if f.suppression is None and f.finding_class is not FindingClass.INSUFFICIENT_EVIDENCE
        for loc in f.locations
    ]
    return out, rep.body.coverage.supported_share


def _summary(r: CaseResult, cases: int, coverage: list[float]) -> dict[str, Any]:
    return {
        "cases": cases,
        "total": r.total.as_dict(),
        "families": {k: v.as_dict() for k, v in sorted(r.families.items())},
        "location_exact": r.location_exact,
        "ece": ece(r.pairs),
        "brier": brier(r.pairs),
        "coverage_mean": math.fsum(coverage) / len(coverage) if coverage else None,
    }


def run(
    corpus: Path,
    out_dir: Path | None = None,
    tiers: Sequence[str] | None = None,
    tolerance: int = 0,
) -> dict[str, Any]:
    results: dict[str, Any] = {"tolerance": tolerance, "tiers": {}, "pending": []}
    for tier_dir in sorted(p for p in corpus.iterdir() if p.is_dir()):
        if tiers and tier_dir.name not in tiers:
            continue
        source = tier_dir / "source.yml"
        if source.is_file():
            rel = yaml.safe_load(source.read_text(encoding="utf-8"))["rule_fixtures"]
            agg, n = _run_rule_tier((tier_dir / rel).resolve(), tolerance)
            summary = _summary(agg, n, [])
            summary["level"] = "rule"
            results["tiers"][tier_dir.name] = summary
            continue
        case_dirs = sorted(p.parent for p in tier_dir.glob("*/expected.yml"))
        if not case_dirs:
            if (tier_dir / "manifest.yml").exists():
                results["pending"].append(tier_dir.name)
            continue
        agg = CaseResult()
        coverage: list[float] = []
        for cd in case_dirs:
            spec = yaml.safe_load((cd / "expected.yml").read_text(encoding="utf-8")) or {}
            preds, cov = predictions(cd)
            coverage.append(cov)
            agg.merge(evaluate_case(
                _items(spec.get("findings")), _items(spec.get("ambiguous")), preds,
                int(spec.get("tolerance", tolerance)),
            ))  # fmt: skip
        results["tiers"][tier_dir.name] = {
            **_summary(agg, len(case_dirs), coverage),
            "level": "policy",
        }
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "results.json").write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        (out_dir / "REPORT.md").write_text(render_markdown(results), encoding="utf-8")
    return results


def _f(v: float | None) -> str:
    return "n/a" if v is None else f"{v:.3f}"


LIMITATIONS = (
    "Cases were written by the scanner's developers alongside the rules, and "
    "detection gaps found while writing them were fixed before this report. "
    "Scores here show that rules cover the written patterns; they must not be "
    "read as accuracy on real code.",
    "Tier 1, 2 and 4 cases are synthetic or ported patterns written for this "
    "project; they measure rule behaviour, not accuracy on real repositories.",
    "Tier 3 (pinned real repositories) requires independent dual labelling and "
    "is reported as pending until that labelling exists.",
    "Confidence-tier probabilities are declared hypotheses; ECE and Brier show "
    "how far observed accuracy departs from them. On synthetic cases where every "
    "prediction is correct, a non-zero ECE indicates under-confidence, not "
    "calibration on real code.",
    "Matching uses exact policy id, path and line (tolerance shown above); "
    "findings marked ambiguous in a case are excluded from all metrics.",
    "Java tiers (tier1-java, tier2-java) cover JCA, JSSE and BouncyCastle "
    "patterns only. Method parameters are resolved only for private methods "
    "whose calls in the same file all pass the same constant, so "
    "cwe326_rsa_interprocedural (a package-private method) stays a counted miss. "
    "Values assigned in a branch are reported as possible values; an "
    "unconditional overwrite or a reassignment inside a loop is left unresolved. "
    "One false positive found while writing the cases (a GCM IV filled by "
    "SecureRandom) was fixed before this report.",
    "JavaScript/TypeScript tiers (tier1-js, tier2-js) cover Node crypto, "
    "WebCrypto, node:tls and node-forge patterns only. Parameter values are "
    "resolved only when every call in the same file passes the same constant; "
    "values from other modules are not followed.",
)


def render_markdown(results: dict[str, Any]) -> str:
    lines = [
        "# RSAShift benchmark report",
        "",
        f"Line tolerance: {results['tolerance']}.",
        "",
    ]
    for tier, s in results["tiers"].items():
        t = s["total"]
        lines += [
            f"## {tier} ({s['cases']} cases, {s.get('level', 'policy')}-level matching)",
            "",
            f"Overall: TP {t['tp']}, FP {t['fp']}, FN {t['fn']}, "
            f"precision {_f(t['precision'])}, recall {_f(t['recall'])}, "
            f"location-exact {_f(s['location_exact'])}, ECE {_f(s['ece'])}, "
            f"Brier {_f(s['brier'])}, mean supported share {_f(s['coverage_mean'])}.",
            "",
            "| Family | TP | FP | FN | Precision | Recall |",
            "|---|---:|---:|---:|---:|---:|",
        ]
        for fam, c in s["families"].items():
            lines.append(
                f"| {fam} | {c['tp']} | {c['fp']} | {c['fn']} | "
                f"{_f(c['precision'])} | {_f(c['recall'])} |"
            )
        lines.append("")
    for tier in results["pending"]:
        lines += [f"## {tier}", "", "Pending: requires human dual labelling.", ""]
    lines += ["## Limitations", ""] + [f"- {x}" for x in LIMITATIONS] + [""]
    return "\n".join(lines)
