"""Policy profiles and the pure finding evaluator (design sections 4.5, 5.4, 5.7).

A policy turns inventory facts into findings. Entry predicates are written in
a small declarative language that is compiled into closures at load time;
nothing is ever passed to ``eval``/``exec``.

Predicate grammar (YAML)::

    pred := {all: [pred, ...]} | {any: [pred, ...]} | {not: pred}
          | {field: FIELD, op: OP, value: VALUE}   # value omitted for `exists`

Evaluation is three-valued (Kleene logic). A comparison against a field the
analyzer could not determine (an unresolved parameter, an unknown classical
level) is UNKNOWN rather than false. When an entry evaluates to UNKNOWN only
because of fields it lists in ``requires``, an ``insufficient-evidence``
finding is emitted instead of guessing.
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from functools import cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from rsashift.errors import PolicyError
from rsashift.fingerprint import V1, for_occurrences
from rsashift.models import (
    Confidence,
    ContextTag,
    Coverage,
    CryptoAsset,
    EvidenceKind,
    Finding,
    FindingClass,
    FindingDates,
    Severity,
)
from rsashift.suppressions import Suppressions, apply

POLICY_SCHEMA_ID = "https://rsashift.com/schemas/policy-1.json"
_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
_PARAM_KEY = re.compile(r"^[a-z][a-z0-9_]*$")
GRADES = ("A", "B", "C", "D", "F")
CATEGORY_IDS = (
    "pq-readiness",
    "classical-security",
    "crypto-agility",
    "dependency-readiness",
    "key-management",
)
PRODUCTION = "production"


# --------------------------------------------------------------------------- truth
class Truth(Enum):
    FALSE = 0
    UNKNOWN = 1
    TRUE = 2


@dataclass(frozen=True)
class Outcome:
    truth: Truth
    #: Fields whose absence made the result UNKNOWN.
    missing: frozenset[str] = frozenset()


_T = Outcome(Truth.TRUE)
_F = Outcome(Truth.FALSE)


def _and(outs: Sequence[Outcome]) -> Outcome:
    if any(o.truth is Truth.FALSE for o in outs):
        return _F
    unknown = [o for o in outs if o.truth is Truth.UNKNOWN]
    if unknown:
        return Outcome(Truth.UNKNOWN, frozenset().union(*(o.missing for o in unknown)))
    return _T


def _or(outs: Sequence[Outcome]) -> Outcome:
    if any(o.truth is Truth.TRUE for o in outs):
        return _T
    unknown = [o for o in outs if o.truth is Truth.UNKNOWN]
    if unknown:
        return Outcome(Truth.UNKNOWN, frozenset().union(*(o.missing for o in unknown)))
    return _F


def _not(o: Outcome) -> Outcome:
    if o.truth is Truth.UNKNOWN:
        return o
    return _F if o.truth is Truth.TRUE else _T


# --------------------------------------------------------------------------- fields
_MISSING = object()


def _plain(v: Any) -> Any:
    return v.value if isinstance(v, Enum) else v


def _contexts(a: CryptoAsset) -> list[str]:
    tags: set[str] = set()
    for o in a.occurrences:
        if o.context_tags:
            tags.update(t.value for t in o.context_tags)
        else:
            tags.add(PRODUCTION)
    return sorted(tags)


_FIELDS: dict[str, Callable[[CryptoAsset], Any]] = {
    "asset_type": lambda a: a.asset_type.value,
    "primitive": lambda a: a.primitive.value,
    "functions": lambda a: [f.value for f in a.functions],
    "library": lambda a: a.library if a.library is not None else _MISSING,
    "classical_level": lambda a: a.classical_level if a.classical_level is not None else _MISSING,
    "quantum_exposure": lambda a: a.quantum_exposure.value,
    "confidence": lambda a: a.confidence.value,
    "contexts": _contexts,
    "evidence_kinds": lambda a: sorted({o.evidence.kind.value for o in a.occurrences}),
    "selector_resolutions": lambda a: sorted(
        {
            o.evidence.resolution["selector"].value
            for o in a.occurrences
            if "selector" in o.evidence.resolution
        }
    ),
}


def _field_getter(name: str, entry_id: str) -> Callable[[CryptoAsset], Any]:
    if name in _FIELDS:
        return _FIELDS[name]
    if name.startswith("params."):
        key = name.removeprefix("params.")
        if _PARAM_KEY.match(key):
            return lambda a: _plain(a.params[key]) if key in a.params else _MISSING
    raise PolicyError(f"{entry_id}: unknown predicate field {name!r}")


# --------------------------------------------------------------------------- operators
def _ordered(fn: Callable[[Any, Any], bool]) -> Callable[[Any, Any], bool]:
    def cmp(actual: Any, expected: Any) -> bool:
        if isinstance(actual, bool) or isinstance(expected, bool):
            return False
        if isinstance(actual, int | float) and isinstance(expected, int | float):
            return fn(actual, expected)
        if isinstance(actual, str) and isinstance(expected, str):
            return fn(actual, expected)
        return False

    return cmp


def _contains(actual: Any, expected: Any) -> bool:
    if isinstance(actual, list | tuple | set | frozenset):
        return expected in actual
    if isinstance(actual, str) and isinstance(expected, str):
        return expected in actual
    return False


def _in(actual: Any, expected: Any) -> bool:
    return actual in expected


_OPS: dict[str, Callable[[Any, Any], bool]] = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    "<": _ordered(lambda a, b: a < b),
    "<=": _ordered(lambda a, b: a <= b),
    ">": _ordered(lambda a, b: a > b),
    ">=": _ordered(lambda a, b: a >= b),
    "in": _in,
    "contains": _contains,
}


@dataclass(frozen=True)
class Predicate:
    fn: Callable[[CryptoAsset], Outcome]
    fields: frozenset[str]

    def evaluate(self, asset: CryptoAsset) -> Outcome:
        return self.fn(asset)


def compile_predicate(raw: object, entry_id: str, depth: int = 0) -> Predicate:
    """Compile a predicate tree, rejecting anything outside the grammar."""
    if depth > 16:
        raise PolicyError(f"{entry_id}: predicate nested too deeply")
    if not isinstance(raw, Mapping) or len(raw) == 0:
        raise PolicyError(f"{entry_id}: predicate must be a mapping, got {type(raw).__name__}")
    keys = set(raw)
    if keys in ({"all"}, {"any"}):
        (combinator,) = keys
        items = raw[combinator]
        if not isinstance(items, list) or not items:
            raise PolicyError(f"{entry_id}: '{combinator}' needs a non-empty list")
        parts = [compile_predicate(p, entry_id, depth + 1) for p in items]
        join = _and if combinator == "all" else _or
        return Predicate(
            lambda a: join([p.fn(a) for p in parts]),
            frozenset().union(*(p.fields for p in parts)),
        )
    if keys == {"not"}:
        inner = compile_predicate(raw["not"], entry_id, depth + 1)
        return Predicate(lambda a: _not(inner.fn(a)), inner.fields)
    if "field" in keys and "op" in keys and keys <= {"field", "op", "value"}:
        return _compile_leaf(raw, entry_id)
    raise PolicyError(f"{entry_id}: unrecognised predicate keys {sorted(map(str, keys))}")


def _compile_leaf(raw: Mapping[str, Any], entry_id: str) -> Predicate:
    name, op = raw["field"], raw["op"]
    if not isinstance(name, str) or not isinstance(op, str):
        raise PolicyError(f"{entry_id}: 'field' and 'op' must be strings")
    get = _field_getter(name, entry_id)
    if op == "exists":
        if "value" in raw:
            raise PolicyError(f"{entry_id}: 'exists' takes no value")
        return Predicate(lambda a: _T if get(a) is not _MISSING else _F, frozenset({name}))
    if op not in _OPS:
        raise PolicyError(f"{entry_id}: unknown operator {op!r} on field {name!r}")
    if "value" not in raw:
        raise PolicyError(f"{entry_id}: operator {op!r} needs a value")
    expected = raw["value"]
    if op == "in" and not isinstance(expected, list):
        raise PolicyError(f"{entry_id}: 'in' needs a list value")
    cmp = _OPS[op]
    unknown = Outcome(Truth.UNKNOWN, frozenset({name}))

    def leaf(a: CryptoAsset) -> Outcome:
        actual = get(a)
        if actual is _MISSING:
            return unknown
        return _T if cmp(actual, expected) else _F

    return Predicate(leaf, frozenset({name}))


# --------------------------------------------------------------------------- models
class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


class StandardRef(_M):
    name: str
    revision: str | None = None
    date: str | None = None
    status: str | None = None


class PolicyEntry(_M):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9]*-\d{3}$")
    finding_class: FindingClass = Field(alias="class")
    severity: Severity
    category: str
    title: str
    message: str
    rationale: str = ""
    remediation: str = ""
    standards: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    dates: FindingDates | None = None
    caps: str | None = Field(default=None, pattern=r"^[A-F]$")
    #: Before this date (YYYY-MM-DD) the cap is reported as would-cap only.
    cap_effective: str | None = None
    #: The cap does not apply to a finding whose every location is a statement
    #: (same file and line) that also holds a hybrid PQ key establishment, such
    #: as a TLS group list; see scoring._caps. No other association is assumed.
    cap_unless_hybrid: bool = False
    requires: tuple[str, ...] = ()
    when: dict[str, Any]


class CapRule(_M):
    """Policy-level cap not tied to a finding (design 6.4)."""

    id: str
    cap: str = Field(pattern=r"^[A-F]$")
    reason: str
    trigger: Literal["coverage-below"]
    #: For coverage-below: applies when threshold <= supported_share < value.
    value: float = Field(ge=0, le=1)


class Policy(_M):
    profile: str = Field(pattern=r"^[a-z0-9][a-z0-9.-]*$")
    version: str
    based_on: tuple[StandardRef, ...] = ()
    categories: dict[str, float]
    entries: tuple[PolicyEntry, ...] = ()
    caps: tuple[CapRule, ...] = ()
    grade_bands: dict[str, int]
    coverage_threshold: float = Field(default=0.3, ge=0, le=1)
    context_weights: dict[str, float] = Field(default_factory=dict)
    pq_cap_effective: str | None = None

    @model_validator(mode="after")
    def _check(self) -> Policy:
        if not _SEMVER.match(self.version):
            raise ValueError(f"version must be semver, got {self.version!r}")
        unknown = set(self.categories) - set(CATEGORY_IDS)
        if unknown:
            raise ValueError(f"unknown categories {sorted(unknown)}")
        missing = set(CATEGORY_IDS) - set(self.categories)
        if missing:
            raise ValueError(f"categories must declare every category; missing {sorted(missing)}")
        if any(w <= 0 for w in self.categories.values()):
            raise ValueError("category weights must be positive")
        if not math.isclose(sum(self.categories.values()), 1.0, abs_tol=1e-6):
            raise ValueError("category weights must sum to 1.0")
        if set(self.grade_bands) != {"A", "B", "C", "D"}:
            raise ValueError("grade_bands must define A, B, C and D")
        bands = [self.grade_bands[g] for g in ("A", "B", "C", "D")]
        if (
            not all(0 < b <= 100 for b in bands)
            or bands != sorted(bands, reverse=True)
            or (len(set(bands)) != 4)
        ):
            raise ValueError("grade_bands must satisfy 100 >= A > B > C > D > 0")
        allowed_ctx = {PRODUCTION, *(t.value for t in ContextTag)}
        if any(not 0 <= w <= 1 for w in self.context_weights.values()):
            raise ValueError("context_weights must be between 0 and 1")
        if set(self.context_weights) - allowed_ctx:
            raise ValueError(
                f"unknown context_weights {sorted(set(self.context_weights) - allowed_ctx)}"
            )
        return self


@dataclass(frozen=True)
class LoadedPolicy:
    policy: Policy
    predicates: Mapping[str, Predicate]

    @property
    def profile(self) -> str:
        return self.policy.profile

    @property
    def version(self) -> str:
        return self.policy.version


def default_policy_dir() -> Path:
    from importlib.resources import files

    return Path(str(files("rsashift.policies")))


def _fmt(err: ValidationError) -> str:
    out = []
    for e in err.errors():
        loc = list(e["loc"])
        # Name the entry by id when the error is inside entries[i].
        out.append(".".join(str(x) for x in loc) + f": {e['msg']}")
    return "; ".join(out)


def load_policy(path: Path | str) -> LoadedPolicy:
    p = Path(path)
    if not p.is_file():
        p = default_policy_dir() / f"{path}.yml"
    return _load_cached(str(p))


@cache
def _load_cached(path: str) -> LoadedPolicy:
    p = Path(path)
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"policy not found: {p.name}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"{p.name}: invalid YAML: {exc}") from exc
    if isinstance(data, dict):
        for raw in data.get("entries") or []:
            _precheck_entry(raw)
    try:
        pol = Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"{p.name}: {_fmt(exc)}") from exc
    preds: dict[str, Predicate] = {}
    for e in pol.entries:
        if e.id in preds:
            raise PolicyError(f"{p.name}: duplicate entry id {e.id}")
        if e.category not in pol.categories:
            raise PolicyError(f"{e.id}: category {e.category!r} is not declared")
        pred = compile_predicate(e.when, e.id)
        for r in e.requires:
            _field_getter(r, e.id)
            if r not in pred.fields:
                raise PolicyError(f"{e.id}: requires {r!r} which the predicate never uses")
        preds[e.id] = pred
    return LoadedPolicy(pol, preds)


def _precheck_entry(raw: object) -> None:
    """Give predicate errors with the entry id before generic schema errors."""
    if isinstance(raw, dict) and isinstance(raw.get("id"), str) and "when" in raw:
        compile_predicate(raw["when"], raw["id"])
        cat = raw.get("category")
        if cat is not None and cat not in CATEGORY_IDS:
            raise PolicyError(f"{raw['id']}: category {cat!r} is not declared")


def policy_json_schema() -> dict[str, Any]:
    schema = Policy.model_json_schema(by_alias=True)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": POLICY_SCHEMA_ID,
        **{k: v for k, v in schema.items() if k != "title"},
        "title": "RSAShift policy profile",
    }


# --------------------------------------------------------------------------- evaluate
def _common_tags(a: CryptoAsset) -> tuple[ContextTag, ...]:
    """Non-production context tags of the asset (empty if any occurrence is production).

    Occurrences in different non-production contexts (e.g. docs and tests) keep the union, so the
    finding is still non-production rather than falling back to production on an empty intersection.
    """
    sets = [set(o.context_tags) for o in a.occurrences]
    if not sets or any(not s for s in sets):
        return ()
    common = set.union(*sets)
    return tuple(t for t in ContextTag if t in common)


def evaluate(
    inventory: Sequence[CryptoAsset],
    coverage: Coverage,
    policy: LoadedPolicy,
    suppressions: Suppressions | None = None,
    today: str = "9999-12-31",
) -> tuple[Finding, ...]:
    """Pure: same inputs give the same findings, sorted by (policy_id, asset_id).

    Suppressions are attached, never used to drop findings. ``today``
    (YYYY-MM-DD, UTC) decides expiry. ``coverage`` is accepted for the stable
    signature; it drives scoring caps, not findings.
    """
    del coverage
    out: list[Finding] = []
    for entry in policy.policy.entries:
        pred = policy.predicates[entry.id]
        for a in inventory:
            res = pred.evaluate(a)
            if res.truth is Truth.TRUE:
                out.append(_finding(entry, a, entry.finding_class, entry.severity, entry.message))
            elif (
                res.truth is Truth.UNKNOWN and entry.requires and res.missing <= set(entry.requires)
            ):
                fields = ", ".join(sorted(res.missing))
                msg = (
                    f"Cannot determine whether '{entry.title}' applies: "
                    f"unresolved {fields}. Review this usage manually."
                )
                out.append(
                    _finding(entry, a, FindingClass.INSUFFICIENT_EVIDENCE, Severity.INFO, msg)
                )
    out.sort(key=lambda f: (f.policy_id, f.asset_id or "", f.finding_class.value))
    if suppressions is not None:
        return apply(out, suppressions, today)
    return tuple(out)


CONFIG_INTENT = "configuration intent; runtime behaviour not assessed"


def _limitations(entry: PolicyEntry, a: CryptoAsset) -> tuple[str, ...]:
    """Findings drawn only from configuration directives describe intent."""
    if (
        a.occurrences
        and all(o.evidence.kind is EvidenceKind.CONFIG_DIRECTIVE for o in a.occurrences)
        and CONFIG_INTENT not in entry.limitations
    ):
        return (*entry.limitations, CONFIG_INTENT)
    return entry.limitations


def _finding(
    entry: PolicyEntry, a: CryptoAsset, cls: FindingClass, sev: Severity, message: str
) -> Finding:
    rule_ids = tuple(sorted({o.evidence.rule_id for o in a.occurrences}))
    conf: Confidence = a.confidence
    fps = for_occurrences(entry.id, a.asset_id, a.occurrences)
    return Finding(
        finding_id=fps[V1],
        fingerprints=fps,
        policy_id=entry.id,
        rule_ids=rule_ids,
        finding_class=cls,
        severity=sev,
        confidence=conf,
        category=entry.category,
        asset_id=a.asset_id,
        locations=tuple(o.location for o in a.occurrences),
        title=entry.title,
        message=message,
        rationale=entry.rationale,
        remediation=entry.remediation,
        standards=entry.standards,
        cwe=entry.cwe,
        limitations=_limitations(entry, a),
        dates=entry.dates,
        context_tags=_common_tags(a),
    )
