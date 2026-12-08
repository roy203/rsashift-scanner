"""Declarative detection rules and the versioned ruleset loader (design section 4.5)."""

from __future__ import annotations

import re
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from rsashift.errors import PolicyError
from rsashift.models import AssetType, CryptoFunction, ParamValue, Primitive

_VERSION_RE = re.compile(r"^\d{4}\.\d{1,2}\.\d+$")
RULE_SCHEMA_ID = "https://rsashift.com/schemas/rule-1.json"


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AssetTemplate(_M):
    asset_type: AssetType
    primitive: Primitive
    functions: tuple[CryptoFunction, ...] = ()
    library: str | None = None
    params: dict[str, ParamValue] = Field(default_factory=dict)


class ValueOverride(_M):
    """Asset changes selected by a literal argument value (e.g. hashlib.new('md5'))."""

    primitive: Primitive | None = None
    functions: tuple[CryptoFunction, ...] | None = None
    params: dict[str, ParamValue] = Field(default_factory=dict)


class ArgValues(_M):
    position: int | None = None
    keyword: str | None = None
    values: dict[str, ValueOverride]
    #: Literal values are matched case-insensitively against these keys.


class ParamSpec(_M):
    name: str
    position: int | None = None
    keyword: str | None = None
    #: Maps resolved constructor or constant names to canonical values,
    #: e.g. {"hashes.SHA1": "SHA-1"}; matched on the last dotted segments.
    map: dict[str, ParamValue] = Field(default_factory=dict)
    required: bool = False
    #: Record this marker instead of the value when the argument resolves
    #: (e.g. "static" for a hard-coded IV), so secrets never enter reports.
    presence: str | None = None


class MatchSpec(_M):
    calls: tuple[str, ...] = ()
    attributes: tuple[str, ...] = ()
    arg_values: ArgValues | None = None
    directives: tuple[str, ...] = ()
    pem_labels: tuple[str, ...] = ()
    packages: tuple[str, ...] = ()


class RuleTests(_M):
    positive: tuple[str, ...] = ()
    negative: tuple[str, ...] = ()


class Rule(_M):
    id: str = Field(pattern=r"^RS-[A-Z0-9]+(-[A-Z0-9]+)+$")
    title: str
    analyzers: tuple[str, ...]
    match: MatchSpec
    asset: AssetTemplate
    params: tuple[ParamSpec, ...] = ()
    cwe: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    tests: RuleTests = Field(default_factory=RuleTests)


class RuleFile(_M):
    rules: tuple[Rule, ...]


class Ruleset(_M):
    version: str
    rules: tuple[Rule, ...]
    root: str

    def for_analyzer(self, analyzer_id: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if analyzer_id in r.analyzers)

    def by_id(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)


def default_ruleset_dir() -> Path:
    return Path(str(files("rsashift.ruleset")))


def _safe_load(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path.name}: invalid YAML: {exc}") from exc


def _fmt(err: ValidationError) -> str:
    parts = []
    for e in err.errors():
        loc = ".".join(str(x) for x in e["loc"])
        parts.append(f"{loc}: {e['msg']}")
    return "; ".join(parts)


@cache
def _load_cached(root: str) -> Ruleset:
    base = Path(root)
    version_file = base / "VERSION"
    version = version_file.read_text().strip() if version_file.exists() else ""
    if not _VERSION_RE.match(version):
        raise PolicyError(f"{version_file}: VERSION must be CalVer YYYY.MM.N, got {version!r}")
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in sorted((base / "rules").rglob("*.yml")):
        data = _safe_load(path)
        try:
            rf = RuleFile.model_validate(data)
        except ValidationError as exc:
            raise PolicyError(f"{path.name}: {_fmt(exc)}") from exc
        for rule in rf.rules:
            if rule.id in seen:
                raise PolicyError(
                    f"{path.name}: duplicate rule id {rule.id} (also in {seen[rule.id]})"
                )
            seen[rule.id] = path.name
            rules.append(rule)
    return Ruleset(version=version, rules=tuple(sorted(rules, key=lambda r: r.id)), root=str(base))


def load_ruleset(root: Path | str | None = None) -> Ruleset:
    return _load_cached(str(Path(root) if root else default_ruleset_dir()))


def validate_ruleset(ruleset: Ruleset, fixtures_root: Path | None) -> list[str]:
    """Static checks; fixture execution is added by analyzers (see rsashift.fixtures)."""
    errors: list[str] = []
    for rule in ruleset.rules:
        if not rule.tests.positive or not rule.tests.negative:
            errors.append(f"{rule.id}: needs at least one positive and one negative fixture")
        if fixtures_root is not None:
            for rel in (*rule.tests.positive, *rule.tests.negative):
                if not (fixtures_root / rel).is_file():
                    errors.append(f"{rule.id}: fixture not found: {rel}")
    return errors


def rule_json_schema() -> dict[str, Any]:
    schema = RuleFile.model_json_schema()
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": RULE_SCHEMA_ID,
        **{k: v for k, v in schema.items() if k != "title"},
        "title": "RSAShift detection rule file",
    }
