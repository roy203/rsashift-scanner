"""Library catalogue and dependency-only tagging (design 4.5, 6.7)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from rsashift.errors import PolicyError
from rsashift.manifests import normalize_name
from rsashift.models import AssetType, ContextTag, RawDetection
from rsashift.rules import default_ruleset_dir

MANIFEST_ANALYZER_ID = "manifest"
_NUM = re.compile(r"^(\d+(?:\.\d+)*)")


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class LibraryEntry(_M):
    id: str
    pypi: tuple[str, ...] = ()
    npm: tuple[str, ...] = ()
    code_libraries: tuple[str, ...] = ()
    pq_capable_from: str | None = None
    abandoned: bool = False
    notes: tuple[str, ...]

    @field_validator("pypi")
    @classmethod
    def _norm(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(normalize_name(x) for x in v)

    @field_validator("npm")
    @classmethod
    def _lower(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(x.lower() for x in v)


class Catalogue(_M):
    version: int
    entries: tuple[LibraryEntry, ...]

    def by_pypi(self) -> dict[str, LibraryEntry]:
        return {n: e for e in self.entries for n in e.pypi}

    def by_npm(self) -> dict[str, LibraryEntry]:
        return {n: e for e in self.entries for n in e.npm}


@cache
def load_catalogue(root: str | None = None) -> Catalogue:
    path = (Path(root) if root else default_ruleset_dir()) / "libraries.yml"
    try:
        cat = Catalogue.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"libraries.yml: {exc}") from exc
    seen: dict[str, str] = {}
    ids: set[str] = set()
    for e in cat.entries:
        if e.id in ids:
            raise PolicyError(f"libraries.yml: duplicate id {e.id}")
        ids.add(e.id)
        if not (e.pypi or e.npm):
            raise PolicyError(f"libraries.yml: {e.id} lists no package")
        for n in (*(f"pypi:{x}" for x in e.pypi), *(f"npm:{x}" for x in e.npm)):
            if n in seen:
                raise PolicyError(f"libraries.yml: package {n} listed in {seen[n]} and {e.id}")
            seen[n] = e.id
    return cat


def version_tuple(v: str) -> tuple[int, ...] | None:
    m = _NUM.match(v.strip())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def pq_support(entry: LibraryEntry, pinned: str | None) -> bool | None:
    """True/False when decidable from the pinned version; None when unknown."""
    if entry.pq_capable_from is None:
        return False
    floor = version_tuple(entry.pq_capable_from) or (0,)
    if floor == (0,):
        return True
    have = version_tuple(pinned) if pinned else None
    if have is None:
        return None
    return have >= floor


def tag_dependency_only(detections: Sequence[RawDetection]) -> list[RawDetection]:
    """Tag library detections whose package has no observed code usage."""
    cat = {e.id: e for e in load_catalogue().entries}
    used = {
        d.library
        for d in detections
        if d.analyzer_id != MANIFEST_ANALYZER_ID and d.library is not None
    }
    out: list[RawDetection] = []
    for d in detections:
        entry = cat.get(d.library or "") if d.analyzer_id == MANIFEST_ANALYZER_ID else None
        if (
            entry is not None
            and d.asset_type is AssetType.LIBRARY
            and not (set(entry.code_libraries) & used)
            and ContextTag.DEPENDENCY_ONLY not in d.context_tags
        ):
            d = d.model_copy(update={"context_tags": (*d.context_tags, ContextTag.DEPENDENCY_ONLY)})
        out.append(d)
    return out
