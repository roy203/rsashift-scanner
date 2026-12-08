"""Analysis result cache (design 4.10).

Key: the unit's blob SHA, kind and file name, the analyzers that handle it with
their versions, and the ruleset version. Any change to an analyzer or the
ruleset therefore misses. Cached values are a unit's detections, parse-error
count and notes. Repository-dependent fields (paths, context tags, blob SHA)
are re-applied from the current unit on a hit, so the cache never changes
results.

The filesystem cache stores evidence snippets (source lines of the scanned
files, needed for fingerprints). It is opt-in (`--cache`), lives in a
directory created with 0700 permissions, and can be removed at any time.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import tempfile
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, ValidationError

from rsashift.models import Location, RawDetection, ScanUnit

CACHE_FORMAT = 1


@dataclass(frozen=True)
class CacheKey:
    blob_sha: str
    analyzers: tuple[tuple[str, str], ...]  # sorted (analyzer_id, analyzer_version)
    ruleset_version: str
    kind: str
    name: str

    def digest(self) -> str:
        raw = json.dumps(
            [
                CACHE_FORMAT,
                self.blob_sha,
                self.analyzers,
                self.ruleset_version,
                self.kind,
                self.name,
            ],
            separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode()).hexdigest()

    @classmethod
    def for_unit(
        cls, unit: ScanUnit, analyzers: dict[str, str], ruleset_version: str
    ) -> CacheKey | None:
        if not unit.blob_sha:
            return None  # oversize files have no content hash: never cached
        return cls(
            blob_sha=unit.blob_sha,
            analyzers=tuple(sorted(analyzers.items())),
            ruleset_version=ruleset_version,
            kind=unit.kind,
            name=PurePosixPath(unit.path).name,
        )


class CachedResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    detections: tuple[RawDetection, ...] = ()
    parse_errors: int = 0
    notes: tuple[str, ...] = ()

    def for_unit(self, unit: ScanUnit) -> tuple[RawDetection, ...]:
        """Detections with repository-dependent fields taken from ``unit``."""
        out = []
        for d in self.detections:
            loc = Location.model_validate({**d.location.model_dump(), "path": unit.path})
            sup = tuple(s.model_copy(update={"path": unit.path}) for s in d.suppress)
            out.append(
                d.model_copy(
                    update={
                        "location": loc,
                        "context_tags": unit.tags,
                        "blob_sha": unit.blob_sha,
                        "suppress": sup,
                    }
                )
            )
        return tuple(out)


@runtime_checkable
class Cache(Protocol):
    def get(self, key: CacheKey) -> CachedResult | None: ...

    def put(self, key: CacheKey, value: CachedResult) -> None: ...


class MemoryCache:
    """In-process LRU cache (tests, long-running services)."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._data: OrderedDict[str, CachedResult] = OrderedDict()
        self.max_entries = max_entries
        self.hits = self.misses = 0

    def get(self, key: CacheKey) -> CachedResult | None:
        d = key.digest()
        if d in self._data:
            self._data.move_to_end(d)
            self.hits += 1
            return self._data[d]
        self.misses += 1
        return None

    def put(self, key: CacheKey, value: CachedResult) -> None:
        self._data[key.digest()] = value
        self._data.move_to_end(key.digest())
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)


def default_cache_dir() -> Path:
    """Platform cache directory without third-party dependencies."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "rsashift" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "rsashift"
    xdg = os.environ.get("XDG_CACHE_HOME")
    return (Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".cache") / "rsashift"


class FsCache:
    """On-disk cache: atomic writes, LRU eviction by access time, corruption tolerant."""

    def __init__(self, root: Path | str | None = None, max_bytes: int = 256 * 1024**2) -> None:
        self.root = Path(root) if root is not None else default_cache_dir()
        self.dir = self.root / f"v{CACHE_FORMAT}"
        self.max_bytes = max_bytes
        self.hits = self.misses = self.corrupt = 0
        self.dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.root, 0o700)

    def _path(self, key: CacheKey) -> Path:
        d = key.digest()
        return self.dir / d[:2] / f"{d}.json"

    def get(self, key: CacheKey) -> CachedResult | None:
        p = self._path(key)
        try:
            raw = p.read_bytes()
        except OSError:
            self.misses += 1
            return None
        try:
            value = CachedResult.model_validate_json(raw)
        except (ValidationError, ValueError):
            self.corrupt += 1
            self.misses += 1
            with contextlib.suppress(OSError):
                p.unlink()
            return None
        with contextlib.suppress(OSError):
            os.utime(p)  # LRU: reads refresh the access order
        self.hits += 1
        return value

    def put(self, key: CacheKey, value: CachedResult) -> None:
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps(
            value.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        ).encode()
        fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp, p)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            return
        self._evict()

    def _evict(self) -> None:
        entries = []
        total = 0
        for f in self.dir.glob("*/*.json"):
            try:
                st = f.stat()
            except OSError:
                continue
            entries.append((st.st_mtime, st.st_size, f))
            total += st.st_size
        if total <= self.max_bytes:
            return
        for _, size, f in sorted(entries):
            with contextlib.suppress(OSError):
                f.unlink()
                total -= size
            if total <= self.max_bytes:
                break
