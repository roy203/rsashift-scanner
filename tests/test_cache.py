"""Analysis cache: equality, invalidation, corruption, eviction (step22 task-01)."""

from __future__ import annotations

import shutil
import stat
import sys
from pathlib import Path

import pytest

import rsashift
from rsashift.cache import CachedResult, CacheKey, FsCache, MemoryCache
from rsashift.models import ScanUnit
from rsashift.rules import default_ruleset_dir
from rsashift.serialize import canonical_json

FIX = Path(__file__).parent / "fixtures"
NOW = "2026-01-01T00:00:00Z"


def _body(rep: rsashift.Report) -> str:
    return canonical_json(
        rep.model_copy(update={"metadata": rep.metadata.model_copy(update={"generated_at": ""})})
    )


@pytest.mark.parametrize("name", ["misuse", "mixed", "secret"])
def test_results_identical_with_and_without_cache(name: str, tmp_path: Path) -> None:
    target = str(FIX / name)
    plain = rsashift.scan(target, jobs=1, now=NOW)
    for cache in (MemoryCache(), FsCache(tmp_path / "c")):
        cold = rsashift.scan(target, jobs=1, now=NOW, cache=cache)
        warm = rsashift.scan(target, jobs=1, now=NOW, cache=cache)
        assert cache.hits > 0
        for rep in (cold, warm):
            assert rep.body == plain.body
            assert rep.metadata.report_hash == plain.metadata.report_hash


def test_same_content_at_new_path_reuses_with_new_path(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    (a / "pkg").mkdir(parents=True)
    (b / "lib" / "tests").mkdir(parents=True)
    code = "import hashlib\nhashlib.md5(b'x')  # rsashift: ignore WK-005 reason=\"vector\"\n"
    (a / "pkg" / "x.py").write_text(code)
    (b / "lib" / "tests" / "x.py").write_text(code)
    cache = MemoryCache()
    rsashift.scan(str(a), jobs=1, now=NOW, cache=cache)
    hit = rsashift.scan(str(b), jobs=1, now=NOW, cache=cache)
    assert cache.hits == 1
    assert hit.body == rsashift.scan(str(b), jobs=1, now=NOW).body
    paths = {o.location.path for x in hit.body.inventory for o in x.occurrences}
    assert paths == {"lib/tests/x.py"}


def test_ruleset_version_bump_misses(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    shutil.copytree(default_ruleset_dir(), rules)
    target = str(FIX / "misuse")
    cache = FsCache(tmp_path / "c")
    rsashift.scan(target, jobs=1, now=NOW, cache=cache, ruleset=str(rules))
    rsashift.scan(target, jobs=1, now=NOW, cache=cache, ruleset=str(rules))
    assert cache.hits > 0  # same ruleset version: reused
    bumped = tmp_path / "rules-bumped"
    shutil.copytree(rules, bumped)
    y, m, n = (bumped / "VERSION").read_text().strip().split(".")
    (bumped / "VERSION").write_text(f"{y}.{m}.{int(n) + 1}\n")
    cache.hits = cache.misses = 0
    rsashift.scan(target, jobs=1, now=NOW, cache=cache, ruleset=str(bumped))
    assert cache.hits == 0 and cache.misses > 0


def _key(n: int = 0) -> CacheKey:
    return CacheKey(f"{n:040x}", (("python", "1"),), "r1", "source:python", "a.py")


def test_corrupt_entry_ignored_and_replaced(tmp_path: Path) -> None:
    cache = FsCache(tmp_path)
    cache.put(_key(), CachedResult(parse_errors=2))
    p = next(tmp_path.glob("v1/*/*.json"))
    p.write_bytes(p.read_bytes()[:7])  # truncated
    assert cache.get(_key()) is None and cache.corrupt == 1
    assert not p.exists()
    cache.put(_key(), CachedResult(parse_errors=3))
    got = cache.get(_key())
    assert got is not None and got.parse_errors == 3


def test_lru_eviction_by_size(tmp_path: Path) -> None:
    cache = FsCache(tmp_path, max_bytes=400)
    for i in range(20):
        cache.put(_key(i), CachedResult(notes=("x" * 50,)))
    total = sum(f.stat().st_size for f in tmp_path.glob("v1/*/*.json"))
    assert total <= 400
    assert cache.get(_key(19)) is not None  # most recent kept
    assert cache.get(_key(0)) is None  # oldest evicted


def test_no_temp_files_left_and_private_dir(tmp_path: Path) -> None:
    cache = FsCache(tmp_path / "c")
    cache.put(_key(), CachedResult())
    assert not list((tmp_path / "c").rglob(".tmp-*"))
    if sys.platform != "win32":
        assert stat.S_IMODE((tmp_path / "c").stat().st_mode) == 0o700


def test_unhashed_units_not_cached() -> None:
    unit = ScanUnit(path="big.py", kind="source:python", size=10**9, blob_sha="")
    assert CacheKey.for_unit(unit, {"python": "1"}, "r") is None


def test_default_dir_respects_xdg(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from rsashift import cache as mod

    if sys.platform in ("win32", "darwin"):
        pytest.skip("XDG applies to Linux and other Unix")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert mod.default_cache_dir() == tmp_path / "rsashift"
