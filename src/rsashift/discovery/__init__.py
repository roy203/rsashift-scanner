"""Discovery and scope control: turns a snapshot into analysable scan units."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath

import pathspec

from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.discovery.classify import HEAD_BYTES, classify, default_excludes
from rsashift.models import FileEntry, ScanUnit
from rsashift.providers.base import Snapshot

P0_SUPPORTED_KINDS = frozenset(
    {
        "source:python",
        "manifest:python",
        "manifest:javascript",
        "cert-or-key",
        "config:openssl",
        "config:nginx",
    }
)
_IGNORE_FILE_MAX = 256 * 1024
_MINIFIABLE = frozenset({"javascript", "typescript"})


def looks_minified(head: bytes) -> bool:
    """Generated bundles: long lines and few line breaks in the first bytes.

    ``*.min.js`` is already a default ignore; this catches bundles without the
    suffix. Analysing them would duplicate findings from their sources and
    from dependencies.
    """
    if len(head) < 2048:
        return False
    lines = head.count(b"\n") + 1
    return len(head) / lines > 300 or max(len(x) for x in head.split(b"\n")) > 5000


@dataclass(frozen=True)
class DiscoveryOptions:
    no_ignore_defaults: bool = False
    supported_kinds: frozenset[str] = field(default=P0_SUPPORTED_KINDS)


def _spec(lines: list[str]) -> pathspec.GitIgnoreSpec:
    return pathspec.GitIgnoreSpec.from_lines(lines)


def _read_lines(snapshot: Snapshot, entry: FileEntry | None) -> list[str]:
    if entry is None:
        return []
    data = snapshot.read(entry, _IGNORE_FILE_MAX)
    return data.decode("utf-8", errors="replace").splitlines()


def discover(
    snapshot: Snapshot,
    guard: LimitGuard,
    ledger: CoverageLedger,
    options: DiscoveryOptions | None = None,
) -> list[ScanUnit]:
    opts = options or DiscoveryOptions()
    for path, size, reason in snapshot.skipped:
        ledger.record_skip(path, size, reason)

    entries = list(snapshot.iter_files())
    by_path = {e.path: e for e in entries}
    defaults = None if opts.no_ignore_defaults else _spec(default_excludes())
    rsashift_ignore = _spec(_read_lines(snapshot, by_path.get(".rsashiftignore")))
    # A snapshot of committed files only (a GitHub tarball) has nothing that
    # .gitignore could legitimately exclude; applying it would let a repository
    # hide committed code from the scan.
    use_gitignore = not getattr(snapshot, "all_committed", False)
    gitignores: dict[str, pathspec.GitIgnoreSpec] = {}
    if use_gitignore:
        for e in entries:
            p = PurePosixPath(e.path)
            if p.name == ".gitignore":
                if not guard.time_ok():
                    break
                base = "" if str(p.parent) == "." else str(p.parent) + "/"
                gitignores[base] = _spec(_read_lines(snapshot, e))

    def ignored_by_git(path: str) -> bool:
        if not gitignores:
            return False
        parts = path.split("/")
        for depth in range(len(parts)):
            base = "/".join(parts[:depth]) + "/" if depth else ""
            spec = gitignores.get(base)
            if spec is not None and spec.match_file(path[len(base) :]):
                return True
        return False

    max_file = guard.limits.max_file_bytes
    units: list[ScanUnit] = []
    for e in entries:
        if not guard.time_ok():
            ledger.record_skip(e.path, e.size, "limit")
            continue
        if defaults is not None and defaults.match_file(e.path):
            ledger.record_skip(e.path, e.size, "default-ignore")
            continue
        if rsashift_ignore.match_file(e.path):
            ledger.record_skip(e.path, e.size, "rsashiftignore")
            continue
        if ignored_by_git(e.path):
            ledger.record_skip(e.path, e.size, "gitignore")
            continue
        if not guard.admit(e.size):
            ledger.record_skip(e.path, e.size, "limit")
            continue
        head = snapshot.read(e, HEAD_BYTES)
        c = classify(e.path, head)
        if c.kind in {"binary", "other"}:
            ledger.record_file(e.path, e.size, c.kind)
            continue
        if c.kind not in opts.supported_kinds:
            ledger.record_file(e.path, e.size, "unsupported")
            detail = (
                f"unsupported-language:{c.language}"
                if c.kind.startswith("source:")
                else f"unsupported-kind:{c.kind}"
            )
            ledger.record_skip(e.path, e.size, detail)
            continue
        if c.language in _MINIFIABLE and looks_minified(head):
            ledger.record_file(e.path, e.size, "other")
            ledger.record_skip(e.path, e.size, "minified")
            continue
        ledger.record_file(e.path, e.size, c.kind)
        if e.size > max_file:
            ledger.record_skip(e.path, e.size, "too-large")
            continue
        units.append(
            ScanUnit(
                path=e.path,
                kind=c.kind,
                language=c.language,
                tags=c.tags,
                size=e.size,
                blob_sha=e.blob_sha,
            )
        )
    return units
