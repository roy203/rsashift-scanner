"""Read-only local directory provider.

Security properties (threats T1, T2): never spawns processes, never follows
symbolic links, never reads special files, and derives the revision by reading
``.git`` metadata as plain text.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Iterator
from pathlib import Path

from rsashift.errors import TargetError
from rsashift.models import FileEntry, Limits
from rsashift.providers.base import Capability

_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_REF_RE = re.compile(r"^refs/[A-Za-z0-9._/-]{1,200}$")
_CHUNK = 64 * 1024
_MAX_META_BYTES = 1024 * 1024


def git_blob_sha(path: Path, size: int) -> str:
    """Git-compatible blob hash, streamed so memory stays bounded."""
    h = hashlib.sha1(usedforsecurity=False)
    h.update(b"blob %d\0" % size)
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _read_text(path: Path, limit: int = _MAX_META_BYTES) -> str | None:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
    except ValueError:
        return False
    return True


def resolve_revision(root: Path) -> str | None:
    """Return the checked-out commit SHA by reading ``.git`` files as text."""
    dotgit = root / ".git"
    try:
        st = dotgit.lstat()
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        text = _read_text(dotgit) or ""
        if not text.startswith("gitdir:"):
            return None
        gitdir = (root / text[len("gitdir:") :].strip()).resolve()
        if not _within(gitdir, root):
            return None
    elif stat.S_ISDIR(st.st_mode):
        gitdir = dotgit
    else:
        return None
    head = (_read_text(gitdir / "HEAD") or "").strip()
    if _SHA_RE.match(head):
        return head
    if not head.startswith("ref:"):
        return None
    ref = head[4:].strip()
    if not _REF_RE.match(ref) or ".." in ref:
        return None
    loose = (_read_text(gitdir / ref) or "").strip()
    if _SHA_RE.match(loose):
        return loose
    for line in (_read_text(gitdir / "packed-refs") or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref and _SHA_RE.match(parts[0]):
            return parts[0]
    return None


class LocalSnapshot:
    def __init__(self, root: Path, limits: Limits) -> None:
        self.root = root
        self.limits = limits
        self.revision = resolve_revision(root)
        self.skipped: list[tuple[str, int, str]] = []
        self._entries: list[FileEntry] | None = None

    def _walk(self) -> list[FileEntry]:
        entries: list[FileEntry] = []
        stack: list[tuple[Path, int]] = [(self.root, 0)]
        while stack:
            directory, depth = stack.pop()
            try:
                children = sorted(os.scandir(directory), key=lambda e: e.name)
            except OSError:
                rel = directory.relative_to(self.root).as_posix()
                self.skipped.append((rel, 0, "unreadable-dir"))
                continue
            subdirs: list[Path] = []
            for child in children:
                path = Path(child.path)
                rel = path.relative_to(self.root).as_posix()
                if depth == 0 and child.name == ".git":
                    continue
                try:
                    st = os.lstat(path)
                except OSError:
                    self.skipped.append((rel, 0, "unreadable"))
                    continue
                if stat.S_ISLNK(st.st_mode):
                    target = path.resolve()
                    inside = _within(target, self.root)
                    self.skipped.append((rel, 0, "symlink" if inside else "symlink-escape"))
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if depth + 1 >= self.limits.max_depth:
                        self.skipped.append((rel, 0, "depth-limit"))
                        continue
                    subdirs.append(path)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    self.skipped.append((rel, 0, "special-file"))
                    continue
                size = st.st_size
                blob = git_blob_sha(path, size) if size <= self.limits.max_file_bytes else ""
                entries.append(FileEntry(path=rel, size=size, blob_sha=blob))
            stack.extend((d, depth + 1) for d in reversed(subdirs))
        entries.sort(key=lambda e: e.path)
        self.skipped.sort()
        return entries

    def iter_files(self) -> Iterator[FileEntry]:
        if self._entries is None:
            self._entries = self._walk()
        return iter(self._entries)

    def skipped_after_walk(self) -> list[tuple[str, int, str]]:
        """Walk if needed and return the entries the provider refused to expose."""
        if self._entries is None:
            self._entries = self._walk()
        return list(self.skipped)

    def read(self, entry: FileEntry, max_bytes: int) -> bytes:
        path = (self.root / entry.path).resolve()
        if not _within(path, self.root):
            raise TargetError(f"refusing to read outside the scan root: {entry.path}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            return fh.read(max_bytes)

    def close(self) -> None:
        self._entries = None


class LocalDirProvider:
    capabilities = frozenset({Capability.LIST_FILES, Capability.READ_BLOB, Capability.REVISION})

    def open(self, target: str, limits: Limits) -> LocalSnapshot:
        root = Path(target)
        if not root.is_dir():
            raise TargetError(f"not a readable directory: {target}")
        return LocalSnapshot(root.resolve(), limits)
