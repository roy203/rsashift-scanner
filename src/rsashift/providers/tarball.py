"""Hardened streaming tar.gz extraction (threats T2 and T3, design section 4.1).

The archive is read once, in stream mode, with every member validated before
anything is written. No member is ever extracted by :mod:`tarfile` itself:

* absolute paths, ``..`` components, NUL bytes and device or FIFO entries
  abort the extraction with :class:`TargetError`;
* symbolic and hard links are never created; they are recorded as skipped,
  like the local provider does;
* the entry count, total bytes and compression ratio are capped and abort with
  :class:`LimitExceeded` (exit 4); files above ``max_file_bytes`` and paths
  deeper than ``max_depth`` are skipped and recorded.

Files are written with ``O_EXCL | O_NOFOLLOW`` into a destination directory
this function creates; on any abort the destination is removed.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import stat
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from rsashift.errors import LimitExceeded, TargetError
from rsashift.models import Limits

_CHUNK = 64 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
#: Decompressed bytes allowed before the ratio cap applies (small archives).
_RATIO_FLOOR = 1024 * 1024
DEFAULT_MAX_RATIO = 100.0


@dataclass
class ExtractResult:
    skipped: list[tuple[str, int, str]] = field(default_factory=list)
    #: Commit id from GitHub's pax global header ``comment``, if well formed.
    commit: str | None = None
    files: int = 0
    total_bytes: int = 0


class _Counting:
    """Read-only wrapper counting compressed bytes consumed."""

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self.count = 0

    def read(self, n: int = -1) -> bytes:
        data = self._raw.read(n)
        self.count += len(data)
        return data


def _safe_parts(name: str, strip_prefix: bool) -> tuple[str, ...] | None:
    """Validated relative path parts, or None for the stripped top-level entry."""
    if "\0" in name or "\\" in name:
        raise TargetError(f"unsafe archive member name: {name!r}")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise TargetError(f"absolute path in archive: {name!r}")
    parts = tuple(p for p in PurePosixPath(name).parts if p not in {"", "."})
    if ".." in parts:
        raise TargetError(f"path traversal in archive: {name!r}")
    if strip_prefix:
        parts = parts[1:]
    return parts or None


class _Extractor:
    def __init__(self, dest: Path, limits: Limits, max_ratio: float, counter: _Counting) -> None:
        self.dest = dest
        self.limits = limits
        self.max_ratio = max_ratio
        self.counter = counter
        self.res = ExtractResult()
        self.decompressed = 0

    def check_ratio(self) -> None:
        if self.decompressed > _RATIO_FLOOR and self.decompressed > self.max_ratio * max(
            self.counter.count, 1
        ):
            raise LimitExceeded(
                f"archive compression ratio exceeds {self.max_ratio:g}:1; extraction stopped"
            )

    def target(self, parts: tuple[str, ...]) -> Path:
        path = self.dest.joinpath(*parts)
        if not path.resolve().is_relative_to(self.dest.resolve()):
            raise TargetError(f"archive member escapes destination: {'/'.join(parts)}")
        return path

    def mkdirs(self, path: Path) -> None:
        cur = self.dest
        for part in path.relative_to(self.dest).parts:
            cur = cur / part
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                os.mkdir(cur, 0o700)
                continue
            if not stat.S_ISDIR(st.st_mode):
                raise TargetError(f"archive path conflict at {cur.relative_to(self.dest)}")

    def write(self, tf: tarfile.TarFile, info: tarfile.TarInfo, path: Path) -> None:
        src = tf.extractfile(info)
        if src is None:
            raise TargetError(f"unreadable archive member: {info.name!r}")
        self.mkdirs(path.parent)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as out:
            while chunk := src.read(_CHUNK):
                self.decompressed += len(chunk)
                self.check_ratio()
                out.write(chunk)

    def member(self, tf: tarfile.TarFile, info: tarfile.TarInfo, strip_prefix: bool) -> None:
        if self.res.commit is None:
            sha = tf.pax_headers.get("comment", "")
            self.res.commit = sha if _SHA_RE.match(sha) else None
        if info.ischr() or info.isblk() or info.isfifo() or info.isdev():
            raise TargetError(f"device or FIFO entry in archive: {info.name!r}")
        parts = _safe_parts(info.name, strip_prefix)
        if parts is None:
            return
        rel = "/".join(parts)
        self.res.files += 1
        if self.res.files > self.limits.max_files:
            raise LimitExceeded(f"archive has more than {self.limits.max_files} entries")
        if info.issym() or info.islnk():
            self.res.skipped.append((rel, 0, "symlink" if info.issym() else "hardlink"))
            return
        depth = len(parts) if info.isdir() else len(parts) - 1
        if depth >= self.limits.max_depth:
            self.res.skipped.append((rel, 0, "depth-limit"))
            return
        if info.isdir():
            self.mkdirs(self.target(parts))
            return
        if not info.isreg():
            self.res.skipped.append((rel, 0, "special-file"))
            return
        if info.size > self.limits.max_file_bytes:
            self.res.skipped.append((rel, info.size, "too-large"))
            return
        self.res.total_bytes += info.size
        if self.res.total_bytes > self.limits.max_total_bytes:
            raise LimitExceeded(f"archive exceeds {self.limits.max_total_bytes} bytes")
        path = self.target(parts)
        if os.path.lexists(path):
            self.res.skipped.append((rel, info.size, "duplicate"))
            return
        self.write(tf, info, path)


def extract_tar_gz(
    src: BinaryIO,
    dest: Path,
    limits: Limits,
    *,
    max_ratio: float = DEFAULT_MAX_RATIO,
    strip_prefix: bool = True,
) -> ExtractResult:
    """Extract a gzip tar stream into ``dest`` (which must not exist) under ``limits``."""
    try:
        dest.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise TargetError(f"extraction destination already exists: {dest}") from exc
    counter = _Counting(src)
    ex = _Extractor(dest, limits, max_ratio, counter)
    try:
        with tarfile.open(fileobj=counter, mode="r|gz") as tf:  # type: ignore[call-overload]
            for info in tf:
                ex.member(tf, info, strip_prefix)
                ex.decompressed = max(ex.decompressed, info.offset_data + info.size)
                ex.check_ratio()
    except (TargetError, LimitExceeded):
        _cleanup(dest)
        raise
    except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
        _cleanup(dest)
        raise TargetError(f"invalid or unsafe archive: {exc}") from exc
    ex.res.skipped.sort()
    return ex.res


def _cleanup(dest: Path) -> None:
    with contextlib.suppress(OSError):
        shutil.rmtree(dest)
