"""Provider and Snapshot protocols. Implementations must never execute target content."""

from __future__ import annotations

from collections.abc import Iterator
from enum import StrEnum
from typing import Protocol, runtime_checkable

from rsashift.models import FileEntry, Limits


class Capability(StrEnum):
    LIST_FILES = "list-files"
    READ_BLOB = "read-blob"
    REVISION = "revision"
    REMOTE = "remote"


@runtime_checkable
class Snapshot(Protocol):
    """An immutable view of the files to scan."""

    revision: str | None
    #: (path, size, reason) for entries the provider refused to expose.
    skipped: list[tuple[str, int, str]]

    def iter_files(self) -> Iterator[FileEntry]: ...

    def read(self, entry: FileEntry, max_bytes: int) -> bytes: ...

    def close(self) -> None: ...


@runtime_checkable
class Provider(Protocol):
    capabilities: frozenset[Capability]

    def open(self, target: str, limits: Limits) -> Snapshot: ...
