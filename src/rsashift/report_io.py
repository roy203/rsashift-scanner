"""Load stored reports: current major, newer minors and the previous major.

Compatibility rules (documented in docs/report-schema.md):

- ``1.x`` with ``x`` <= the current minor loads strictly.
- A newer minor ``1.y`` (y > current) loads with fields unknown to this version
  ignored; each ignored field is listed in ``metadata.notes``.
- An older major is migrated step by step through ``MIGRATIONS`` and noted.
- An unknown or newer major raises ``ReportLoadError``.

The stored ``report_hash`` is verified against the stored body before any
change. Migrated reports get a recomputed hash and a note saying so.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from rsashift.errors import UsageError
from rsashift.models import Report
from rsashift.serialize import SCHEMA_VERSION, _dumps, finalize

_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
CURRENT_MAJOR, CURRENT_MINOR = (int(x) for x in SCHEMA_VERSION.split(".")[:2])

Migration = Callable[[dict[str, Any]], dict[str, Any]]


class ReportLoadError(UsageError):
    """A stored report cannot be loaded by this version."""


def _from_0(data: dict[str, Any]) -> dict[str, Any]:
    """0.x -> 1.0: ``body.assets`` became ``body.inventory`` and
    ``metadata.scanner_version`` became ``metadata.engine_version``."""
    body = data["body"]
    meta = data["metadata"]
    body["inventory"] = body.pop("assets", [])
    meta["engine_version"] = meta.pop("scanner_version", "unknown")
    data["schema_version"] = "1.0.0"
    return data


#: major -> function upgrading a report of that major to major + 1.
MIGRATIONS: dict[int, Migration] = {0: _from_0}


def _parse(source: str | bytes | Path | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(source, Mapping):
        return deepcopy(dict(source))
    if isinstance(source, Path):
        source = source.read_bytes()
    try:
        data = json.loads(source)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ReportLoadError(f"not a JSON report: {exc}") from exc
    except RecursionError:
        raise ReportLoadError("not a JSON report: nesting too deep") from None
    if not isinstance(data, dict):
        raise ReportLoadError("not a JSON report: top level is not an object")
    for part in ("metadata", "body"):
        if part in data and not isinstance(data[part], dict):
            raise ReportLoadError(f"not a JSON report: {part} is not an object")
    return data


def _version(data: Mapping[str, Any]) -> tuple[int, int, int]:
    sv = data.get("schema_version")
    m = _VERSION.match(sv) if isinstance(sv, str) else None
    if m is None:
        raise ReportLoadError(f"missing or invalid schema_version: {sv!r}")
    return int(m[1]), int(m[2]), int(m[3])


def _verify(data: Mapping[str, Any]) -> None:
    want = data.get("metadata", {}).get("report_hash")
    got = hashlib.sha256(_dumps(data.get("body")).encode("utf-8")).hexdigest()
    if want != got:
        raise ReportLoadError("report_hash does not match the report body (modified report?)")


def _drop(data: dict[str, Any], loc: tuple[int | str, ...]) -> None:
    node: Any = data
    for key in loc[:-1]:
        node = node[key]
    del node[loc[-1]]


def _prune_unknown(data: dict[str, Any]) -> list[str]:
    ignored: list[str] = []
    for _ in range(1000):
        try:
            Report.model_validate(data)
            return ignored
        except ValidationError as exc:
            extras = [e["loc"] for e in exc.errors() if e["type"] == "extra_forbidden"]
            if not extras:
                raise
            for loc in sorted(extras, key=lambda x: [str(p) for p in x], reverse=True):
                _drop(data, loc)
                ignored.append(".".join(str(p) for p in loc))
    raise ReportLoadError("too many unknown fields")  # pragma: no cover


def load_report(
    source: str | bytes | Path | Mapping[str, Any], *, verify_hash: bool = True
) -> Report:
    data = _parse(source)
    major, minor, _ = _version(data)
    sv = data["schema_version"]
    if major > CURRENT_MAJOR:
        raise ReportLoadError(
            f"schema_version {sv} is newer than this rsashift supports "
            f"(major {CURRENT_MAJOR}); upgrade rsashift to read it"
        )
    if verify_hash:
        _verify(data)
    notes: list[str] = []
    migrated = False
    while major < CURRENT_MAJOR:
        step = MIGRATIONS.get(major)
        if step is None:
            raise ReportLoadError(
                f"schema_version {sv} is too old: no migration from major {major}"
            )
        data = step(data)
        major, minor, _ = _version(data)
        migrated = True
    if migrated:
        # A migrated report is re-finalised as a current-model report.
        data["schema_version"] = SCHEMA_VERSION
        minor = CURRENT_MINOR
        notes.append(f"migrated from schema {sv} to {SCHEMA_VERSION}; report_hash recomputed")
    rehash = migrated
    try:
        if minor > CURRENT_MINOR:
            ignored = _prune_unknown(data)
            # Read as the current schema: the stored hash covered fields that
            # were just dropped, so it is recomputed and the change noted.
            data["schema_version"] = SCHEMA_VERSION
            rehash = True
            notes.append(
                f"schema {sv} is newer than {SCHEMA_VERSION}; ignored: "
                f"{', '.join(ignored) or 'nothing'}; report_hash recomputed"
            )
        report = Report.model_validate(data)
    except ValidationError as exc:
        raise ReportLoadError(
            f"invalid report for schema {sv}: {exc.error_count()} error(s)"
        ) from exc
    if notes:
        meta = report.metadata.model_copy(update={"notes": (*report.metadata.notes, *notes)})
        report = report.model_copy(update={"metadata": meta})
    return finalize(report) if rehash else report
