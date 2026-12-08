"""Inline ignores and ``.rsashift.yml`` exceptions (design section 4.5).

Suppressed findings are never removed: they carry a ``suppression`` record
and are counted separately. A suppression needs a reason (inline) or a
justification and expiry date (file). Expired suppressions stay visible with
status ``expired`` and do not suppress.
"""

from __future__ import annotations

import datetime as _dt
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase

import tree_sitter as ts
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from rsashift.errors import PolicyError
from rsashift.fingerprint import normalize_path
from rsashift.models import Finding, InlineSuppression, Suppression

CONFIG_FILE = ".rsashift.yml"
_IGNORE = re.compile(
    r"rsashift:\s*ignore\s+(?P<ids>[A-Z][A-Z0-9-]*(?:\s*,\s*[A-Z][A-Z0-9-]*)*)(?P<rest>.*)$"
)
_REASON = re.compile(r"""reason\s*=\s*(?:"(?P<d>[^"]*)"|'(?P<s>[^']*)')""")
_UNTIL = re.compile(r"until\s*=\s*(?P<u>\d{4}-\d{2}-\d{2})")


# --------------------------------------------------------------------------- inline
def _from_comment(comment: str, line: int, path: str) -> list[InlineSuppression]:
    m = _IGNORE.search(comment)
    if m is None:
        return []
    rest = m.group("rest")
    rm = _REASON.search(rest)
    reason = (rm.group("d") if rm.group("d") is not None else rm.group("s")) if rm else None
    reason = reason.strip() if reason else None
    um = _UNTIL.search(rest)
    ids = [i.strip() for i in m.group("ids").split(",")]
    return [
        InlineSuppression(
            target_id=i,
            reason=reason or None,
            until=um.group("u") if um else None,
            line=line,
            path=path,
        )
        for i in ids
    ]


def inline_from_tree(
    root: ts.Node,
    lines: Sequence[bytes],
    path: str,
    comment_types: frozenset[str] = frozenset({"comment"}),
) -> list[InlineSuppression]:
    """Collect ignores from comment nodes (Python ``comment`` by default).

    A trailing comment applies to its own line; a comment alone on its line
    applies to the following line.
    """
    from rsashift.analyzers.python.parse import iter_nodes, text

    out: list[InlineSuppression] = []
    for node in iter_nodes(root):
        if node.type not in comment_types:
            continue
        row, col = node.start_point
        before = lines[row][:col] if row < len(lines) else b""
        target = row + 1 if before.strip() else row + 2
        out.extend(_from_comment(text(node), target, path))
    return out


def parse_inline(source: str, path: str) -> list[InlineSuppression]:
    from rsashift.analyzers.python.parse import parse

    data = source.encode("utf-8")
    return inline_from_tree(parse(data).root_node, data.splitlines(), path)


# --------------------------------------------------------------------------- file
class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class FileException(_M):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9-]*$")
    path: str | None = None
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{8,64}$")
    justification: str = Field(min_length=1)
    expires: str

    @field_validator("expires", mode="before")
    @classmethod
    def _date(cls, v: object) -> str:
        if isinstance(v, _dt.date):
            return v.isoformat()
        if not isinstance(v, str):
            raise ValueError("expires must be a YYYY-MM-DD date")
        _dt.date.fromisoformat(v)
        return v


class ExceptionsFile(_M):
    exceptions: tuple[FileException, ...] = ()
    #: Repository owner's request not to be scanned; honoured with --respect-opt-out.
    opt_out: bool = False


def load_exceptions(content: bytes) -> tuple[FileException, ...]:
    try:
        data = yaml.safe_load(content.decode("utf-8")) or {}
        return ExceptionsFile.model_validate(data).exceptions
    except (yaml.YAMLError, UnicodeDecodeError, ValidationError, ValueError) as exc:
        raise PolicyError(f"{CONFIG_FILE}: {exc}") from exc
    except RecursionError:
        raise PolicyError(f"{CONFIG_FILE}: nesting too deep") from None


def opted_out(content: bytes) -> bool:
    """True when the repository configuration sets ``opt_out: true``."""
    try:
        data = yaml.safe_load(content.decode("utf-8")) or {}
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError):
        return False
    return isinstance(data, dict) and data.get("opt_out") is True


# --------------------------------------------------------------------------- apply
@dataclass(frozen=True)
class Suppressions:
    inline: tuple[InlineSuppression, ...] = ()
    exceptions: tuple[FileException, ...] = ()


def unapplied_notes(inline: Iterable[InlineSuppression]) -> tuple[str, ...]:
    notes = {
        f"Inline ignore at {normalize_path(s.path)}:{s.line} for {s.target_id} has no reason "
        "and was not applied."
        for s in inline
        if not s.reason
    }
    return tuple(sorted(notes))


def _ids(f: Finding) -> set[str]:
    return {f.policy_id, *f.rule_ids}


def _inline_for(f: Finding, sups: Sequence[InlineSuppression], today: str) -> Suppression | None:
    if not f.locations:
        return None
    ids = _ids(f)
    chosen: list[InlineSuppression] = []
    for loc in f.locations:
        path = normalize_path(loc.path)
        match = next(
            (
                s
                for s in sups
                if s.reason
                and s.target_id in ids
                and s.line == loc.line
                and normalize_path(s.path) == path
            ),
            None,
        )
        if match is None:
            return None  # every occurrence must be covered
        chosen.append(match)
    untils = sorted(s.until for s in chosen if s.until)
    expires = untils[0] if untils else None
    status = "expired" if expires is not None and expires < today else "accepted"
    reasons = sorted({s.reason for s in chosen if s.reason})
    return Suppression(
        kind="inline", justification="; ".join(reasons), expires=expires, status=status
    )


def _file_for(f: Finding, exceptions: Sequence[FileException], today: str) -> Suppression | None:
    ids = _ids(f)
    fps = {f.finding_id, *f.fingerprints.values()}
    for e in exceptions:
        if e.id not in ids:
            continue
        if e.fingerprint is not None and e.fingerprint not in fps:
            continue
        if e.path is not None and not (
            f.locations
            and all(fnmatchcase(normalize_path(loc.path), e.path) for loc in f.locations)
        ):
            continue
        status = "expired" if e.expires < today else "accepted"
        return Suppression(
            kind="file", justification=e.justification, expires=e.expires, status=status
        )
    return None


def apply(findings: Sequence[Finding], sup: Suppressions, today: str) -> tuple[Finding, ...]:
    """Attach the strongest applicable suppression to each finding."""
    out: list[Finding] = []
    for f in findings:
        candidates = [
            s
            for s in (_inline_for(f, sup.inline, today), _file_for(f, sup.exceptions, today))
            if s is not None
        ]
        best = next((s for s in candidates if s.status == "accepted"), None) or (
            candidates[0] if candidates else None
        )
        out.append(f.model_copy(update={"suppression": best}) if best is not None else f)
    return tuple(out)
