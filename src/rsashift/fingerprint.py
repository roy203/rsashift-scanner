"""Finding fingerprints, algorithm version 1 (design section 5.5).

``rsashift/v1``          sha256(policy_id|asset_id|path|symbol|api|line)[:32]
``rsashift/v1-pathless`` the same without the path, to pair renames in diff.

The line is normalised so that reformatting, indentation, quote style, line
shifts and trailing comments (including inline suppressions) do not change
identity, while string contents still distinguish e.g. 'md5' from 'sha1'.
String contents are hashed, so literal values never appear in the input.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import PurePosixPath

from rsashift.models import Occurrence

FINGERPRINT_ALGO_VERSION = 1
V1 = "rsashift/v1"
PATHLESS = "rsashift/v1-pathless"

_HASH_COMMENT = {
    ".py",
    ".pyi",
    ".sh",
    ".bash",
    ".rb",
    ".pl",
    ".yml",
    ".yaml",
    ".toml",
    ".cfg",
    ".conf",
    ".ini",
    ".r",
}
_SLASH_COMMENT = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".java",
    ".kt",
    ".kts",
    ".go",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".hpp",
    ".cs",
    ".rs",
    ".swift",
    ".scala",
    ".php",
}
_PREFIXES = set("rRbBuUfF")


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_path(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return str(PurePosixPath(p)) if p else p


def normalize_line(line: str, path: str) -> str:
    """Hash string literal contents, drop trailing comments, remove whitespace."""
    suffix = PurePosixPath(normalize_path(path)).suffix.lower()
    hash_comment = suffix in _HASH_COMMENT
    slash_comment = suffix in _SLASH_COMMENT
    out: list[str] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch in "'\"":
            # Drop a string prefix (b, r, f, ...) already emitted.
            while out and out[-1] in _PREFIXES and (len(out) < 2 or not out[-2].isalnum()):
                out.pop()
            j = i + 1
            buf: list[str] = []
            while j < n and line[j] != ch:
                if line[j] == "\\" and j + 1 < n:
                    buf.append(line[j : j + 2])
                    j += 2
                    continue
                buf.append(line[j])
                j += 1
            out.append('"' + _sha("".join(buf))[:16] + '"')
            i = j + 1
            continue
        if hash_comment and ch == "#":
            break
        if slash_comment and line.startswith("//", i):
            break
        if not ch.isspace():
            out.append(ch)
        i += 1
    return "".join(out)


def line_digest(line_text: str, path: str) -> str:
    """Digest of the normalised evidence line; stored so fingerprints survive snippet removal."""
    return _sha(normalize_line(line_text, path))[:32]


def finding_fingerprints(
    policy_id: str,
    asset_id: str | None,
    path: str,
    symbol: str | None,
    api: str | None,
    line_text: str,
    line_hash: str | None = None,
) -> dict[str, str]:
    line = line_hash or line_digest(line_text, path)
    tail = f"{symbol or ''}|{api or ''}|{line}"
    head = f"{policy_id}|{asset_id or ''}"
    return {
        V1: _sha(f"{head}|{normalize_path(path)}|{tail}")[:32],
        PATHLESS: _sha(f"{head}|{tail}")[:32],
    }


def for_occurrences(
    policy_id: str, asset_id: str | None, occurrences: Iterable[Occurrence]
) -> dict[str, str]:
    """Fingerprints of an asset-level finding.

    Each key takes the minimum over the occurrences' fingerprints, so the result
    does not depend on occurrence order or line numbers.
    """
    best: dict[str, str] = {}
    for o in occurrences:
        fp = finding_fingerprints(
            policy_id,
            asset_id,
            o.location.path,
            o.symbol,
            o.evidence.api,
            o.evidence.snippet or "",
            o.evidence.line_hash,
        )
        for k, v in fp.items():
            if k not in best or v < best[k]:
                best[k] = v
    if not best:
        best = finding_fingerprints(policy_id, asset_id, "", None, None, "")
    return best
