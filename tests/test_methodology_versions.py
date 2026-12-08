"""Every semantic ruleset or policy change bumps its version (DQ-018).

`tests/data/methodology-digests.json` records, per version, a digest of the
parsed content (comments and formatting do not count). Changing content under
an already-recorded version fails; record a new version with
`RSASHIFT_UPDATE_METHODOLOGY_DIGESTS=1 uv run pytest tests/test_methodology_versions.py`.
The updater only adds entries: it never rewrites the digest of a recorded version.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import yaml

SRC = Path(__file__).parents[1] / "src" / "rsashift"
RECORD = Path(__file__).parent / "data" / "methodology-digests.json"


def _digest(files: list[Path], root: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(files, key=lambda p: p.relative_to(root).as_posix()):
        content: Any = yaml.safe_load(f.read_text(encoding="utf-8"))
        h.update(f.relative_to(root).as_posix().encode())
        h.update(json.dumps(content, sort_keys=True, default=str).encode())
    return h.hexdigest()


def _current() -> dict[str, tuple[str, str]]:
    ruleset = SRC / "ruleset"
    out = {
        "ruleset": (
            (ruleset / "VERSION").read_text(encoding="utf-8").strip(),
            _digest(list(ruleset.rglob("*.yml")), ruleset),
        )
    }
    for pol in sorted((SRC / "policies").glob("*.yml")):
        data = yaml.safe_load(pol.read_text(encoding="utf-8"))
        out[f"policy:{data['profile']}"] = (str(data["version"]), _digest([pol], pol.parent))
    return out


def test_content_changes_bump_the_version() -> None:
    record: dict[str, dict[str, str]] = json.loads(RECORD.read_text(encoding="utf-8"))
    if os.environ.get("RSASHIFT_UPDATE_METHODOLOGY_DIGESTS"):
        for key, (version, digest) in _current().items():
            known = record.setdefault(key, {})
            assert known.get(version, digest) == digest, (
                f"{key} {version} is already recorded with other content; bump the version"
            )
            known[version] = digest
        RECORD.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    for key, (version, digest) in _current().items():
        recorded = record.get(key, {}).get(version)
        assert recorded is not None, f"{key} {version} not recorded; see module docstring"
        assert recorded == digest, (
            f"{key} content changed but its version is still {version}: bump it "
            "(ruleset/VERSION or the policy's version) and record the new digest"
        )
