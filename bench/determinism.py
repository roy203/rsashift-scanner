"""Report-hash determinism across job counts and operating systems.

    uv run python -m bench.determinism [--jobs N] [--write]

``--write`` regenerates the committed golden file. CI runs the comparison on
Linux, macOS and Windows; equality with one golden file implies equality
across all three.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rsashift.engine import ScanConfig, scan
from rsashift.serialize import finalize

GOLDEN = Path("tests/data/determinism-hashes.json")
NOW = "2026-01-01T00:00:00Z"
_SINGLE = ("basic", "go_only", "misuse", "mixed", "no_crypto", "poisoned", "secret")


def fixture_targets(root: Path) -> list[tuple[str, Path]]:
    fx = root / "tests" / "fixtures"
    out = [(n, fx / n) for n in _SINGLE if (fx / n).is_dir()]
    out += [(f"deps/{p.name}", p) for p in sorted((fx / "deps").iterdir()) if p.is_dir()]
    for tier in ("tier2", "tier4"):
        cases = sorted((root / "bench" / "corpus" / tier).glob("*/expected.yml"))
        out += [(f"{tier}/{c.parent.name}", c.parent) for c in cases]
    return out


def report_hashes(root: Path, jobs: int = 1) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, path in fixture_targets(root):
        rep = finalize(scan(str(path), ScanConfig(jobs=jobs, now=NOW)))
        out[name] = rep.metadata.report_hash
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.determinism")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--write", action="store_true", help="regenerate the golden file")
    a = ap.parse_args(argv)
    root = Path.cwd()
    hashes = report_hashes(root, jobs=a.jobs)
    if a.write:
        (root / GOLDEN).write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n")
        print(f"wrote {GOLDEN} ({len(hashes)} targets)")
        return 0
    golden = json.loads((root / GOLDEN).read_text(encoding="utf-8"))
    diff = sorted(k for k in set(golden) | set(hashes) if golden.get(k) != hashes.get(k))
    for k in diff:
        print(f"MISMATCH {k}: golden={golden.get(k)} got={hashes.get(k)}")
    print(f"{len(hashes) - len(diff)}/{len(hashes)} report hashes match {GOLDEN}")
    return 1 if diff else 0


if __name__ == "__main__":
    raise SystemExit(main())
