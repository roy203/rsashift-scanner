"""`uv run python -m bench run [--tier T] [--tolerance N]` and `... tier3 status|evaluate`."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from bench.harness import run

ROOT = Path(__file__).parent


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the benchmark and write REPORT.md and results.json")
    r.add_argument("--tier", action="append", help="limit to a tier (repeatable)")
    r.add_argument("--tolerance", type=int, default=0)
    r.add_argument("--corpus", type=Path, default=ROOT / "corpus")
    r.add_argument("--out", type=Path, default=ROOT)
    t3 = sub.add_parser("tier3", help="Tier 3 manifest status or evaluation of human labels")
    t3.add_argument("action", choices=["status", "evaluate"])
    t3.add_argument("--labels", type=Path, nargs="*", default=[], help="two human label files")
    t3.add_argument("--adjudication", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "tier3":
        from bench import tier3

        if a.action == "status":
            for repo in tier3.load_manifest():
                print(f"{repo.name}: {repo.commit or 'NOT PINNED'} ({repo.licence})")
            return 0
        print(json.dumps(tier3.evaluate(a.labels, a.adjudication), indent=2))
        return 0
    run(a.corpus, out_dir=a.out, tiers=a.tier, tolerance=a.tolerance)
    print(f"wrote {a.out / 'REPORT.md'} and {a.out / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
