"""`uv run python -m bench run [--tier T] [--tolerance N]`."""

from __future__ import annotations

import argparse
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
    a = ap.parse_args(argv)
    run(a.corpus, out_dir=a.out, tiers=a.tier, tolerance=a.tolerance)
    print(f"wrote {a.out / 'REPORT.md'} and {a.out / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
