"""Performance budget (NFR-07): 50k-line Python repository, < 60 s, < 1 GiB.

    uv run python -m bench.perf [--lines 50000] [--jobs 2] [--record]

The corpus is generated deterministically from a fixed seed and is never
committed. ``--record`` stores the measurement for the current platform in
``bench/perf-baseline.json`` and regenerates ``bench/PERF.md``.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from rsashift.engine import ScanConfig, scan

BUDGET_SECONDS = 60.0
BUDGET_MIB = 1024.0
REGRESSION = 1.20
SEED = 20261208
HERE = Path(__file__).parent
BASELINE = HERE / "perf-baseline.json"

_SNIPPETS = (
    "h = hashlib.sha256(data).hexdigest()",
    "d = hashlib.md5(data).digest()",
    "k = rsa.generate_private_key(public_exponent=65537, key_size={bits})",
    "c = Cipher(algorithms.AES(key), modes.CBC(iv))",
    "t = secrets.token_bytes(32)",
    "r = random.random()",
    "m = hmac.new(key, data, hashlib.sha256).digest()",
    "kdf = hashlib.pbkdf2_hmac('sha256', data, salt, {iters})",
)
_PLAIN = (
    "total = sum(values) / max(len(values), 1)",
    "items = [x * 2 for x in values if x % 3]",
    "name = f'{{prefix}}-{{index}}'.strip()",
    "result = {{'a': 1, 'b': [1, 2, 3], 'c': {{'d': None}}}}",
    "if value is None:\n        value = default",
    "for i, v in enumerate(values):\n        acc += i * v",
    "text = ', '.join(str(v) for v in sorted(values))",
)
_HEADER = (
    "import hashlib\nimport hmac\nimport random\nimport secrets\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
)


def generate(root: Path, lines: int = 50_000, seed: int = SEED) -> tuple[int, int]:
    """Write a deterministic corpus; return (files, lines)."""
    rng = random.Random(seed)  # noqa: S311 - reproducible synthetic corpus
    written = files = 0
    while written < lines:
        pkg = root / f"pkg{files // 50:03d}"
        pkg.mkdir(parents=True, exist_ok=True)
        body = [_HEADER]
        n = 0
        for f in range(rng.randint(8, 20)):
            body.append(f"\ndef func_{f}(data, key, iv, salt, values, default, prefix, index):\n")
            body.append("    acc = 0\n    value = None\n")
            for _ in range(rng.randint(6, 14)):
                pool = _SNIPPETS if rng.random() < 0.15 else _PLAIN
                line = rng.choice(pool).format(
                    bits=rng.choice([1024, 2048, 3072]), iters=rng.choice([1000, 600000])
                )
                body.append(f"    {line}\n")
            body.append("    return acc\n")
        text = "".join(body)
        n = text.count("\n")
        (pkg / f"mod{files:05d}.py").write_text(text, encoding="utf-8")
        written += n
        files += 1
    return files, written


def _peak_mib() -> float | None:
    if sys.platform == "win32":  # no resource module; also narrows for mypy
        return None
    import resource

    unit = 1024 * 1024 if sys.platform == "darwin" else 1024  # bytes vs KiB
    peak = max(
        resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    )
    return float(peak) / unit


def platform_key(jobs: int) -> str:
    return (
        f"{sys.platform}-{platform.machine()}-py{sys.version_info[0]}.{sys.version_info[1]}-j{jobs}"
    )


def measure(lines: int = 50_000, jobs: int = 2) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "corpus"
        files, written = generate(root, lines)
        start = time.perf_counter()
        rep = scan(str(root), ScanConfig(jobs=jobs, now="2026-01-01T00:00:00Z"))
        seconds = time.perf_counter() - start
    return {
        "platform": platform_key(jobs),
        "files": files,
        "lines": written,
        "jobs": jobs,
        "seconds": round(seconds, 2),
        "peak_rss_mib": None if (m := _peak_mib()) is None else round(m, 1),
        "findings": len(rep.body.findings),
        "partial": rep.body.coverage.partial,
    }


def check(result: dict[str, Any], baseline: dict[str, Any] | None = None) -> list[str]:
    problems: list[str] = []
    if result["partial"]:
        problems.append("scan was partial")
    if result["seconds"] > BUDGET_SECONDS:
        problems.append(f"{result['seconds']} s exceeds budget {BUDGET_SECONDS} s")
    mib = result["peak_rss_mib"]
    if mib is not None and mib > BUDGET_MIB:
        problems.append(f"{mib} MiB exceeds budget {BUDGET_MIB} MiB")
    base = (baseline or {}).get(result["platform"])
    if base and result["seconds"] > base["seconds"] * REGRESSION:
        problems.append(
            f"regression: {result['seconds']} s > {REGRESSION:.0%} of baseline {base['seconds']} s"
        )
    return problems


def render_md(baseline: dict[str, Any]) -> str:
    rows = "\n".join(
        f"| {k} | {v['files']} | {v['lines']} | {v['seconds']} | {v['peak_rss_mib'] or 'n/a'} |"
        for k, v in sorted(baseline.items())
    )
    return f"""# Performance budget (NFR-07)

Budget: a {50_000:,}-line Python repository scans in under {BUDGET_SECONDS:.0f} s
with peak memory under {BUDGET_MIB:.0f} MiB on a 2-vCPU runner. A run more
than {REGRESSION - 1:.0%} slower than the recorded baseline for the same
platform fails the `perf` CI job.

The corpus is generated by `bench/perf.py` from seed {SEED} (functions with
mixed plain code and about 15% crypto calls). Peak memory is the maximum RSS
of the scanner process or one of its workers.

| Platform | Files | Lines | Seconds | Peak RSS (MiB) |
|---|---:|---:|---:|---:|
{rows}

Limitations: measurements depend on the runner; only same-platform runs are
compared for regressions. The CI baseline is recorded from the first `perf`
job run on GitHub-hosted runners.
"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.perf")
    ap.add_argument("--lines", type=int, default=50_000)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--record", action="store_true")
    a = ap.parse_args(argv)
    result = measure(a.lines, a.jobs)
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    print(json.dumps(result, indent=2))
    problems = check(result, None if a.record else baseline)
    if a.record and not problems:
        baseline[result["platform"]] = result
        BASELINE.write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n")
        (HERE / "PERF.md").write_text(render_md(baseline))
    for p in problems:
        print(f"FAIL: {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
