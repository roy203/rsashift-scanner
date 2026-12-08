"""Run a fuzz target: atheris when installed, else a seeded mutation loop.

uv run python -m fuzz <target|all> [--seconds N] [--seed S]
"""

from __future__ import annotations

import argparse
import random
import sys
import time

from fuzz.targets import SEEDS, TARGETS


def mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data or b"\x00")
    for _ in range(rng.randint(1, 8)):
        op = rng.randrange(5)
        i = rng.randrange(len(b) + 1)
        if op == 0 and b:
            b[min(i, len(b) - 1)] = rng.randrange(256)
        elif op == 1:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 16)))
        elif op == 2 and b:
            del b[i : i + rng.randint(1, 16)]
        elif op == 3:
            chunk = bytes(b[i : i + rng.randint(1, 32)])
            b[i:i] = chunk * rng.randint(1, 64)
        else:
            b[i:i] = rng.choice(
                [b"(", b"[", b"{", b"'", b'"', b"\\", b"\n", b"#", b";", b"="]
            ) * rng.randint(1, 200)
        if len(b) > 64 * 1024:
            del b[64 * 1024 :]
    return bytes(b)


def run_fallback(name: str, seconds: float, seed: int) -> int:
    """Return the number of executions; raises on the first unexpected exception."""
    rng = random.Random(seed)  # noqa: S311 - reproducible fuzz inputs, not security
    target = TARGETS[name]
    corpus = list(SEEDS[name])
    deadline = time.monotonic() + seconds
    n = 0
    while time.monotonic() < deadline:
        data = mutate(rng, rng.choice(corpus))
        try:
            target(data)
        except Exception as exc:
            raise RuntimeError(
                f"fuzz crash in {name} (seed {seed}, iteration {n}): {data!r}"
            ) from exc
        if rng.random() < 0.05 and len(corpus) < 256:
            corpus.append(data)
        n += 1
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m fuzz")
    ap.add_argument("target", choices=[*TARGETS, "all"])
    ap.add_argument("--seconds", type=float, default=30.0)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args(argv)
    names = list(TARGETS) if a.target == "all" else [a.target]
    try:
        import atheris  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError:
        atheris = None
    if atheris is not None and len(names) == 1:
        target = TARGETS[names[0]]
        atheris.Setup([sys.argv[0], f"-max_total_time={int(a.seconds)}"], target)
        atheris.Fuzz()
        return 0
    for name in names:
        n = run_fallback(name, a.seconds, a.seed)
        print(f"{name}: {n} executions, no crash")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
