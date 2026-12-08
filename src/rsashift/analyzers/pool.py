"""Isolated analyzer execution (threats T4, T8; design sections 4.3 and 4.10).

Each worker is a separate process started with the ``spawn`` method. Every
unit has a deadline; a worker that exceeds it or dies is killed and replaced,
and only that unit is recorded as failed. Results are returned in unit order
regardless of completion order, which keeps scans deterministic.
"""

from __future__ import annotations

import contextlib
import multiprocessing as mp
import sys
import threading
import time
from dataclasses import dataclass, field
from multiprocessing.connection import Connection, wait
from typing import Any

from rsashift.models import RawDetection, ScanUnit

_CTX = mp.get_context("spawn")


class CancellationToken:
    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()


@dataclass
class UnitOutcome:
    unit: ScanUnit
    detections: tuple[RawDetection, ...] = ()
    parse_errors: int = 0
    failure: str | None = None
    detail: str = ""
    analyzers: tuple[str, ...] = field(default=())


def _limit_memory(megabytes: int) -> None:
    if sys.platform.startswith("linux"):
        import resource

        limit = megabytes * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def _worker_main(conn: Connection, specs: dict[str, str], ruleset_root: str, mem_mb: int) -> None:
    from rsashift.analyzers.base import AnalysisContext
    from rsashift.analyzers.registry import load_analyzer
    from rsashift.rules import load_ruleset

    _limit_memory(mem_mb)
    sys.setrecursionlimit(5000)
    analyzers = [load_analyzer(s) for s in specs.values()]
    ctx = AnalysisContext(ruleset=load_ruleset(ruleset_root))
    while True:
        try:
            msg = conn.recv()
        except EOFError:
            return
        if msg is None:
            return
        idx, unit_json, content = msg
        unit = ScanUnit.model_validate_json(unit_json)
        try:
            dets: list[str] = []
            perr = 0
            used: list[str] = []
            for a in analyzers:
                if unit.kind in a.kinds:
                    res = a.analyze(unit, content, ctx)
                    dets.extend(d.model_dump_json() for d in res.detections)
                    perr += res.parse_errors
                    used.append(a.id)
            conn.send((idx, "ok", dets, perr, used))
        except Exception as exc:  # recorded as a per-unit failure, never fatal
            conn.send((idx, "error", type(exc).__name__, 0, []))


class _Worker:
    def __init__(self, specs: dict[str, str], ruleset_root: str, mem_mb: int) -> None:
        parent, child = _CTX.Pipe()
        self.conn = parent
        self.proc = _CTX.Process(
            target=_worker_main, args=(child, specs, ruleset_root, mem_mb), daemon=True
        )
        self.proc.start()
        child.close()
        self.busy: int | None = None
        self.deadline = 0.0

    def kill(self) -> None:
        if self.proc.is_alive():
            self.proc.kill()
        self.proc.join(timeout=5)
        self.conn.close()

    def stop(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            self.conn.send(None)
        self.proc.join(timeout=2)
        if self.proc.is_alive():
            self.proc.kill()
            self.proc.join(timeout=2)
        self.conn.close()


class AnalyzerPool:
    def __init__(
        self,
        specs: dict[str, str],
        ruleset_root: str,
        jobs: int = 1,
        per_file_seconds: float = 10.0,
        memory_mb: int = 2048,
    ) -> None:
        self.specs = dict(specs)
        self.ruleset_root = ruleset_root
        self.jobs = max(1, jobs)
        self.per_file_seconds = per_file_seconds
        self.memory_mb = memory_mb

    def _spawn(self) -> _Worker:
        return _Worker(self.specs, self.ruleset_root, self.memory_mb)

    def run(
        self,
        items: list[tuple[ScanUnit, bytes]],
        cancel: CancellationToken | None = None,
        should_continue: Any = None,
    ) -> list[UnitOutcome]:
        outcomes = [UnitOutcome(unit=u) for u, _ in items]
        if not items:
            return outcomes
        if cancel is not None and cancel.cancelled:
            for o in outcomes:
                o.failure = "cancelled"
            return outcomes
        pending = list(range(len(items)))
        pending.reverse()
        workers = [self._spawn() for _ in range(min(self.jobs, len(items)))]
        try:
            while True:
                stop = (cancel is not None and cancel.cancelled) or (
                    should_continue is not None and not should_continue()
                )
                for w in workers:
                    if w.busy is None and pending and not stop:
                        idx = pending.pop()
                        unit, content = items[idx]
                        w.busy = idx
                        w.deadline = time.monotonic() + self.per_file_seconds
                        w.conn.send((idx, unit.model_dump_json(), content))
                busy = [w for w in workers if w.busy is not None]
                if not busy:
                    break
                timeout = max(0.0, min(w.deadline for w in busy) - time.monotonic())
                ready = wait([w.conn for w in busy], timeout=timeout)
                for i, w in enumerate(workers):
                    if w.busy is None:
                        continue
                    idx = w.busy
                    if w.conn in ready:
                        try:
                            ridx, status, payload, perr, used = w.conn.recv()
                        except (EOFError, OSError):
                            outcomes[idx].failure = "crash"
                            w.kill()
                            workers[i] = self._spawn()
                            continue
                        w.busy = None
                        if status == "ok":
                            outcomes[ridx].detections = tuple(
                                RawDetection.model_validate_json(d) for d in payload
                            )
                            outcomes[ridx].parse_errors = perr
                            outcomes[ridx].analyzers = tuple(used)
                        else:
                            outcomes[ridx].failure = "error"
                            outcomes[ridx].detail = str(payload)
                    elif time.monotonic() >= w.deadline:
                        outcomes[idx].failure = "timeout"
                        w.kill()
                        workers[i] = self._spawn()
            for idx in pending:
                outcomes[idx].failure = "cancelled"
        finally:
            for w in workers:
                w.stop()
        return outcomes
