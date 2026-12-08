"""Batch runner: one isolated process per job (FR-19, design 4.8).

Each job runs in its own spawned process with its own limits, writes its
reports and a log file under ``OUT/<job id>/``, and reports back one summary
line. A failing or invalid job never stops the others. Cancellation (SIGINT
or a CancellationToken) terminates running jobs, marks the rest cancelled and
still writes ``summary.ndjson``.
"""

from __future__ import annotations

import contextlib
import json
import multiprocessing as mp
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from rsashift.analyzers.pool import CancellationToken
from rsashift.models import Limits

_CTX = mp.get_context("spawn")
SUMMARY = "summary.ndjson"
Status = Literal["ok", "partial", "failed", "invalid", "cancelled"]


class BatchJob(BaseModel):
    """One line of a jobs file (schema ``schemas/batch-job-1.json``)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    target: str = Field(min_length=1)
    policy: str | None = "nist-2026"
    limits: dict[str, float | int] = Field(default_factory=dict)
    formats: tuple[Literal["json", "sarif", "text"], ...] = ("json",)

    @field_validator("limits")
    @classmethod
    def _known_limits(cls, v: dict[str, float | int]) -> dict[str, float | int]:
        Limits.model_validate(v)  # unknown or invalid limit names fail here
        return v

    @field_validator("formats")
    @classmethod
    def _formats(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if not v or len(set(v)) != len(v):
            raise ValueError("formats must be non-empty and unique")
        return v


class SummaryLine(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int
    id: str | None
    status: Status
    exit_code: int
    reports: dict[str, str] = Field(default_factory=dict)
    report_hash: str | None = None
    duration_s: float = 0.0
    error: str | None = None


def batch_job_json_schema() -> dict[str, Any]:
    schema = BatchJob.model_json_schema()
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://rsashift.com/schemas/batch-job-1.json",
        "title": "RSAShift batch job (one NDJSON line)",
        **schema,
    }


def parse_jobs(text: str) -> list[tuple[int, BatchJob | None, str | None]]:
    """Parse NDJSON; returns (line number, job or None, error)."""
    out: list[tuple[int, BatchJob | None, str | None]] = []
    seen: set[str] = set()
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            job = BatchJob.model_validate(json.loads(line))
        except (json.JSONDecodeError, ValidationError) as exc:
            msg = (
                f"invalid job: {exc.msg}"
                if isinstance(exc, json.JSONDecodeError)
                else (
                    f"invalid job: {exc.error_count()} error(s): "
                    + "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
                )
            )
            out.append((no, None, msg))
            continue
        if job.id in seen:
            out.append((no, None, f"duplicate job id {job.id!r}"))
            continue
        seen.add(job.id)
        out.append((no, job, None))
    return out


def _run_job(job_data: dict[str, Any], out_dir: str, conn: Connection) -> None:
    """Child process: run one scan, write outputs and a log, send a summary dict."""
    import sys

    from rsashift import api
    from rsashift.errors import RSAShiftError
    from rsashift.log import configure

    job = BatchJob.model_validate(job_data)
    d = Path(out_dir) / job.id
    d.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    result: dict[str, Any] = {"id": job.id}
    with (d / "scan.log").open("w", encoding="utf-8") as log:
        sys.stderr = log
        configure("info", "json")
        try:
            limits = Limits.model_validate({**Limits().model_dump(), **job.limits})
            report = api.scan(job.target, policy=job.policy, limits=limits, jobs=1)
            reports = {}
            ext = {"json": "json", "sarif": "sarif", "text": "txt"}
            for fmt in job.formats:
                p = d / f"report.{ext[fmt]}"
                p.write_text(api.render(report, fmt), encoding="utf-8")
                reports[fmt] = str(p.relative_to(Path(out_dir)).as_posix())
            partial = report.body.coverage.partial
            result.update(
                status="partial" if partial else "ok",
                exit_code=4 if partial else 0,
                reports=reports,
                report_hash=report.metadata.report_hash,
            )
        except RSAShiftError as exc:
            result.update(status="failed", exit_code=exc.exit_code, error=str(exc)[:500])
        except Exception as exc:  # isolate any crash to this job
            result.update(status="failed", exit_code=2, error=f"{type(exc).__name__}: {exc}"[:500])
    result["duration_s"] = round(time.monotonic() - started, 3)
    conn.send(result)
    conn.close()


@dataclass
class _Running:
    index: int
    job: BatchJob
    proc: Any
    conn: Connection
    started: float
    deadline: float


def run_batch(
    jobs_text: str,
    out_dir: Path,
    *,
    jobs: int = 2,
    cancel: CancellationToken | None = None,
    on_line: Callable[[SummaryLine], None] | None = None,
) -> list[SummaryLine]:
    out_dir.mkdir(parents=True, exist_ok=True)
    parsed = parse_jobs(jobs_text)
    lines: dict[int, SummaryLine] = {}
    queue: list[tuple[int, BatchJob]] = []
    for no, job, err in parsed:
        if job is None:
            lines[no] = SummaryLine(index=no, id=None, status="invalid", exit_code=3, error=err)
        else:
            queue.append((no, job))
    summary_path = out_dir / SUMMARY

    def emit(line: SummaryLine) -> None:
        lines[line.index] = line
        with summary_path.open("a", encoding="utf-8") as fh:
            fh.write(line.model_dump_json() + "\n")
        if on_line is not None:
            on_line(line)

    summary_path.write_text("", encoding="utf-8")
    for line in list(lines.values()):
        emit(line)
    running: list[_Running] = []
    cancelled = False
    try:
        while queue or running:
            if cancel is not None and cancel.cancelled:
                cancelled = True
                break
            while queue and len(running) < max(1, jobs):
                no, job = queue.pop(0)
                parent, child = _CTX.Pipe(duplex=False)
                proc = _CTX.Process(
                    target=_run_job,
                    args=(job.model_dump(mode="json"), str(out_dir), child),
                    daemon=False,  # the scan spawns its own analyzer pool
                )
                proc.start()
                child.close()
                budget = float(job.limits.get("wall_clock_seconds", Limits().wall_clock_seconds))
                now = time.monotonic()
                running.append(_Running(no, job, proc, parent, now, now + budget + 60))
            for r in list(running):
                if r.conn.poll(0.05):
                    try:
                        data = r.conn.recv()
                    except (EOFError, OSError):
                        data = {"status": "failed", "exit_code": 2, "error": "job process died"}
                    r.proc.join(5)
                    running.remove(r)
                    emit(SummaryLine(index=r.index, **{**data, "id": r.job.id}))
                elif not r.proc.is_alive() or time.monotonic() > r.deadline:
                    reason = "job timed out" if r.proc.is_alive() else "job process died"
                    _stop(r)
                    running.remove(r)
                    emit(_ended(r, "failed", 2, reason))
    except KeyboardInterrupt:
        cancelled = True
    if cancelled:
        for r in running:
            _stop(r)
            emit(_ended(r, "cancelled", 4, "cancelled"))
        for no, job in queue:
            emit(
                SummaryLine(index=no, id=job.id, status="cancelled", exit_code=4, error="cancelled")
            )
    ordered = [lines[k] for k in sorted(lines)]
    summary_path.write_text("".join(x.model_dump_json() + "\n" for x in ordered), encoding="utf-8")
    return ordered


def _ended(r: _Running, status: Status, code: int, error: str) -> SummaryLine:
    took = round(time.monotonic() - r.started, 3)
    return SummaryLine(
        index=r.index, id=r.job.id, status=status, exit_code=code, error=error, duration_s=took
    )


def _stop(r: _Running) -> None:
    with contextlib.suppress(Exception):
        r.proc.terminate()
        r.proc.join(5)
        if r.proc.is_alive():
            r.proc.kill()
            r.proc.join(5)
    with contextlib.suppress(Exception):
        r.conn.close()


def batch_exit_code(lines: Sequence[SummaryLine]) -> int:
    """0 all ok; 2 any failed or invalid job; 4 any partial or cancelled job."""
    statuses = {x.status for x in lines}
    if statuses & {"failed", "invalid"}:
        return 2
    if statuses & {"partial", "cancelled"}:
        return 4
    return 0
