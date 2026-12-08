"""rsashift batch (step24 task-01)."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from rsashift.analyzers.pool import CancellationToken
from rsashift.batch import SummaryLine, batch_job_json_schema, parse_jobs, run_batch
from rsashift.cli import app

ROOT = Path(__file__).parent.parent
FIX = ROOT / "tests" / "fixtures"
TARGETS = ["misuse", "mixed", "no_crypto", "go_only", "secret", "basic", "poisoned"]


def _jobs(n: int, invalid_at: int | None = None) -> str:
    lines = []
    for i in range(n):
        if i == invalid_at:
            lines.append('{"id": "bad job!", "target": 5}')
            continue
        fmts = ["json", "sarif"] if i % 3 == 0 else ["json"]
        target = str(FIX / TARGETS[i % len(TARGETS)])
        job = {"id": f"job-{i:02d}", "target": target, "formats": fmts}
        lines.append(json.dumps({**job, "limits": {"per_file_seconds": 20}}))
    return "\n".join(lines) + "\n"


def test_committed_schema_matches() -> None:
    committed = json.loads((ROOT / "schemas" / "batch-job-1.json").read_text())
    assert committed == json.loads(json.dumps(batch_job_json_schema()))


def test_parse_jobs_rejects_bad_lines() -> None:
    text = (
        '{"id": "a", "target": "x"}\n# comment\n\nnot json\n'
        '{"id": "a", "target": "y"}\n{"id": "b", "target": "x", "limits": {"nope": 1}}\n'
        '{"id": "c", "target": "x", "formats": []}\n'
    )
    parsed = parse_jobs(text)
    assert [p[1] is not None for p in parsed] == [True, False, False, False, False]
    assert "duplicate" in (parsed[2][2] or "")


def test_mixed_jobs_19_reports_and_one_failure(tmp_path: Path) -> None:
    jobs_file = tmp_path / "jobs.ndjson"
    jobs_file.write_text(_jobs(20, invalid_at=7))
    res = CliRunner().invoke(
        app, ["batch", str(jobs_file), "--out", str(tmp_path / "out"), "-j", "4"]
    )
    assert res.exit_code == 2, res.output  # one invalid job
    summary = [
        json.loads(x) for x in (tmp_path / "out" / "summary.ndjson").read_text().splitlines()
    ]
    assert len(summary) == 20
    assert [s["status"] for s in summary].count("invalid") == 1
    ok = [s for s in summary if s["status"] == "ok"]
    assert len(ok) == 19
    reports = list((tmp_path / "out").glob("*/report.json"))
    assert len(reports) == 19
    for s in ok:
        assert s["report_hash"] and (tmp_path / "out" / s["reports"]["json"]).is_file()
        assert (tmp_path / "out" / s["id"] / "scan.log").is_file()
    assert [s["index"] for s in summary] == sorted(s["index"] for s in summary)
    assert any("sarif" in s["reports"] for s in ok)


def test_failing_job_does_not_stop_others(tmp_path: Path) -> None:
    text = (
        json.dumps({"id": "missing", "target": str(tmp_path / "nope")}) + "\n"
        + json.dumps({"id": "badpolicy", "target": str(FIX / "misuse"), "policy": "no-such"}) + "\n"
        + json.dumps({"id": "good", "target": str(FIX / "misuse")}) + "\n"
    )  # fmt: skip
    lines = {x.id: x for x in run_batch(text, tmp_path / "out", jobs=2)}
    assert lines["missing"].status == "failed" and lines["missing"].exit_code == 2
    assert lines["badpolicy"].status == "failed" and lines["badpolicy"].exit_code == 3
    assert lines["good"].status == "ok"


def test_cancellation_writes_partial_summary(tmp_path: Path) -> None:
    token = CancellationToken()

    def on_line(line: SummaryLine) -> None:
        if line.status == "ok":
            token.cancel()

    lines = run_batch(_jobs(12), tmp_path / "out", jobs=1, cancel=token, on_line=on_line)
    statuses = [x.status for x in lines]
    assert statuses.count("ok") >= 1 and "cancelled" in statuses
    assert len(lines) == 12
    summary = (tmp_path / "out" / "summary.ndjson").read_text().splitlines()
    assert len(summary) == 12


def test_keyboard_interrupt_cancels_gracefully(tmp_path: Path) -> None:
    def on_line(line: SummaryLine) -> None:
        if line.status == "ok":
            raise KeyboardInterrupt

    lines = run_batch(_jobs(6), tmp_path / "out", jobs=2, on_line=on_line)
    assert "cancelled" in {x.status for x in lines} and len(lines) == 6
