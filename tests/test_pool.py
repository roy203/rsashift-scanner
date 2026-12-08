import importlib.metadata
import pathlib

import pytest

from rsashift.analyzers.pool import AnalyzerPool, CancellationToken
from rsashift.analyzers.registry import resolve_analyzers
from rsashift.models import ScanUnit
from rsashift.rules import load_ruleset

SPECS = {
    "echo": "tests.fault_analyzers:EchoAnalyzer",
    "sleep": "tests.fault_analyzers:SleepAnalyzer",
    "crash": "tests.fault_analyzers:CrashAnalyzer",
}


def _units(contents: dict[str, bytes]) -> list[tuple[ScanUnit, bytes]]:
    return [
        (ScanUnit(path=p, kind="source:python", language="python", size=len(c), blob_sha=""), c)
        for p, c in sorted(contents.items())
    ]


def _run(
    ids: list[str], contents: dict[str, bytes], jobs: int = 2, timeout: float = 2.0, cancel=None
):  # type: ignore[no-untyped-def]
    pool = AnalyzerPool(
        {i: SPECS[i] for i in ids},
        ruleset_root=load_ruleset().root,
        jobs=jobs,
        per_file_seconds=timeout,
    )
    return pool.run(_units(contents), cancel=cancel)


def test_results_in_unit_order() -> None:
    contents = {f"f{i:02d}.py": (b"md5" if i % 2 else b"x") for i in range(12)}
    outcomes = _run(["echo"], contents, jobs=4)
    assert [o.unit.path for o in outcomes] == sorted(contents)
    assert [len(o.detections) for o in outcomes] == [i % 2 for i in range(12)]


def test_timeout_is_isolated() -> None:
    # The deadline includes start-up of the replacement worker, which can take
    # about a second on Windows; 3 s leaves margin while a.py still sleeps 60 s.
    outcomes = _run(["sleep", "echo"], {"a.py": b"sleep", "b.py": b"md5"}, timeout=3.0)
    by = {o.unit.path: o for o in outcomes}
    assert by["a.py"].failure == "timeout"
    assert by["b.py"].failure is None and len(by["b.py"].detections) == 1


@pytest.mark.parametrize("content", [b"raise", b"exit"])
def test_crash_is_isolated(content: bytes) -> None:
    outcomes = _run(["crash", "echo"], {"a.py": content, "b.py": b"md5"})
    by = {o.unit.path: o for o in outcomes}
    assert by["a.py"].failure in {"error", "crash"}
    assert len(by["b.py"].detections) == 1


def test_cancellation_stops_dispatch() -> None:
    token = CancellationToken()
    token.cancel()
    outcomes = _run(["echo"], {"a.py": b"md5", "b.py": b"md5"}, cancel=token)
    assert all(o.failure == "cancelled" for o in outcomes)


def test_deterministic_across_job_counts() -> None:
    contents = {f"f{i}.py": b"md5" for i in range(8)}
    a = [d.model_dump() for o in _run(["echo"], contents, jobs=1) for d in o.detections]
    b = [d.model_dump() for o in _run(["echo"], contents, jobs=4) for d in o.detections]
    assert a == b


def test_default_resolution_never_loads_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("entry points consulted")

    monkeypatch.setattr(importlib.metadata, "entry_points", boom)
    specs = resolve_analyzers(None)
    assert all(v.startswith("rsashift.") for v in specs.values())


def test_unknown_requested_analyzer_is_usage_error() -> None:
    from rsashift.errors import UsageError

    with pytest.raises(UsageError):
        resolve_analyzers(("does-not-exist",))


def test_worker_sys_path_has_repo(tmp_path: pathlib.Path) -> None:
    # Guard: fault analyzers must import in spawned workers (sys.path is inherited).
    outcomes = _run(["echo"], {"a.py": b"md5"}, jobs=1)
    assert outcomes[0].failure is None
