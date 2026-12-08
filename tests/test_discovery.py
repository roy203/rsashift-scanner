import pathlib

from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.discovery import DiscoveryOptions, discover
from rsashift.models import Limits
from rsashift.providers.local import LocalDirProvider


def _run(root: pathlib.Path, **opts: object):  # type: ignore[no-untyped-def]
    led = CoverageLedger()
    limits = Limits(max_file_bytes=int(opts.pop("max_file_bytes", 1024 * 1024)))  # type: ignore[call-overload]
    snap = LocalDirProvider().open(str(root), limits)
    units = discover(snap, LimitGuard(limits, led), led, DiscoveryOptions(**opts))  # type: ignore[arg-type]
    return units, led.to_model()


def _write(root: pathlib.Path, rel: str, data: bytes) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def test_gitignore_and_defaults(tmp_path: pathlib.Path) -> None:
    _write(tmp_path, ".gitignore", b"secret_build/\n*.log\n")
    _write(tmp_path, "secret_build/a.py", b"x")
    _write(tmp_path, "app.log", b"x")
    _write(tmp_path, "node_modules/m/index.js", b"x")
    _write(tmp_path, "src/a.py", b"import ssl\n")
    _write(tmp_path, "sub/.gitignore", b"local.py\n")
    _write(tmp_path, "sub/local.py", b"x")
    _write(tmp_path, "sub/keep.py", b"x")
    units, cov = _run(tmp_path)
    assert [u.path for u in units] == ["src/a.py", "sub/keep.py"]
    reasons = {s.reason: s.files for s in cov.skipped}
    assert reasons["gitignore"] == 3
    assert reasons["default-ignore"] == 1


def test_rsashiftignore_and_no_defaults(tmp_path: pathlib.Path) -> None:
    _write(tmp_path, ".rsashiftignore", b"generated/\n")
    _write(tmp_path, "generated/x.py", b"x")
    _write(tmp_path, "node_modules/m/a.py", b"x")
    units, cov = _run(tmp_path, no_ignore_defaults=True)
    assert [u.path for u in units] == ["node_modules/m/a.py"]
    assert {s.reason for s in cov.skipped} == {"rsashiftignore"}


def test_unsupported_language_counted(tmp_path: pathlib.Path) -> None:
    _write(tmp_path, "main.go", b"package main\n" * 10)
    _write(tmp_path, "a.py", b"x = 1\n")
    units, cov = _run(tmp_path)
    assert [u.path for u in units] == ["a.py"]
    assert cov.by_class["unsupported"].files == 1
    assert any(s.reason == "unsupported-language:go" for s in cov.skipped)


def test_too_large_and_binary(tmp_path: pathlib.Path) -> None:
    _write(tmp_path, "big.py", b"x" * 200)
    _write(tmp_path, "b.bin", b"\x00\x01")
    units, cov = _run(tmp_path, max_file_bytes=100)
    assert units == []
    assert cov.by_class["source:python"].files == 1
    assert cov.by_class["binary"].files == 1
    assert {s.reason for s in cov.skipped} >= {"too-large"}


def test_tags_on_units(tmp_path: pathlib.Path) -> None:
    _write(tmp_path, "tests/test_x.py", b"x")
    units, _ = _run(tmp_path)
    assert units[0].tags == ("test",)
    assert units[0].language == "python"


# --------------------------------------------------------------------------- QA review fixes
def test_gitignore_not_applied_to_committed_snapshots(tmp_path: pathlib.Path) -> None:
    """A tarball holds only committed files; its .gitignore must not hide code."""
    _write(tmp_path, ".gitignore", b"crypto.py\n")
    _write(tmp_path, "crypto.py", b"import hashlib\nhashlib.md5()\n")
    limits = Limits()
    snap = LocalDirProvider().open(str(tmp_path), limits)
    snap.all_committed = True  # type: ignore[attr-defined]
    led = CoverageLedger()
    units = discover(snap, LimitGuard(limits, led), led)
    assert [u.path for u in units] == ["crypto.py"]


def test_nested_gitignores_scale_linearly(tmp_path: pathlib.Path) -> None:
    """Gitignore matching must not dominate: compare with an identical tree
    whose ignore files are inert, so slow filesystems (Windows CI) cancel out.
    Matching every path against every gitignore made the ratio about 6 here."""
    import time

    N = 10_000

    def timed(root: pathlib.Path, ignore_name: str) -> float:
        for i in range(N):
            _write(root, f"d{i}/{ignore_name}", b"skip.py\n")
            _write(root, f"d{i}/keep.py", b"x")
        start = time.perf_counter()
        units, _ = _run(root)
        assert len(units) == N
        return time.perf_counter() - start

    control = timed(tmp_path / "control", "notignore.txt")
    nested = timed(tmp_path / "nested", ".gitignore")
    assert nested < 2.5 * control + 0.5, (nested, control)


def test_discovery_honours_wall_clock(tmp_path: pathlib.Path) -> None:
    for i in range(50):
        _write(tmp_path, f"d{i}/.gitignore", b"x\n")
        _write(tmp_path, f"d{i}/a.py", b"x")
    led = CoverageLedger()
    limits = Limits()
    ticks = iter(range(0, 10_000_000, 1000))
    guard = LimitGuard(limits, led, clock=lambda: float(next(ticks)))
    snap = LocalDirProvider().open(str(tmp_path), limits)
    discover(snap, guard, led)
    assert "wall-clock-limit" in led.to_model().partial_reasons
