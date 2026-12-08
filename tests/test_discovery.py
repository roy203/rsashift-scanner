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
