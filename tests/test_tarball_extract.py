"""Hardened tar.gz extraction: threats T2 (escape) and T3 (exhaustion) (step25 task-01)."""

from __future__ import annotations

import gzip
import io
import tarfile
from pathlib import Path

import pytest

from rsashift.errors import LimitExceeded, TargetError
from rsashift.models import Limits
from rsashift.providers.tarball import extract_tar_gz

PREFIX = "octo-repo-0123456"


def _tgz(
    members: list[tuple[tarfile.TarInfo, bytes | None]], pax: dict[str, str] | None = None
) -> io.BytesIO:
    raw = io.BytesIO()
    with tarfile.open(
        fileobj=raw, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers=pax or {}
    ) as tf:
        for info, data in members:
            tf.addfile(info, io.BytesIO(data) if data is not None else None)
    raw.seek(0)
    return raw


def _file(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _special(name: str, kind: bytes, link: str = "") -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = link
    return info, None


def _dir(name: str) -> tuple[tarfile.TarInfo, None]:
    return _special(name, tarfile.DIRTYPE)


def test_extracts_and_strips_github_prefix(tmp_path: Path) -> None:
    src = _tgz(
        [_dir(PREFIX), _file(f"{PREFIX}/a.py", b"x = 1\n"), _file(f"{PREFIX}/pkg/b.py", b"y\n")]
    )
    res = extract_tar_gz(src, tmp_path / "out", Limits())
    assert (tmp_path / "out" / "a.py").read_bytes() == b"x = 1\n"
    assert (tmp_path / "out" / "pkg" / "b.py").read_bytes() == b"y\n"
    assert res.skipped == []


def test_reads_commit_from_pax_global_header(tmp_path: Path) -> None:
    sha = "a" * 40
    src = _tgz([_file(f"{PREFIX}/a.py", b"1")], pax={"comment": sha})
    assert extract_tar_gz(src, tmp_path / "out", Limits()).commit == sha


@pytest.mark.parametrize("name", [f"{PREFIX}/../../evil", "/etc/evil", f"{PREFIX}/a/../../../evil"])
def test_zip_slip_aborts_and_writes_nothing_outside(tmp_path: Path, name: str) -> None:
    src = _tgz([_file(f"{PREFIX}/ok.py", b"1"), _file(name, b"pwned")])
    with pytest.raises(TargetError):
        extract_tar_gz(src, tmp_path / "out", Limits())
    assert not (tmp_path / "out").exists()  # cleaned up
    assert not any(p.name == "evil" for p in tmp_path.parent.rglob("evil"))


@pytest.mark.parametrize(
    ("kind", "link"),
    [(tarfile.SYMTYPE, "/etc/passwd"), (tarfile.SYMTYPE, "inner.py"), (tarfile.LNKTYPE, "x")],
)
def test_links_are_never_created(tmp_path: Path, kind: bytes, link: str) -> None:
    src = _tgz([_special(f"{PREFIX}/link", kind, link), _file(f"{PREFIX}/inner.py", b"1")])
    res = extract_tar_gz(src, tmp_path / "out", Limits())
    assert not (tmp_path / "out" / "link").exists() and not (tmp_path / "out" / "link").is_symlink()
    assert res.skipped == [("link", 0, "symlink" if kind == tarfile.SYMTYPE else "hardlink")]


@pytest.mark.parametrize("kind", [tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE])
def test_device_files_abort(tmp_path: Path, kind: bytes) -> None:
    with pytest.raises(TargetError):
        extract_tar_gz(_tgz([_special(f"{PREFIX}/dev", kind)]), tmp_path / "out", Limits())
    assert not (tmp_path / "out").exists()


def test_link_then_file_through_link_cannot_escape(tmp_path: Path) -> None:
    src = _tgz(
        [_special(f"{PREFIX}/d", tarfile.SYMTYPE, str(tmp_path)), _file(f"{PREFIX}/d/evil", b"x")]
    )
    extract_tar_gz(src, tmp_path / "out", Limits())
    assert not (tmp_path / "evil").exists()
    assert (tmp_path / "out" / "d" / "evil").is_file()  # a real dir, not the link


def test_compression_bomb_stops_at_ratio_cap(tmp_path: Path) -> None:
    big = b"\0" * (8 * 1024 * 1024)
    with pytest.raises(LimitExceeded) as exc:
        extract_tar_gz(
            _tgz([_file(f"{PREFIX}/bomb", big)]),
            tmp_path / "out",
            Limits(max_file_bytes=16 * 1024**2),
            max_ratio=50,
        )
    assert exc.value.exit_code == 4
    assert not (tmp_path / "out").exists()


def test_total_bytes_and_entry_caps(tmp_path: Path) -> None:
    files = [_file(f"{PREFIX}/f{i}", b"z" * 100) for i in range(10)]
    with pytest.raises(LimitExceeded):
        extract_tar_gz(_tgz(files), tmp_path / "a", Limits(max_total_bytes=500))
    with pytest.raises(LimitExceeded):
        extract_tar_gz(_tgz(files), tmp_path / "b", Limits(max_files=5))


def test_oversized_file_is_skipped_not_written(tmp_path: Path) -> None:
    src = _tgz([_file(f"{PREFIX}/big", b"q" * 2000), _file(f"{PREFIX}/s", b"1")])
    res = extract_tar_gz(src, tmp_path / "out", Limits(max_file_bytes=1000))
    assert not (tmp_path / "out" / "big").exists()
    assert res.skipped == [("big", 2000, "too-large")]


def test_depth_limit_and_bad_gzip(tmp_path: Path) -> None:
    deep = f"{PREFIX}/" + "/".join("d" * 1 for _ in range(10)) + "/x.py"
    res = extract_tar_gz(_tgz([_file(deep, b"1")]), tmp_path / "out", Limits(max_depth=4))
    assert res.skipped and res.skipped[0][2] == "depth-limit"
    with pytest.raises(TargetError):
        extract_tar_gz(io.BytesIO(gzip.compress(b"not a tar" * 100)), tmp_path / "bad", Limits())
    assert not (tmp_path / "bad").exists()


def test_existing_destination_refused(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    with pytest.raises(TargetError):
        extract_tar_gz(_tgz([_file(f"{PREFIX}/a", b"1")]), tmp_path / "out", Limits())
