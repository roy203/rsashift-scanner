import hashlib
import os
import pathlib
import subprocess
import sys

import pytest

from rsashift.models import Limits
from rsashift.providers.local import LocalDirProvider


def _blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


@pytest.fixture
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a: object, **k: object) -> None:
        raise AssertionError("subprocess spawned during scan")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)


def _tree(tmp: pathlib.Path) -> pathlib.Path:
    root = tmp / "repo"
    (root / "pkg" / "sub").mkdir(parents=True)
    (root / "pkg" / "a.py").write_bytes(b"import hashlib\n")
    (root / "pkg" / "sub" / "b.txt").write_bytes(b"hello\n")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("[core]\n")
    return root


def test_enumerates_sorted_posix_paths(tmp_path: pathlib.Path, no_subprocess: None) -> None:
    snap = LocalDirProvider().open(str(_tree(tmp_path)), Limits())
    paths = [e.path for e in snap.iter_files()]
    assert paths == ["pkg/a.py", "pkg/sub/b.txt"]


def test_blob_sha_matches_git(tmp_path: pathlib.Path) -> None:
    snap = LocalDirProvider().open(str(_tree(tmp_path)), Limits())
    entry = next(e for e in snap.iter_files() if e.path == "pkg/a.py")
    assert entry.blob_sha == _blob(b"import hashlib\n")
    # Known git hash-object value for "hello\n".
    b = next(e for e in snap.iter_files() if e.path == "pkg/sub/b.txt")
    assert b.blob_sha == "ce013625030ba8dba906f756967f9e9ca394464a"


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_symlinks_not_followed(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("top secret")
    (root / "escape.txt").symlink_to(outside)
    (root / "inner.py").symlink_to(root / "pkg" / "a.py")
    (root / "dirlink").symlink_to(tmp_path)
    snap = LocalDirProvider().open(str(root), Limits())
    paths = {e.path for e in snap.iter_files()}
    assert "escape.txt" not in paths and "inner.py" not in paths
    assert not any(p.startswith("dirlink") for p in paths)
    reasons = {(p, r) for p, _, r in snap.skipped}
    assert ("escape.txt", "symlink-escape") in reasons
    assert ("inner.py", "symlink") in reasons
    assert ("dirlink", "symlink-escape") in reasons


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs")
def test_special_files_skipped(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    os.mkfifo(root / "pipe")
    snap = LocalDirProvider().open(str(root), Limits())
    assert "pipe" not in {e.path for e in snap.iter_files()}
    assert ("pipe", "special-file") in {(p, r) for p, _, r in snap.skipped}


def test_depth_limit(tmp_path: pathlib.Path) -> None:
    root = tmp_path / "deep"
    d = root
    for i in range(5):
        d = d / f"d{i}"
    d.mkdir(parents=True)
    (d / "x.py").write_text("x")
    snap = LocalDirProvider().open(str(root), Limits(max_depth=3))
    assert list(snap.iter_files()) == []
    assert any(r == "depth-limit" for _, _, r in snap.skipped)


def test_read_is_bounded(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    snap = LocalDirProvider().open(str(root), Limits())
    entry = next(e for e in snap.iter_files() if e.path == "pkg/a.py")
    assert snap.read(entry, 6) == b"import"


def test_large_file_has_no_blob_hash(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    (root / "big.bin").write_bytes(b"x" * 2048)
    snap = LocalDirProvider().open(str(root), Limits(max_file_bytes=1024))
    big = next(e for e in snap.iter_files() if e.path == "big.bin")
    assert big.size == 2048 and big.blob_sha == ""


def test_missing_target_raises(tmp_path: pathlib.Path) -> None:
    from rsashift.errors import TargetError

    with pytest.raises(TargetError):
        LocalDirProvider().open(str(tmp_path / "nope"), Limits())


# ----- revision resolution (reads .git as text, never spawns git)

SHA = "a" * 40


def test_revision_branch_loose_ref(tmp_path: pathlib.Path, no_subprocess: None) -> None:
    root = _tree(tmp_path)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "refs" / "heads").mkdir(parents=True)
    (root / ".git" / "refs" / "heads" / "main").write_text(SHA + "\n")
    assert LocalDirProvider().open(str(root), Limits()).revision == SHA


def test_revision_packed_refs(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "packed-refs").write_text(f"# pack-refs\n{'b' * 40} refs/heads/main\n")
    assert LocalDirProvider().open(str(root), Limits()).revision == "b" * 40


def test_revision_detached(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    (root / ".git" / "HEAD").write_text("c" * 40 + "\n")
    assert LocalDirProvider().open(str(root), Limits()).revision == "c" * 40


def test_revision_non_git(tmp_path: pathlib.Path) -> None:
    root = tmp_path / "plain"
    root.mkdir()
    assert LocalDirProvider().open(str(root), Limits()).revision is None


def test_revision_gitdir_outside_root_ignored(tmp_path: pathlib.Path) -> None:
    root = tmp_path / "wt"
    root.mkdir()
    (root / ".git").write_text(f"gitdir: {tmp_path / 'elsewhere'}\n")
    assert LocalDirProvider().open(str(root), Limits()).revision is None


def test_revision_rejects_garbage(tmp_path: pathlib.Path) -> None:
    root = _tree(tmp_path)
    (root / ".git" / "HEAD").write_text("$(rm -rf /)\n")
    assert LocalDirProvider().open(str(root), Limits()).revision is None
