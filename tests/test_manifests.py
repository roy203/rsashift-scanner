"""Python manifest parsers (step15 task-01)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from rsashift.manifests import Dependency, ManifestError, normalize_name, parse_manifest

M = Path(__file__).parent / "fixtures" / "manifests"


def _deps(rel: str) -> dict[str, Dependency]:
    path = M / rel
    return {d.name: d for d in parse_manifest(path.name, path.read_bytes(), rel)}


def test_normalize_name() -> None:
    assert normalize_name("PyCryptodome") == "pycryptodome"
    assert normalize_name("liboqs_python") == "liboqs-python"
    assert normalize_name("Foo.Bar__baz") == "foo-bar-baz"


def test_requirements() -> None:
    d = _deps("req/requirements.txt")
    assert set(d) == {"cryptography", "pycryptodome", "pyjwt", "liboqs-python", "requests"}
    assert d["cryptography"].version == "43.0.1" and d["cryptography"].line == 5
    assert d["pycryptodome"].spec == ">=3.20,<4" and d["pycryptodome"].version is None
    assert d["pyjwt"].spec == ">=2.8"
    assert d["liboqs-python"].spec == ""  # URL reference, never fetched
    assert all(x.path == "req/requirements.txt" for x in d.values())


def test_pep621_and_dependency_groups() -> None:
    d = _deps("pep621/pyproject.toml")
    assert set(d) == {"cryptography", "pynacl", "pyjwt", "bcrypt", "ruff"}
    assert d["pynacl"].version == "1.5.0"
    assert d["pyjwt"].scope == "optional" and d["bcrypt"].scope == "dev"
    assert d["cryptography"].line == 4


def test_poetry() -> None:
    d = _deps("poetry/pyproject.toml")
    assert set(d) == {"paramiko", "pyopenssl", "argon2-cffi"}
    assert d["pyopenssl"].version == "24.1.0"
    assert d["argon2-cffi"].scope == "dev"
    lock = _deps("poetry/poetry.lock")
    assert lock["paramiko"].version == "3.4.0" and lock["paramiko"].scope == "lock"


def test_uv_lock_skips_editable_root() -> None:
    d = _deps("uvproj/uv.lock")
    assert set(d) == {"cryptography"}
    assert d["cryptography"].version == "44.0.0"


def test_pipfile_and_lock() -> None:
    d = _deps("pipenv/Pipfile")
    assert d["pycryptodomex"].version == "3.20.0"
    assert d["ecdsa"].spec == ">=0.18" and d["passlib"].scope == "dev"
    lock = _deps("pipenv/Pipfile.lock")
    assert lock["ecdsa"].version == "0.19.0" and lock["passlib"].scope == "lock"


def test_setup_cfg() -> None:
    d = _deps("cfg/setup.cfg")
    assert set(d) == {"rsa", "cryptography"}
    assert d["rsa"].spec == ">=4.9"


def test_setup_py_literals_only() -> None:
    d = _deps("setuppy/setup.py")
    assert set(d) == {"cryptography", "pqcrypto"}
    assert d["pqcrypto"].version == "0.1.3"


def test_setup_py_never_executed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    canary = tmp_path / "executed.txt"
    monkeypatch.setenv("RSASHIFT_CANARY_FILE", str(canary))

    def boom(*_: object, **__: object) -> None:
        raise AssertionError("subprocess spawned during manifest analysis")

    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(os, "system", boom)
    _deps("setuppy/setup.py")
    assert not canary.exists()


def test_malformed_raises() -> None:
    with pytest.raises(ManifestError):
        _deps("bad/pyproject.toml")
    with pytest.raises(ManifestError):
        parse_manifest("Pipfile.lock", b"{not json", "Pipfile.lock")


def test_unknown_file_yields_nothing() -> None:
    assert parse_manifest("README.md", b"cryptography", "README.md") == []
