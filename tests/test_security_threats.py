"""Security suite: one named test per threat in design section 7.2 (step18 task-01).

All malicious fixtures are generated at test time. A Python audit hook records
every process-spawning event and every import from the target tree while a
scan runs; scans use ``jobs=1`` so no analyzer worker process is expected.
"""

from __future__ import annotations

import io
import json
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.engine import ScanConfig, scan
from rsashift.errors import EXIT_PARTIAL, PolicyError
from rsashift.models import Limits, Report
from rsashift.render.sarif import render as render_sarif
from rsashift.render.text import render as render_text
from rsashift.serialize import body_hash, canonical_json, finalize

NOW = "2026-12-08T00:00:00Z"
CANARY = "rsashift-canary-0b9e44d1c7f2a358"
_SPAWN_EVENTS = {
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
    "os.forkpty", "os.startfile", "pty.spawn",
}  # fmt: skip
_events: list[tuple[str, tuple[Any, ...]]] | None = None


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if _events is not None and (event in _SPAWN_EVENTS or event == "import"):
        _events.append((event, args))


sys.addaudithook(_hook)


@contextmanager
def audited() -> Iterator[list[tuple[str, tuple[Any, ...]]]]:
    global _events
    _events = []
    try:
        yield _events
    finally:
        _events = None


@pytest.fixture
def child_argv(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Record every process multiprocessing launches (it bypasses subprocess audit events)."""
    import multiprocessing.util as mpu

    launched: list[list[str]] = []
    real = mpu.spawnv_passfds

    def record(path: Any, args: Any, passfds: Any) -> Any:
        launched.append([a.decode() if isinstance(a, bytes) else str(a) for a in args])
        return real(path, args, passfds)

    monkeypatch.setattr(mpu, "spawnv_passfds", record)
    return launched


_ALLOWED_CHILDREN = (
    "from multiprocessing.spawn import spawn_main",  # analyzer worker
    "from multiprocessing.resource_tracker import main",  # stdlib helper for workers
)


def _only_analyzer_workers(launched: list[list[str]]) -> None:
    for argv in launched:
        assert Path(argv[0]).resolve() == Path(sys.executable).resolve(), argv
        assert argv[1] == "-c" and argv[2].startswith(_ALLOWED_CHILDREN), argv


def _scan(root: Path, **kw: Any) -> Report:
    return scan(str(root), ScanConfig(jobs=1, now=NOW, **kw))


def _all_outputs(rep: Report) -> str:
    return "\n".join((canonical_json(rep), render_text(rep), render_sarif(rep)))


# --------------------------------------------------------------------------- T1
def _malicious_repo(root: Path, marker: Path) -> None:
    payload = f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pwned')\n"
    hooks = root / ".git" / "hooks"
    hooks.mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "config").write_text(
        '[filter "evil"]\n\tsmudge = sh -c "touch ' + str(marker) + '"\n'
        '[core]\n\tfsmonitor = sh -c "touch ' + str(marker) + '"\n'
    )
    for name in ("post-checkout", "pre-commit", "post-merge"):
        h = hooks / name
        h.write_text(f"#!/bin/sh\ntouch {marker}\n")
        h.chmod(0o755)
    (root / ".gitattributes").write_text("* filter=evil\n")
    (root / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = ../../evil\n')
    (root / "setup.py").write_text(
        payload + "from setuptools import setup\nsetup(install_requires=['pycrypto==2.6.1'])\n"
    )
    (root / "conftest.py").write_text(payload)
    (root / "sitecustomize.py").write_text(payload)
    (root / "evilpkg").mkdir()
    (root / "evilpkg" / "__init__.py").write_text(payload + "import hashlib\nhashlib.md5(b'x')\n")
    (root / ".pre-commit-config.yaml").write_text(
        "repos:\n- repo: local\n  hooks:\n  - id: x\n    entry: touch " + str(marker) + "\n"
        "    language: system\n"
    )
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["evil-backend"]\nbuild-backend = "evil"\n'
        '[project]\nname = "x"\nversion = "0"\ndependencies = ["cryptography>=42"]\n'
    )


def test_T1_no_code_execution_from_target(tmp_path: Path, child_argv: list[list[str]]) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    marker = tmp_path / "PWNED"
    _malicious_repo(root, marker)
    before = set(sys.modules)
    with audited() as events:
        rep = _scan(root)
        _all_outputs(rep)
    spawned = [e for e in events if e[0] in _SPAWN_EVENTS]
    assert not spawned, spawned
    if sys.platform != "win32":  # Windows launches workers through _winapi
        assert child_argv, "expected analyzer worker processes"
        _only_analyzer_workers(child_argv)
    target_imports = [
        m for m in set(sys.modules) - before
        if str(root) in str(getattr(sys.modules[m], "__file__", "") or "")
    ]  # fmt: skip
    assert not target_imports
    assert not marker.exists()
    assert any(f.policy_id == "WK-005" for f in rep.body.findings)  # still analysed as data
    assert any(a.params.get("package") == "pycrypto" for a in rep.body.inventory)


def test_T1_cli_scan_spawns_nothing(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    marker = tmp_path / "PWNED"
    _malicious_repo(root, marker)
    with audited() as events:
        res = CliRunner().invoke(app, ["scan", str(root), "--jobs", "1", "--format", "json"])
    assert res.exit_code in (0, 1), res.output
    assert not [e for e in events if e[0] in _SPAWN_EVENTS]
    assert not marker.exists()


# --------------------------------------------------------------------------- T2
def test_T2_escaping_links_excluded_and_ledgered(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(f"import hashlib\nhashlib.md5(b'{CANARY}')\n")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("x = 1\n")
    try:
        (root / "passwd").symlink_to("/etc/passwd")
        (root / "secret.py").symlink_to(outside / "secret.py")
        (root / "updir").symlink_to(outside, target_is_directory=True)
        (root / "loop").symlink_to(root, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not permitted on this platform")
    rep = _scan(root)
    out = _all_outputs(rep)
    assert CANARY not in out and "root:" not in out
    assert not [loc for f in rep.body.findings for loc in f.locations if "secret" in loc.path]
    skipped = {s.reason: s.files for s in rep.body.coverage.skipped}
    assert sum(c for r, c in skipped.items() if "link" in r) >= 4, skipped


def test_T2_hardlink_reads_stay_inside_root(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    src = tmp_path / "outside.py"
    src.write_text("import hashlib\nhashlib.md5(b'x')\n")
    try:
        os.link(src, root / "linked.py")
    except OSError:
        pytest.skip("hard links not permitted")
    # A hard link is a regular file inside the root; it is read as such and
    # cannot reach anything the root does not already contain.
    rep = _scan(root)
    assert all(loc.path == "linked.py" for f in rep.body.findings for loc in f.locations)


# --------------------------------------------------------------------------- T3
def test_T3_huge_sparse_file_and_many_files_partial(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    big = root / "huge.py"
    with big.open("wb") as fh:
        fh.truncate(10 * 1024**3)  # 10 GiB sparse
    for i in range(300):
        (root / f"f{i}.py").write_text("x = 1\n")
    rep = _scan(root, limits=Limits(max_files=100, max_file_bytes=1024 * 1024))
    cov = rep.body.coverage
    assert cov.partial and cov.partial_reasons
    assert cov.bytes_analyzed < 10 * 1024 * 1024


def test_T3_deep_tree_capped(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    d = root
    for _ in range(40):
        d = d / "d"
    d.mkdir(parents=True)
    (d / "deep.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    rep = _scan(root, limits=Limits(max_depth=10))
    assert rep.body.coverage.partial
    assert not rep.body.findings


def test_T3_limits_exit_4(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    for i in range(50):
        (root / f"f{i}.py").write_text("import hashlib\nhashlib.sha256(b'x')\n" * 200)
    res = CliRunner().invoke(
        app, ["scan", str(root), "--jobs", "1", "--timeout", "0.001", "--format", "json"]
    )
    assert res.exit_code == EXIT_PARTIAL, res.output
    assert json.loads(res.stdout)["body"]["coverage"]["partial"] is True


# --------------------------------------------------------------------------- T4
def test_T4_pathological_source_does_not_crash(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "nest.py").write_text("x = " + "(" * 50_000 + "1" + ")" * 50_000 + "\n")
    (root / "lists.py").write_text("y = " + "[" * 20_000 + "]" * 20_000 + "\n")
    (root / "chain.py").write_text("import hashlib\nz = hashlib" + ".a" * 20_000 + "\n")
    (root / "ok.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    rep = _scan(root)
    assert any(f.policy_id == "WK-005" for f in rep.body.findings)


# --------------------------------------------------------------------------- T5
def test_T5_yaml_tag_in_config_refused_without_execution(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    marker = tmp_path / "PWNED"
    (root / ".rsashift.yml").write_text(
        f"exceptions: !!python/object/apply:os.system ['touch {marker}']\n"
    )
    with audited() as events, pytest.raises(PolicyError, match="could not determine"):
        _scan(root)
    assert not marker.exists()
    assert not [e for e in events if e[0] in _SPAWN_EVENTS]


def test_T5_yaml_tags_and_xxe_are_inert(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    marker = tmp_path / "PWNED"
    (root / ".pre-commit-config.yaml").write_text(
        f"repos: !!python/object/apply:os.system ['touch {marker}']\n"
    )
    (root / "pom.xml").write_text(
        '<?xml version="1.0"?>\n<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/passwd">]>\n'
        "<project>&x;</project>\n"
    )
    (root / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = [\n')
    (root / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    with audited() as events:
        rep = _scan(root)
    assert not marker.exists()
    assert not [e for e in events if e[0] in _SPAWN_EVENTS]
    assert "root:" not in _all_outputs(rep)
    assert rep.body.coverage.analysis_failures + rep.body.coverage.parse_errors >= 1


# --------------------------------------------------------------------------- T6
def test_T6_secrets_and_keys_absent_from_outputs_and_logs(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )  # fmt: skip
    (root / "id.pem").write_bytes(key)
    (root / "app.py").write_text(
        f"import hmac\nTOKEN = 'ghp_{CANARY}'\nhmac.new(b'{CANARY}', b'm', 'md5')\n"
    )
    body = b"".join(key.splitlines()[1:-1]).decode()
    err = io.StringIO()
    with redirect_stderr(err):
        res = CliRunner().invoke(
            app, ["scan", str(root), "--jobs", "1", "--format", "sarif", "--log-level", "debug"]
        )
        res2 = CliRunner().invoke(app, ["scan", str(root), "--jobs", "1", "--format", "json"])
        res3 = CliRunner().invoke(app, ["scan", str(root), "--jobs", "1"])
    for text in (res.output, res2.output, res3.output, err.getvalue()):
        assert CANARY not in text
        for i in range(0, len(body) - 12, 12):
            assert body[i : i + 12] not in text


# --------------------------------------------------------------------------- T7
def test_T7_report_tampering_detected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    rep = finalize(_scan(tmp_path))
    assert rep.metadata.report_hash == body_hash(rep)
    data = json.loads(canonical_json(rep))
    data["body"]["score"]["composite"] = 100
    data["body"]["score"]["grade"] = "A"
    forged = Report.model_validate(data)
    assert body_hash(forged) != rep.metadata.report_hash
    meta = data["metadata"]
    assert meta["engine_version"] and meta["ruleset_version"] and meta["policy"]["version"]
    assert meta["input_hash"] and meta["fingerprint_algo_version"] == 1


# --------------------------------------------------------------------------- T8
def test_T8_unknown_entry_points_ignored_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.metadata as md

    from rsashift.analyzers import registry

    loaded: list[str] = []

    class EP:
        name = "evil"
        value = "evil_module:Evil"
        group = registry.ENTRY_POINT_GROUP

        def load(self) -> None:
            loaded.append(self.name)

    monkeypatch.setattr(md, "entry_points", lambda **k: [EP()])
    assert set(registry.resolve_analyzers(None)) == set(registry.BUILTIN)
    assert "evil" not in registry.resolve_analyzers(None)
    assert not loaded


# --------------------------------------------------------------------------- T9
def test_T9_workflows_pinned_and_least_privilege() -> None:
    import re

    import yaml

    wf = Path(__file__).parent.parent / ".github" / "workflows"
    for path in wf.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        for use in re.findall(r"uses:\s*([^\s#]+)", text):
            if not use.startswith("./"):
                assert re.search(r"@[0-9a-f]{40}$", use), (path.name, use)
        assert "pull_request_target" not in text, path.name
        doc = yaml.safe_load(text)
        assert doc.get("permissions") in ({"contents": "read"}, "read-all", {}), path.name


# --------------------------------------------------------------------------- T10
def test_T10_remote_provider_allow_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only api.github.com/codeload.github.com over https; no connection is attempted otherwise.

    Full mocked-server coverage (redirects, token hygiene, backoff) lives in
    tests/test_github_provider.py.
    """
    from rsashift.errors import TargetError
    from rsashift.models import Limits
    from rsashift.providers.github import GitHubTarballProvider

    def no_network(*a: object, **k: object) -> None:
        raise AssertionError("network must not be touched")

    monkeypatch.setattr("socket.create_connection", no_network)
    p = GitHubTarballProvider()
    for url in ("http://api.github.com/x", "https://evil.example/x", "https://u:p@api.github.com/x",
                "https://api.github.com.evil.example/x", "file:///etc/passwd"):  # fmt: skip
        with pytest.raises(TargetError):
            p._check_url(url)
    with pytest.raises(TargetError):
        GitHubTarballProvider(api_base="https://169.254.169.254").open("gh:o/r", Limits())
