"""Release workflow safety, checklist honesty and local dry run (step20 task-02)."""

from __future__ import annotations

import email
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WF = ROOT / ".github" / "workflows" / "release.yml"


def _wf() -> dict:  # type: ignore[type-arg]
    doc = yaml.safe_load(WF.read_text())
    doc["on"] = doc.get("on", doc.get(True))  # YAML 1.1 parses `on` as True
    return doc


def test_triggered_only_by_version_tags() -> None:
    on = _wf()["on"]
    assert set(on) == {"push"}
    assert on["push"] == {"tags": ["v*"]}


def test_id_token_only_in_publish_job_with_protected_environment() -> None:
    doc = _wf()
    assert doc["permissions"] == {"contents": "read"}
    for name, job in doc["jobs"].items():
        perms = job.get("permissions", {})
        if name == "publish":
            assert perms.get("id-token") == "write"
            assert job["environment"]["name"] == "pypi"
            assert perms.get("contents") == "read"
        else:
            assert "id-token" not in perms, name


PYPA_PUBLISH = "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086"  # v1.14.3


def test_publish_verifies_build_hashes_and_attests() -> None:
    """DQ-014: official publisher pinned by SHA; the rebuilt files must equal the tested build."""
    job = _wf()["jobs"]["publish"]
    runs = " ".join(str(s.get("run", "")) for s in job["steps"])
    assert "WHEEL_SHA256" in runs and "sha256sum" in runs
    uses = [s for s in job["steps"] if "gh-action-pypi-publish" in str(s.get("uses", ""))]
    assert len(uses) == 1 and uses[0]["uses"] == PYPA_PUBLISH
    assert uses[0].get("with", {}).get("attestations") is True
    names = [str(s.get("name", s.get("run", s.get("uses")))) for s in job["steps"]]
    assert names.index("Rebuilt distributions match the verified build") < job["steps"].index(
        uses[0]
    )
    text = WF.read_text()
    assert "password" not in text.lower() and "PYPI_TOKEN" not in text and "uv publish" not in text


def test_sbom_attached() -> None:
    text = WF.read_text()
    assert "cyclonedx" in text and "rsashift.cdx.json" in text


def test_checklist_never_claims_unperformed_clearance() -> None:
    text = (ROOT / "docs" / "release-checklist.md").read_text()
    # Trademark clearance was not obtained: it may be BLOCKED or WAIVED by founder
    # risk acceptance, never PASSED or DONE.
    row = next(ln for ln in text.splitlines() if "Trademark" in ln)
    assert "| BLOCKED |" in row or ("| WAIVED |" in row and "No attorney clearance" in row), row
    assert not re.search(r"Trademark.*\| (PASSED|DONE) ", text)
    auth = next(ln for ln in text.splitlines() if "authorisation to publish" in ln)
    assert "| BLOCKED |" in auth or ("| DONE |" in auth and "Founder authorised" in auth), auth


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not available")
def test_dry_run_build_install_and_scan(tmp_path: Path) -> None:
    """Build, check metadata, install in a clean venv and scan a sample. Never publishes."""
    env = {
        "SOURCE_DATE_EPOCH": "1700000000",
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
    }
    if sys.platform == "win32":  # Python and uv need these to start on Windows
        keep = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA")
        env |= {k: os.environ[k] for k in keep if k in os.environ}
    uv = shutil.which("uv") or "uv"
    dist = tmp_path / "dist"
    subprocess.run([uv, "build", "--wheel", "--out-dir", str(dist)], cwd=ROOT, check=True,
                   capture_output=True, env={**env, "HOME": str(Path.home())})  # fmt: skip
    [wheel] = dist.glob("*.whl")
    with zipfile.ZipFile(wheel) as zf:
        meta_name = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
        meta = email.message_from_bytes(zf.read(meta_name))
        assert not [n for n in zf.namelist() if n.startswith(("bench/", "fuzz/", "tests/"))]
    assert meta["Name"] == "rsashift" and meta["Version"]
    assert meta["License-Expression"] == "Apache-2.0"
    assert meta["Description-Content-Type"] == "text/markdown"
    assert meta["Requires-Python"] == ">=3.11"
    venv = tmp_path / "venv"
    home = {"HOME": str(Path.home())}
    subprocess.run(
        [uv, "venv", "-q", str(venv)], check=True, capture_output=True, env={**env, **home}
    )
    subprocess.run([uv, "pip", "install", "-q", "--only-binary", ":all:", str(wheel)], check=True,
                   capture_output=True, env={**env, **home, "VIRTUAL_ENV": str(venv)})  # fmt: skip
    exe = venv / ("Scripts/rsashift.exe" if sys.platform == "win32" else "bin/rsashift")
    out = tmp_path / "r.json"
    sample = str(ROOT / "tests" / "fixtures" / "mixed")
    cmd = [str(exe), "scan", sample, "--format", "json", "--output", str(out), "--jobs", "1"]
    res = subprocess.run(cmd, capture_output=True)
    assert res.returncode == 0, res.stderr
    assert out.stat().st_size > 0


def test_release_tools_are_exact_pins() -> None:
    """uvx tools in the release workflow run with exact, reviewed versions."""
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    froms = re.findall(r'uvx --from "([^"]+)"', text)
    assert froms, "no uvx tools found"
    for spec in froms:
        assert re.fullmatch(r"[a-z0-9-]+==\d+(\.\d+)+", spec), spec
