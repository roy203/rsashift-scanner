"""v1 release readiness (step30 task-03): version, schema freeze, honest gates."""

from __future__ import annotations

import re
import tomllib
from importlib.metadata import version
from pathlib import Path

from rsashift.report_io import load_report
from rsashift.serialize import SCHEMA_VERSION

ROOT = Path(__file__).parent.parent


def test_version_is_1_0_0() -> None:
    meta = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert meta["project"]["version"] == "1.0.0"
    assert version("rsashift") == "1.0.0"


def test_schema_major_is_1_and_frozen_statement() -> None:
    assert SCHEMA_VERSION.startswith("1.")
    text = (ROOT / "schemas" / "README.md").read_text()
    assert "## Stability (1.x freeze)" in text
    assert "frozen" in text and "additive" in text
    for f in sorted((ROOT / "schemas").glob("*.json")):
        assert f"`{f.name}`" in text, f.name


def test_schema_files_for_every_1x_minor_are_kept() -> None:
    minor = int(SCHEMA_VERSION.split(".")[1])
    for m in range(minor + 1):
        assert (ROOT / "schemas" / f"report-1.{m}.json").is_file(), m


def test_n_minus_1_reader() -> None:
    """Reports from the previous minor and the pre-1.0 draft still load."""
    reports = ROOT / "tests" / "fixtures" / "reports"
    assert load_report(reports / "v1.0.json").schema_version == "1.0.0"  # same major: as written
    assert load_report(reports / "v0.9.json").schema_version == SCHEMA_VERSION  # migrated


def test_release_checklist_publishing_gates_are_explicit() -> None:
    text = (ROOT / "docs" / "release-checklist.md").read_text()
    rows = [r for r in text.splitlines() if re.match(r"^\| \d+ \|", r)]
    status = {r.split("|")[2].strip(): r.split("|")[3].strip() for r in rows}
    publishing = re.compile(r"(?i)^publish|Marketplace|release on GitHub|authorisation to publish")
    publish = [g for g in status if publishing.search(g)]
    assert len(publish) >= 4, publish
    for gate in publish:
        assert status[gate].startswith(("BLOCKED", "DONE", "AUTHORISED", "POST-RELEASE")), gate
        if "GHCR" in gate or "Marketplace" in gate:  # not part of the initial release
            assert not status[gate].startswith("DONE"), gate


def test_changelogs_describe_1_0_0_without_claiming_release() -> None:
    log = (ROOT / "CHANGELOG.md").read_text()
    assert re.search(r"## \[1\.0\.0\] - (Unreleased|\d{4}-\d{2}-\d{2})", log)
    for lang in ("Python", "Java", "JavaScript"):
        assert lang in log
    meth = (ROOT / "CHANGELOG-METHODOLOGY.md").read_text()
    assert "2026.12.3" in meth and "tier2-js" in meth and "tier2-java" in meth


def test_readme_status_matches_version() -> None:
    readme = (ROOT / "README.md").read_text()
    assert "1.0.0" in readme.split("\n\n", 3)[1] or "1.0.0" in readme[:600]
    assert "not a compliance or certification" in readme[:800]
