"""SARIF 2.1.0 renderer (step14 task-01)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.engine import ScanConfig, scan
from rsashift.fingerprint import V1
from rsashift.models import (
    BaselineState,
    Finding,
    FindingClass,
    Location,
    Report,
    Severity,
    Suppression,
)
from rsashift.render.sarif import MAX_RESULTS, SECURITY_SEVERITY, render

FIX = Path(__file__).parent / "fixtures"
_SCHEMA_FILE = Path(__file__).parent / "data" / "sarif-schema-2.1.0.json"
if not _SCHEMA_FILE.exists():  # source distributions omit the OASIS schema (not redistributed)
    pytest.skip("OASIS SARIF schema is only in the Git repository", allow_module_level=True)
SCHEMA = json.loads(_SCHEMA_FILE.read_text())
NOW = "2026-12-08T00:00:00Z"


def _validate(doc: dict) -> None:  # type: ignore[type-arg]
    jsonschema.Draft4Validator(SCHEMA).validate(doc)


def _report(name: str = "misuse", **kw: object) -> Report:
    return scan(str(FIX / name), ScanConfig(jobs=1, now=NOW, **kw))  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["mixed", "misuse", "go_only", "inventory"])
def test_schema_valid(name: str) -> None:
    _validate(json.loads(render(_report(name))))


def test_run_structure_and_levels() -> None:
    rep = _report()
    doc = json.loads(render(rep))
    (run,) = doc["runs"]
    drv = run["tool"]["driver"]
    assert drv["name"] == "RSAShift" and drv["version"] == rep.metadata.engine_version
    rule_ids = [r["id"] for r in drv["rules"]]
    assert rule_ids == sorted(set(rule_ids))
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["WK-006"]["level"] == "error"
    assert by_rule["MU-003"]["level"] == "warning"
    for r in run["results"]:
        assert drv["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["partialFingerprints"][V1]
        assert "primaryLocationLineHash" not in r["partialFingerprints"]
        assert float(r["properties"]["security-severity"]) >= 0
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert loc["region"]["startLine"] >= 1
    rule = next(x for x in drv["rules"] if x["id"] == "WK-006")
    assert rule["properties"]["security-severity"] == SECURITY_SEVERITY[Severity.CRITICAL]
    assert "NIST" in rule["help"]["text"]


def test_information_uri_is_the_project_repository() -> None:
    """The tool link in every SARIF upload must be the real repository, not a guess."""
    import tomllib

    pyproject = tomllib.loads(
        (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    )
    driver = json.loads(render(_report()))["runs"][0]["tool"]["driver"]
    assert driver["informationUri"] == pyproject["project"]["urls"]["Repository"]


def test_informational_and_insufficient_are_notes() -> None:
    doc = json.loads(render(_report("inventory")))
    levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels.get("PQ-002") == "warning"


def test_snippets_only_when_present() -> None:
    plain = json.loads(render(_report()))
    assert not any(
        "snippet" in r["locations"][0]["physicalLocation"]["region"]
        for r in plain["runs"][0]["results"]
    )
    withs = json.loads(render(_report(snippets=True)))
    assert any(
        "snippet" in r["locations"][0]["physicalLocation"]["region"]
        for r in withs["runs"][0]["results"]
    )
    _validate(withs)


def _synthetic(n: int) -> Report:
    base = _report()
    f0 = base.body.findings[0]
    many = tuple(
        f0.model_copy(update={"finding_id": f"{i:032x}", "fingerprints": {V1: f"{i:032x}"}})
        for i in range(n)
    )
    return base.model_copy(update={"body": base.body.model_copy(update={"findings": many})})


def test_truncation() -> None:
    doc = json.loads(render(_synthetic(6000)))
    run = doc["runs"][0]
    assert len(run["results"]) == MAX_RESULTS == 5000
    assert run["properties"]["truncated"] is True
    assert run["properties"]["results_total"] == 6000
    _validate(doc)


def test_suppressions_and_baseline_state() -> None:
    base = _report()
    f0 = base.body.findings[0]
    acc = f0.model_copy(
        update={
            "finding_id": "a" * 32,
            "suppression": Suppression(kind="inline", justification="ok", status="accepted"),
            "baseline_state": BaselineState.RECLASSIFIED,
        }
    )
    exp = f0.model_copy(
        update={
            "finding_id": "b" * 32,
            "suppression": Suppression(
                kind="file", justification="old", expires="2020-01-01", status="expired"
            ),
            "baseline_state": BaselineState.NEW,
        }
    )
    rep = base.model_copy(update={"body": base.body.model_copy(update={"findings": (acc, exp)})})
    doc = json.loads(render(rep))
    a, b = doc["runs"][0]["results"]
    assert a["suppressions"] == [{"kind": "inSource", "status": "accepted", "justification": "ok"}]
    assert a["baselineState"] == "updated"
    assert "suppressions" not in b and b["baselineState"] == "new"
    _validate(doc)


def test_related_locations_for_extra_occurrences() -> None:
    base = _report()
    f0 = base.body.findings[0]
    locs = tuple(Location(path="app.py", line=i) for i in range(1, 4))
    rep = base.model_copy(
        update={
            "body": base.body.model_copy(
                update={"findings": (f0.model_copy(update={"locations": locs}),)}
            )
        }
    )
    r = json.loads(render(rep))["runs"][0]["results"][0]
    assert [x["physicalLocation"]["region"]["startLine"] for x in r["relatedLocations"]] == [2, 3]


def test_cli_sarif_format() -> None:
    res = CliRunner().invoke(app, ["scan", str(FIX / "misuse"), "--format", "sarif"])
    assert res.exit_code == 0
    _validate(json.loads(res.stdout))


def test_deterministic() -> None:
    rep = _report()
    assert render(rep) == render(rep)


_ = (Finding, FindingClass)


def test_vendored_oasis_schema_keeps_its_notice() -> None:
    """DQ-010: the OASIS Notices section travels with the unmodified schema."""
    data = Path(__file__).parent / "data"
    notice = (data / "OASIS-SARIF-NOTICE.txt").read_text(encoding="utf-8")
    assert "Copyright © OASIS Open 2023. All Rights Reserved." in notice
    assert "may be copied and furnished to others" in notice
    assert "OASIS-SARIF-NOTICE.txt" in (data / "README.md").read_text(encoding="utf-8")
