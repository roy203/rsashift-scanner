import json
import pathlib

import jsonschema
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.engine import ScanConfig, scan
from rsashift.serialize import canonical_json, report_json_schema

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def test_scan_produces_valid_report() -> None:
    rep = scan(str(FIXTURES / "basic"), ScanConfig())
    doc = json.loads(canonical_json(rep))
    jsonschema.validate(doc, report_json_schema())
    assert rep.body.coverage.files_total >= 2
    assert rep.metadata.target.kind == "local"
    assert rep.metadata.target.revision and rep.metadata.target.revision.startswith("worktree:")
    assert any("Not a security certification" in x for x in rep.body.limitations)


def test_report_hash_stable_across_runs() -> None:
    a = scan(str(FIXTURES / "basic"), ScanConfig())
    b = scan(str(FIXTURES / "basic"), ScanConfig())
    assert a.metadata.report_hash == b.metadata.report_hash
    assert a.metadata.input_hash == b.metadata.input_hash


def test_cli_scan_json(tmp_path: pathlib.Path) -> None:
    out = tmp_path / "r.json"
    res = CliRunner().invoke(
        app, ["scan", str(FIXTURES / "basic"), "--format", "json", "--output", str(out)]
    )
    assert res.exit_code == 0, res.output
    doc = json.loads(out.read_text())
    jsonschema.validate(doc, report_json_schema())


def test_cli_scan_missing_target() -> None:
    res = CliRunner().invoke(app, ["scan", "/definitely/not/here", "--format", "json"])
    assert res.exit_code == 2


def test_mixed_fixture_coverage_by_class() -> None:
    cov = scan(str(FIXTURES / "mixed"), ScanConfig()).body.coverage
    assert cov.by_class["source:python"].files == 2
    assert cov.by_class["unsupported"].files == 1
    assert cov.by_class["manifest:python"].files == 1
    assert cov.by_class["binary"].files == 1


def test_poisoned_file_degrades_coverage_not_scan() -> None:
    cfg = ScanConfig(
        analyzer_specs={
            "crash": "tests.fault_analyzers:CrashAnalyzer",
            "echo": "tests.fault_analyzers:EchoAnalyzer",
        },
        jobs=1,
    )
    rep = scan(str(FIXTURES / "poisoned"), cfg)
    cov = rep.body.coverage
    assert cov.analysis_failures == 1
    assert cov.files_analyzed == 1
    assert {a.id for a in rep.metadata.analyzers} == {"crash", "echo"}
