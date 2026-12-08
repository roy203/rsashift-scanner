import json
import pathlib

import jsonschema
from typer.testing import CliRunner

from rsashift import models as m
from rsashift.cli import app
from rsashift.serialize import (
    REPORT_SCHEMA_ID,
    SCHEMA_VERSION,
    canonical_json,
    finalize,
    report_json_schema,
)
from tests.test_models import _finding, _report

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMMITTED = ROOT / "schemas" / "report-1.2.json"


def test_committed_schema_matches_generated() -> None:
    generated = json.dumps(report_json_schema(), indent=2, sort_keys=True) + "\n"
    assert COMMITTED.read_text() == generated, (
        "run: uv run rsashift schema export -o schemas/report-1.2.json"
    )


def test_schema_identity() -> None:
    schema = report_json_schema()
    assert schema["$id"] == REPORT_SCHEMA_ID
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert SCHEMA_VERSION.startswith("1.")


def test_canonical_json_is_deterministic() -> None:
    rep = finalize(_report())
    assert canonical_json(rep) == canonical_json(rep)
    assert rep.metadata.report_hash and len(rep.metadata.report_hash) == 64


def test_report_hash_ignores_generated_at() -> None:
    a = finalize(_report())
    b = finalize(
        _report().model_copy(
            update={"metadata": _report().metadata.model_copy(update={"generated_at": "x"})}
        )
    )
    assert a.metadata.report_hash == b.metadata.report_hash


def test_finalize_sorts_findings() -> None:
    f1 = _finding()
    f2 = f1.model_copy(update={"finding_id": "0" * 32, "severity": m.Severity.CRITICAL})
    rep = _report()
    rep = rep.model_copy(update={"body": rep.body.model_copy(update={"findings": (f1, f2)})})
    out = finalize(rep)
    assert [f.severity for f in out.body.findings] == [m.Severity.CRITICAL, m.Severity.HIGH]


def test_report_validates_against_schema() -> None:
    doc = json.loads(canonical_json(finalize(_report())))
    jsonschema.validate(doc, report_json_schema())


def test_schema_export_cli(tmp_path: pathlib.Path) -> None:
    out = tmp_path / "s.json"
    res = CliRunner().invoke(app, ["schema", "export", "--output", str(out)])
    assert res.exit_code == 0, res.output
    assert json.loads(out.read_text())["$id"] == REPORT_SCHEMA_ID


def test_provenance_hash_binds_versions_but_not_timestamps() -> None:
    """DQ-018: body hash unchanged; provenance hash covers the version stamps."""
    from rsashift.engine import ScanConfig, scan
    from rsashift.serialize import finalize, provenance_hash

    fixture = ROOT / "tests" / "fixtures" / "misuse"
    a = scan(str(fixture), ScanConfig(jobs=1, now="2026-01-01T00:00:00Z"))
    b = finalize(
        a.model_copy(
            update={
                "metadata": a.metadata.model_copy(update={"generated_at": "2027-06-01T00:00:00Z"})
            }
        )
    )
    assert (
        a.metadata.provenance_hash == provenance_hash(a) and len(a.metadata.provenance_hash) == 64
    )
    assert a.metadata.provenance_hash == b.metadata.provenance_hash  # generated_at excluded
    other = finalize(
        a.model_copy(update={"metadata": a.metadata.model_copy(update={"ruleset_version": "0"})})
    )
    assert other.metadata.report_hash == a.metadata.report_hash
    assert other.metadata.provenance_hash != a.metadata.provenance_hash
