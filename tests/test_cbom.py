"""CycloneDX 1.6 CBOM export (step27 task-01)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from typer.testing import CliRunner

from rsashift import render, scan
from rsashift.cli import app
from rsashift.models import Report
from rsashift.render.cbom import algorithm_primitive, render_cbom

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module", params=["mixed", "misuse", "basic"])
def report(request: pytest.FixtureRequest) -> Report:
    return scan(str(FIX / request.param), now="2026-01-01T00:00:00Z")


def _validate(text: str) -> None:
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    assert err is None, str(err)


def test_valid_cyclonedx_1_6(report: Report) -> None:
    text = render_cbom(report)
    _validate(text)
    doc = json.loads(text)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"


def test_one_component_per_asset(report: Report) -> None:
    doc = json.loads(render_cbom(report))
    comps = doc.get("components", [])
    assert len(comps) == len(report.body.inventory)
    assert {c["bom-ref"] for c in comps} == {a.asset_id for a in report.body.inventory}


def test_crypto_properties_and_occurrences(report: Report) -> None:
    doc = json.loads(render_cbom(report))
    by_ref = {c["bom-ref"]: c for c in doc.get("components", [])}
    for asset in report.body.inventory:
        c = by_ref[asset.asset_id]
        if asset.asset_type.value == "library":
            assert c["type"] == "library"
            continue
        assert c["type"] == "cryptographic-asset"
        assert c["cryptoProperties"]["assetType"] == asset.asset_type.value
        occ = c["evidence"]["occurrences"]
        assert [(o["location"], o["line"]) for o in occ] == [
            (o.location.path, o.location.line) for o in asset.occurrences
        ]


def test_deterministic_serial_from_report_hash(report: Report) -> None:
    a, b = render_cbom(report), render_cbom(report)
    assert a == b
    serial = json.loads(a)["serialNumber"]
    assert serial.startswith("urn:uuid:")
    other = report.model_copy(
        update={"metadata": report.metadata.model_copy(update={"report_hash": "0" * 64})}
    )
    assert json.loads(render_cbom(other))["serialNumber"] != serial


@pytest.mark.parametrize(
    ("primitive", "functions", "mode", "expected"),
    [
        ("RSA", ("sign",), None, "signature"),
        ("RSA", ("encrypt",), None, "pke"),
        ("AES", (), "GCM", "ae"),
        ("AES", (), "CBC", "block-cipher"),
        ("SHA-1", (), None, "hash"),
        ("DH", (), None, "key-agree"),
        ("ML-KEM", (), None, "kem"),
        ("PRNG", (), None, "drbg"),
        ("unknown", (), None, "unknown"),
    ],
)
def test_primitive_mapping(
    primitive: str, functions: tuple[str, ...], mode: str | None, expected: str
) -> None:
    assert algorithm_primitive(primitive, functions, mode) == expected


def test_cli_and_sdk_format(tmp_path: Path) -> None:
    out = tmp_path / "cbom.json"
    res = CliRunner().invoke(app, ["scan", str(FIX / "mixed"), "-f", "cbom", "-o", str(out)])
    assert res.exit_code in (0, 1), res.output
    _validate(out.read_text())
    r = scan(str(FIX / "mixed"))
    assert render(r, "cbom") == render_cbom(r)
