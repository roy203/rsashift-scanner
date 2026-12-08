"""OpenVEX export of accepted exceptions (step27 task-02)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from rsashift import render, scan
from rsashift.render.openvex import render_openvex

FIX = Path(__file__).parent / "fixtures"


def _report(tmp_path: Path):  # type: ignore[no-untyped-def]
    target = tmp_path / "repo"
    shutil.copytree(FIX / "misuse", target)
    first = scan(str(target), now="2026-06-01T00:00:00Z")
    ids = sorted({f.policy_id for f in first.body.findings})
    assert len(ids) >= 2
    (target / ".rsashift.yml").write_text(
        "exceptions:\n"
        f"  - id: {ids[0]}\n"
        "    justification: Legacy interop with a vendor appliance; isolated network.\n"
        "    expires: 2099-12-31\n"
        f"  - id: {ids[1]}\n    justification: Old waiver.\n    expires: 2020-01-01\n"
    )
    return scan(str(target), now="2026-06-01T00:00:00Z"), ids


def test_only_accepted_unexpired_exceptions(tmp_path: Path) -> None:
    report, ids = _report(tmp_path)
    states = {(f.policy_id, f.suppression.status) for f in report.body.findings if f.suppression}
    assert (ids[1], "expired") in states and (ids[0], "accepted") in states
    doc = json.loads(render_openvex(report))
    vulns = {s["vulnerability"]["name"] for s in doc["statements"]}
    assert vulns == {ids[0]}
    accepted = [f for f in report.body.findings if f.policy_id == ids[0]]
    assert len(doc["statements"]) == len(accepted)
    st = doc["statements"][0]
    assert st["status"] == "not_affected"
    assert st["impact_statement"].startswith("Legacy interop")
    assert st["products"][0]["subcomponents"][0]["@id"]


def test_document_shape_and_determinism(tmp_path: Path) -> None:
    report, _ = _report(tmp_path)
    text = render_openvex(report)
    assert text == render_openvex(report) == render(report, "openvex")
    doc = json.loads(text)
    assert doc["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert doc["@id"].endswith(report.metadata.report_hash or "")
    assert doc["timestamp"] == report.metadata.generated_at
    assert doc["version"] == 1 and doc["author"]
    for st in doc["statements"]:
        assert set(st) >= {"vulnerability", "products", "status", "impact_statement"}


def test_no_exceptions_gives_empty_statements() -> None:
    doc = json.loads(render_openvex(scan(str(FIX / "misuse"))))
    assert doc["statements"] == []
