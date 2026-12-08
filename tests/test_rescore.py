"""rsashift rescore: new policy, same inventory (step23 task-01)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import rsashift
from rsashift.cli import app
from rsashift.models import Report
from rsashift.policy import default_policy_dir
from rsashift.rescore import rescore
from rsashift.serialize import canonical_json

FIX = Path(__file__).parent / "fixtures"
NOW = "2026-01-01T00:00:00Z"


def _modified_policy(tmp: Path) -> Path:
    data = yaml.safe_load((default_policy_dir() / "nist-2026.yml").read_text())
    data["version"] = "9.9.0"
    for e in data["entries"]:
        if e["id"] == "WK-005":
            e["severity"] = "critical"
    data["entries"] = [e for e in data["entries"] if e["id"] != "MU-003"]
    p = tmp / "policy.yml"
    p.write_text(yaml.safe_dump(data, sort_keys=False))
    return p


@pytest.fixture
def stored(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(
        "import hashlib, random\n"
        "a = hashlib.md5(b'x')\n"
        "b = random.random()\n"
        "c = hashlib.sha1(b'x')  # rsashift: ignore MU-005 reason=\"legacy checksum\"\n"
    )
    rep = rsashift.scan(str(root), jobs=1, now=NOW)
    out = tmp_path / "report.json"
    out.write_text(canonical_json(rep))
    return out


def test_rescore_reflects_new_policy_and_keeps_inventory(stored: Path, tmp_path: Path) -> None:
    old = Report.load(stored)
    new = rescore(old, str(_modified_policy(tmp_path)))
    assert new.body.inventory == old.body.inventory
    assert new.body.coverage == old.body.coverage
    sev = {f.policy_id: f.severity.value for f in new.body.findings}
    assert sev["WK-005"] == "critical"
    assert "MU-003" not in sev and "MU-003" in {f.policy_id for f in old.body.findings}
    assert new.metadata.policy.version == "9.9.0"
    assert new.metadata.rescored_from == old.metadata.policy
    assert any("rescored" in n for n in new.metadata.notes)


def test_inline_suppressions_reapplied(stored: Path) -> None:
    new = rescore(Report.load(stored), "nist-2026")
    [mu5] = [f for f in new.body.findings if f.policy_id == "MU-005"]
    assert mu5.suppression is not None and mu5.suppression.status == "accepted"


def test_same_policy_rescore_is_identity_on_body(stored: Path) -> None:
    old = Report.load(stored)
    new = rescore(old, "nist-2026")
    assert new.body == old.body
    assert new.metadata.report_hash == old.metadata.report_hash


def test_fingerprints_stable_without_snippets(stored: Path) -> None:
    old = Report.load(stored)
    assert all(o.evidence.snippet is None for a in old.body.inventory for o in a.occurrences)
    new = rescore(old, "nist-2026")
    assert {f.fingerprints["rsashift/v1"] for f in new.body.findings} == {
        f.fingerprints["rsashift/v1"] for f in old.body.findings
    }


def test_exceptions_file_applied(stored: Path, tmp_path: Path) -> None:
    exc = (
        b"exceptions:\n"
        b"- {id: WK-005, path: app.py, justification: accepted risk, expires: 2027-06-30}\n"
    )
    new = rescore(Report.load(stored), "nist-2026", exceptions=exc)
    [wk5] = [f for f in new.body.findings if f.policy_id == "WK-005"]
    assert wk5.suppression is not None


def test_cli_rescore(stored: Path, tmp_path: Path) -> None:
    pol = _modified_policy(tmp_path)
    res = CliRunner().invoke(app, ["rescore", str(stored), "--policy", str(pol), "-f", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["metadata"]["rescored_from"]["version"] == "0.2.0"
    res2 = CliRunner().invoke(app, ["rescore", str(stored), "--fail-on", "severity=critical",
                                    "--policy", str(pol)])  # fmt: skip
    assert res2.exit_code == 1


def test_cli_rescore_rejects_tampered(stored: Path) -> None:
    data = json.loads(stored.read_text())
    data["body"]["findings"][0]["severity"] = "info"  # downgrade a finding
    stored.write_text(json.dumps(data))
    res = CliRunner().invoke(app, ["rescore", str(stored)])
    assert res.exit_code == 3 and "report_hash" in res.output


def test_cli_rescore_exceptions_option(stored: Path, tmp_path: Path) -> None:
    """`--exceptions` applies a current .rsashift.yml; an unreadable one is a usage error."""
    exc = tmp_path / ".rsashift.yml"
    exc.write_text(
        "exceptions:\n"
        "- {id: WK-005, path: app.py, justification: accepted risk, expires: 2027-06-30}\n"
    )
    res = CliRunner().invoke(app, ["rescore", str(stored), "--exceptions", str(exc), "-f", "json"])
    assert res.exit_code == 0, res.output
    [wk5] = [f for f in json.loads(res.stdout)["body"]["findings"] if f["policy_id"] == "WK-005"]
    assert wk5["suppression"]["justification"] == "accepted risk"
    missing = CliRunner().invoke(
        app, ["rescore", str(stored), "--exceptions", str(tmp_path / "absent.yml")]
    )
    assert missing.exit_code == 3
