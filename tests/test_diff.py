"""rsashift diff and --baseline (step23 task-02)."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

import rsashift
from rsashift.cli import app
from rsashift.diff import diff, diff_text, with_baseline
from rsashift.policy import default_policy_dir
from rsashift.render.sarif import render as render_sarif
from rsashift.serialize import canonical_json

NOW = "2026-01-01T00:00:00Z"
BASE = (
    "import hashlib\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "a = hashlib.md5(b'x')\n"
    "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
)


def _repo(root: Path, files: dict[str, str]) -> str:
    root.mkdir(parents=True)
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


def _bumped_policy(tmp: Path) -> str:
    data = yaml.safe_load((default_policy_dir() / "nist-2026.yml").read_text())
    data["version"] = "9.9.0"
    for e in data["entries"]:
        if e["id"] == "WK-001":
            e["severity"] = "critical"
    p = tmp / "nist-2026.yml"
    p.write_text(yaml.safe_dump(data, sort_keys=False))
    return str(p)


def test_attribution_code_change_and_policy_change(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"app.py": BASE}), jobs=1, now=NOW)
    new_repo = _repo(
        tmp_path / "new", {"app.py": BASE, "extra.py": "import random\nrandom.random()\n"}
    )
    policy = _bumped_policy(tmp_path)
    new = rsashift.scan(new_repo, jobs=1, now=NOW, policy=policy)
    result = diff(old, new, policy)
    changed = [d for d in result.deltas if d.state.value != "unchanged"]
    by = {(d.state.value, d.policy_id, d.path): d.cause for d in changed}
    assert by[("new", "MU-003", "extra.py")] == "code-change"
    assert by[("reclassified", "WK-001", "app.py")] == "policy-change"
    assert len(changed) == 2, changed
    text = diff_text(result)
    assert "cause: code-change" in text and "cause: policy-change" in text


def test_unknown_policy_is_not_guessed(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"app.py": BASE}), jobs=1, now=NOW)
    new = rsashift.scan(
        _repo(tmp_path / "new", {"app.py": BASE}), jobs=1, now=NOW, policy=_bumped_policy(tmp_path)
    )
    [d] = [d for d in diff(old, new).deltas if d.state.value != "unchanged"]
    assert d.state.value == "reclassified" and d.cause == "unknown"


def test_added_location_on_existing_asset_is_updated(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"app.py": BASE}), jobs=1, now=NOW)
    new = rsashift.scan(
        _repo(tmp_path / "new", {"app.py": BASE, "x.py": "import hashlib\nhashlib.md5(b'y')\n"}),
        jobs=1,
        now=NOW,
    )
    [d] = [d for d in diff(old, new).deltas if d.policy_id == "WK-005"]
    assert d.state.value == "updated" and d.cause == "code-change"


def test_renamed_file_pairs_as_updated(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"pkg/crypto.py": BASE}), jobs=1, now=NOW)
    new = rsashift.scan(_repo(tmp_path / "new", {"pkg/crypto_v2.py": BASE}), jobs=1, now=NOW)
    states = {d.state.value for d in diff(old, new).deltas}
    assert states == {"updated"}, states


def test_absent_finding_when_code_removed(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"app.py": BASE}), jobs=1, now=NOW)
    new = rsashift.scan(_repo(tmp_path / "new", {"app.py": "x = 1\n"}), jobs=1, now=NOW)
    absent = [d for d in diff(old, new).deltas if d.state.value == "absent"]
    assert absent and all(d.cause == "code-change" for d in absent)


def test_baseline_states_in_json_and_sarif(tmp_path: Path) -> None:
    old = rsashift.scan(_repo(tmp_path / "old", {"app.py": BASE}), jobs=1, now=NOW)
    new = rsashift.scan(
        _repo(tmp_path / "new", {"app.py": BASE, "b.py": "import random\nrandom.random()\n"}),
        jobs=1,
        now=NOW,
    )
    marked = with_baseline(new, old)
    states = {f.policy_id: f.baseline_state.value for f in marked.body.findings if f.baseline_state}
    assert states["MU-003"] == "new" and states["WK-005"] == "unchanged"
    sarif = json.loads(render_sarif(marked))
    assert {r["baselineState"] for r in sarif["runs"][0]["results"]} >= {"new", "unchanged"}
    assert any("baseline" in n for n in marked.metadata.notes)


def test_cli_diff_and_scan_baseline(tmp_path: Path) -> None:
    old_repo = _repo(tmp_path / "old", {"app.py": BASE})
    old_json = tmp_path / "old.json"
    old_json.write_text(canonical_json(rsashift.scan(old_repo, jobs=1, now=NOW)))
    new_repo = _repo(tmp_path / "new", {"app.py": BASE + "import random\nrandom.random()\n"})
    r = CliRunner().invoke(app, ["scan", new_repo, "-f", "sarif", "--baseline", str(old_json)])
    assert r.exit_code == 0, r.output
    assert "baselineState" in r.stdout
    new_json = tmp_path / "new.json"
    new_json.write_text(canonical_json(rsashift.scan(new_repo, jobs=1, now=NOW)))
    d = CliRunner().invoke(app, ["diff", str(old_json), str(new_json), "-f", "json"])
    assert d.exit_code == 0, d.output
    data = json.loads(d.stdout)
    assert any(x["state"] == "new" and x["cause"] == "code-change" for x in data["deltas"])
