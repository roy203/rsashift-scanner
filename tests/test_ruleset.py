import json
import pathlib

import pytest
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.errors import PolicyError
from rsashift.rules import load_ruleset, rule_json_schema, validate_ruleset

ROOT = pathlib.Path(__file__).resolve().parents[1]

GOOD = """
rules:
  - id: RS-PY-TEST-ONE
    title: Example
    analyzers: [python]
    match:
      calls: [hashlib.md5]
    asset:
      asset_type: algorithm
      primitive: MD5
      functions: [hash]
    cwe: [CWE-328]
    tests:
      positive: [pos.py]
      negative: [neg.py]
"""


def _rs(tmp: pathlib.Path, body: str, version: str = "2026.12.0") -> pathlib.Path:
    (tmp / "rules").mkdir(parents=True, exist_ok=True)
    (tmp / "VERSION").write_text(version + "\n")
    (tmp / "rules" / "a.yml").write_text(body)
    return tmp


def test_load_valid(tmp_path: pathlib.Path) -> None:
    rs = load_ruleset(_rs(tmp_path, GOOD))
    assert rs.version == "2026.12.0"
    assert [r.id for r in rs.rules] == ["RS-PY-TEST-ONE"]
    assert rs.rules[0].match.calls == ("hashlib.md5",)


def test_missing_id_names_file_and_field(tmp_path: pathlib.Path) -> None:
    with pytest.raises(PolicyError) as ei:
        load_ruleset(_rs(tmp_path, GOOD.replace("  - id: RS-PY-TEST-ONE\n    title", "  - title")))
    assert "a.yml" in str(ei.value) and "id" in str(ei.value)


def test_duplicate_ids(tmp_path: pathlib.Path) -> None:
    root = _rs(tmp_path, GOOD)
    (root / "rules" / "b.yml").write_text(GOOD)
    with pytest.raises(PolicyError, match="duplicate rule id"):
        load_ruleset(root)


def test_unsafe_yaml_rejected(tmp_path: pathlib.Path) -> None:
    with pytest.raises(PolicyError):
        load_ruleset(_rs(tmp_path, "rules: !!python/object/apply:os.system ['true']\n"))


def test_bad_version(tmp_path: pathlib.Path) -> None:
    with pytest.raises(PolicyError, match="VERSION"):
        load_ruleset(_rs(tmp_path, GOOD, version="latest"))


def test_validate_reports_missing_fixtures(tmp_path: pathlib.Path) -> None:
    rs = load_ruleset(_rs(tmp_path, GOOD))
    errors = validate_ruleset(rs, fixtures_root=tmp_path)
    assert any("pos.py" in e for e in errors)


def test_shipped_ruleset_valid() -> None:
    rs = load_ruleset()
    assert rs.version
    assert validate_ruleset(rs, fixtures_root=ROOT) == []


def test_every_rule_has_fixtures() -> None:
    for rule in load_ruleset().rules:
        assert rule.tests.positive and rule.tests.negative, rule.id


def test_rule_schema_committed() -> None:
    committed = (ROOT / "schemas" / "rule-1.json").read_text()
    assert committed == json.dumps(rule_json_schema(), indent=2, sort_keys=True) + "\n"


def test_cli_rules_validate_and_list(tmp_path: pathlib.Path) -> None:
    r = CliRunner().invoke(app, ["rules", "validate"])
    assert r.exit_code == 0, r.output
    r = CliRunner().invoke(
        app, ["rules", "validate", "--ruleset", str(_rs(tmp_path, "rules: [{}]"))]
    )
    assert r.exit_code == 3
    r = CliRunner().invoke(app, ["rules", "list"])
    assert r.exit_code == 0


def test_engine_stamps_ruleset_version() -> None:
    from rsashift.engine import ScanConfig, scan

    rep = scan(str(ROOT / "tests" / "fixtures" / "basic"), ScanConfig())
    assert rep.metadata.ruleset_version == load_ruleset().version
