"""Benchmark corpus tiers and mutation generator (step17 task-02)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from bench.harness import run, tier1_rule_cases
from bench.mutate import OPERATORS, apply_operator, mutation_outcomes

BENCH = Path(__file__).parent.parent / "bench"
RULE_FIXTURES = Path(__file__).parent / "fixtures" / "rules" / "python"


def test_operators_declared() -> None:
    assert set(OPERATORS) == {
        "variable-indirection", "f-string", "kwargs-dict", "wrapper", "alias-import",
    }  # fmt: skip


def test_variable_indirection_rewrites_literal() -> None:
    src = 'import hashlib\nhashlib.new("md5")\n'
    out = apply_operator("variable-indirection", src, 2)
    assert out is not None
    text, line = out
    assert '"md5"' not in text.splitlines()[line - 1]
    compile(text, "m.py", "exec")


def test_kwargs_dict_rewrites_keywords() -> None:
    src = "from x import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
    text, line = apply_operator("kwargs-dict", src, 2) or ("", 0)
    assert "**{" in text.splitlines()[line - 1]
    compile(text, "m.py", "exec")


def test_alias_import_rewrites_module() -> None:
    src = "import hashlib\nhashlib.md5(b'x')\n"
    text, line = apply_operator("alias-import", src, 2) or ("", 0)
    assert "hashlib.md5" not in text and line == 2
    compile(text, "m.py", "exec")


def test_operator_not_applicable_returns_none() -> None:
    assert apply_operator("kwargs-dict", "import hashlib\nhashlib.md5(b'x')\n", 2) is None


@pytest.mark.parametrize("fixture", sorted(RULE_FIXTURES.glob("*_pos.py")), ids=lambda p: p.stem)
def test_no_mutation_silently_missed(fixture: Path) -> None:
    missed = [o for o in mutation_outcomes(fixture) if o.outcome == "missed"]
    assert not missed, missed


def test_tier1_cases_from_rule_fixtures() -> None:
    cases = tier1_rule_cases(RULE_FIXTURES)
    assert len(cases) >= 20
    assert any(c.expected for c in cases)


def test_tier2_has_thirty_cases_with_cwe_coverage() -> None:
    cases = sorted((BENCH / "corpus" / "tier2").glob("*/expected.yml"))
    assert len(cases) >= 30
    cwes = {str(c) for p in cases for c in (yaml.safe_load(p.read_text()).get("cwe") or [])}
    for want in ("CWE-327", "CWE-328", "CWE-326", "CWE-330", "CWE-338", "CWE-321",
                 "CWE-798", "CWE-759", "CWE-916"):  # fmt: skip
        assert want in cwes, want
    assert (BENCH / "corpus" / "tier2" / "ATTRIBUTION.md").is_file()


def test_tier3_manifest_pending() -> None:
    m = yaml.safe_load((BENCH / "corpus" / "tier3" / "manifest.yml").read_text())
    assert m["labelling"] == "PENDING"
    assert m["repositories"]
    for repo in m["repositories"]:
        assert repo["licence"] and repo["url"].startswith("https://")
        # A pin is a full SHA, or explicitly pending; never a branch or tag name.
        commit = repo["commit"]
        assert (commit is None and repo["pin"] == "PENDING") or (
            isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)
        )


def test_full_run_reports_tiers(tmp_path: Path) -> None:
    res = run(BENCH / "corpus", out_dir=tmp_path)
    assert {"tier1", "tier2", "tier4"} <= set(res["tiers"])
    assert "tier3" in res["pending"]
