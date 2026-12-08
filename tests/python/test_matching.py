"""Python API-signature matching (step06 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.python.analyzer import PythonAnalyzer
from rsashift.analyzers.registry import BUILTIN, load_analyzer
from rsashift.cli import app
from rsashift.fixtures import run_rule_fixtures
from rsashift.models import ContextTag, EvidenceKind, Primitive, RawDetection, ScanUnit
from rsashift.rules import load_ruleset

ROOT = Path(__file__).resolve().parents[2]
FAMILIES = (
    "HASHLIB",
    "HMAC",
    "SECRETS",
    "RANDOM",
    "SSL",
    "CRYPTOGRAPHY",
    "PYCRYPTODOME",
    "PYOPENSSL",
    "PARAMIKO",
    "PYJWT",
    "NACL",
    "OQS",
)


def _scan(src: str, path: str = "app.py", tags: tuple[ContextTag, ...] = ()) -> list[RawDetection]:
    data = src.encode()
    unit = ScanUnit(
        path=path, kind="source:python", language="python", tags=tags, size=len(data), blob_sha="b"
    )
    res = PythonAnalyzer().analyze(unit, data, AnalysisContext(ruleset=load_ruleset()))
    return list(res.detections)


def test_registered_as_builtin() -> None:
    assert "python" in BUILTIN
    a = load_analyzer(BUILTIN["python"])
    assert a.id == "python"
    assert "source:python" in a.kinds


@pytest.mark.parametrize("family", FAMILIES)
def test_every_family_has_rules_with_fixtures(family: str) -> None:
    rules = [r for r in load_ruleset().rules if r.id.startswith(f"RS-PY-{family}-")]
    assert rules, family
    for r in rules:
        assert r.tests.positive and r.tests.negative, r.id
        for rel in (*r.tests.positive, *r.tests.negative):
            assert (ROOT / rel).is_file(), rel


def test_all_rule_fixtures_pass() -> None:
    assert run_rule_fixtures(load_ruleset(), ROOT) == []


def test_rules_validate_cli_runs_fixtures() -> None:
    res = CliRunner().invoke(app, ["rules", "validate", "--fixtures-root", str(ROOT)])
    assert res.exit_code == 0, res.output
    assert "rules valid" in res.output


def test_location_symbol_evidence_and_tags() -> None:
    src = "import hashlib\n\nclass C:\n    def f(self):\n        return  hashlib.md5(b'x')\n"
    (d,) = _scan(src, tags=(ContextTag.TEST,))
    assert d.rule_id == "RS-PY-HASHLIB-MD5"
    assert (d.location.line, d.location.column, d.location.end_line) == (5, 17, 5)
    assert d.symbol == "C.f"
    assert d.evidence.api == "hashlib.md5"
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_UNRESOLVED
    assert d.context_tags == (ContextTag.TEST,)
    assert d.primitive is Primitive.MD5
    assert d.analyzer_id == "python"


def test_alias_import_matches() -> None:
    (d,) = _scan("from hashlib import md5 as h\nh()\n")
    assert d.rule_id == "RS-PY-HASHLIB-MD5"


def test_relative_shadowing_module_not_matched() -> None:
    assert _scan("from . import hashlib\nhashlib.md5()\n") == []
    assert _scan("from .hashlib import md5\nmd5()\n") == []


def test_local_rebinding_not_matched() -> None:
    assert _scan("import hashlib\nhashlib = object()\nhashlib.md5()\n") == []


def test_literal_arg_value_override() -> None:
    (d,) = _scan("import hashlib\nhashlib.new('MD5')\n")
    assert d.primitive is Primitive.MD5
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_LITERAL
    assert _scan("import hashlib\nhashlib.new('sha256')\n") == []


def test_non_literal_arg_value_is_unknown_not_guessed() -> None:
    (d,) = _scan("import hashlib\nhashlib.new(name)\n")
    assert d.primitive is Primitive.UNKNOWN
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_UNRESOLVED


def test_dynamic_getattr_is_insufficient_evidence() -> None:
    (d,) = _scan("import hashlib\ngetattr(hashlib, algo)()\n")
    assert d.rule_id == "RS-PY-DYNAMIC-ACCESS"
    assert d.evidence.kind is EvidenceKind.STRING_LITERAL
    assert d.primitive is Primitive.UNKNOWN


def test_literal_getattr_resolves() -> None:
    (d,) = _scan("import hashlib\ngetattr(hashlib, 'md5')()\n")
    assert d.rule_id == "RS-PY-HASHLIB-MD5"


def test_attribute_rule_matches_constant_reference() -> None:
    ds = _scan("import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n")
    assert {d.rule_id for d in ds} == {"RS-PY-SSL-CONTEXT", "RS-PY-SSL-LEGACY-PROTOCOL"}


def test_syntax_errors_counted() -> None:
    data = b"import hashlib\nx = = 1\nhashlib.md5()\n"
    unit = ScanUnit(path="a.py", kind="source:python", size=len(data), blob_sha="b")
    res = PythonAnalyzer().analyze(unit, data, AnalysisContext(ruleset=load_ruleset()))
    assert res.parse_errors >= 1
    assert [d.rule_id for d in res.detections] == ["RS-PY-HASHLIB-MD5"]
