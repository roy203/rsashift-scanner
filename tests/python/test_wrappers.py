"""Wrapper attribution, literal identifiers and mutation robustness (step07 task-02)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.python.analyzer import PythonAnalyzer
from rsashift.fixtures import expected_markers
from rsashift.models import EvidenceKind, ParamResolution, Primitive, RawDetection, ScanUnit
from rsashift.rules import load_ruleset

MUT = Path(__file__).resolve().parents[1] / "fixtures" / "mutation" / "python"
U = ParamResolution.UNRESOLVED
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\n"


def _scan(src: str) -> list[RawDetection]:
    data = src.encode()
    unit = ScanUnit(path="a.py", kind="source:python", size=len(data), blob_sha="b")
    return list(
        PythonAnalyzer().analyze(unit, data, AnalysisContext(ruleset=load_ruleset())).detections
    )


@pytest.mark.parametrize(
    "name", ["variable", "fstring", "wrapper", "kwargs_dict", "base64_constant"]
)
def test_mutation_operator_never_silent(name: str) -> None:
    src = (MUT / f"{name}.py").read_text()
    got = {(d.location.line, d.rule_id) for d in _scan(src)}
    want = expected_markers(src)
    assert want
    assert want <= got


def test_wrapper_attribution() -> None:
    src = RSA + "def make(k):\n    return rsa.generate_private_key(65537, k)\n\nmake(1024)\n"
    site = [d for d in _scan(src) if d.location.line == 5]
    (d,) = site
    assert d.evidence.kind is EvidenceKind.WRAPPER_CALL
    assert d.params["key_size"] == 1024
    assert d.params["public_exponent"] == 65537
    assert d.evidence.api == "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"


def test_wrapper_keyword_and_default() -> None:
    src = RSA + (
        "def make(e=3, k=2048):\n    return rsa.generate_private_key(e, k)\n\nmake(k=1024)\n"
    )
    (d,) = [d for d in _scan(src) if d.location.line == 5]
    assert d.params == {"public_exponent": 3, "key_size": 1024}


def test_wrapper_selector_filters_strong_algorithms() -> None:
    src = "import hashlib\ndef h(n):\n    return hashlib.new(n)\nh('sha256')\nh('sha1')\n"
    sites = [d for d in _scan(src) if d.evidence.kind is EvidenceKind.WRAPPER_CALL]
    assert [(d.location.line, d.primitive) for d in sites] == [(5, Primitive.SHA1)]


def test_non_forwarding_function_is_not_a_wrapper() -> None:
    src = RSA + "def make(k):\n    return rsa.generate_private_key(65537, 2048)\n\nmake(1024)\n"
    assert [d.location.line for d in _scan(src)] == [3]


def test_imported_call_result_is_unresolved_not_silent() -> None:
    (d,) = _scan("import hashlib\nfrom util import get_name\nhashlib.new(get_name())\n")
    assert d.primitive is Primitive.UNKNOWN
    assert d.evidence.resolution["selector"] is U


def test_imported_call_is_not_a_param_value() -> None:
    (d,) = _scan(RSA + "from cfg import size\nrsa.generate_private_key(65537, size())\n")
    assert "key_size" not in d.params
    assert d.evidence.resolution["key_size"] is U


def test_unresolvable_kwargs_splat_marks_params_unresolved() -> None:
    (d,) = _scan(RSA + "rsa.generate_private_key(65537, **opts)\n")
    assert d.evidence.resolution["key_size"] is U


def test_dict_keys_and_bare_strings_never_match() -> None:
    assert _scan("d = {'md5': 1}\nx = 'sha1'\nprint('RS256', 'AES/ECB')\n") == []


def test_wrapper_site_overriding_default_uses_site_value() -> None:
    """Regression: a call site that passes the argument wins over the default."""
    src = (
        RSA
        + "def make(k=4096):\n    return rsa.generate_private_key(65537, k)\n\nmake(1024)\nmake()\n"
    )
    sites = sorted(
        (d.location.line, d.params.get("key_size"))
        for d in _scan(src)
        if d.evidence.kind is EvidenceKind.WRAPPER_CALL
    )
    assert sites == [(5, 1024), (6, 4096)]
