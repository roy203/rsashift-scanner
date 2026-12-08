"""Constant propagation for call arguments (step07 task-01)."""

from __future__ import annotations

import pytest

from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.python.analyzer import PythonAnalyzer
from rsashift.analyzers.python.parse import iter_nodes, parse
from rsashift.analyzers.python.resolve import ModuleScope
from rsashift.analyzers.python.values import ValueResolver
from rsashift.models import EvidenceKind, ParamResolution, RawDetection, ScanUnit
from rsashift.rules import load_ruleset

L, C, U = ParamResolution.LITERAL, ParamResolution.CONSTANT, ParamResolution.UNRESOLVED
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
EC = "from cryptography.hazmat.primitives.asymmetric import ec\n"


def _scan(src: str) -> list[RawDetection]:
    data = src.encode()
    unit = ScanUnit(path="a.py", kind="source:python", size=len(data), blob_sha="b")
    res = PythonAnalyzer().analyze(unit, data, AnalysisContext(ruleset=load_ruleset()))
    return list(res.detections)


def _value(src: str) -> tuple[object, ParamResolution]:
    """Resolve the first argument of the last call ``use(...)`` in src."""
    tree = parse(src.encode())
    scope = ModuleScope.build(tree.root_node)
    vr = ValueResolver(tree.root_node, scope)
    call = [
        n
        for n in iter_nodes(tree.root_node)
        if n.type == "call" and n.child_by_field_name("function").text == b"use"
    ][-1]
    arg = call.child_by_field_name("arguments").named_children[0]
    return vr.resolve(arg)


@pytest.mark.parametrize(
    ("src", "value", "status"),
    [
        ("use(1024)", 1024, L),
        ("use('md5')", "md5", L),
        ("use(True)", True, L),
        ("use(None)", None, L),
        ("use(-3)", -3, L),
        ("use(1024 * 2)", 2048, L),
        ("use((512 + 512) * 2)", 2048, L),
        ("use(1 << 11)", 2048, L),
        ("K = 1024\nuse(K)", 1024, C),
        ("K = 512\nB = K * 4\nuse(B)", 2048, C),
        ("def f():\n    k = 3072\n    use(k)", 3072, C),
        ("K = 1\ndef f():\n    K = 2\n    use(K)", 2, C),
        ("def f(bits=2048):\n    use(bits)", None, U),
        ("K = 1024\nK = 2048\nuse(K)", None, U),
        ("K = 1024\nK += 1\nuse(K)", None, U),
        ("for K in range(3):\n    pass\nuse(K)", None, U),
        ("def f(bits):\n    use(bits)", None, U),
        ("use(n)", None, U),
        ("use(f(1))", None, U),
        ("use('a' * 10**9)", None, U),
        ("use(b'0' * 16)", "0" * 16, L),
        ("use(4 * 'ab')", "abababab", L),
        ("use('a' * -1)", None, U),
        ("A = B\nB = A\nuse(A)", None, U),
        (
            "from cryptography.hazmat.primitives import hashes\nuse(hashes.SHA1())",
            "cryptography.hazmat.primitives.hashes.SHA1",
            L,
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric import ec\nC = ec.SECP256R1\nuse(C)",
            "cryptography.hazmat.primitives.asymmetric.ec.SECP256R1",
            C,
        ),
    ],
)
def test_resolution_patterns(src: str, value: object, status: ParamResolution) -> None:
    v, s = _value(src)
    assert s is status
    if status is not U:
        assert v == value


def test_literal_and_constant_key_size() -> None:
    (d,) = _scan(RSA + "KEY_SIZE = 1024\nrsa.generate_private_key(65537, KEY_SIZE)\n")
    assert d.params["key_size"] == 1024
    assert d.params["public_exponent"] == 65537
    assert d.evidence.resolution == {"key_size": C, "public_exponent": L}
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_CONSTANT


def test_all_literal_upgrades_evidence() -> None:
    (d,) = _scan(RSA + "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    assert d.params == {"public_exponent": 65537, "key_size": 2048}
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_LITERAL


def test_conflicting_bindings_unresolved() -> None:
    (d,) = _scan(RSA + "S = 1024\nS = 4096\nrsa.generate_private_key(65537, S)\n")
    assert "key_size" not in d.params
    assert d.evidence.resolution["key_size"] is U
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_UNRESOLVED


def test_object_parameter_mapped() -> None:
    src = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
        "PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=b's', iterations=1000)\n"
    )
    (d,) = [x for x in _scan(src) if x.rule_id == "RS-PY-CRYPTOGRAPHY-PBKDF2"]
    assert d.params["hash"] == "SHA-1"
    assert d.params["iterations"] == 1000
    assert d.evidence.resolution["hash"] is L


def test_curve_mapping() -> None:
    src = EC + "ec.generate_private_key(ec.SECP384R1())\n"
    (d,) = _scan(src)
    assert d.params["curve"] == "P-384"


def test_unmapped_object_is_unresolved() -> None:
    src = EC + "ec.generate_private_key(make())\n"
    (d,) = _scan(src)
    assert "curve" not in d.params
    assert d.evidence.resolution["curve"] is U


def test_parameter_default_is_not_reported_as_constant() -> None:
    """Regression: callers can override a default, so it must not look resolved."""
    src = RSA + "def make(bits=4096):\n    return rsa.generate_private_key(65537, bits)\n"
    (d,) = _scan(src)
    assert "key_size" not in d.params
    assert d.evidence.resolution["key_size"] is U
    assert d.evidence.kind is EvidenceKind.RESOLVED_CALL_UNRESOLVED
