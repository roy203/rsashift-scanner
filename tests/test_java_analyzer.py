"""Java analyzer: imports, constants, transformations and JCA/JSSE/BouncyCastle (step28 task-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift import scan
from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.java.analyzer import JavaAnalyzer
from rsashift.models import RawDetection, Report, ScanUnit
from rsashift.rules import load_ruleset

HEADER = "import javax.crypto.*;\nimport java.security.*;\nimport javax.net.ssl.SSLContext;\n"


def _detect(body: str, header: str = HEADER) -> list[RawDetection]:
    src = f"{header}class T {{\n{body}\n}}\n".encode()
    unit = ScanUnit(path="T.java", kind="source:java", language="java", size=len(src), blob_sha="")
    res = JavaAnalyzer().analyze(unit, src, AnalysisContext(ruleset=load_ruleset(None)))
    assert res.parse_errors == 0
    return list(res.detections)


def _scan(tmp_path: Path, body: str) -> Report:
    (tmp_path / "T.java").write_text(f"{HEADER}class T {{\n{body}\n}}\n")
    return scan(str(tmp_path), now="2026-06-01T00:00:00Z")


def test_ecb_transformation_is_very_high_confidence_misuse(tmp_path: Path) -> None:
    r = _scan(
        tmp_path,
        'void f() throws Exception { Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); }',
    )
    ecb = [f for f in r.body.findings if f.title == "ECB block cipher mode"]
    assert len(ecb) == 1
    assert ecb[0].confidence.value == "very-high"
    asset = next(a for a in r.body.inventory if a.primitive.value == "AES")
    assert asset.params["mode"] == "ECB" and asset.params["padding"] == "PKCS5"


def test_static_final_key_size_resolved_as_constant() -> None:
    dets = _detect(
        "static final int SIZE = 1024;\n"
        "void f() throws Exception {\n"
        '  KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");\n'
        "  kpg.initialize(SIZE); }"
    )
    (d,) = dets
    assert d.primitive.value == "RSA" and d.params["key_size"] == 1024
    assert d.evidence.resolution["key_size"].value == "constant"
    assert d.evidence.kind.value == "resolved-call+constant-args"


def test_parameter_spec_curve_and_rsa_spec() -> None:
    dets = _detect(
        'void f() throws Exception {\n KeyPairGenerator a = KeyPairGenerator.getInstance("EC");\n'
        ' a.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));\n'
        ' KeyPairGenerator b = KeyPairGenerator.getInstance("RSA");\n'
        " b.initialize(new java.security.spec.RSAKeyGenParameterSpec(3072, null)); }"
    )
    by = {d.primitive.value: d for d in dets}
    assert by["EC"].params["curve"] == "secp256r1" and "key_size" not in by["EC"].params
    assert by["RSA"].params["key_size"] == 3072


@pytest.mark.parametrize(
    ("call", "primitive", "params"),
    [
        ('Cipher.getInstance("AES")', "AES", {"mode": "ECB"}),  # provider default is ECB
        ('Cipher.getInstance("AES/GCM/NoPadding")', "AES", {"mode": "GCM", "padding": "none"}),
        ('Cipher.getInstance("DESede/CBC/PKCS5Padding")', "3DES", {"mode": "CBC"}),
        ('Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")', "RSA", {"padding": "OAEP"}),
        ('MessageDigest.getInstance("SHA-512/256")', "SHA-2", {}),
        ('MessageDigest.getInstance("MD5")', "MD5", {}),
        ('Signature.getInstance("SHA1withRSA")', "RSA", {"hash": "SHA-1"}),
        ('KeyAgreement.getInstance("ECDH")', "EC", {}),
        ('SSLContext.getInstance("TLSv1")', "TLS", {"protocol_version": "legacy"}),
        ("new SecureRandom()", "CSPRNG", {}),
        ("new java.util.Random()", "PRNG", {}),
        ('Mac.getInstance("HmacSHA1")', "HMAC", {"hash": "SHA-1"}),
    ],
)
def test_api_matching(call: str, primitive: str, params: dict[str, object]) -> None:
    dets = _detect(f"void f() throws Exception {{ Object o = {call}; }}")
    assert [d.primitive.value for d in dets] == [primitive]
    for k, v in params.items():
        assert dets[0].params.get(k) == v
    if primitive == "RSA" and "padding" in params:
        assert "mode" not in dets[0].params  # RSA/ECB is not a block mode


def test_fully_qualified_and_single_type_imports() -> None:
    assert _detect(
        'void f() throws Exception { javax.crypto.Cipher.getInstance("DES"); }', header=""
    )
    assert _detect(
        'void f() throws Exception { Cipher.getInstance("DES"); }',
        header="import javax.crypto.Cipher;\n",
    )


def test_unrelated_class_with_same_name_is_ignored() -> None:
    assert (
        _detect('void f() { Cipher.getInstance("DES"); }', header="import com.acme.Cipher;\n") == []
    )
    assert _detect('void f() { Cipher.getInstance("DES"); }', header="") == []


def test_branch_assigned_local_reports_each_possible_value() -> None:
    dets = _detect(
        'void f(boolean b) throws Exception { String t = "AES/ECB/NoPadding";\n'
        ' if (b) { t = "AES/GCM/NoPadding"; }\n Cipher.getInstance(t); }'
    )
    assert sorted(d.params.get("mode") for d in dets) == ["ECB", "GCM"]
    assert all(d.evidence.resolution["selector"].value == "constant" for d in dets)


def test_unconditional_overwrite_or_later_assignment_stays_unresolved() -> None:
    overwrite = _detect(
        'void f() throws Exception { String t = "AES/ECB/NoPadding";\n'
        ' t = "AES/GCM/NoPadding";\n Cipher.getInstance(t); }'
    )
    later = _detect(
        'void f(boolean b) throws Exception { String t = "AES/GCM/NoPadding";\n'
        ' Cipher.getInstance(t);\n if (b) { t = "AES/ECB/NoPadding"; } }'
    )
    (d,) = overwrite
    assert d.evidence.resolution["selector"].value == "unresolved" and "mode" not in d.params
    (e,) = later  # the ECB assignment comes after the use
    assert e.params.get("mode") == "GCM"


def test_assignment_later_in_a_loop_keeps_the_local_unresolved() -> None:
    (d,) = _detect(
        'void f(boolean b) throws Exception { String t = "AES/GCM/NoPadding";\n'
        " for (int i = 0; i < 2; i++) { Cipher.getInstance(t);\n"
        ' if (b) { t = "AES/ECB/NoPadding"; } } }'
    )
    assert d.evidence.resolution["selector"].value == "unresolved" and "mode" not in d.params


def test_ternary_selector_reports_both_branches() -> None:
    dets = _detect(
        "void f(boolean b) throws Exception {\n"
        ' Cipher.getInstance(b ? "AES/ECB/PKCS5Padding" : "AES/GCM/NoPadding"); }'
    )
    assert sorted(d.params.get("mode") for d in dets) == ["ECB", "GCM"]


def test_private_method_parameter_resolves_when_all_calls_agree() -> None:
    src = (
        "KeyPair a() throws Exception { return make(1024); }\n"
        "KeyPair b() throws Exception { return make(1024); }\n"
        "private KeyPair make(int bits) throws Exception {\n"
        ' KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\n'
        " k.initialize(bits); return k.generateKeyPair(); }"
    )
    (d,) = _detect(src)
    assert d.params.get("key_size") == 1024
    assert d.evidence.resolution["key_size"].value == "constant"


@pytest.mark.parametrize(
    "variant",
    [
        "KeyPair c() throws Exception { return make(2048); }",  # calls disagree
        "java.util.function.IntFunction<KeyPair> r = this::make;",  # escapes
    ],
)
def test_private_parameter_unresolved_when_calls_disagree_or_escape(variant: str) -> None:
    src = (
        "KeyPair a() throws Exception { return make(1024); }\n" + variant + "\n"
        "private KeyPair make(int bits) throws Exception {\n"
        ' KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\n'
        " k.initialize(bits); return k.generateKeyPair(); }"
    )
    (d,) = _detect(src)
    assert "key_size" not in d.params


def test_non_private_method_parameter_is_not_resolved() -> None:
    """Package-private and public methods can be called from other files."""
    src = (
        "KeyPair a() throws Exception { return make(1024); }\n"
        "KeyPair make(int bits) throws Exception {\n"
        ' KeyPairGenerator k = KeyPairGenerator.getInstance("RSA");\n'
        " k.initialize(bits); return k.generateKeyPair(); }"
    )
    (d,) = _detect(src)
    assert "key_size" not in d.params


def test_pbekeyspec_iterations_reach_the_key_factory() -> None:
    dets = _detect(
        "byte[] d(char[] pw, byte[] salt) throws Exception {\n"
        " PBEKeySpec spec = new PBEKeySpec(pw, salt, 1000, 256);\n"
        ' SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");\n'
        " return f.generateSecret(spec).getEncoded(); }"
    )
    (d,) = dets
    assert d.params.get("iterations") == 1000


def test_field_constant_via_class_qualifier_and_concat() -> None:
    dets = _detect(
        'static final String ALG = "AES"; static final String T = ALG + "/ECB/" + "NoPadding";\n'
        "void f() throws Exception { Cipher.getInstance(T.T); Cipher.getInstance(T); }"
    )
    assert [d.params.get("mode") for d in dets] == ["ECB", "ECB"]


def test_static_iv_presence_only() -> None:
    dets = _detect(
        'void f(Key k) throws Exception { Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
        " c.init(Cipher.ENCRYPT_MODE, k,\n"
        '   new javax.crypto.spec.IvParameterSpec("0123456789abcdef".getBytes())); }'
    )
    (d,) = dets
    assert d.params["static_iv"] == "static"
    assert "0123456789abcdef" not in str(d.params)


def test_bouncycastle_provider_is_inventoried() -> None:
    dets = _detect(
        "void f() {\n"
        "  Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()); }"
    )
    assert [(d.asset_type.value, d.library) for d in dets] == [("library", "bouncycastle")]


def test_inline_suppression_line_comment(tmp_path: Path) -> None:
    r = _scan(
        tmp_path,
        "void f() throws Exception {\n"
        '  // rsashift: ignore MU-001 reason="test vector"\n'
        '  Cipher.getInstance("AES/ECB/NoPadding");\n}',
    )
    ecb = next(f for f in r.body.findings if f.policy_id == "MU-001")
    assert ecb.suppression is not None and ecb.suppression.status == "accepted"


def test_coverage_counts_java_as_supported(tmp_path: Path) -> None:
    r = _scan(tmp_path, "void f() {}")
    assert r.body.coverage.by_class["source:java"].files == 1
    assert "unsupported" not in r.body.coverage.by_class


def test_gcm_spec_uses_iv_argument_and_filled_arrays_are_not_static() -> None:
    dets = _detect(
        "void f(Key k) throws Exception {\n"
        "  byte[] iv = new byte[12];\n"
        "  new SecureRandom().nextBytes(iv);\n"
        '  Cipher c = Cipher.getInstance("AES/GCM/NoPadding");\n'
        "  c.init(Cipher.ENCRYPT_MODE, k, new javax.crypto.spec.GCMParameterSpec(128, iv)); }"
    )
    gcm = next(d for d in dets if d.primitive.value == "AES")
    assert "static_iv" not in gcm.params


def test_zero_iv_field_never_filled_is_static() -> None:
    dets = _detect(
        "private static final byte[] IV = new byte[16];\n"
        "void f(Key k) throws Exception {\n"
        '  Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
        "  c.init(Cipher.ENCRYPT_MODE, k, new javax.crypto.spec.IvParameterSpec(IV)); }"
    )
    assert dets[0].params["static_iv"] == "static"


def test_unknown_parameter_spec_is_unresolved() -> None:
    dets = _detect(
        "void f(Key k) throws Exception {\n"
        '  Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
        "  c.init(Cipher.ENCRYPT_MODE, k, new com.acme.CustomParameterSpec(7)); }"
    )
    assert "static_iv" not in dets[0].params
