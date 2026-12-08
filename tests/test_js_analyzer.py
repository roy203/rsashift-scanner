"""JS/TS analyzer: imports, constants, Node crypto, WebCrypto and libraries (step29 task-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift import scan
from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.javascript.analyzer import JsAnalyzer
from rsashift.models import RawDetection, Report, ScanUnit
from rsashift.rules import load_ruleset


def _detect(src: str, path: str = "a.js") -> list[RawDetection]:
    data = src.encode()
    lang = "typescript" if path.endswith((".ts", ".tsx")) else "javascript"
    unit = ScanUnit(path=path, kind=f"source:{lang}", language=lang, size=len(data), blob_sha="")
    res = JsAnalyzer().analyze(unit, data, AnalysisContext(ruleset=load_ruleset(None)))
    assert res.parse_errors == 0, src
    return list(res.detections)


def _scan(tmp_path: Path, name: str, src: str) -> Report:
    (tmp_path / name).write_text(src)
    return scan(str(tmp_path), now="2026-06-01T00:00:00Z")


def test_ecb_finding(tmp_path: Path) -> None:
    r = _scan(
        tmp_path,
        "a.js",
        "const crypto = require('crypto');\ncrypto.createCipheriv('aes-128-ecb', k, null);\n",
    )
    assert [f.policy_id for f in r.body.findings if f.policy_id == "MU-001"] == ["MU-001"]
    asset = next(a for a in r.body.inventory if a.primitive.value == "AES")
    assert asset.params["mode"] == "ECB" and asset.params["key_size"] == 128


def test_webcrypto_rsa_oaep_is_key_establishment_with_pq001(tmp_path: Path) -> None:
    r = _scan(
        tmp_path,
        "k.ts",
        "export async function mk(): Promise<CryptoKeyPair> {\n"
        "  return crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048,"
        " publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },"
        " true, ['encrypt', 'decrypt']);\n}\n",
    )
    rsa = next(a for a in r.body.inventory if a.primitive.value == "RSA")
    assert rsa.params["key_size"] == 2048
    assert "key-establishment" in [f.value for f in rsa.functions]
    assert any(f.policy_id == "PQ-001" for f in r.body.findings)


@pytest.mark.parametrize(
    ("src", "primitive", "params"),
    [
        ("import { createHash } from 'node:crypto';\ncreateHash('md5');", "MD5", {}),
        ("const { createHash: h } = require('crypto');\nh('sha1');", "SHA-1", {}),
        ("import * as c from 'crypto';\nc.createHmac('sha1', k);", "HMAC", {"hash": "SHA-1"}),
        ("require('crypto').createCipheriv('des-ede3-cbc', k, iv);", "3DES", {"mode": "CBC"}),
        (
            "const c = require('crypto');\nc.generateKeyPairSync('rsa', { modulusLength: 1024 });",
            "RSA",
            {"key_size": 1024},
        ),
        (
            "const c = require('crypto');\n"
            "c.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });",
            "EC",
            {"curve": "prime256v1"},
        ),
        (
            "const c = require('crypto');\nc.pbkdf2Sync(pw, salt, 1000, 32, 'sha1');",
            "PBKDF2",
            {"iterations": 1000, "hash": "SHA-1"},
        ),
        ("Math.random();", "PRNG", {}),
        ("window.crypto.getRandomValues(buf);", "CSPRNG", {}),
        (
            "const tls = require('tls');\ntls.connect({ host: h, minVersion: 'TLSv1' });",
            "TLS",
            {"protocol_version": "legacy"},
        ),
        ("const s = globalThis.crypto.subtle;\ns.digest('SHA-1', data);", "SHA-1", {}),
        (
            "crypto.subtle.importKey('raw', k, { name: 'AES-CBC' }, false, ['encrypt']);",
            "AES",
            {"mode": "CBC"},
        ),
        (
            "import jwt from 'jsonwebtoken';\njwt.sign(p, key, { algorithm: 'HS256' });",
            "JWT",
            {"jwt_alg": "HS256"},
        ),
        ("const bcrypt = require('bcryptjs');\nbcrypt.hashSync(pw, 10);", "bcrypt", {}),
        (
            "import forge from 'node-forge';\nforge.cipher.createCipher('AES-ECB', key);",
            "AES",
            {"mode": "ECB"},
        ),
        (
            "const forge = require('node-forge');\nforge.pki.rsa.generateKeyPair({ bits: 1024 });",
            "RSA",
            {"key_size": 1024},
        ),
        ("const nacl = require('tweetnacl');\nnacl.sign.keyPair();", "EdDSA", {}),
        ("import { ed25519 } from '@noble/curves/ed25519';\ned25519.sign(m, sk);", "EdDSA", {}),
        (
            "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\n"
            "ml_kem768.encapsulate(pk);",
            "ML-KEM",
            {},
        ),
        ("import { sha1 } from '@noble/hashes/legacy';\nsha1(data);", "SHA-1", {}),
    ],
)
def test_api_matching(src: str, primitive: str, params: dict[str, object]) -> None:
    dets = _detect(src)
    assert [d.primitive.value for d in dets] == [primitive], src
    for k, v in params.items():
        assert dets[0].params.get(k) == v, (src, k)


def test_constants_templates_and_objects() -> None:
    src = (
        "const crypto = require('crypto');\n"
        "const MODE = 'ecb';\n"
        "const ALG = `aes-256-${MODE}`;\n"
        "const OPTS = { modulusLength: 1024 } as const;\n"
        "crypto.createCipheriv(ALG, k, null);\n"
        "crypto.generateKeyPairSync('rsa', OPTS);\n"
    )
    dets = _detect(src, "a.ts")
    by = {d.primitive.value: d for d in dets}
    assert (
        by["AES"].params["mode"] == "ECB"
        and by["AES"].evidence.resolution["selector"].value == "constant"
    )
    assert by["RSA"].params["key_size"] == 1024


def test_reassigned_let_is_unresolved() -> None:
    dets = _detect(
        "const crypto = require('crypto');\nlet a = 'aes-128-ecb';\nif (x) { a = 'aes-128-gcm'; }\n"
        "crypto.createCipheriv(a, k, iv);\n"
    )
    assert dets[0].evidence.resolution["selector"].value == "unresolved"
    assert "mode" not in dets[0].params


def test_static_iv_presence_only() -> None:
    dets = _detect(
        "const crypto = require('crypto');\n"
        "crypto.createCipheriv('aes-256-cbc', k, Buffer.from('0123456789abcdef'));\n"
        "crypto.createCipheriv('aes-256-cbc', k, crypto.randomBytes(16));\n"
    )
    assert dets[0].params.get("static_iv") == "static" and "0123456789" not in str(dets[0].params)
    assert "static_iv" not in dets[1].params


def test_unrelated_module_and_shadowing_ignored() -> None:
    assert _detect("const crypto = require('./my-crypto');\ncrypto.createHash('md5');") == []
    assert (
        _detect("function f(crypto) { return crypto.createCipheriv('aes-128-ecb', k, null); }")
        == []
    )


def test_tsx_and_jsx_parse() -> None:
    assert _detect("const x = <div>{Math.random()}</div>;\n", "a.jsx")
    assert _detect("export const C = () => <b>{Math.random()}</b>;\n", "a.tsx")


def test_inline_suppression(tmp_path: Path) -> None:
    r = _scan(
        tmp_path,
        "a.js",
        "const crypto = require('crypto');\n"
        '// rsashift: ignore MU-001 reason="interop test vector"\n'
        "crypto.createCipheriv('aes-128-ecb', k, null);\n",
    )
    f = next(f for f in r.body.findings if f.policy_id == "MU-001")
    assert f.suppression is not None and f.suppression.status == "accepted"


def test_coverage_and_minified_exclusion(tmp_path: Path) -> None:
    (tmp_path / "app.ts").write_text("export const x = 1;\n")
    (tmp_path / "bundle.js").write_text("var a=" + "1+" * 4000 + "1;" * 2 + "\n")
    r = scan(str(tmp_path))
    cov = r.body.coverage
    assert cov.by_class["source:typescript"].files == 1
    assert any(s.reason == "minified" and s.files == 1 for s in cov.skipped)
    assert "source:javascript" not in cov.by_class  # the bundle was not analysed


# --------------------------------------------------------------------------- recall gaps (QA)
H = "const crypto = require('crypto');\n"


def _by_rule(dets: list[RawDetection], rid: str) -> list[RawDetection]:
    return [d for d in dets if d.rule_id == rid]


def test_zero_iv_passed_to_cipher_is_static() -> None:
    src = H + "const IV = Buffer.alloc(16);\ncrypto.createCipheriv('aes-256-cbc', k, IV);\n"
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-CIPHER")
    assert d.params.get("static_iv") == "static"


@pytest.mark.parametrize(
    "fill",
    [
        "crypto.randomFillSync(IV);",
        "IV.fill(7);",
        "IV.set(other);",
        "src.copy(IV);",
        "IV[0] = 1;",
    ],
)
def test_zero_iv_written_elsewhere_is_not_static(fill: str) -> None:
    src = (
        H + f"const IV = Buffer.alloc(16);\n{fill}\ncrypto.createCipheriv('aes-256-cbc', k, IV);\n"
    )
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-CIPHER")
    assert "static_iv" not in d.params


def test_conditional_algorithm_reports_each_constant_branch() -> None:
    src = H + (
        "function enc(legacy, k, iv) {\n"
        "  const alg = legacy ? 'aes-128-ecb' : 'aes-128-gcm';\n"
        "  return crypto.createCipheriv(alg, k, iv);\n"
        "}\n"
    )
    dets = _by_rule(_detect(src), "RS-JS-NODE-CIPHER")
    assert sorted(str(d.params.get("mode")) for d in dets) == ["ECB", "GCM"]
    assert all(d.location.line == 4 for d in dets)
    assert all(d.evidence.resolution["selector"].value == "constant" for d in dets)


def test_conditional_with_unknown_branch_stays_unresolved() -> None:
    src = H + "crypto.createCipheriv(x ? 'aes-128-ecb' : userAlg, k, iv);\n"
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-CIPHER")
    assert "mode" not in d.params
    assert d.evidence.kind.value == "resolved-call+unresolved-args"


def test_parameter_resolved_when_every_call_site_agrees() -> None:
    src = H + (
        "function make(bits) {\n"
        "  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n"
        "}\n"
        "const a = make(1024);\nconst b = make(1024);\n"
    )
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-KEYPAIR")
    assert d.params.get("key_size") == 1024
    assert d.evidence.kind.value == "resolved-call+constant-args"


@pytest.mark.parametrize(
    "callers",
    [
        "make(1024);\nmake(4096);\n",  # disagreeing call sites
        "make(1024);\nmodule.exports = make;\n",  # escapes: unknown callers
        "make(1024);\nsetTimeout(make, 1);\n",  # passed as a value
        "",  # never called
        "make(n);\n",  # unresolved argument
    ],
)
def test_parameter_not_resolved_when_callers_unknown(callers: str) -> None:
    src = H + (
        "function make(bits) {\n"
        "  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n"
        "}\n" + callers
    )
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-KEYPAIR")
    assert "key_size" not in d.params


def test_exported_function_parameter_not_resolved() -> None:
    src = H + (
        "export function make(bits) {\n"
        "  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n"
        "}\nmake(1024);\n"
    )
    (d,) = _by_rule(_detect(src, "a.mjs"), "RS-JS-NODE-KEYPAIR")
    assert "key_size" not in d.params


def test_arrow_function_parameter_resolved() -> None:
    src = H + (
        "const make = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n"
        "make(512);\n"
    )
    (d,) = _by_rule(_detect(src), "RS-JS-NODE-KEYPAIR")
    assert d.params.get("key_size") == 512
