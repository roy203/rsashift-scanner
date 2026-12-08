"""X.509 and PEM key-material analyzer (step16 task-01). Keys are generated at test time."""

from __future__ import annotations

import base64
import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from rsashift.analyzers.registry import BUILTIN
from rsashift.engine import ScanConfig, scan
from rsashift.models import AssetType, Report
from rsashift.render.sarif import render as render_sarif
from rsashift.render.text import render as render_text
from rsashift.serialize import canonical_json

NOW = "2026-12-08T00:00:00Z"


def _cert(key: object, days: tuple[int, int]) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsashift-test")])
    base = dt.datetime(2026, 12, 8, tzinfo=dt.UTC)
    c = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(1)
        .not_valid_before(base + dt.timedelta(days=days[0]))
        .not_valid_after(base + dt.timedelta(days=days[1]))
        .sign(key, hashes.SHA256())  # type: ignore[arg-type]
    )
    return c.public_bytes(serialization.Encoding.PEM)


def _scan(root: Path) -> Report:
    return scan(str(root), ScanConfig(jobs=1, now=NOW))


def _outputs(rep: Report) -> list[str]:
    return [canonical_json(rep), render_text(rep), render_sarif(rep)]


def test_registered() -> None:
    assert "x509" in BUILTIN


@pytest.fixture
def key_repo(tmp_path: Path) -> tuple[Path, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "server.key").write_bytes(pem)
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n"
    )
    return tmp_path, pem


def test_private_key_never_leaked_in_any_format(key_repo: tuple[Path, bytes]) -> None:
    root, pem = key_repo
    rep = _scan(root)
    body = b"".join(pem.splitlines()[1:-1])
    raw = base64.b64decode(body)
    chunks = {body[i : i + 16].decode() for i in range(0, len(body) - 16, 16)}
    for out in _outputs(rep):
        for ch in chunks:
            assert ch not in out
        assert raw.hex()[:32] not in out


def test_private_key_caps_grade_f(key_repo: tuple[Path, bytes]) -> None:
    rep = _scan(key_repo[0])
    ids = {f.policy_id for f in rep.body.findings}
    assert "KM-001" in ids
    assert rep.body.score.grade == "F"
    assert any(c.policy_id == "KM-001" for c in rep.body.score.caps_applied)


def test_key_type_from_label_only(tmp_path: Path) -> None:
    (tmp_path / "id.pem").write_text(
        "-----BEGIN EC PRIVATE KEY-----\nnot-really-base64\n-----END EC PRIVATE KEY-----\n"
    )
    rep = _scan(tmp_path)
    [a] = [a for a in rep.body.inventory if a.asset_type is AssetType.RELATED_CRYPTO_MATERIAL]
    assert a.params["material"] == "private-key"
    assert a.params["key_type"] == "EC"


def test_encrypted_key_high_not_critical(tmp_path: Path) -> None:
    (tmp_path / "k.pem").write_text(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
    )
    rep = _scan(tmp_path)
    [f] = [f for f in rep.body.findings if f.policy_id.startswith("KM-")]
    assert f.policy_id == "KM-003"
    assert f.severity.value == "high"


def test_rsa_1024_certificate_weak(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    (tmp_path / "old.crt").write_bytes(_cert(key, (-10, 300)))
    rep = _scan(tmp_path)
    [a] = [a for a in rep.body.inventory if a.asset_type is AssetType.CERTIFICATE]
    assert a.params["key_size"] == 1024
    assert a.params["key_algorithm"] == "RSA"
    assert a.occurrences[0].evidence.kind.value == "cert-metadata"
    wk = [f for f in rep.body.findings if f.policy_id == "WK-001"]
    assert wk and wk[0].locations[0].path == "old.crt"


def test_expired_certificate(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "exp.pem").write_bytes(_cert(key, (-400, -1)))
    (tmp_path / "ok.pem").write_bytes(_cert(key, (-1, 400)))
    rep = _scan(tmp_path)
    km2 = [f for f in rep.body.findings if f.policy_id == "KM-002"]
    assert len(km2) == 1 and km2[0].locations[0].path == "exp.pem"
    assert km2[0].severity.value == "low"
    certs = [a for a in rep.body.inventory if a.asset_type is AssetType.CERTIFICATE]
    assert all(a.params["curve"] == "secp256r1" for a in certs)
    assert any(f.policy_id == "PQ-003" for f in rep.body.findings)


def test_der_certificate(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    pem = _cert(key, (-1, 10))
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)
    (tmp_path / "c.der").write_bytes(der)
    rep = _scan(tmp_path)
    assert any(a.asset_type is AssetType.CERTIFICATE for a in rep.body.inventory)


def test_malformed_certificate_ledgered(tmp_path: Path) -> None:
    (tmp_path / "bad.crt").write_text(
        "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n"
    )
    rep = _scan(tmp_path)
    assert rep.body.coverage.parse_errors + rep.body.coverage.analysis_failures >= 1
