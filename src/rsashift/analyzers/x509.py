"""PEM/DER certificate metadata and key-material analyzer (design 4.3, T6).

Private-key blocks are identified by their PEM label only: the body is never
decoded, stored or logged. Certificates are parsed with the cryptography
library under the discovery size cap.
"""

from __future__ import annotations

import datetime as dt
import re
import warnings
from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning

from rsashift.analyzers.base import AnalysisContext, AnalysisResult
from rsashift.models import (
    AssetType,
    CryptoFunction,
    Evidence,
    EvidenceKind,
    Location,
    ParamValue,
    Primitive,
    RawDetection,
    ScanUnit,
)

ANALYZER_ID = "x509"
_LABEL = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----")
_CERT_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n.{0,65536}?-----END CERTIFICATE-----", re.S
)
_KEY_LABEL = re.compile(r"^(RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY$")
_HASHES = {"sha1": "SHA-1", "sha224": "SHA-2", "sha256": "SHA-2", "sha384": "SHA-2",
           "sha512": "SHA-2", "md5": "MD5", "sha3_256": "SHA-3", "sha3_384": "SHA-3",
           "sha3_512": "SHA-3"}  # fmt: skip


class CertificateError(Exception):
    """A certificate block could not be parsed."""


def _line(content: bytes, offset: int) -> int:
    return content.count(b"\n", 0, offset) + 1


def _key_params(cert: x509.Certificate) -> tuple[Primitive, dict[str, ParamValue]]:
    # Reading a DSA certificate is the point (it is reported), so the library's DSA
    # deprecation warning would only add noise to the user's terminal.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return _key_params_unwarned(cert)


def _key_params_unwarned(cert: x509.Certificate) -> tuple[Primitive, dict[str, ParamValue]]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return Primitive.RSA, {"key_algorithm": "RSA", "key_size": pub.key_size}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return Primitive.EC, {"key_algorithm": "EC", "curve": pub.curve.name}
    if isinstance(pub, dsa.DSAPublicKey):
        return Primitive.DSA, {"key_algorithm": "DSA", "key_size": pub.key_size}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return Primitive.EDDSA, {"key_algorithm": "EdDSA", "curve": "Ed25519"}
    if isinstance(pub, ed448.Ed448PublicKey):
        return Primitive.EDDSA, {"key_algorithm": "EdDSA", "curve": "Ed448"}
    return Primitive.UNKNOWN, {"key_algorithm": "unknown"}


def _cert_detection(unit: ScanUnit, cert: x509.Certificate, line: int) -> RawDetection:
    primitive, params = _key_params(cert)
    h = cert.signature_hash_algorithm
    if h is not None:
        params["hash"] = _HASHES.get(h.name, h.name)
    params["not_after"] = cert.not_valid_after_utc.date().isoformat()
    oid = cert.signature_algorithm_oid
    api = f"x509:{getattr(oid, '_name', None) or oid.dotted_string}"
    return RawDetection(
        analyzer_id=ANALYZER_ID,
        rule_id="RS-X509-CERT",
        asset_type=AssetType.CERTIFICATE,
        primitive=primitive,
        functions=(CryptoFunction.SIGN, CryptoFunction.VERIFY),
        params=params,
        location=Location(path=unit.path, line=line),
        evidence=Evidence(kind=EvidenceKind.CERT_METADATA, api=api, rule_id="RS-X509-CERT"),
        context_tags=unit.tags,
        blob_sha=unit.blob_sha,
    )


def _key_detection(unit: ScanUnit, label: str, line: int) -> RawDetection:
    prefix = label.removesuffix("PRIVATE KEY").strip()
    encrypted = prefix == "ENCRYPTED"
    key_type = "unknown" if prefix in ("", "ENCRYPTED") else prefix
    params: dict[str, ParamValue] = {
        "material": "private-key",
        "key_type": key_type,
        "encrypted": encrypted,
    }
    return RawDetection(
        analyzer_id=ANALYZER_ID,
        rule_id="RS-PEM-PRIVATE-KEY",
        asset_type=AssetType.RELATED_CRYPTO_MATERIAL,
        primitive=Primitive.UNKNOWN,
        params=params,
        location=Location(path=unit.path, line=line),
        # The label is the only evidence recorded; the key body is never read.
        evidence=Evidence(
            kind=EvidenceKind.CERT_METADATA, api=f"pem:{label}", rule_id="RS-PEM-PRIVATE-KEY"
        ),
        context_tags=unit.tags,
        blob_sha=unit.blob_sha,
    )


class X509Analyzer:
    id = ANALYZER_ID
    version = "0.1.0"
    kinds = frozenset({"cert-or-key"})

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        del ctx
        out: list[RawDetection] = []
        errors = 0
        if b"-----BEGIN " not in content:
            if unit.path.lower().endswith((".der", ".cer", ".crt")):
                try:
                    out.append(_cert_detection(unit, x509.load_der_x509_certificate(content), 1))
                except ValueError as exc:
                    raise CertificateError(
                        f"invalid DER certificate: {type(exc).__name__}"
                    ) from None
            return AnalysisResult(detections=tuple(out))
        for m in _LABEL.finditer(content):
            label = m.group(1).decode("ascii")
            if _KEY_LABEL.match(label):
                out.append(_key_detection(unit, label, _line(content, m.start())))
        for m in _CERT_BLOCK.finditer(content):
            try:
                cert = x509.load_pem_x509_certificate(m.group(0))
            except ValueError:
                errors += 1
                continue
            out.append(_cert_detection(unit, cert, _line(content, m.start())))
        return AnalysisResult(detections=tuple(out), parse_errors=errors)


def mark_expired(detections: Sequence[RawDetection], now: str) -> list[RawDetection]:
    """Set params.expired on certificate detections relative to the scan time."""
    today = dt.datetime.fromisoformat(now.replace("Z", "+00:00")).date().isoformat()
    out: list[RawDetection] = []
    for d in detections:
        na = d.params.get("not_after")
        if d.asset_type is AssetType.CERTIFICATE and isinstance(na, str):
            d = d.model_copy(update={"params": {**d.params, "expired": na < today}})
        out.append(d)
    return out
