"""CycloneDX 1.6 CBOM export (``--format cbom``, design section 4.7).

One component per inventory asset: cryptographic assets become
``cryptographic-asset`` components with ``cryptoProperties`` and
``evidence.occurrences``; declared crypto libraries become ``library``
components. Values that do not map onto a CycloneDX enum become ``other`` or
``unknown``. Output is deterministic: the serial number is derived from
``report_hash`` and keys are sorted.

JSON is generated directly, with no runtime dependency on
cyclonedx-python-lib. Tests validate the output with that library's strict
CycloneDX 1.6 JSON schema validator.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from rsashift.models import AssetType, CryptoAsset, Report

SPEC_VERSION = "1.6"
_NS = uuid.UUID("6f1d3f5e-7f0b-4d1e-9a51-72a5c0b6c1a1")  # rsashift CBOM namespace

_SIGNATURE = {"DSA", "EdDSA", "ML-DSA", "SLH-DSA"}
_BLOCK = {"AES", "3DES", "DES", "Blowfish"}
_STREAM = {"ChaCha20", "RC4"}
_HASH = {"SHA-1", "SHA-2", "SHA-3", "MD5", "MD4", "BLAKE2"}
_KDF = {"PBKDF2", "bcrypt", "scrypt", "Argon2", "HKDF"}
_AE_MODES = {"GCM", "CCM", "EAX", "OCB", "SIV", "GCM-SIV", "POLY1305"}
_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
_PADDINGS = {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw"}
_FUNCTIONS = {
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "sign": "sign",
    "verify": "verify",
    "keygen": "keygen",
    "hash": "digest",
    "mac": "tag",
    "kdf": "keyderive",
    "password-hash": "keyderive",
    "random": "generate",
    "key-establishment": "other",
    "unknown": "unknown",
}
_MATERIAL = {
    "private-key",
    "public-key",
    "secret-key",
    "key",
    "ciphertext",
    "signature",
    "digest",
    "initialization-vector",
    "nonce",
    "seed",
    "salt",
    "shared-secret",
    "tag",
    "password",
    "credential",
    "token",
}


def algorithm_primitive(primitive: str, functions: Sequence[str], mode: str | None) -> str:
    """Map an RSAShift primitive to the CycloneDX ``algorithmProperties.primitive`` enum."""
    fn = set(functions)
    if primitive == "RSA":
        return "signature" if fn & {"sign", "verify"} else "pke"
    if primitive == "EC":
        return "key-agree" if "key-establishment" in fn else "signature"
    if primitive in _SIGNATURE:
        return "signature"
    if primitive == "DH":
        return "key-agree"
    if primitive in {"ML-KEM", "Hybrid-KEM"}:
        return "kem"
    if primitive in _BLOCK:
        return "ae" if (mode or "").upper() in _AE_MODES else "block-cipher"
    if primitive in _STREAM:
        return "stream-cipher"
    if primitive in _HASH:
        return "hash"
    if primitive == "HMAC":
        return "mac"
    if primitive in _KDF:
        return "kdf"
    if primitive in {"CSPRNG", "PRNG"}:
        return "drbg"
    return "unknown"


def _str(v: object) -> str | None:
    return v if isinstance(v, str) and v else None


def _name(a: CryptoAsset) -> str:
    p = a.params
    parts = [a.primitive.value]
    if isinstance(p.get("key_size"), int):
        parts.append(str(p["key_size"]))
    for key in ("curve", "mode", "hash"):
        if _str(p.get(key)):
            parts.append(str(p[key]))
    return "-".join(parts)


def _algorithm(a: CryptoAsset) -> dict[str, Any]:
    p = a.params
    mode = _str(p.get("mode"))
    props: dict[str, Any] = {
        "primitive": algorithm_primitive(a.primitive.value, [f.value for f in a.functions], mode),
        "cryptoFunctions": sorted({_FUNCTIONS[f.value] for f in a.functions}) or ["unknown"],
    }
    if mode:
        props["mode"] = mode.lower() if mode.lower() in _MODES else "other"
    padding = _str(p.get("padding"))
    if padding:
        props["padding"] = padding.lower() if padding.lower() in _PADDINGS else "other"
    if _str(p.get("curve")):
        props["curve"] = p["curve"]
    if isinstance(p.get("key_size"), int):
        props["parameterSetIdentifier"] = str(p["key_size"])
    if a.classical_level is not None:
        props["classicalSecurityLevel"] = a.classical_level
    if a.quantum_exposure.value == "vulnerable":
        props["nistQuantumSecurityLevel"] = 0
    return {"assetType": "algorithm", "algorithmProperties": props}


def _protocol(a: CryptoAsset) -> dict[str, Any]:
    kind = a.primitive.value.lower()
    props: dict[str, Any] = {"type": kind if kind in {"tls", "ssh"} else "other"}
    version = _str(a.params.get("protocol_version"))
    if version:
        props["version"] = version
    return {"assetType": "protocol", "protocolProperties": props}


def _iso(v: object) -> str | None:
    s = _str(v)
    if s is None:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.isoformat().replace("+00:00", "Z") if dt.tzinfo else dt.isoformat() + "Z"


def _certificate(a: CryptoAsset) -> dict[str, Any]:
    props: dict[str, Any] = {"certificateFormat": "X.509"}
    not_after = _iso(a.params.get("not_after"))
    if not_after:
        props["notValidAfter"] = not_after
    return {"assetType": "certificate", "certificateProperties": props}


def _material(a: CryptoAsset) -> dict[str, Any]:
    raw = _str(a.params.get("material")) or _str(a.params.get("key_type")) or ""
    kind = raw.lower().replace("_", "-").replace(" ", "-")
    props: dict[str, Any] = {"type": kind if kind in _MATERIAL else "other" if kind else "unknown"}
    if isinstance(a.params.get("key_size"), int):
        props["size"] = a.params["key_size"]
    return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props}


_CRYPTO = {
    AssetType.ALGORITHM: _algorithm,
    AssetType.PROTOCOL: _protocol,
    AssetType.CERTIFICATE: _certificate,
    AssetType.RELATED_CRYPTO_MATERIAL: _material,
}


def _properties(a: CryptoAsset) -> list[dict[str, str]]:
    props = {
        "rsashift:confidence": a.confidence.value,
        "rsashift:quantum-exposure": a.quantum_exposure.value,
        "rsashift:primitive": a.primitive.value,
    }
    if a.library:
        props["rsashift:library"] = a.library
    for k, v in sorted(a.params.items()):
        if isinstance(v, bool):
            props[f"rsashift:param:{k}"] = str(v).lower()
        elif isinstance(v, (str, int, float)):
            props[f"rsashift:param:{k}"] = str(v)
    return [{"name": k, "value": v} for k, v in sorted(props.items())]


def _occurrences(a: CryptoAsset) -> list[dict[str, Any]]:
    out = []
    for o in a.occurrences:
        occ: dict[str, Any] = {
            "location": o.location.path,
            "line": o.location.line,
            "offset": o.location.column,
            "additionalContext": o.evidence.kind.value,
        }
        if o.symbol:
            occ["symbol"] = o.symbol
        out.append(occ)
    return out


def _component(a: CryptoAsset) -> dict[str, Any]:
    if a.asset_type is AssetType.LIBRARY:
        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": a.asset_id,
            "name": _str(a.params.get("package")) or a.library or "unknown",
        }
    else:
        comp = {
            "type": "cryptographic-asset",
            "bom-ref": a.asset_id,
            "name": _name(a),
            "cryptoProperties": _CRYPTO[a.asset_type](a),
        }
    comp["properties"] = _properties(a)
    if a.occurrences:
        comp["evidence"] = {"occurrences": _occurrences(a)}
    return comp


def render_cbom(report: Report) -> str:
    m = report.metadata
    seed = m.report_hash or m.input_hash
    target: dict[str, Any] = {
        "type": "application",
        "bom-ref": "rsashift-target",
        "name": m.target.path_or_url,
    }
    if m.target.revision:
        target["version"] = m.target.revision
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NS, seed)}",
        "version": 1,
        "metadata": {
            "timestamp": _iso(m.generated_at) or m.generated_at,
            "tools": {
                "components": [
                    {"type": "application", "name": "rsashift", "version": m.engine_version}
                ]
            },
            "component": target,
            "properties": [
                {"name": "rsashift:ruleset-version", "value": m.ruleset_version},
                {"name": "rsashift:policy", "value": f"{m.policy.profile} {m.policy.version}"},
                {"name": "rsashift:report-hash", "value": m.report_hash or ""},
            ],
        },
        "components": [
            _component(a) for a in sorted(report.body.inventory, key=lambda x: x.asset_id)
        ],
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
