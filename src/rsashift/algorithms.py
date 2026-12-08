"""Algorithm canonicalisation, classical security levels and quantum exposure.

Classical levels follow NIST SP 800-57 Part 1 Rev. 5, Tables 2 and 3: the
result is one of the discrete strength bands (0 meaning below 80 bits or
broken). Post-quantum parameter sets use their NIST category's classical
equivalent. ``None`` means the parameters needed are not known; callers must
not guess.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from rsashift.errors import PolicyError
from rsashift.models import CryptoFunction, ParamValue, Primitive, QuantumExposure
from rsashift.rules import default_ruleset_dir

_SEP = re.compile(r"[-_\s]+")


class _M(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class AlgorithmEntry(_M):
    names: tuple[str, ...]
    primitive: Primitive
    functions: tuple[CryptoFunction, ...] = ()
    params: dict[str, ParamValue] = {}


class AlgorithmFile(_M):
    version: int
    entries: tuple[AlgorithmEntry, ...]


@dataclass(frozen=True)
class Canonical:
    name: str
    primitive: Primitive
    functions: tuple[CryptoFunction, ...] = ()
    params: Mapping[str, ParamValue] = field(default_factory=dict)


@dataclass(frozen=True)
class AlgorithmTable:
    by_alias: Mapping[str, Canonical]


def normalise(name: str) -> str:
    return _SEP.sub("", name.strip().lower())


@cache
def load_algorithms(root: str | None = None) -> AlgorithmTable:
    path = Path(root) if root else default_ruleset_dir()
    path = path / "algorithms.yml"
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        table = AlgorithmFile.model_validate(data)
    except (OSError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"{path.name}: {exc}") from exc
    by_alias: dict[str, Canonical] = {}
    owner: dict[str, str] = {}
    for entry in table.entries:
        canon = Canonical(entry.names[0], entry.primitive, entry.functions, dict(entry.params))
        for n in entry.names:
            key = normalise(n)
            if key in by_alias and owner[key] != entry.names[0]:
                raise PolicyError(f"{path.name}: alias {n!r} collides with entry {owner[key]!r}")
            by_alias[key] = canon
            owner[key] = entry.names[0]
    return AlgorithmTable(by_alias)


def canonicalise(name: str, table: AlgorithmTable | None = None) -> Canonical | None:
    """Map an alias, OID, protocol identifier or API name to its canonical form.

    Dotted API names also match on trailing segments of at least two parts,
    so ``cryptography...asymmetric.rsa.generate_private_key`` matches
    ``rsa.generate_private_key``.
    """
    if not name or not name.strip():
        return None
    t = table or load_algorithms()
    key = normalise(name)
    hit = t.by_alias.get(key)
    if hit is not None:
        return hit
    parts = key.split(".")
    for i in range(1, len(parts) - 1):
        hit = t.by_alias.get(".".join(parts[i:]))
        if hit is not None:
            return hit
    return None


# --------------------------------------------------------------------------- levels

# SP 800-57 Part 1 Table 2: (minimum modulus bits, strength) for IFC/FFC.
_IFC_FFC = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80))
_CURVE_BITS = {
    "p-192": 192,
    "p-224": 224,
    "p-256": 256,
    "p-384": 384,
    "p-521": 521,
    "secp256k1": 256,
    "brainpoolp256r1": 256,
    "brainpoolp384r1": 384,
    "brainpoolp512r1": 512,
    "x25519": 256,
    "ed25519": 256,
    "x448": 448,
    "ed448": 448,
}
# Hash collision strength (Table 3, digital signatures and hash-only uses).
_HASH_LEVEL = {224: 112, 256: 128, 384: 192, 512: 256}
# Post-quantum parameter sets: classical equivalent of the NIST category.
_PQ_LEVEL = {
    "ml-kem-512": 128,
    "ml-kem-768": 192,
    "ml-kem-1024": 256,
    "ml-dsa-44": 128,
    "ml-dsa-65": 192,
    "ml-dsa-87": 256,
}
_EC_BANDS = ((512, 256), (384, 192), (256, 128), (224, 112), (160, 80))


def _int(value: ParamValue) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def classical_level(primitive: Primitive, params: Mapping[str, ParamValue]) -> int | None:
    """Classical security strength in bits per SP 800-57, or None when unknown."""
    p = Primitive
    if primitive in {p.RSA, p.DH, p.DSA}:
        size = _int(params.get("key_size"))
        if size is None:
            return None
        return next((lvl for bits, lvl in _IFC_FFC if size >= bits), 0)
    if primitive in {p.EC, p.EDDSA}:
        curve = params.get("curve")
        bits = _CURVE_BITS.get(str(curve).lower()) if curve is not None else None
        if bits is None:
            bits = _int(params.get("key_size"))
        if bits is None:
            return None
        return next((lvl for f, lvl in _EC_BANDS if bits >= f), 0)
    if primitive is p.AES:
        size = _int(params.get("key_size"))
        return size if size in {128, 192, 256} else None
    if primitive is p.CHACHA20:
        return 256
    if primitive is p.TDEA:
        size = _int(params.get("key_size"))
        return {168: 112, 112: 80}.get(size) if size is not None else None
    if primitive in {p.DES, p.RC4, p.MD5, p.MD4, p.SHA1}:
        return 0
    if primitive in {p.SHA2, p.SHA3}:
        out = _int(params.get("output_bits"))
        return _HASH_LEVEL.get(out) if out is not None else None
    if primitive in {p.ML_KEM, p.ML_DSA}:
        ps = params.get("parameter_set")
        return _PQ_LEVEL.get(str(ps).lower()) if ps is not None else None
    return None


_PUBLIC_KEY = {Primitive.RSA, Primitive.EC, Primitive.DH, Primitive.DSA, Primitive.EDDSA}
_POST_QUANTUM = {Primitive.ML_KEM, Primitive.ML_DSA, Primitive.SLH_DSA}
_UNKNOWN_EXPOSURE = {
    Primitive.TLS,
    Primitive.SSH,
    Primitive.X509,
    Primitive.JWT,
    Primitive.UNKNOWN,
}


def quantum_exposure(
    primitive: Primitive, function: CryptoFunction | None = None
) -> QuantumExposure:
    """Exposure to a cryptographically relevant quantum computer (design 4.4).

    ``function`` is accepted for forward compatibility; the classification
    currently depends on the primitive only.
    """
    del function
    if primitive in _PUBLIC_KEY:
        return QuantumExposure.VULNERABLE
    if primitive in _POST_QUANTUM:
        return QuantumExposure.RESISTANT
    if primitive is Primitive.HYBRID_KEM:
        return QuantumExposure.HYBRID
    if primitive in _UNKNOWN_EXPOSURE:
        return QuantumExposure.UNKNOWN
    return QuantumExposure.NOT_APPLICABLE
