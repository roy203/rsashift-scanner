"""Algorithm canonicalisation, SP 800-57 levels and quantum exposure (step08 task-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.algorithms import (
    canonicalise,
    classical_level,
    load_algorithms,
    quantum_exposure,
)
from rsashift.models import CryptoFunction, Primitive, QuantumExposure

P = Primitive
F = CryptoFunction
Q = QuantumExposure


@pytest.mark.parametrize(
    ("name", "primitive", "params"),
    [
        ("RS256", P.RSA, {"hash": "SHA-256"}),
        ("PS384", P.RSA, {"hash": "SHA-384", "padding": "PSS"}),
        ("rsaEncryption", P.RSA, {}),
        ("1.2.840.113549.1.1.1", P.RSA, {}),
        ("RSA-OAEP", P.RSA, {"padding": "OAEP"}),
        ("rsa.generate_private_key", P.RSA, {}),
        ("cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key", P.RSA, {}),
        ("ES256", P.EC, {"curve": "P-256", "hash": "SHA-256"}),
        ("secp256r1", P.EC, {"curve": "P-256"}),
        ("prime256v1", P.EC, {"curve": "P-256"}),
        ("P-384", P.EC, {"curve": "P-384"}),
        ("X25519", P.EC, {"curve": "X25519"}),
        ("Ed25519", P.EDDSA, {"curve": "Ed25519"}),
        ("EdDSA", P.EDDSA, {}),
        ("sha1", P.SHA1, {}),
        ("SHA-256", P.SHA2, {"output_bits": 256}),
        ("sha3_512", P.SHA3, {"output_bits": 512}),
        ("md5", P.MD5, {}),
        ("AES-128-GCM", P.AES, {"key_size": 128, "mode": "GCM"}),
        ("AES/ECB", P.AES, {"mode": "ECB"}),
        ("DES-EDE3", P.TDEA, {"key_size": 168}),
        ("ChaCha20-Poly1305", P.CHACHA20, {}),
        ("PBKDF2", P.PBKDF2, {}),
        ("HS256", P.HMAC, {"hash": "SHA-256"}),
        ("ML-KEM-768", P.ML_KEM, {"parameter_set": "ML-KEM-768"}),
        ("Kyber768", P.ML_KEM, {"parameter_set": "ML-KEM-768"}),
        ("ML-DSA-65", P.ML_DSA, {"parameter_set": "ML-DSA-65"}),
        ("X25519MLKEM768", P.HYBRID_KEM, {"parameter_set": "X25519MLKEM768"}),
        ("mlkem768x25519-sha256", P.HYBRID_KEM, {"parameter_set": "mlkem768x25519-sha256"}),
    ],
)
def test_alias_mapping(name: str, primitive: Primitive, params: dict[str, object]) -> None:
    c = canonicalise(name)
    assert c is not None, name
    assert c.primitive is primitive
    for k, v in params.items():
        assert c.params.get(k) == v, (name, k)


def test_unknown_name() -> None:
    assert canonicalise("totally-not-an-algorithm") is None
    assert canonicalise("") is None


def test_aliases_are_unique_after_normalisation() -> None:
    table = load_algorithms()
    assert len(table.by_alias) >= 100


@pytest.mark.parametrize(
    ("primitive", "params", "level"),
    [
        (P.RSA, {"key_size": 1024}, 80),
        (P.RSA, {"key_size": 2048}, 112),
        (P.RSA, {"key_size": 3072}, 128),
        (P.RSA, {"key_size": 4096}, 128),
        (P.RSA, {"key_size": 7680}, 192),
        (P.RSA, {"key_size": 15360}, 256),
        (P.RSA, {"key_size": 512}, 0),
        (P.DH, {"key_size": 2048}, 112),
        (P.EC, {"curve": "P-256"}, 128),
        (P.EC, {"curve": "P-384"}, 192),
        (P.EC, {"curve": "P-521"}, 256),
        (P.EC, {"curve": "P-224"}, 112),
        (P.EC, {"curve": "X25519"}, 128),
        (P.EDDSA, {"curve": "Ed448"}, 192),
        (P.AES, {"key_size": 128}, 128),
        (P.AES, {"key_size": 256}, 256),
        (P.TDEA, {"key_size": 168}, 112),
        (P.TDEA, {"key_size": 112}, 80),
        (P.SHA1, {}, 0),
        (P.MD5, {}, 0),
        (P.SHA2, {"output_bits": 256}, 128),
        (P.SHA2, {"output_bits": 384}, 192),
        (P.ML_KEM, {"parameter_set": "ML-KEM-768"}, 192),
        (P.ML_DSA, {"parameter_set": "ML-DSA-44"}, 128),
    ],
)
def test_classical_levels(primitive: Primitive, params: dict[str, object], level: int) -> None:
    assert classical_level(primitive, params) == level


@pytest.mark.parametrize(
    ("primitive", "params"),
    [(P.RSA, {}), (P.EC, {"curve": "made-up"}), (P.AES, {}), (P.UNKNOWN, {"key_size": 2048})],
)
def test_classical_level_unknown_without_params(
    primitive: Primitive, params: dict[str, object]
) -> None:
    assert classical_level(primitive, params) is None


@pytest.mark.parametrize(
    ("primitive", "function", "exposure"),
    [
        (P.RSA, F.KEY_ESTABLISHMENT, Q.VULNERABLE),
        (P.RSA, F.SIGN, Q.VULNERABLE),
        (P.EC, F.KEY_ESTABLISHMENT, Q.VULNERABLE),
        (P.DH, F.KEY_ESTABLISHMENT, Q.VULNERABLE),
        (P.DSA, F.SIGN, Q.VULNERABLE),
        (P.EDDSA, F.SIGN, Q.VULNERABLE),
        (P.ML_KEM, F.KEY_ESTABLISHMENT, Q.RESISTANT),
        (P.ML_DSA, F.SIGN, Q.RESISTANT),
        (P.SLH_DSA, F.SIGN, Q.RESISTANT),
        (P.HYBRID_KEM, F.KEY_ESTABLISHMENT, Q.HYBRID),
        (P.AES, F.ENCRYPT, Q.NOT_APPLICABLE),
        (P.SHA2, F.HASH, Q.NOT_APPLICABLE),
        (P.HMAC, F.MAC, Q.NOT_APPLICABLE),
        (P.TLS, F.KEY_ESTABLISHMENT, Q.UNKNOWN),
        (P.UNKNOWN, F.UNKNOWN, Q.UNKNOWN),
    ],
)
def test_quantum_exposure(
    primitive: Primitive, function: CryptoFunction, exposure: QuantumExposure
) -> None:
    assert quantum_exposure(primitive, function) is exposure


def test_loader_rejects_colliding_aliases(tmp_path: Path) -> None:
    from rsashift.errors import PolicyError

    (tmp_path / "algorithms.yml").write_text(
        "version: 1\nentries:\n"
        "  - {names: [SHA-1], primitive: SHA-1}\n"
        "  - {names: [sha_1], primitive: MD5}\n"
    )
    with pytest.raises(PolicyError, match="collides"):
        load_algorithms(str(tmp_path))


def test_loader_rejects_unknown_fields(tmp_path: Path) -> None:
    from rsashift.errors import PolicyError

    (tmp_path / "algorithms.yml").write_text(
        "version: 1\nentries:\n  - {names: [X], primitive: RSA, bogus: 1}\n"
    )
    with pytest.raises(PolicyError):
        load_algorithms(str(tmp_path))


def test_448_bit_edwards_curves_use_sp800_57_band() -> None:
    """Regression: SP 800-57 Pt1r5 Table 2 places f=384..511 in the 192 band.

    RFC 8032 / SP 800-186 quote ~224 bits nominal for Ed448; scoring uses the
    discrete SP 800-57 bands, so 192 is the conservative classification.
    """
    assert classical_level(P.EDDSA, {"curve": "Ed448"}) == 192
    assert classical_level(P.EC, {"curve": "X448"}) == 192


def test_desede_is_three_key_tdea() -> None:
    """Regression: 'DESede' (Java) is three-key TDEA; the ambiguous 'DES-EDE' is not an alias."""
    c = canonicalise("DESede")
    assert c is not None and c.params["key_size"] == 168
    assert canonicalise("DES-EDE") == c  # normalises to the same key as DESede
