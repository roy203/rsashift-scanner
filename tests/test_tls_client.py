"""The scanner's own HTTPS client: key lengths and forward secrecy.

OpenSSF Best Practices `crypto_keylength` and `crypto_pfs`. The handshake
tests run a loopback TLS server with deliberately weak settings and check
that the client refuses them, and that a compliant server is accepted with
an ephemeral key exchange.
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from rsashift.providers.github import GitHubTarballProvider
from rsashift.providers.https import tls_context

HOST = "localhost"


def _cert(tmp: Path, name: str, key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> Path:
    """Self-signed server certificate for ``localhost``; doubles as its own CA."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = tmp / f"{name}.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return pem


@contextmanager
def _server(ctx: ssl.SSLContext) -> Iterator[int]:
    """Accept one connection per client attempt; handshake errors are the point."""
    sock = socket.create_server((HOST, 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def serve() -> None:
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    with ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
                except (ssl.SSLError, OSError):
                    pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        yield port
    finally:
        stop.set()
        sock.close()
        t.join(timeout=5)


def _server_ctx(
    pem: Path, *, ciphers: str | None = None, max_version: ssl.TLSVersion | None = None
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if max_version is not None:
        ctx.maximum_version = max_version
    # Level 0 lets the test server offer what a compliant client must refuse.
    ctx.set_ciphers(f"{ciphers or 'DEFAULT'}:@SECLEVEL=0")
    ctx.load_cert_chain(pem)
    return ctx


def _connect(port: int, cafile: Path) -> ssl.SSLSocket:
    client = tls_context(cafile=str(cafile))
    raw = socket.create_connection((HOST, port), timeout=5)
    return client.wrap_socket(raw, server_hostname=HOST)


# --------------------------------------------------------------------------- policy
def test_client_context_policy() -> None:
    ctx = tls_context()
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode is ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.security_level >= 2  # >= 112-bit: RSA/DH >= 2048, EC >= 224
    tls12 = [c for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2"]
    assert tls12, "no TLS 1.2 suites left"
    for c in tls12:
        assert c["kea"] == "kx-ecdhe", c["name"]  # forward secrecy, no static RSA
        assert c["aead"], c["name"]
        assert c["strength_bits"] >= 128, c["name"]


def test_github_provider_uses_the_policy_context() -> None:
    provider = GitHubTarballProvider()
    handlers = [h for h in provider._opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(handlers) == 1
    ctx = handlers[0]._context  # type: ignore[attr-defined]
    assert ctx.security_level >= 2 and ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert all(c["kea"] == "kx-ecdhe" for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2")


# --------------------------------------------------------------------------- handshakes
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_compliant_server_is_accepted_with_ephemeral_key_exchange(
    tmp_path: Path, version: ssl.TLSVersion
) -> None:
    pem = _cert(tmp_path, "ok", ec.generate_private_key(ec.SECP256R1()))
    with _server(_server_ctx(pem, max_version=version)) as port, _connect(port, pem) as tls:
        name, proto, _ = tls.cipher()  # type: ignore[misc]
        assert proto == ("TLSv1.2" if version is ssl.TLSVersion.TLSv1_2 else "TLSv1.3")
        if proto == "TLSv1.2":
            assert name.startswith("ECDHE-"), name
        tls.sendall(b"x")


def test_rsa_2048_certificate_is_accepted(tmp_path: Path) -> None:
    pem = _cert(tmp_path, "rsa2048", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    with _server(_server_ctx(pem)) as port, _connect(port, pem) as tls:
        tls.sendall(b"x")


def test_rsa_1024_certificate_is_refused(tmp_path: Path) -> None:
    """crypto_keylength: keys below 2048 bits (80-bit security) are rejected."""
    pem = _cert(tmp_path, "rsa1024", rsa.generate_private_key(public_exponent=65537, key_size=1024))
    with _server(_server_ctx(pem)) as port, pytest.raises(ssl.SSLError):
        _connect(port, pem)


def test_static_rsa_key_transport_is_refused(tmp_path: Path) -> None:
    """crypto_pfs: a TLS 1.2 server offering only non-ephemeral RSA key exchange."""
    pem = _cert(tmp_path, "static", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    ctx = _server_ctx(
        pem, ciphers="AES128-GCM-SHA256:AES256-GCM-SHA384", max_version=ssl.TLSVersion.TLSv1_2
    )
    with _server(ctx) as port, pytest.raises(ssl.SSLError):
        _connect(port, pem)


def test_untrusted_certificate_is_refused(tmp_path: Path) -> None:
    pem = _cert(tmp_path, "srv", ec.generate_private_key(ec.SECP256R1()))
    other = _cert(tmp_path, "other", ec.generate_private_key(ec.SECP256R1()))
    with _server(_server_ctx(pem)) as port, pytest.raises(ssl.SSLCertVerificationError):
        _connect(port, other)
