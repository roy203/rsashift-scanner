"""TLS client policy for the scanner's own HTTPS requests (GitHub provider).

This module sets the scanner's own outbound TLS. It does not affect what the
scanner reports about scanned code. The settings are explicit so they do not
depend on the defaults of the Python or OpenSSL build:

- TLS 1.2 or later; certificates verified against the system trust store and
  the host name checked.
- OpenSSL security level 2 or higher: at least 112-bit security, so RSA and
  finite-field DH keys of at least 2048 bits and elliptic-curve keys of at
  least 224 bits, in certificates and in key exchange. This meets the NIST
  minimums through 2030 (SP 800-57 Part 1, SP 800-131A).
- Forward secrecy: TLS 1.2 is limited to ECDHE key agreement with AEAD
  ciphers. TLS 1.3 key exchange is always ephemeral. Static-RSA key
  transport is never offered.

There is no option to lower these settings.
"""

from __future__ import annotations

import ssl

#: TLS 1.2 suites: ephemeral ECDHE key agreement with AES-GCM or ChaCha20-Poly1305.
TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20"
MIN_SECURITY_LEVEL = 2


def tls_context(cafile: str | None = None) -> ssl.SSLContext:
    """Client context for the scanner's HTTPS requests.

    ``cafile`` replaces the system trust store; it exists for tests only.
    """
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(f"{TLS12_CIPHERS}:@SECLEVEL={MIN_SECURITY_LEVEL}")
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if ctx.security_level < MIN_SECURITY_LEVEL:  # pragma: no cover - defensive
        raise ssl.SSLError(f"OpenSSL security level {ctx.security_level} is below 2")
    return ctx
