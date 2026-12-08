"""Fuzz targets for every parser that reads untrusted repository bytes.

Each target accepts arbitrary bytes. Exceptions listed in ``EXPECTED`` are the
documented way to reject malformed input; any other exception is a crash.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import suppress
from functools import cache

from rsashift.analyzers.base import AnalysisContext
from rsashift.analyzers.manifest import ManifestAnalyzer
from rsashift.analyzers.python.analyzer import PythonAnalyzer
from rsashift.analyzers.tls import parse_nginx, parse_openssl
from rsashift.analyzers.x509 import CertificateError, X509Analyzer
from rsashift.errors import PolicyError
from rsashift.fingerprint import normalize_line
from rsashift.manifests import ManifestError, parse_manifest
from rsashift.models import ScanUnit
from rsashift.rules import load_ruleset
from rsashift.suppressions import load_exceptions, parse_inline

Target = Callable[[bytes], None]


@cache
def _ctx() -> AnalysisContext:
    return AnalysisContext(ruleset=load_ruleset())


def _unit(path: str, kind: str) -> ScanUnit:
    return ScanUnit(path=path, kind=kind, size=0, blob_sha="0" * 40)


def python_source(data: bytes) -> None:
    PythonAnalyzer().analyze(_unit("f.py", "source:python"), data, _ctx())


def manifests(data: bytes) -> None:
    for name in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.cfg", "setup.py",
                 "poetry.lock", "uv.lock", "Pipfile.lock"):  # fmt: skip
        with suppress(ManifestError):
            parse_manifest(name, data, name)
    with suppress(ManifestError):
        ManifestAnalyzer().analyze(_unit("requirements.txt", "manifest:python"), data, _ctx())


def pem_der(data: bytes) -> None:
    for name in ("c.pem", "c.der"):
        with suppress(CertificateError):
            X509Analyzer().analyze(_unit(name, "cert-or-key"), data, _ctx())


def tls_config(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    parse_nginx(text, "nginx.conf")
    parse_openssl(text, "openssl.cnf")


def suppressions(data: bytes) -> None:
    text = data.decode("utf-8", errors="replace")
    parse_inline(text, "f.py")
    for line in text.splitlines()[:200]:
        normalize_line(line, "f.py")
        normalize_line(line, "f.go")
    with suppress(PolicyError):
        load_exceptions(data)


TARGETS: dict[str, Target] = {
    "python": python_source,
    "manifests": manifests,
    "pem": pem_der,
    "tls": tls_config,
    "suppressions": suppressions,
}

SEEDS: dict[str, list[bytes]] = {
    "python": [b"import hashlib\nhashlib.md5(b'x')\n", b"x = (" * 50, b"\xff\xfe"],
    "manifests": [b"cryptography==43.0\n-r other.txt\n", b'[project]\ndependencies=["x"]\n'],
    "pem": [b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", b"0\x82"],
    "tls": [b"ssl_protocols TLSv1;\nssl_ciphers 'RC4';\n", b"MinProtocol = TLSv1\n"],
    "suppressions": [b"x  # rsashift: ignore[WK-001] reason\n", b"exceptions:\n- {}\n"],
}
