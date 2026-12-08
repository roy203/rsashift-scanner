"""Remaining configuration analyzers (design 4.3, FR-05 remainder; step 30).

OpenSSH (``sshd_config``/``ssh_config``), ``java.security``, Apache mod_ssl,
Terraform and Kubernetes TLS attributes. Every parser is a conservative line
tokeniser: nothing is evaluated, includes are recorded but never followed,
and YAML/HCL are not loaded as documents. Findings describe configuration
intent, not deployed behaviour.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache

import yaml

from rsashift.algorithms import Canonical, canonicalise
from rsashift.analyzers.tls import _ciphers, _det, _groups, _protocols, _TlsAnalyzer
from rsashift.models import AssetType, CryptoFunction, ParamValue, Primitive, RawDetection

Parsed = tuple[list[RawDetection], list[str]]

# --------------------------------------------------------------------------- versions
_YEAR = re.compile(r"[_-]20\d\d(?:[_-]\d\d)?$")


def tls_version_name(value: str) -> str | None:
    """Normalise a TLS minimum-version spelling (TLS1_0, TLSV1_1, VersionTLS12,
    "1.0", TLSv1.2_2021, SSLv3, ...) to TLSv1/TLSv1.1/TLSv1.2/TLSv1.3/SSLv3."""
    v = _YEAR.sub("", value.strip().strip("\"'"))
    s = re.sub(r"[^0-9A-Za-z]", "", v).upper()
    if re.search(r"SSLV?3$", s):
        return "SSLv3"
    m = re.fullmatch(r"(?:VERSION)?(?:TLS)?V?1([0-3])?", s)
    if m is None:
        return None
    minor = m.group(1)
    return "TLSv1" if minor in (None, "0") else f"TLSv1.{minor}"


# --------------------------------------------------------------------------- OpenSSH
_SSH_KEX: dict[str, tuple[Primitive, dict[str, ParamValue]]] = {
    "curve25519-sha256": (Primitive.EC, {"curve": "X25519"}),
    "curve25519-sha256@libssh.org": (Primitive.EC, {"curve": "X25519"}),
    "ecdh-sha2-nistp256": (Primitive.EC, {"curve": "P-256"}),
    "ecdh-sha2-nistp384": (Primitive.EC, {"curve": "P-384"}),
    "ecdh-sha2-nistp521": (Primitive.EC, {"curve": "P-521"}),
    "diffie-hellman-group1-sha1": (Primitive.DH, {"key_size": 1024, "hash": "SHA-1"}),
    "diffie-hellman-group14-sha1": (Primitive.DH, {"key_size": 2048, "hash": "SHA-1"}),
    "diffie-hellman-group14-sha256": (Primitive.DH, {"key_size": 2048, "hash": "SHA-256"}),
    "diffie-hellman-group16-sha512": (Primitive.DH, {"key_size": 4096, "hash": "SHA-512"}),
    "diffie-hellman-group18-sha512": (Primitive.DH, {"key_size": 8192, "hash": "SHA-512"}),
    "diffie-hellman-group-exchange-sha1": (Primitive.DH, {"hash": "SHA-1"}),
    "diffie-hellman-group-exchange-sha256": (Primitive.DH, {"hash": "SHA-256"}),
}
_SSH_HOSTKEY: dict[str, tuple[Primitive, dict[str, ParamValue]]] = {
    "ssh-rsa": (Primitive.RSA, {"hash": "SHA-1"}),
    "rsa-sha2-256": (Primitive.RSA, {"hash": "SHA-256"}),
    "rsa-sha2-512": (Primitive.RSA, {"hash": "SHA-512"}),
    "ssh-dss": (Primitive.DSA, {}),
    "ssh-ed25519": (Primitive.EDDSA, {"curve": "Ed25519"}),
    "sk-ssh-ed25519@openssh.com": (Primitive.EDDSA, {"curve": "Ed25519"}),
    "ecdsa-sha2-nistp256": (Primitive.EC, {"curve": "P-256"}),
    "ecdsa-sha2-nistp384": (Primitive.EC, {"curve": "P-384"}),
    "ecdsa-sha2-nistp521": (Primitive.EC, {"curve": "P-521"}),
    "sk-ecdsa-sha2-nistp256@openssh.com": (Primitive.EC, {"curve": "P-256"}),
}
_SSH_CIPHER = re.compile(r"^aes(128|192|256)-(ctr|cbc|gcm@openssh\.com)$")
_SSH_DIRECTIVES = {
    "kexalgorithms": ("kex", CryptoFunction.KEY_ESTABLISHMENT),
    "ciphers": ("cipher", CryptoFunction.ENCRYPT),
    "macs": ("mac", CryptoFunction.MAC),
    "hostkeyalgorithms": ("hostkey", CryptoFunction.SIGN),
    "pubkeyacceptedalgorithms": ("hostkey", CryptoFunction.SIGN),
    "pubkeyacceptedkeytypes": ("hostkey", CryptoFunction.SIGN),
    "hostbasedacceptedalgorithms": ("hostkey", CryptoFunction.SIGN),
    "casignaturealgorithms": ("hostkey", CryptoFunction.SIGN),
}


def _ssh_algorithm(kind: str, name: str) -> tuple[Primitive, dict[str, ParamValue]] | None:
    n = name.lower()
    if kind == "kex" and n in _SSH_KEX:
        return _SSH_KEX[n]
    if kind == "hostkey":
        base = n.replace("-cert-v01@openssh.com", "")
        if base in _SSH_HOSTKEY:
            return _SSH_HOSTKEY[base]
    if kind == "cipher":
        m = _SSH_CIPHER.match(n)
        if m:
            mode = m.group(2).split("@")[0].upper()
            return Primitive.AES, {"key_size": int(m.group(1)), "mode": mode}
        if n.startswith("arcfour"):
            return Primitive.RC4, {}
        if n == "3des-cbc":
            return Primitive.TDEA, {"key_size": 168}
        if n == "blowfish-cbc":
            return Primitive.BLOWFISH, {}
    if kind == "mac":
        n = n.replace("-etm@openssh.com", "")
    canon: Canonical | None = canonicalise(n)
    if canon is None:
        return None
    return canon.primitive, dict(canon.params)


def _ssh_lines(text: str) -> Iterator[tuple[int, str, list[str]]]:
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = re.split(r"\s*=\s*|\s+", s, maxsplit=1)
        args = parts[1].split() if len(parts) > 1 else []
        yield no, parts[0], args


def parse_ssh(text: str, path: str) -> Parsed:
    dets: list[RawDetection] = []
    notes: list[str] = []
    for line, key, args in _ssh_lines(text):
        k = key.lower()
        api = f"ssh:{key}"
        if k == "include":
            notes.append(f"{path}:{line}: Include {' '.join(args)} recorded, not followed")
            continue
        spec = _SSH_DIRECTIVES.get(k)
        if spec is None or not args:
            continue
        kind, function = spec
        value = args[0]
        if value.startswith("-"):
            continue  # removes algorithms from the default set; enables nothing
        for name in value.lstrip("+^").split(","):
            found = _ssh_algorithm(kind, name.strip())
            if found is None:
                continue
            primitive, params = found
            dets.append(
                _det(path, line, api, {**params, "setting": f"ssh-{kind}"},
                     AssetType.ALGORITHM, primitive, (function,), "RS-CFG-SSH")
            )  # fmt: skip
    return dets, notes


# --------------------------------------------------------------------------- java.security
_JAVA_LEGACY = ("SSLv3", "TLSv1", "TLSv1.1")


def _properties(text: str) -> Iterator[tuple[int, str, str]]:
    """Java properties: ``key=value`` or ``key: value`` with ``\\`` continuations."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i + 1
        s = lines[i].strip()
        i += 1
        if not s or s[0] in "#!":
            continue
        while s.endswith("\\") and i < len(lines):
            s = s[:-1] + lines[i].strip()
            i += 1
        m = re.match(r"([^=:\s]+)\s*[=:\s]\s*(.*)$", s)
        if m:
            yield start, m.group(1), m.group(2)


def parse_java_security(text: str, path: str) -> Parsed:
    dets: list[RawDetection] = []
    notes: list[str] = []
    for line, key, value in _properties(text):
        api = f"java.security:{key}"
        if key == "include":
            notes.append(f"{path}:{line}: include {value} recorded, not followed")
        elif key == "jdk.tls.disabledAlgorithms":
            disabled = {t.strip().split()[0].lower() for t in value.split(",") if t.strip()}
            enabled = [p for p in _JAVA_LEGACY if p.lower() not in disabled]
            dets.append(_protocols(path, line, api, [*enabled, "TLSv1.2", "TLSv1.3"]))
    return dets, notes


# --------------------------------------------------------------------------- Apache mod_ssl
_APACHE_ALL = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")


def _apache_lines(text: str) -> Iterator[tuple[int, str, list[str]]]:
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i + 1
        s = lines[i].strip()
        i += 1
        while s.endswith("\\") and i < len(lines):
            s = s[:-1] + " " + lines[i].strip()
            i += 1
        if not s or s.startswith(("#", "<")):
            continue
        try:
            words = shlex.split(s, comments=False, posix=True)
        except ValueError:
            words = s.split()
        if words:
            yield start, words[0], words[1:]


def _apache_protocols(args: list[str]) -> list[str]:
    enabled: list[str] = []
    for tok in args:
        sign = tok[0] if tok[:1] in "+-" else "+"
        name = tok.lstrip("+-")
        names = list(_APACHE_ALL) if name.lower() == "all" else [name]
        for n in names:
            if sign == "+" and n not in enabled:
                enabled.append(n)
            elif sign == "-" and n in enabled:
                enabled.remove(n)
    return enabled


def parse_apache(text: str, path: str) -> Parsed:
    dets: list[RawDetection] = []
    notes: list[str] = []
    for line, name, args in _apache_lines(text):
        k = name.lower()
        api = f"apache:{name}"
        if k in ("include", "includeoptional"):
            notes.append(f"{path}:{line}: {name} {' '.join(args)} recorded, not followed")
        elif k in ("sslprotocol", "sslproxyprotocol") and args:
            dets.append(_protocols(path, line, api, _apache_protocols(args)))
        elif k in ("sslciphersuite", "sslproxyciphersuite") and args:
            dets.append(_ciphers(path, line, api, args[-1]))
        elif k == "sslopensslconfcmd" and len(args) >= 2:
            cmd = args[0].lower()
            if cmd in ("groups", "curves"):
                dets.extend(_groups(path, line, api, " ".join(args[1:])))
            elif cmd == "minprotocol":
                dets.append(_protocols(path, line, api, [args[1]]))
    return dets, notes


# --------------------------------------------------------------------------- Terraform
_TF_ATTR = re.compile(r"^\s*(?P<k>[A-Za-z_][\w-]*)\s*=\s*\"(?P<v>[^\"]*)\"")
_TF_MIN_VERSION = frozenset(
    {
        "min_tls_version",
        "minimum_tls_version",
        "minimum_protocol_version",
        "tls_min_version",
        "ssl_minimum_protocol_version",
    }
)


@dataclass(frozen=True)
class ElbPolicy:
    protocols: tuple[str, ...]
    groups: tuple[str, ...]


@cache
def load_elb_policies() -> dict[str, ElbPolicy]:
    """AWS ELB predefined policies, from ruleset/aws-elb-policies.yml (DQ-020)."""
    from rsashift.rules import default_ruleset_dir

    path = default_ruleset_dir() / "aws-elb-policies.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {
        name: ElbPolicy(tuple(e["protocols"]), tuple(e.get("groups") or ()))
        for name, e in data["policies"].items()
    }


def _elb_policy(path: str, line: int, api: str, name: str) -> list[RawDetection]:
    known = load_elb_policies().get(name)
    if known is None:
        # Unknown name: record the setting, but claim nothing about its protocols.
        return [
            _det(
                path, line, api, {"setting": "protocols", "policy": name, "policy_resolved": False}
            )
        ]
    out = [_protocols(path, line, api, list(known.protocols))]
    if known.groups:
        out.extend(_groups(path, line, api, ":".join(known.groups)))
    return out


def parse_terraform(text: str, path: str) -> Parsed:
    dets: list[RawDetection] = []
    for line, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith(("#", "//")):
            continue
        m = _TF_ATTR.match(raw)
        if not m:
            continue
        key, value = m.group("k"), m.group("v")
        api = f"terraform:{key}"
        if key in _TF_MIN_VERSION:
            version = tls_version_name(value)
            if version is not None:
                dets.append(_protocols(path, line, api, [version]))
        elif key == "ssl_policy" and value.startswith("ELBSecurityPolicy-"):
            dets.extend(_elb_policy(path, line, api, value))
    return dets, []


# --------------------------------------------------------------------------- Kubernetes
_K8S_KEY = re.compile(
    r"^\s*(?:-[ \t]*)?[\"']?(?:[\w./-]+/)?(?P<k>[A-Za-z][\w-]*)[\"']?[ \t]*:(?P<v>[^#]*)"
)
_K8S_PROTOCOLS = frozenset({"ssl-protocols", "proxy-ssl-protocols"})
_K8S_CIPHERS = frozenset({"ssl-ciphers", "proxy-ssl-ciphers"})
_K8S_MIN = frozenset({"minProtocolVersion", "minVersion", "min-tls-version"})


def parse_kubernetes(text: str, path: str) -> Parsed:
    dets: list[RawDetection] = []
    for line, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        m = _K8S_KEY.match(raw)
        if not m:
            continue
        key, value = m.group("k"), m.group("v").strip().strip("\"'").strip()
        if not value:
            continue
        api = f"kubernetes:{key}"
        if key in _K8S_PROTOCOLS:
            dets.append(_protocols(path, line, api, value.split()))
        elif key in _K8S_CIPHERS:
            dets.append(_ciphers(path, line, api, value))
        elif key == "ssl-ecdh-curve":
            dets.extend(_groups(path, line, api, value))
        elif key in _K8S_MIN and "TLS" in value.upper():  # minVersion is generic
            version = tls_version_name(value)
            if version is not None:
                dets.append(_protocols(path, line, api, [version]))
    return dets, []


# --------------------------------------------------------------------------- analyzers
class SshConfigAnalyzer(_TlsAnalyzer):
    id = "ssh-config"
    kinds = frozenset({"config:ssh"})

    def _parse(self, text: str, path: str) -> Parsed:
        return parse_ssh(text, path)


class JavaSecurityAnalyzer(_TlsAnalyzer):
    id = "java-security"
    kinds = frozenset({"config:java-security"})

    def _parse(self, text: str, path: str) -> Parsed:
        return parse_java_security(text, path)


class ApacheTlsAnalyzer(_TlsAnalyzer):
    id = "apache-tls"
    kinds = frozenset({"config:apache"})

    def _parse(self, text: str, path: str) -> Parsed:
        return parse_apache(text, path)


class TerraformTlsAnalyzer(_TlsAnalyzer):
    id = "terraform-tls"
    kinds = frozenset({"config:terraform"})

    def _parse(self, text: str, path: str) -> Parsed:
        return parse_terraform(text, path)


class KubernetesTlsAnalyzer(_TlsAnalyzer):
    id = "kubernetes-tls"
    kinds = frozenset({"config:kubernetes"})

    def _parse(self, text: str, path: str) -> Parsed:
        return parse_kubernetes(text, path)
