"""OpenSSL and nginx TLS directive analyzers (design 4.3, FR-05 P0 subset).

Conservative tokenisers: comments and quoting are honoured, includes are
recorded as notes but never followed. Findings describe configuration intent,
not deployed behaviour.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from rsashift.algorithms import canonicalise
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

LEGACY_PROTOCOLS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"})
_WEAK_CIPHER = re.compile(
    r"(?:^|[-_])(RC4|3DES|DES|NULL|ENULL|ANULL|EXP|EXPORT|EXPORT40|EXPORT56|LOW)(?:$|[-_])"
)
_PQ = frozenset({Primitive.HYBRID_KEM, Primitive.ML_KEM})

Statement = tuple[int, list[str]]


def _nginx_statements(text: str) -> Iterator[Statement]:
    """Yield (line, words) per nginx statement, ending at ';', '{' or '}'."""
    words: list[str] = []
    start = 0
    line = 1
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in ";{}":
            if words:
                yield start, words
            words = []
            i += 1
        else:
            if not words:
                start = line
            buf: list[str] = []
            if c in "'\"":
                i += 1
                while i < n and text[i] != c:
                    if text[i] == "\\" and i + 1 < n:
                        i += 1
                    if text[i] == "\n":
                        line += 1
                    buf.append(text[i])
                    i += 1
                i += 1
            else:
                while i < n and not text[i].isspace() and text[i] not in ";{}#":
                    buf.append(text[i])
                    i += 1
            words.append("".join(buf))
    if words:
        yield start, words


def _openssl_statements(text: str) -> Iterator[tuple[int, str, str]]:
    """Yield (line, key, value) for `key = value` lines; '.include' as key."""
    for no, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s or s.startswith("["):
            continue
        if s.lower().startswith(".include"):
            yield no, ".include", s[len(".include") :].strip(" =")
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            yield no, k.strip(), v.strip().strip("\"'")


def _det(
    path: str,
    line: int,
    api: str,
    params: dict[str, ParamValue],
    asset_type: AssetType = AssetType.PROTOCOL,
    primitive: Primitive = Primitive.TLS,
    functions: tuple[CryptoFunction, ...] = (),
    rule_id: str = "RS-CFG-TLS",
) -> RawDetection:
    return RawDetection(
        analyzer_id="tls-config",
        rule_id=rule_id,
        asset_type=asset_type,
        primitive=primitive,
        functions=functions,
        params=params,
        location=Location(path=path, line=line),
        evidence=Evidence(kind=EvidenceKind.CONFIG_DIRECTIVE, api=api, rule_id=rule_id),
    )


def _protocols(path: str, line: int, api: str, names: list[str]) -> RawDetection:
    legacy = sorted({p for p in names if p.lower() in LEGACY_PROTOCOLS})
    params: dict[str, ParamValue] = {"setting": "protocols", "legacy_protocol": bool(legacy)}
    if legacy:
        params["legacy"] = " ".join(legacy)
    return _det(path, line, api, params)


def _ciphers(path: str, line: int, api: str, spec: str) -> RawDetection:
    weak = sorted(
        {
            t
            for t in re.split(r"[:,\s]+", spec)
            if t and t[0] not in "!-" and _WEAK_CIPHER.search(t.lstrip("+").upper())
        }
    )
    params: dict[str, ParamValue] = {"setting": "ciphers", "weak_ciphers": bool(weak)}
    if weak:
        params["weak"] = ":".join(weak)
    return _det(path, line, api, params)


def _groups(path: str, line: int, api: str, spec: str) -> list[RawDetection]:
    out: list[RawDetection] = []
    pq = False
    for g in (t for t in re.split(r"[:,\s]+", spec) if t and t.lower() != "auto"):
        canon = canonicalise(g)
        if canon is None:
            continue
        pq = pq or canon.primitive in _PQ
        out.append(
            _det(
                path,
                line,
                api,
                dict(canon.params),
                AssetType.ALGORITHM,
                canon.primitive,
                (CryptoFunction.KEY_ESTABLISHMENT,),
                "RS-CFG-TLS-GROUP",
            )
        )
    out.append(_det(path, line, api, {"setting": "groups", "pq_group": pq}))
    return out


def parse_nginx(text: str, path: str) -> tuple[list[RawDetection], list[str]]:
    dets: list[RawDetection] = []
    notes: list[str] = []
    for line, words in _nginx_statements(text):
        name, args = words[0], words[1:]
        api = f"nginx:{name}"
        if name == "include":
            notes.append(f"{path}:{line}: include {' '.join(args)} recorded, not followed")
        elif name in ("ssl_protocols", "proxy_ssl_protocols"):
            dets.append(_protocols(path, line, api, args))
        elif name in ("ssl_ciphers", "proxy_ssl_ciphers") and args:
            dets.append(_ciphers(path, line, api, " ".join(args)))
        elif name in ("ssl_ecdh_curve", "ssl_conf_command") and args:
            spec = " ".join(args[1:]) if name == "ssl_conf_command" else " ".join(args)
            if name == "ssl_conf_command" and args[0].lower() not in ("groups", "curves"):
                continue
            dets.extend(_groups(path, line, api, spec))
    return dets, notes


def parse_openssl(text: str, path: str) -> tuple[list[RawDetection], list[str]]:
    dets: list[RawDetection] = []
    notes: list[str] = []
    for line, key, value in _openssl_statements(text):
        k = key.lower()
        api = f"openssl:{key}"
        if k == ".include":
            notes.append(f"{path}:{line}: .include {value} recorded, not followed")
        elif k == "minprotocol":
            dets.append(_protocols(path, line, api, [value]))
        elif k in ("cipherstring", "ciphersuites"):
            dets.append(_ciphers(path, line, api, value))
        elif k in ("groups", "curves"):
            dets.extend(_groups(path, line, api, value))
    return dets, notes


class _TlsAnalyzer:
    id = ""
    version = "0.1.0"
    kinds: frozenset[str] = frozenset()

    def _parse(self, text: str, path: str) -> tuple[list[RawDetection], list[str]]:
        raise NotImplementedError

    def analyze(self, unit: ScanUnit, content: bytes, ctx: AnalysisContext) -> AnalysisResult:
        del ctx
        dets, notes = self._parse(content.decode("utf-8", errors="replace"), unit.path)
        dets = [
            d.model_copy(
                update={
                    "analyzer_id": self.id,
                    "context_tags": unit.tags,
                    "blob_sha": unit.blob_sha,
                }
            )
            for d in dets
        ]
        return AnalysisResult(detections=tuple(dets), notes=tuple(notes))


class OpenSSLCnfAnalyzer(_TlsAnalyzer):
    id = "openssl-cnf"
    kinds = frozenset({"config:openssl"})

    def _parse(self, text: str, path: str) -> tuple[list[RawDetection], list[str]]:
        return parse_openssl(text, path)


class NginxTlsAnalyzer(_TlsAnalyzer):
    id = "nginx-tls"
    kinds = frozenset({"config:nginx"})

    def _parse(self, text: str, path: str) -> tuple[list[RawDetection], list[str]]:
        return parse_nginx(text, path)
