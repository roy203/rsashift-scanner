"""Analyzer registry.

Built-in analyzers are always available. Third-party analyzers are loaded only
when explicitly requested by name (threat T8); default resolution never
consults entry points.
"""

from __future__ import annotations

import importlib
from functools import cache
from pathlib import Path

from rsashift.analyzers.base import AnalysisContext, Analyzer
from rsashift.errors import UsageError
from rsashift.models import RawDetection, ScanUnit
from rsashift.rules import Ruleset

ENTRY_POINT_GROUP = "rsashift.analyzers"

#: id -> "module:Class"
BUILTIN: dict[str, str] = {
    "python": "rsashift.analyzers.python.analyzer:PythonAnalyzer",
    "java": "rsashift.analyzers.java.analyzer:JavaAnalyzer",
    "javascript": "rsashift.analyzers.javascript.analyzer:JsAnalyzer",
    "manifest": "rsashift.analyzers.manifest:ManifestAnalyzer",
    "x509": "rsashift.analyzers.x509:X509Analyzer",
    "openssl-cnf": "rsashift.analyzers.tls:OpenSSLCnfAnalyzer",
    "nginx-tls": "rsashift.analyzers.tls:NginxTlsAnalyzer",
    "ssh-config": "rsashift.analyzers.config:SshConfigAnalyzer",
    "java-security": "rsashift.analyzers.config:JavaSecurityAnalyzer",
    "apache-tls": "rsashift.analyzers.config:ApacheTlsAnalyzer",
    "terraform-tls": "rsashift.analyzers.config:TerraformTlsAnalyzer",
    "kubernetes-tls": "rsashift.analyzers.config:KubernetesTlsAnalyzer",
}


def resolve_analyzers(requested: tuple[str, ...] | None) -> dict[str, str]:
    if requested is None:
        return dict(BUILTIN)
    out: dict[str, str] = {}
    unknown = [r for r in requested if r not in BUILTIN]
    eps: dict[str, str] = {}
    if unknown:
        from importlib.metadata import entry_points

        eps = {ep.name: ep.value for ep in entry_points(group=ENTRY_POINT_GROUP)}
    for name in requested:
        spec = BUILTIN.get(name) or eps.get(name)
        if spec is None:
            raise UsageError(f"unknown analyzer '{name}'")
        out[name] = spec
    return out


@cache
def load_analyzer(spec: str) -> Analyzer:
    module, _, attr = spec.partition(":")
    cls = getattr(importlib.import_module(module), attr)
    inst: Analyzer = cls()
    return inst


def supported_kinds(specs: dict[str, str]) -> frozenset[str]:
    kinds: set[str] = set()
    for spec in specs.values():
        kinds |= load_analyzer(spec).kinds
    return frozenset(kinds)


def kind_for_fixture(rel: str, content: bytes) -> str:
    from rsashift.discovery.classify import classify

    return classify(rel, content[:8192]).kind


def detect_file(path: Path, rel: str, ruleset: Ruleset) -> list[RawDetection] | None:
    """Analyse one fixture file in-process; None when no analyzer handles it."""
    content = path.read_bytes()
    kind = kind_for_fixture(rel, content)
    handlers = [load_analyzer(s) for s in BUILTIN.values()]
    handlers = [a for a in handlers if kind in a.kinds]
    if not handlers:
        return None
    unit = ScanUnit(path=rel, kind=kind, size=len(content), blob_sha="")
    ctx = AnalysisContext(ruleset=ruleset)
    out: list[RawDetection] = []
    for a in handlers:
        out.extend(a.analyze(unit, content, ctx).detections)
    return out
