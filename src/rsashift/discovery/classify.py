"""Pure file classification (design section 4.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import PurePosixPath

import yaml

from rsashift.models import ContextTag

HEAD_BYTES = 8192

SOURCE_LANGUAGES: dict[str, str] = {
    ".py": "python", ".pyi": "python",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".go": "go", ".rs": "rust", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp",
    ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".cs": "csharp", ".rb": "ruby",
    ".php": "php", ".swift": "swift", ".m": "objc", ".mm": "objc", ".dart": "dart",
    ".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".lua": "lua", ".pl": "perl",
    ".pm": "perl", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
}  # fmt: skip

PY_MANIFESTS = {
    "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock",
    "setup.py", "setup.cfg", "pdm.lock",
}  # fmt: skip
NPM_MANIFESTS = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
}
_REQ_RE = re.compile(r"^requirements([-_.][\w.-]*)?\.(txt|in)$")
CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".jks", ".csr", ".p7b"}
_K8S_RE = re.compile(rb"(?m)^apiVersion:\s*\S")
_PEM_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]{1,40}-----")

_TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "specs", "e2e", "e2e-test",
              "e2e-tests", "testdata", "test-data", "fixtures", "__fixtures__",
              "__mocks__"}  # fmt: skip
# JS/TS (foo.test.ts, foo.spec.js) and Go (foo_test.go) test files. Java tests live under src/test/.
_TEST_NAME_RE = re.compile(r"\.(test|spec)\.(c|m)?[jt]sx?$|_test\.go$")
_DOC_EXTS = (".md", ".mdx", ".rst", ".adoc")
_VENDOR_DIRS = {"vendor", "vendored", "third_party", "third-party", "thirdparty",
                "site-packages", "external", "extern"}  # fmt: skip
_DOC_DIRS = {"doc", "docs", "documentation"}
_EXAMPLE_DIRS = {"example", "examples", "sample", "samples", "demo", "demos"}


@dataclass(frozen=True)
class Classification:
    kind: str
    language: str | None
    tags: tuple[ContextTag, ...]


@cache
def _ignores_config() -> dict[str, list[str]]:
    text = files("rsashift.ruleset").joinpath("ignores.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return {"exclude": list(data["exclude"]), "generated_markers": list(data["generated_markers"])}


def default_excludes() -> list[str]:
    return _ignores_config()["exclude"]


def _config_kind(name: str, parts: tuple[str, ...], head: bytes) -> str | None:
    if name == "java.security":
        return "config:java-security"
    if name in {"sshd_config", "ssh_config"}:
        return "config:ssh"
    if name == "openssl.cnf" or name.endswith(".cnf"):
        return "config:openssl"
    if name in {"httpd.conf", "apache2.conf"}:
        return "config:apache"
    if name == "nginx.conf":
        return "config:nginx"
    if name.endswith(".tf"):
        return "config:terraform"
    if name.endswith((".yaml", ".yml")) and _K8S_RE.search(head):
        return "config:kubernetes"
    if name.endswith(".conf"):
        if b"ssl_protocols" in head or b"ssl_ciphers" in head or "nginx" in parts:
            return "config:nginx"
        if b"SSLProtocol" in head or b"SSLCipherSuite" in head:
            return "config:apache"
    return None


def _tags(parts: tuple[str, ...], name: str, head: bytes) -> tuple[ContextTag, ...]:
    dirs = {p.lower() for p in parts[:-1]}
    tags: list[ContextTag] = []
    if (
        dirs & _TEST_DIRS
        or name.startswith("test_")
        or name.endswith(("_test.py", "_tests.py"))
        or name == "conftest.py"
        or _TEST_NAME_RE.search(name)
    ):
        tags.append(ContextTag.TEST)
    if dirs & _VENDOR_DIRS:
        tags.append(ContextTag.VENDORED)
    first = head[:1024]
    if any(m.encode() in first for m in _ignores_config()["generated_markers"]):
        tags.append(ContextTag.GENERATED)
    if dirs & _DOC_DIRS or name.endswith(_DOC_EXTS):
        tags.append(ContextTag.DOCS)
    if dirs & _EXAMPLE_DIRS:
        tags.append(ContextTag.EXAMPLE)
    return tuple(tags)


def classify(path: str, head: bytes) -> Classification:
    """Classify a repository-relative POSIX path from its name and first bytes."""
    p = PurePosixPath(path)
    parts = p.parts
    name = p.name
    lname = name.lower()
    suffix = p.suffix.lower()
    tags = _tags(parts, lname, head)
    if b"\x00" in head[:HEAD_BYTES] and suffix not in {".der", ".p12", ".pfx", ".jks"}:
        return Classification("binary", None, ())
    if suffix in CERT_EXTS or _PEM_RE.search(head):
        return Classification("cert-or-key", None, tags)
    if lname in PY_MANIFESTS or _REQ_RE.match(lname):
        return Classification("manifest:python", "python", tags)
    if lname in NPM_MANIFESTS:
        return Classification("manifest:javascript", "javascript", tags)
    cfg = _config_kind(lname, tuple(x.lower() for x in parts), head)
    if cfg:
        return Classification(cfg, None, tags)
    lang = SOURCE_LANGUAGES.get(suffix)
    if lang:
        return Classification(f"source:{lang}", lang, tags)
    return Classification("other", None, tags)
