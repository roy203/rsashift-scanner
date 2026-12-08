"""Dependency manifest parsers for Python and npm (design section 4.3, FR-06).

Every parser reads text only. Nothing is installed, imported, fetched or
executed: ``setup.py`` is read through the tree-sitter CST and only literal
strings in ``install_requires=[...]`` are taken. Includes (``-r``/``-c``) and
URLs are never followed; each manifest is analysed on its own.
"""

from __future__ import annotations

import configparser
import json
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

import yaml

Scope = Literal["main", "optional", "dev", "lock"]
Ecosystem = Literal["pypi", "npm"]


class ManifestError(ValueError):
    """The manifest could not be parsed."""


@dataclass(frozen=True)
class Dependency:
    name: str  # PEP 503 normalised (pypi) or lower-cased package name (npm)
    spec: str  # version specifier as written ("" when absent or a URL)
    version: str | None  # exact pinned version when known
    path: str
    line: int
    scope: Scope = "main"
    ecosystem: Ecosystem = "pypi"


_NAME_RE = re.compile(r"[-_.]+")
_REQ = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?P<rest>.*)$"
)
_PIN = re.compile(r"^===?\s*(?P<v>[A-Za-z0-9.+!_-]+)$")
_BARE_VERSION = re.compile(r"^\d[A-Za-z0-9.+!_-]*$")


def normalize_name(name: str) -> str:
    return _NAME_RE.sub("-", name).lower()


def _pinned(spec: str) -> str | None:
    m = _PIN.match(spec.strip())
    return m.group("v") if m else None


def _pep508(raw: str) -> tuple[str, str] | None:
    """Return (name, spec) for a PEP 508 string; markers dropped, URLs not followed."""
    m = _REQ.match(raw)
    if m is None:
        return None
    rest = m.group("rest").split(";", 1)[0].strip()
    spec = "" if rest.startswith("@") else rest.replace(" ", "")
    return m.group("name"), spec


class _Lines:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()

    def find(self, *needles: str) -> int:
        for needle in needles:
            for i, line in enumerate(self.lines, 1):
                if needle and needle in line:
                    return i
        return 1

    def key(self, name: str) -> int:
        pat = re.compile(rf"^\s*[\"']?{re.escape(name)}[\"']?\s*=", re.I)
        for i, line in enumerate(self.lines, 1):
            if pat.match(line):
                return i
        return self.find(name)


def _dep(name: str, spec: str, path: str, line: int, scope: Scope) -> Dependency:
    return Dependency(normalize_name(name), spec, _pinned(spec), path, line, scope)


# --------------------------------------------------------------------------- formats
def _requirements(text: str, path: str) -> list[Dependency]:
    out: list[Dependency] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = re.split(r"(^|\s)#", raw, maxsplit=1)[0].strip()
        if not line or line.startswith("-"):
            continue  # options, includes (-r/-c), editables: never followed
        parsed = _pep508(line)
        if parsed:
            out.append(_dep(parsed[0], parsed[1], path, i, "main"))
    return out


def _pep508_list(items: Iterable[Any], lines: _Lines, path: str, scope: Scope) -> list[Dependency]:
    out: list[Dependency] = []
    for item in items:
        if not isinstance(item, str):
            continue  # e.g. {include-group = "..."}
        parsed = _pep508(item)
        if parsed:
            out.append(
                _dep(parsed[0], parsed[1], path, lines.find(f'"{item}"', f"'{item}'", item), scope)
            )
    return out


def _poetry_table(table: Any, lines: _Lines, path: str, scope: Scope) -> list[Dependency]:
    out: list[Dependency] = []
    if not isinstance(table, dict):
        return out
    for name, value in table.items():
        if name.lower() == "python":
            continue
        spec = value.get("version", "") if isinstance(value, dict) else value
        spec = spec if isinstance(spec, str) else ""
        spec = "" if spec == "*" else spec
        if _BARE_VERSION.match(spec):
            spec = f"=={spec}"
        out.append(_dep(name, spec.replace(" ", ""), path, lines.key(name), scope))
    return out


def _pyproject(text: str, path: str) -> list[Dependency]:
    data = tomllib.loads(text)
    lines = _Lines(text)
    out: list[Dependency] = []
    project = data.get("project", {})
    out += _pep508_list(project.get("dependencies", []), lines, path, "main")
    for items in project.get("optional-dependencies", {}).values():
        out += _pep508_list(items, lines, path, "optional")
    for items in data.get("dependency-groups", {}).values():
        out += _pep508_list(items, lines, path, "dev")
    tool = data.get("tool", {})
    poetry = tool.get("poetry", {})
    out += _poetry_table(poetry.get("dependencies"), lines, path, "main")
    out += _poetry_table(poetry.get("dev-dependencies"), lines, path, "dev")
    for group in poetry.get("group", {}).values():
        out += _poetry_table(group.get("dependencies"), lines, path, "dev")
    out += _pep508_list(tool.get("uv", {}).get("dev-dependencies", []), lines, path, "dev")
    return out


def _pipfile(text: str, path: str) -> list[Dependency]:
    data = tomllib.loads(text)
    lines = _Lines(text)
    return _poetry_table(data.get("packages"), lines, path, "main") + _poetry_table(
        data.get("dev-packages"), lines, path, "dev"
    )


def _pipfile_lock(text: str, path: str) -> list[Dependency]:
    data = json.loads(text)
    lines = _Lines(text)
    out: list[Dependency] = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            spec = info.get("version", "") if isinstance(info, dict) else ""
            out.append(_dep(name, spec, path, lines.find(f'"{name}"'), "lock"))
    return out


def _lockfile(text: str, path: str) -> list[Dependency]:
    data = tomllib.loads(text)
    lines = _Lines(text)
    out: list[Dependency] = []
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        source = pkg.get("source", {})
        if not isinstance(name, str) or (
            isinstance(source, dict) and ({"editable", "virtual"} & set(source))
        ):
            continue  # the project itself
        spec = f"=={version}" if isinstance(version, str) else ""
        out.append(_dep(name, spec, path, lines.find(f'name = "{name}"', name), "lock"))
    return out


def _setup_cfg(text: str, path: str) -> list[Dependency]:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(text)
    raw = cp.get("options", "install_requires", fallback="")
    lines = _Lines(text)
    items = [
        x.strip()
        for x in raw.replace(";", "\n;").splitlines()
        if x.strip() and not x.startswith(";")
    ]
    return _pep508_list(items, lines, path, "main")


def _setup_py(content: bytes, path: str) -> list[Dependency]:
    from rsashift.analyzers.python.parse import iter_nodes, parse, string_value, text

    out: list[Dependency] = []
    for node in iter_nodes(parse(content).root_node):
        if (
            node.type != "keyword_argument"
            or text(node.child_by_field_name("name")) != "install_requires"
        ):
            continue
        value = node.child_by_field_name("value")
        if value is None or value.type != "list":
            continue
        for item in value.named_children:
            s = string_value(item)
            parsed = _pep508(s) if s else None
            if parsed:
                out.append(_dep(parsed[0], parsed[1], path, item.start_point[0] + 1, "main"))
    return out


# --------------------------------------------------------------------------- npm
# package.json and the three lockfile formats are read as data only: no
# scripts, no workspaces resolution, no registry access. YAML is loaded with
# the safe loader and anchors/aliases are rejected before expansion.
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$")
_NPM_EXACT = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$")
_NPM_SECTIONS: tuple[tuple[str, Scope], ...] = (
    ("dependencies", "main"),
    ("devDependencies", "dev"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "optional"),
)


# Quoted keys, or bare words separated by blanks; no lazy group can overlap the
# trailing whitespace, so matching stays linear on long lines.
_KEY_LINE = re.compile(
    r"""^[ \t]*(?:(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)')[ \t]*|(?P<bare>[^"'\s:][^"':\n]*)):"""
)


def _key_lines(text: str) -> dict[str, int]:
    """First line of every mapping key: one pass, so large lockfiles stay linear."""
    out: dict[str, int] = {}
    for i, line in enumerate(text.splitlines(), 1):
        m = _KEY_LINE.match(line)
        if m:
            out.setdefault(m.group("dq") or m.group("sq") or (m.group("bare") or "").rstrip(), i)
    return out


def _npm_dep(
    name: str, spec: str, version: str | None, path: str, line: int, scope: Scope
) -> Dependency | None:
    lname = name.strip().lower()
    if not _NPM_NAME.match(lname):
        return None
    return Dependency(lname, spec, version, path, line, scope, "npm")


def _npm_exact(spec: str) -> str | None:
    m = _NPM_EXACT.match(spec.strip())
    return m.group(1) if m else None


def _json_object(text: str) -> dict[str, Any]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ManifestError("top level is not an object")
    return data


def _package_json(text: str, path: str) -> list[Dependency]:
    data = _json_object(text)
    lines = _Lines(text)
    out: list[Dependency] = []
    for section, scope in _NPM_SECTIONS:
        table = data.get(section) or {}
        if not isinstance(table, dict):
            raise ManifestError(f"{section} is not an object")
        for name, spec in table.items():
            spec = spec if isinstance(spec, str) else ""
            d = _npm_dep(name, spec, _npm_exact(spec), path, lines.find(f'"{name}"'), scope)
            if d:
                out.append(d)
    return out


def _package_lock(text: str, path: str) -> list[Dependency]:
    data = _json_object(text)
    keys = _key_lines(text)
    out: list[Dependency] = []
    packages = data.get("packages")
    if packages is not None:  # lockfileVersion 2 and 3
        if not isinstance(packages, dict):
            raise ManifestError("packages is not an object")
        for key, info in packages.items():
            if "node_modules/" not in key or not isinstance(info, dict):
                continue  # the root project and workspace members
            name = key.rsplit("node_modules/", 1)[1]
            version = info.get("version")
            version = version if isinstance(version, str) else None
            spec = f"={version}" if version else ""
            d = _npm_dep(name, spec, version, path, keys.get(key, 1), "lock")
            if d:
                out.append(d)
        return out
    deps = data.get("dependencies") or {}  # lockfileVersion 1
    if not isinstance(deps, dict):
        raise ManifestError("dependencies is not an object")
    for name, info in deps.items():
        version = info.get("version") if isinstance(info, dict) else None
        version = version if isinstance(version, str) else None
        spec = f"={version}" if version else ""
        d = _npm_dep(name, spec, version, path, keys.get(name, 1), "lock")
        if d:
            out.append(d)
    return out


_YARN_ENTRY = re.compile(r"^(?P<keys>[^\s#].*):\s*$")
_YARN_VERSION = re.compile(r"^\s+version:?\s+\"?(?P<v>[^\"\s]+)\"?\s*$")


def _yarn_key_name(key: str) -> str:
    key = key.strip().strip('"').strip("'")
    at = key.find("@", 1)  # a leading @ belongs to the scope
    return key[:at] if at > 0 else key


def _yarn_lock(text: str, path: str) -> list[Dependency]:
    """yarn v1 and berry lockfiles: entry headers followed by an indented version."""
    out: list[Dependency] = []
    current: tuple[str, int] | None = None
    for i, raw in enumerate(text.splitlines(), 1):
        m = _YARN_ENTRY.match(raw)
        if m:
            first = m.group("keys").split(",")[0]
            name = _yarn_key_name(first)
            current = None if name == "__metadata" else (name, i)
            continue
        v = _YARN_VERSION.match(raw)
        if v and current is not None:
            version = v.group("v")
            d = _npm_dep(current[0], f"={version}", version, path, current[1], "lock")
            if d:
                out.append(d)
            current = None
    return out


def _pnpm_key(key: str) -> tuple[str, str | None]:
    key = key.lstrip("/").split("(", 1)[0]
    at = key.find("@", 1)
    if at <= 0:  # pnpm v5 used name/version
        name, _, ver = key.rpartition("/")
        return (name, ver or None) if name else (key, None)
    return key[:at], key[at + 1 :] or None


_YAML_SAFE: type[yaml.SafeLoader] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _has_alias(text: str) -> bool:
    """True when the YAML stream uses an alias; checked before any expansion."""
    return any(isinstance(ev, yaml.AliasEvent) for ev in yaml.parse(text, Loader=_YAML_SAFE))


def _pnpm_lock(text: str, path: str) -> list[Dependency]:
    if _has_alias(text):
        raise ManifestError("YAML aliases are not accepted in pnpm-lock.yaml")
    if hasattr(yaml, "CSafeLoader"):  # libyaml-backed safe loader when built
        data = yaml.load(text, Loader=yaml.CSafeLoader)
    else:
        data = yaml.safe_load(text)
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ManifestError("top level is not a mapping")
    packages = data.get("packages") or {}
    if not isinstance(packages, dict):
        raise ManifestError("packages is not a mapping")
    keys = _key_lines(text)
    out: list[Dependency] = []
    for key in packages:
        if not isinstance(key, str):
            continue
        name, version = _pnpm_key(key)
        spec = f"={version}" if version else ""
        d = _npm_dep(name, spec, version, path, keys.get(key, 1), "lock")
        if d:
            out.append(d)
    return out


NPM_MANIFESTS = frozenset(
    {"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
)


_REQ_FILE = re.compile(r"^requirements([-_.][\w.-]*)?\.(txt|in)$")


def parse_manifest(filename: str, content: bytes, path: str) -> list[Dependency]:
    """Parse one manifest by file name. Raises ManifestError when malformed."""
    lname = filename.lower()
    try:
        if lname == "setup.py":
            return _setup_py(content, path)
        text = content.decode("utf-8")
        if _REQ_FILE.match(lname):
            return _requirements(text, path)
        if lname == "pyproject.toml":
            return _pyproject(text, path)
        if lname == "pipfile":
            return _pipfile(text, path)
        if lname == "pipfile.lock":
            return _pipfile_lock(text, path)
        if lname in {"poetry.lock", "uv.lock", "pdm.lock"}:
            return _lockfile(text, path)
        if lname == "setup.cfg":
            return _setup_cfg(text, path)
        if lname == "package.json":
            return _package_json(text, path)
        if lname in {"package-lock.json", "npm-shrinkwrap.json"}:
            return _package_lock(text, path)
        if lname == "yarn.lock":
            return _yarn_lock(text, path)
        if lname == "pnpm-lock.yaml":
            return _pnpm_lock(text, path)
    except (
        UnicodeDecodeError,
        tomllib.TOMLDecodeError,
        json.JSONDecodeError,
        configparser.Error,
        yaml.YAMLError,
    ) as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    except (AttributeError, TypeError) as exc:  # structurally unexpected content
        raise ManifestError(f"{path}: unexpected structure ({exc})") from exc
    except RecursionError:  # deeply nested arrays/tables exhaust the stdlib parsers
        raise ManifestError(f"{path}: nesting too deep") from None
    return []
