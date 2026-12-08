"""Python dependency manifest parsers (design section 4.3, FR-06).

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

Scope = Literal["main", "optional", "dev", "lock"]


class ManifestError(ValueError):
    """The manifest could not be parsed."""


@dataclass(frozen=True)
class Dependency:
    name: str  # PEP 503 normalised
    spec: str  # version specifier as written ("" when absent or a URL)
    version: str | None  # exact pinned version when known
    path: str
    line: int
    scope: Scope = "main"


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
    except (
        UnicodeDecodeError,
        tomllib.TOMLDecodeError,
        json.JSONDecodeError,
        configparser.Error,
    ) as exc:
        raise ManifestError(f"{path}: {exc}") from exc
    except (AttributeError, TypeError) as exc:  # structurally unexpected content
        raise ManifestError(f"{path}: unexpected structure ({exc})") from exc
    except RecursionError:  # deeply nested arrays/tables exhaust the stdlib parsers
        raise ManifestError(f"{path}: nesting too deep") from None
    return []
