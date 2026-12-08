"""Static lints: backtracking-prone regexes and unsafe loaders (step18 task-02, T4/T5)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

try:  # Python 3.11+: the regex parser lives in re._parser
    import re._parser as sre_parse  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_parse  # type: ignore[no-redef]


ROOT = Path(__file__).parent.parent
CODE_DIRS = [ROOT / "src", ROOT / "bench", ROOT / "fuzz"]
_RE_FUNCS = {"compile", "search", "match", "fullmatch", "findall", "finditer", "sub", "split"}
_REPEATS = {sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT}
_UNBOUNDED = sre_parse.MAXREPEAT


def _py_files() -> list[Path]:
    return [p for d in CODE_DIRS if d.exists() for p in d.rglob("*.py") if "corpus" not in p.parts]


def _has_unbounded_repeat(items: list[tuple[object, object]]) -> bool:
    for op, av in items:
        if op in _REPEATS and av[1] == _UNBOUNDED:  # type: ignore[index]
            return True
        for sub in _children(op, av):
            if _has_unbounded_repeat(sub):
                return True
    return False


def _children(op: object, av: object) -> list[list[tuple[object, object]]]:
    if op in _REPEATS:
        return [list(av[2])]  # type: ignore[index]
    if op == sre_parse.SUBPATTERN:
        return [list(av[-1])]  # type: ignore[index]
    if op == sre_parse.BRANCH:
        return [list(b) for b in av[1]]  # type: ignore[index]
    return []


def _mandatory_literal(items: list[tuple[object, object]]) -> bool:
    """True when the body always consumes a non-repeated element (a separator)."""
    for op, av in items:
        if op in (sre_parse.LITERAL, sre_parse.NOT_LITERAL, sre_parse.IN, sre_parse.ANY):
            return True
        if op == sre_parse.SUBPATTERN and _mandatory_literal(list(av[-1])):  # type: ignore[index]
            return True
        # A bounded mandatory repeat (a{2}) acts as a separator; a+ does not.
        if (
            op in _REPEATS
            and av[0] >= 1  # type: ignore[index]
            and av[1] != _UNBOUNDED  # type: ignore[index]
            and _mandatory_literal(list(av[2]))  # type: ignore[index]
        ):
            return True
    return False


def backtracking_risks(pattern: str | bytes) -> list[str]:
    """Flag an unbounded repeat whose body is itself only unbounded repeats: (a+)+, (\\w*)*."""
    risks: list[str] = []

    def walk(items: list[tuple[object, object]]) -> None:
        for op, av in items:
            if op in _REPEATS and av[1] == _UNBOUNDED:  # type: ignore[index]
                body = list(av[2])  # type: ignore[index]
                if _has_unbounded_repeat(body) and not _mandatory_literal(body):
                    risks.append("nested unbounded quantifier")
            for sub in _children(op, av):
                walk(sub)

    parsed = sre_parse.parse(pattern.decode("latin-1") if isinstance(pattern, bytes) else pattern)
    walk(list(parsed))
    return risks


def _regex_literals() -> list[tuple[str, int, str | bytes]]:
    out: list[tuple[str, int, str | bytes]] = []
    for path in _py_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in _RE_FUNCS
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, (str, bytes))
            ):
                out.append((str(path.relative_to(ROOT)), node.lineno, node.args[0].value))
    return out


@pytest.mark.parametrize(
    "pattern", [r"(a+)+$", r"(\w*)*x", r"^(\s*\S*)*$", r"(?:a|a+)+", rb"(x+)+"]
)
def test_regex_lint_flags_known_bad(pattern: str | bytes) -> None:
    assert backtracking_risks(pattern)


@pytest.mark.parametrize(
    "pattern", [r"^(\d+(?:\.\d+)*)", r"([A-Z0-9-]+(?:\s*,\s*[A-Z0-9-]+)*)", r"a+b+", r"(ab)+"]
)
def test_regex_lint_accepts_separated_repeats(pattern: str) -> None:
    assert not backtracking_risks(pattern)


def test_codebase_regexes_are_not_backtracking_prone() -> None:
    found = _regex_literals()
    assert len(found) >= 10  # the lint must actually see the code's patterns
    bad = [(p, ln, pat) for p, ln, pat in found if backtracking_risks(pat)]
    assert not bad, bad


_FORBIDDEN_CALLS = {"eval", "exec"}
_FORBIDDEN_MODULES = ("xml.etree", "xml.dom", "xml.sax", "lxml", "pickle", "marshal", "shelve")


def _unsafe(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    issues: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in _FORBIDDEN_CALLS:
                issues.append(f"{f.id}() at {node.lineno}")
            if (
                isinstance(f, ast.Attribute)
                and isinstance(f.value, ast.Name)
                and f.value.id == "yaml"
            ):
                if f.attr in {"unsafe_load", "full_load", "load_all", "unsafe_load_all"}:
                    issues.append(f"yaml.{f.attr} at {node.lineno}")
                if f.attr == "load":
                    loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
                    if not (
                        isinstance(loader, ast.Attribute)
                        and loader.attr in {"SafeLoader", "CSafeLoader"}
                    ):
                        issues.append(f"yaml.load without SafeLoader at {node.lineno}")
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        for n in names:
            if any(n == m or n.startswith(m + ".") for m in _FORBIDDEN_MODULES):
                issues.append(f"import {n} at {node.lineno}")
    return issues


def test_unsafe_code_lint_catches_examples(tmp_path: Path) -> None:
    p = tmp_path / "x.py"
    p.write_text(
        "import yaml\nimport xml.etree.ElementTree as ET\nfrom pickle import loads\n"
        "yaml.load(s)\nyaml.load(s, Loader=yaml.Loader)\nyaml.load(s, Loader=yaml.SafeLoader)\n"
        "eval('1')\nexec('x')\n"
    )
    issues = _unsafe(p)
    assert len(issues) == 6, issues


def test_codebase_has_no_unsafe_loaders_or_eval() -> None:
    bad = {str(p.relative_to(ROOT)): _unsafe(p) for p in _py_files()}
    assert not {k: v for k, v in bad.items() if v}


def test_scanner_never_imports_subprocess() -> None:
    """T1: the scanner package itself has no process-spawning imports."""
    for p in (ROOT / "src").rglob("*.py"):
        text = p.read_text(encoding="utf-8")
        assert not re.search(r"^\s*(import|from)\s+subprocess\b", text, re.M), p
        assert "os.system(" not in text and "os.popen(" not in text, p
