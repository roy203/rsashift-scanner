"""Supply-chain policy for GitHub workflow and action files."""

import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = (
    sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    + sorted(p for p in [ROOT / "action.yml"] if p.exists())
    + sorted((ROOT / "examples" / "workflows").glob("*.yml"))
)
SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _uses(node: object) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "uses" and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_uses(v))
    elif isinstance(node, list):
        for item in node:
            found.extend(_uses(item))
    return found


def _triggers(doc: dict[object, object]) -> object:
    # PyYAML parses the bare key `on` as boolean True.
    return doc.get("on", doc.get(True))


def test_workflows_exist() -> None:
    assert FILES, "no workflow files found"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_actions_pinned_to_sha(path: pathlib.Path) -> None:
    doc = yaml.safe_load(path.read_text())
    for ref in _uses(doc):
        if ref.startswith("./"):
            continue
        assert SHA_PIN.match(ref), f"{path.name}: '{ref}' is not pinned to a full commit SHA"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_pull_request_target(path: pathlib.Path) -> None:
    triggers = _triggers(yaml.safe_load(path.read_text())) or {}
    names = list(triggers) if isinstance(triggers, (list, dict)) else [triggers]
    assert "pull_request_target" not in names


@pytest.mark.parametrize(
    "path", [p for p in FILES if p.parent.name == "workflows"], ids=lambda p: p.name
)
def test_default_permissions_read_only(path: pathlib.Path) -> None:
    doc = yaml.safe_load(path.read_text())
    perms = doc.get("permissions")
    assert perms is not None, f"{path.name}: top-level permissions must be declared"
    if isinstance(perms, dict):
        assert all(v in ("read", "none") for v in perms.values()), f"{path.name}: {perms}"
    else:
        assert perms in ("read-all", {}), f"{path.name}: {perms}"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_untrusted_interpolation_in_run(path: pathlib.Path) -> None:
    text = path.read_text()
    risky = re.findall(r"run:.*\$\{\{\s*(github\.event\.[^}]*|inputs\.[^}]*)\}\}", text)
    assert not risky, f"{path.name}: interpolate untrusted values via env, found {risky}"
