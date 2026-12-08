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


# --------------------------------------------------------------------------- action and examples
EXPR = re.compile(r"\$\{\{")
UNTRUSTED_FILES = [
    p
    for p in FILES
    if p.name == "action.yml" or p.parent.name == "examples" or p.parent.parent.name == "examples"
]


def _runs(node: object) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "run" and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_runs(v))
    elif isinstance(node, list):
        for item in node:
            found.extend(_runs(item))
    return found


@pytest.mark.parametrize("path", UNTRUSTED_FILES, ids=lambda p: p.name)
def test_no_expression_interpolation_in_run(path: pathlib.Path) -> None:
    """Inputs reach shell only through env vars, never via ${{ }} in run scripts."""
    for script in _runs(yaml.safe_load(path.read_text())):
        assert not EXPR.search(script), f"{path.name}: ${{{{ }}}} inside a run script:\n{script}"


def test_action_is_composite_with_expected_inputs() -> None:
    doc = yaml.safe_load((ROOT / "action.yml").read_text())
    assert doc["runs"]["using"] == "composite"
    assert {"path", "policy", "fail-on", "format", "version", "upload-sarif", "fail"} <= set(
        doc["inputs"]
    )
    uses = _uses(doc)
    assert any(u.startswith("github/codeql-action/upload-sarif@") for u in uses)
    assert any(u.startswith("astral-sh/setup-uv@") for u in uses)
    for step in doc["runs"]["steps"]:
        if "run" in step:
            assert step.get("shell") == "bash"


def test_action_scan_step_disables_errexit() -> None:
    """GitHub runs composite bash steps with -e; the scan step must record its exit code."""
    doc = yaml.safe_load((ROOT / "action.yml").read_text())
    scan = next(s for s in doc["runs"]["steps"] if s.get("id") == "scan")
    assert scan["run"].lstrip().splitlines()[2].startswith("set +e")


def test_action_selftest_workflow_runs_local_action() -> None:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "action-selftest.yml").read_text())
    assert "./" in _uses(doc)


def test_comment_workflow_never_checks_out_pr_code() -> None:
    comment = ROOT / "examples" / "workflows" / "rsashift-comment.yml"
    doc = yaml.safe_load(comment.read_text())
    assert set(_triggers(doc)) == {"workflow_run"}  # type: ignore[arg-type]
    assert not any(u.startswith("actions/checkout@") for u in _uses(doc))
    text = comment.read_text()
    assert "head_sha" in text and "pull_request.head" not in text


def test_pr_workflow_is_unprivileged() -> None:
    doc = yaml.safe_load((ROOT / "examples" / "workflows" / "rsashift.yml").read_text())
    assert set(_triggers(doc)) == {"pull_request"}  # type: ignore[arg-type]
    assert doc["permissions"] == {"contents": "read"}
