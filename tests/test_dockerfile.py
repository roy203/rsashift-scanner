"""Container image policy (step30 task-02): pinned bases, non-root, no secrets in context."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent
DOCKERFILE = ROOT / "Dockerfile"


def _instructions() -> list[tuple[str, str]]:
    text = DOCKERFILE.read_text(encoding="utf-8").replace("\\\n", " ")
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            op, _, rest = s.partition(" ")
            out.append((op.upper(), rest.strip()))
    return out


def test_every_base_image_is_digest_pinned() -> None:
    images = [rest.split()[0] for op, rest in _instructions() if op == "FROM"]
    copies = re.findall(r"--from=(\S+)", DOCKERFILE.read_text(encoding="utf-8"))
    stages = {
        rest.split()[-1] for op, rest in _instructions() if op == "FROM" and " AS " in rest.upper()
    }
    assert len(images) >= 2  # multi-stage
    for ref in images + [c for c in copies if c not in stages]:
        assert re.search(r"@sha256:[0-9a-f]{64}$", ref), ref
    # The image runs a Python minor that the CI test matrix covers (3.11 and 3.13).
    assert any(i.startswith("python:3.13-slim@") for i in images)


def test_final_user_is_non_root() -> None:
    users = [rest for op, rest in _instructions() if op == "USER"]
    assert users, "no USER instruction"
    final = users[-1].split(":")[0]
    assert final not in {"root", "0"}
    last_from = max(i for i, (op, _) in enumerate(_instructions()) if op == "FROM")
    last_user = max(i for i, (op, _) in enumerate(_instructions()) if op == "USER")
    assert last_user > last_from


def test_entrypoint_and_no_network_tools_at_runtime() -> None:
    ins = _instructions()
    assert any(op == "ENTRYPOINT" and "rsashift" in rest for op, rest in ins)
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "ADD http" not in text and "curl" not in text and "wget" not in text


def test_dockerignore_keeps_private_and_bulky_paths_out() -> None:
    ignored = {
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    for p in (
        ".agents",
        ".windsurf",
        ".claude",
        ".serena",
        ".git",
        ".venv",
        ".env*",
        "tests",
        "bench",
    ):
        assert p in ignored, p


def test_ci_builds_and_smokes_without_pushing() -> None:
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "docker.yml").read_text())
    text = (ROOT / ".github" / "workflows" / "docker.yml").read_text()
    assert wf["permissions"] == {"contents": "read"}
    assert "docker push" not in text and "push: true" not in text
    assert "--network none" in text and ":ro" in text and "--read-only" in text
    for job in wf["jobs"].values():
        for step in job["steps"]:
            uses = step.get("uses")
            if uses:
                assert re.search(r"@[0-9a-f]{40}$", uses), uses
