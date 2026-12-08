"""Automated dependency and digest maintenance (QA: DQ-020)."""

from __future__ import annotations

from pathlib import Path

import yaml

CFG = Path(__file__).parent.parent / ".github" / "dependabot.yml"


def test_dependabot_covers_actions_docker_and_uv() -> None:
    cfg = yaml.safe_load(CFG.read_text(encoding="utf-8"))
    assert cfg["version"] == 2
    eco = {u["package-ecosystem"]: u for u in cfg["updates"]}
    assert {"github-actions", "docker", "uv"} <= set(eco)
    for u in eco.values():
        assert u["directory"] == "/"
        assert u["schedule"]["interval"] in {"weekly", "monthly"}
        assert u.get("open-pull-requests-limit", 5) <= 5
        assert u["commit-message"]["prefix"] in {"build", "ci", "chore"}
    # Dependabot opens pull requests only; it never merges or publishes.
    assert "auto-merge" not in CFG.read_text(encoding="utf-8")
