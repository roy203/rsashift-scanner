"""Documentation exists and relative Markdown links resolve (step20 task-01)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_SKIP_DIRS = {".git", ".venv", "node_modules", ".agents", ".windsurf", ".claude", "corpus"}

REQUIRED = [
    "README.md", "METHODOLOGY.md", "SECURITY.md", "CONTRIBUTING.md", "TRADEMARK.md",
    "docs/cli.md", "docs/sdk.md", "docs/report-schema.md", "docs/policy-authoring.md",
    "docs/rule-authoring.md", "docs/limitations.md", "docs/security-model.md",
    "docs/best-practices.md",
]  # fmt: skip


def _markdown() -> list[Path]:
    return [
        p for p in ROOT.rglob("*.md")
        if not (set(p.relative_to(ROOT).parts) & _SKIP_DIRS)
    ]  # fmt: skip


@pytest.mark.parametrize("rel", REQUIRED)
def test_required_docs_exist(rel: str) -> None:
    assert (ROOT / rel).is_file()


def test_relative_links_resolve() -> None:
    broken = []
    files = _markdown()
    assert len(files) >= 12
    for md in files:
        text = re.sub(r"```.*?```", "", md.read_text(encoding="utf-8"), flags=re.S)
        for target in _LINK.findall(text):
            if re.match(r"^[a-z]+:", target) or target.startswith("#"):
                continue
            path = target.split("#", 1)[0]
            if path and not (md.parent / path).exists():
                broken.append(f"{md.relative_to(ROOT)} -> {target}")
    assert not broken, broken


def test_cli_doc_lists_every_scan_option() -> None:
    from typer.main import get_command

    from rsashift.cli import app

    doc = (ROOT / "docs" / "cli.md").read_text()
    scan = get_command(app).commands["scan"]  # type: ignore[attr-defined]
    for param in scan.params:
        for opt in param.opts:
            if opt.startswith("--") and opt != "--help":
                assert opt in doc, opt


def test_methodology_matches_policy() -> None:
    from rsashift.policy import default_policy_dir, load_policy

    pol = load_policy(default_policy_dir() / "nist-2026.yml").policy
    doc = (ROOT / "METHODOLOGY.md").read_text()
    for cat, w in pol.categories.items():
        assert re.search(rf"\| {re.escape(cat)} \| {w:.2f} \|", doc), cat
    for band, floor in pol.grade_bands.items():
        assert f"{band} >= {floor}" in doc, band
