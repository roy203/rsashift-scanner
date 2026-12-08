"""Publication-boundary and governance checks for the public repository."""

import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRIVATE_PREFIXES = (".agents/", ".serena/", ".windsurf/", ".claude/")
REQUIRED_FILES = (
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "TRADEMARK.md",
    "METHODOLOGY.md",
    "CHANGELOG.md",
    "CHANGELOG-METHODOLOGY.md",
)


def _tracked() -> list[str]:
    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run([git, "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def test_no_private_paths_tracked() -> None:
    leaked = [p for p in _tracked() if p.startswith(PRIVATE_PREFIXES)]
    assert leaked == [], f"private paths are tracked: {leaked}"


def test_private_paths_gitignored() -> None:
    ignore = (ROOT / ".gitignore").read_text()
    for prefix in PRIVATE_PREFIXES:
        assert prefix in ignore.splitlines(), f"{prefix} missing from .gitignore"


@pytest.mark.parametrize("name", REQUIRED_FILES)
def test_governance_file_present(name: str) -> None:
    assert (ROOT / name).is_file(), f"{name} is missing"


def test_contributing_requires_dco() -> None:
    assert "Signed-off-by" in (ROOT / "CONTRIBUTING.md").read_text()
