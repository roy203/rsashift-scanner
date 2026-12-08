"""Fuzz smoke: every target survives a short seeded run (step18 task-02)."""

from __future__ import annotations

import pytest
from fuzz.__main__ import run_fallback
from fuzz.targets import SEEDS, TARGETS


def test_every_target_has_seeds() -> None:
    assert set(TARGETS) == set(SEEDS)


@pytest.mark.parametrize("name", sorted(TARGETS))
def test_fuzz_smoke(name: str) -> None:
    for seed in SEEDS[name]:
        TARGETS[name](seed)
    assert run_fallback(name, seconds=1.5, seed=1234) > 0


# Regressions found by fuzzing.
def test_deeply_nested_toml_is_rejected_not_crashed() -> None:
    from rsashift.manifests import ManifestError, parse_manifest

    data = b"[project]\ndependencies=" + b"[" * 5000
    with pytest.raises(ManifestError, match="nesting too deep"):
        parse_manifest("pyproject.toml", data, "pyproject.toml")


def test_deeply_nested_yaml_config_is_rejected_not_crashed() -> None:
    from rsashift.errors import PolicyError
    from rsashift.suppressions import load_exceptions

    with pytest.raises(PolicyError):
        load_exceptions(b"exceptions: " + b"[" * 5000)
