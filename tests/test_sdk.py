"""Public SDK surface, CLI parity, deprecation and doc examples (step21 task-01)."""

from __future__ import annotations

import doctest
import inspect
import json
import os
import warnings
from pathlib import Path

import pytest
from typer.testing import CliRunner

import rsashift
from rsashift._deprecation import deprecated
from rsashift.cli import app

ROOT = Path(__file__).parent.parent
SNAPSHOT = ROOT / "tests" / "data" / "api-snapshot.txt"
FIXTURE = str(ROOT / "tests" / "fixtures" / "misuse")


def _surface() -> str:
    lines = []
    for name in sorted(rsashift.__all__):
        obj = getattr(rsashift, name)
        if name == "__version__":
            lines.append("__version__: str")
        elif inspect.isclass(obj):
            fields = getattr(obj, "model_fields", None)
            if fields is not None:
                lines.append(f"class {name}({', '.join(sorted(fields))})")
            elif issubclass(obj, BaseException):
                lines.append(f"exception {name}({obj.__mro__[1].__name__})")
            elif hasattr(obj, "__members__"):
                lines.append(f"enum {name}({', '.join(obj.__members__)})")
            else:
                lines.append(f"class {name}{inspect.signature(obj)}")
        else:
            lines.append(f"def {name}{inspect.signature(obj)}")
    return "\n".join(lines) + "\n"


def test_public_surface_matches_snapshot() -> None:
    current = _surface()
    if os.environ.get("RSASHIFT_UPDATE_SNAPSHOTS") == "1":
        SNAPSHOT.write_text(current)
    assert current == SNAPSHOT.read_text(), (
        "public API changed: review for semver, then regenerate with RSASHIFT_UPDATE_SNAPSHOTS=1"
    )


def test_all_names_exist_and_are_unique() -> None:
    assert len(set(rsashift.__all__)) == len(rsashift.__all__)
    for name in rsashift.__all__:
        assert hasattr(rsashift, name), name


def test_cli_and_sdk_report_hashes_identical() -> None:
    res = CliRunner().invoke(app, ["scan", FIXTURE, "--format", "json", "--jobs", "1"])
    cli_hash = json.loads(res.stdout)["metadata"]["report_hash"]
    sdk_hash = rsashift.scan(FIXTURE, jobs=1).metadata.report_hash
    assert cli_hash == sdk_hash


def test_render_formats_and_rejects_unknown() -> None:
    rep = rsashift.scan(FIXTURE, jobs=1)
    assert json.loads(rsashift.render(rep, "json"))["schema_version"]
    assert json.loads(rsashift.render(rep, "sarif"))["version"] == "2.1.0"
    assert "Findings" in rsashift.render(rep)
    with pytest.raises(ValueError):
        rsashift.render(rep, "xml")  # type: ignore[arg-type]


def test_diff_same_report_all_unchanged() -> None:
    rep = rsashift.scan(FIXTURE, jobs=1)
    result = rsashift.diff(rep, rep)
    assert result.counts() == {"unchanged": len(rep.body.findings)}


def test_deprecation_helper() -> None:
    @deprecated(since="0.2", removed_in="0.3", alternative="new_fn")
    def old_fn(x: int) -> int:
        return x + 1

    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        assert old_fn(1) == 2
    assert w and issubclass(w[0].category, DeprecationWarning)
    assert "0.3" in str(w[0].message) and "new_fn" in str(w[0].message)
    with pytest.raises(ValueError, match="one minor"):
        deprecated(since="0.2", removed_in="0.2")


def test_sdk_doc_examples_run() -> None:
    result = doctest.testfile(
        str(ROOT / "docs" / "sdk.md"),
        module_relative=False,
        globs={"FIXTURE": FIXTURE},
        optionflags=doctest.ELLIPSIS,
    )
    assert result.attempted >= 5 and result.failed == 0
