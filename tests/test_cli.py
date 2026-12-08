"""CLI surface, version stamps and log hygiene (step13 task-02)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rsashift.cli import app
from rsashift.serialize import SCHEMA_VERSION

FIX = Path(__file__).parent / "fixtures"
CANARY = "rsashift-canary-7f3a91c2e5d84b06"


def run(*args: str) -> tuple[int, str, str]:
    r = CliRunner().invoke(app, list(args))
    return r.exit_code, r.stdout, r.stderr


def _json(*extra: str) -> dict:  # type: ignore[type-arg]
    code, out, err = run("scan", str(FIX / "misuse"), "--format", "json", *extra)
    assert code == 0, err
    return json.loads(out)


# ------------------------------------------------------------------ formats/output
def test_default_format_is_text() -> None:
    code, out, _ = run("scan", str(FIX / "misuse"), "--no-color")
    assert code == 0
    assert out.startswith("RSAShift report")


def test_json_and_output_file(tmp_path: Path) -> None:
    dest = tmp_path / "r.json"
    code, out, _ = run("scan", str(FIX / "misuse"), "--format", "json", "--output", str(dest))
    assert code == 0 and out == ""
    assert json.loads(dest.read_text())["schema_version"] == SCHEMA_VERSION


def test_quiet_prints_one_line() -> None:
    code, out, _ = run("scan", str(FIX / "misuse"), "--quiet", "--no-color")
    assert code == 0
    assert out.strip().count("\n") == 0 and "Grade" in out


# ------------------------------------------------------------------ options take effect
def test_policy_option(tmp_path: Path) -> None:
    doc = _json("--policy", str(FIX / "policy" / "mini.yml"))
    assert doc["metadata"]["policy"]["profile"] == "mini"


def test_ruleset_option(tmp_path: Path) -> None:
    import shutil

    from rsashift.rules import default_ruleset_dir

    rs = tmp_path / "rs"
    shutil.copytree(default_ruleset_dir(), rs, ignore=shutil.ignore_patterns("__pycache__"))
    (rs / "VERSION").write_text("2099.1.0\n")
    assert _json("--ruleset", str(rs))["metadata"]["ruleset_version"] == "2099.1.0"


def test_limits_and_jobs_options() -> None:
    doc = _json("--max-file-size", "4096", "--timeout", "120", "--jobs", "2")
    lim = doc["metadata"]["limits"]
    assert lim["max_file_bytes"] == 4096 and lim["wall_clock_seconds"] == 120


def test_max_file_size_skips_large_files() -> None:
    doc = _json("--max-file-size", "10")
    assert doc["body"]["coverage"]["files_analyzed"] == 0


def test_no_ignore_defaults_option(tmp_path: Path) -> None:
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.py").write_text("import hashlib\nhashlib.md5()\n")
    (tmp_path / "a.py").write_text("x = 1\n")
    base = run("scan", str(tmp_path), "--format", "json")[1]
    full = run("scan", str(tmp_path), "--format", "json", "--no-ignore-defaults")[1]
    assert json.loads(base)["body"]["coverage"]["files_analyzed"] == 1
    assert json.loads(full)["body"]["coverage"]["files_analyzed"] == 2


def test_snippets_opt_in() -> None:
    def snippets(doc: dict) -> list:  # type: ignore[type-arg]
        return [
            o["evidence"].get("snippet") for a in doc["body"]["inventory"] for o in a["occurrences"]
        ]

    assert not any(snippets(_json()))
    assert any(snippets(_json("--snippets")))


@pytest.mark.parametrize(
    "bad",
    [
        ["--format", "xml"],
        ["--jobs", "0"],
        ["--jobs", "many"],
        ["--max-file-size", "0"],
        ["--timeout", "-1"],
        ["--log-level", "loud"],
        ["--log-format", "yaml"],
        ["--policy", "no-such-profile"],
        ["--bogus-flag"],
    ],
)
def test_invalid_values_exit_3(bad: list[str]) -> None:
    code, _, _ = run("scan", str(FIX / "misuse"), *bad)
    assert code == 3


def test_unreadable_target_exits_2(tmp_path: Path) -> None:
    code, _, err = run("scan", str(tmp_path / "missing"))
    assert code == 2 and "error" in err


# ------------------------------------------------------------------ version
def test_version_json() -> None:
    code, out, _ = run("version", "--json")
    assert code == 0
    v = json.loads(out)
    assert set(v) >= {"engine", "ruleset", "policy", "report_schema", "fingerprint_algo_version"}
    assert v["policy"] == {"profile": "nist-2026", "version": "0.2.0"}
    assert v["fingerprint_algo_version"] == 1


# ------------------------------------------------------------------ logging
def test_json_logs_have_context_fields() -> None:
    code, _, err = run(
        "scan",
        str(FIX / "misuse"),
        "--format",
        "json",
        "--log-level",
        "debug",
        "--log-format",
        "json",
    )
    assert code == 0
    events = [json.loads(line) for line in err.splitlines() if line.startswith("{")]
    assert events
    assert all("scan_id" in e for e in events)
    assert any(e.get("file") == "app.py" and "analyzer" in e for e in events)
    assert any("duration_ms" in e for e in events)


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("log_format", ["json", "console"])
def test_secret_never_in_any_stream(fmt: str, log_format: str) -> None:
    code, out, err = run(
        "scan",
        str(FIX / "secret"),
        "--format",
        fmt,
        "--log-level",
        "debug",
        "--log-format",
        log_format,
    )
    assert code == 0, err
    assert CANARY not in out
    assert CANARY not in err


def test_logging_survives_closed_stream_after_cli_run() -> None:
    """Regression: a CLI run must not leave the library logging to a dead stream."""
    from rsashift.engine import ScanConfig, scan

    run("scan", str(FIX / "misuse"), "--log-level", "debug", "--format", "json")
    assert scan(str(FIX / "basic"), ScanConfig(jobs=1)).body is not None


def test_os_error_during_scan_is_not_blamed_on_baseline(monkeypatch: pytest.MonkeyPatch) -> None:
    """QA: a read-only container without /tmp used to report 'cannot read baseline'."""
    from rsashift import api as sdk

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("No usable temporary directory found")

    monkeypatch.setattr(sdk, "scan", boom)
    r = CliRunner().invoke(app, ["scan", "gh:o/r@main"])
    assert r.exit_code == 2
    assert "baseline" not in r.output
    assert "temporary directory" in r.output


def test_unreadable_baseline_still_named(tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "fixtures" / "basic"
    r = CliRunner().invoke(app, ["scan", str(fixture), "--baseline", str(tmp_path / "nope.json")])
    assert r.exit_code == 3
    assert "baseline" in r.output


@pytest.mark.parametrize("kind", ["report", "rule", "policy", "batch-job"])
def test_schema_export_kind_option(kind: str, tmp_path: Path) -> None:
    out = tmp_path / f"{kind}.json"
    r = CliRunner().invoke(app, ["schema", "export", "--kind", kind, "-o", str(out)])
    assert r.exit_code == 0, r.output
    schema = json.loads(out.read_text())
    assert schema["$schema"].startswith("https://json-schema.org/")


def test_schema_export_unknown_kind_is_usage_error() -> None:
    r = CliRunner().invoke(app, ["schema", "export", "--kind", "nope"])
    assert r.exit_code == 3 and "unknown schema kind" in r.output


def test_scan_respect_opt_out_option(tmp_path: Path) -> None:
    """Without the flag an opted-out repository is scanned; with it, exit 2 and no report."""
    (tmp_path / ".rsashift.yml").write_text("opt_out: true\n")
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5()\n")
    plain = CliRunner().invoke(app, ["scan", str(tmp_path), "-f", "json", "--jobs", "1"])
    assert plain.exit_code == 0, plain.output
    honoured = CliRunner().invoke(
        app, ["scan", str(tmp_path), "--respect-opt-out", "-f", "json", "--jobs", "1"]
    )
    assert honoured.exit_code == 2
    assert "opted out" in honoured.output and '"body"' not in honoured.stdout
