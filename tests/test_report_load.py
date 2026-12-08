"""Report.load: current, newer-minor, previous-major and unknown-major reports (step21 task-02)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rsashift.models import Report
from rsashift.report_io import MIGRATIONS, ReportLoadError, load_report
from rsashift.serialize import SCHEMA_VERSION, body_hash, canonical_json

D = Path(__file__).parent / "fixtures" / "reports"


def test_current_minor_round_trips() -> None:
    raw = (D / "v1.2.json").read_text()
    rep = Report.load(raw)
    assert rep.schema_version == SCHEMA_VERSION and not rep.metadata.notes
    assert json.loads(canonical_json(rep)) == json.loads(raw)
    assert Report.load(D / "v1.2.json") == rep
    assert Report.load(json.loads(raw)) == rep
    assert len(rep.metadata.provenance_hash) == 64


def test_previous_minor_loads_as_written_without_inventing_provenance() -> None:
    rep = Report.load(D / "v1.1.json")
    assert rep.schema_version == "1.1.0" and rep.metadata.provenance_hash == ""
    assert not rep.metadata.notes


def test_older_minor_loads_with_new_fields_defaulted() -> None:
    rep = Report.load(D / "v1.0.json")
    assert rep.schema_version == "1.0.0" and not rep.metadata.notes
    assert rep.body.inline_suppressions == () and rep.metadata.rescored_from is None


def test_prior_major_migrates_with_note() -> None:
    rep = Report.load(D / "v0.9.json")
    assert rep.schema_version == SCHEMA_VERSION
    assert any("migrated from schema 0.9.0" in n for n in rep.metadata.notes)
    current = Report.load(D / "v1.0.json")
    assert rep.body == current.body
    assert rep.metadata.engine_version == current.metadata.engine_version
    assert rep.metadata.report_hash == body_hash(rep)


def test_newer_minor_ignores_unknown_fields_with_note() -> None:
    rep = Report.load(D / "v1.3-newer-minor.json")
    [note] = [n for n in rep.metadata.notes if "ignored" in n]
    for f in ("body.future_section", "metadata.signer", "body.findings.0.exploitability"):
        assert f in note
    assert rep.body == Report.load(D / "v1.0.json").body


def test_unknown_major_clear_error() -> None:
    with pytest.raises(ReportLoadError, match=r"9\.0\.0 is newer than this rsashift supports"):
        Report.load(D / "v9.0.json")


def test_tampered_report_rejected_unless_verification_disabled() -> None:
    data = json.loads((D / "v1.0.json").read_text())
    data["body"]["score"]["grade"] = "A"
    with pytest.raises(ReportLoadError, match="report_hash does not match"):
        load_report(data)
    assert load_report(data, verify_hash=False).body.score.grade == "A"


def test_unknown_field_in_current_minor_is_an_error() -> None:
    data = json.loads((D / "v1.0.json").read_text())
    data["body"]["surprise"] = 1
    with pytest.raises(ReportLoadError, match="invalid report"):
        load_report(data, verify_hash=False)


@pytest.mark.parametrize("bad", ["not json", "[]", '{"schema_version": "one"}', "{}"])
def test_garbage_rejected(bad: str) -> None:
    with pytest.raises(ReportLoadError):
        load_report(bad)


def test_migration_registry_ready_for_next_major() -> None:
    assert 0 in MIGRATIONS
    # A future 1 -> 2 shim registers as MIGRATIONS[1]; no 2.x exists yet.
    assert 1 not in MIGRATIONS


def test_too_old_without_migration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(MIGRATIONS, 0)
    with pytest.raises(ReportLoadError, match="no migration from major 0"):
        Report.load(D / "v0.9.json")


def test_newer_minor_report_round_trips_after_pruning() -> None:
    """QA review: a pruned newer-minor report kept a stale hash and could not be re-read."""
    from rsashift.report_io import load_report
    from rsashift.serialize import SCHEMA_VERSION, canonical_json

    rep = load_report(Path(__file__).parent / "fixtures" / "reports" / "v1.3-newer-minor.json")
    assert rep.schema_version == SCHEMA_VERSION
    assert any("report_hash recomputed" in n for n in rep.metadata.notes)
    again = load_report(canonical_json(rep))
    assert again.metadata.report_hash == rep.metadata.report_hash


@pytest.mark.parametrize(
    "raw",
    [
        b'{"schema_version":"1.1.0","metadata":[],"body":{}}',
        b'{"schema_version":"1.1.0","metadata":{},"body":"x"}',
        b"[" * 100_000,
    ],
)
def test_malformed_report_raises_load_error(raw: bytes) -> None:
    from rsashift.report_io import ReportLoadError, load_report

    with pytest.raises(ReportLoadError):
        load_report(raw)
