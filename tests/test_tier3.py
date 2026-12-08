"""Tier 3 real-repository benchmark tooling (QA). Label data here is synthetic test input."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from bench import tier3

SHA = "a" * 40


def _labels(
    tmp: Path,
    who: str,
    items: list[dict[str, object]],
    missed: list[dict[str, object]] | None = None,
    kind: str = "human",
) -> Path:
    p = tmp / f"{who}.yml"
    p.write_text(yaml.safe_dump({
        "repository": "demo", "commit": SHA, "labeller": who, "labeller_kind": kind,
        "items": items, "missed": missed or [],
    }))  # fmt: skip
    return p


def _item(line: int, label: str) -> dict[str, object]:
    return {"policy_id": "WK-005", "path": "a.py", "line": line, "label": label}


def test_manifest_pins_are_full_shas_or_pending() -> None:
    repos = tier3.load_manifest()
    assert repos
    for r in repos:
        assert r.commit is None or len(r.commit) == 40
        assert r.licence


def test_unpinned_repository_is_refused() -> None:
    r = tier3.Repo(name="x", url="https://github.com/o/r", commit=None, licence="MIT")
    with pytest.raises(tier3.Tier3Error, match="not pinned"):
        tier3.require_pinned(r)


def test_cohens_kappa() -> None:
    a = {("WK-005", "a.py", i): lab for i, lab in enumerate(["tp", "tp", "fp", "fp", "tp"])}
    b = {("WK-005", "a.py", i): lab for i, lab in enumerate(["tp", "fp", "fp", "fp", "tp"])}
    assert tier3.cohens_kappa(a, b) == pytest.approx(0.6153846, abs=1e-6)
    assert tier3.cohens_kappa(a, a) == 1.0


def test_evaluate_needs_two_distinct_human_labellers(tmp_path: Path) -> None:
    one = _labels(tmp_path, "r1", [_item(1, "tp")])
    with pytest.raises(tier3.Tier3Error, match="two"):
        tier3.evaluate([one])
    bot = _labels(tmp_path, "r2", [_item(1, "tp")], kind="model")
    with pytest.raises(tier3.Tier3Error, match="human"):
        tier3.evaluate([one, bot])


def test_disagreements_need_adjudication(tmp_path: Path) -> None:
    a = _labels(tmp_path, "r1", [_item(1, "tp"), _item(2, "tp")])
    b = _labels(tmp_path, "r2", [_item(1, "tp"), _item(2, "fp")])
    with pytest.raises(tier3.Tier3Error, match="adjudicat"):
        tier3.evaluate([a, b])
    adj = tmp_path / "adjudication.yml"
    decision = {"policy_id": "WK-005", "path": "a.py", "line": 2, "label": "fp", "by": "r3"}
    adj.write_text(yaml.safe_dump({"repository": "demo", "commit": SHA, "decisions": [decision]}))
    res = tier3.evaluate([a, b], adjudication=adj)
    assert res["tp"] == 1 and res["fp"] == 1 and res["precision"] == 0.5


def test_missed_findings_count_as_false_negatives(tmp_path: Path) -> None:
    miss = [{"policy_id": "MU-001", "path": "b.py", "line": 9}]
    a = _labels(tmp_path, "r1", [_item(1, "tp")], missed=miss)
    b = _labels(tmp_path, "r2", [_item(1, "tp")], missed=miss)
    res = tier3.evaluate([a, b])
    assert res["fn"] == 1 and res["recall"] == 0.5 and res["kappa"] == 1.0


def test_unsure_items_are_excluded(tmp_path: Path) -> None:
    a = _labels(tmp_path, "r1", [_item(1, "tp"), _item(2, "unsure")])
    b = _labels(tmp_path, "r2", [_item(1, "tp"), _item(2, "unsure")])
    res = tier3.evaluate([a, b])
    assert res["tp"] == 1 and res["excluded"] == 1


def test_labels_must_match_pinned_commit(tmp_path: Path) -> None:
    a = _labels(tmp_path, "r1", [_item(1, "tp")])
    b = tmp_path / "r2.yml"
    b.write_text(a.read_text().replace(SHA, "b" * 40).replace("r1", "r2"))
    with pytest.raises(tier3.Tier3Error, match="commit"):
        tier3.evaluate([a, b])
