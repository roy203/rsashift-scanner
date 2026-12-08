"""Tier 3: pinned real repositories labelled by two independent humans.

This module never fetches or labels anything by itself. It checks the
manifest, validates label files written by human reviewers, measures their
agreement (Cohen's kappa) and computes precision and recall after
adjudication. See bench/TIER3.md for the procedure.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

MANIFEST = Path(__file__).parent / "corpus" / "tier3" / "manifest.yml"
LABELS = ("tp", "fp", "unsure")
_SHA = re.compile(r"^[0-9a-f]{40}$")

Key = tuple[str, str, int]


class Tier3Error(ValueError):
    """Invalid manifest, label file or procedure."""


@dataclass(frozen=True)
class Repo:
    name: str
    url: str
    commit: str | None
    licence: str


def load_manifest(path: Path = MANIFEST) -> list[Repo]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = []
    for r in data.get("repositories", []):
        commit = r.get("commit")
        if commit is not None and not _SHA.match(str(commit)):
            raise Tier3Error(f"{r.get('name')}: commit must be a full 40-character SHA")
        out.append(Repo(r["name"], r["url"], commit, r["licence"]))
    return out


def require_pinned(repo: Repo) -> str:
    if repo.commit is None:
        raise Tier3Error(f"{repo.name}: not pinned; resolve and verify a commit SHA first")
    return repo.commit


def _key(item: Mapping[str, Any]) -> Key:
    return (str(item["policy_id"]), str(item["path"]), int(item["line"]))


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    for field in ("repository", "commit", "labeller", "labeller_kind", "items"):
        if field not in data:
            raise Tier3Error(f"{path.name}: missing {field}")
    if not _SHA.match(str(data["commit"])):
        raise Tier3Error(f"{path.name}: commit must be a full SHA")
    for it in data["items"]:
        if it.get("label") not in LABELS:
            raise Tier3Error(f"{path.name}: label must be one of {LABELS}: {it}")
    return data


def cohens_kappa(a: Mapping[Key, str], b: Mapping[Key, str]) -> float:
    """Agreement on items both labellers marked tp or fp."""
    keys = [k for k in a if k in b and a[k] in ("tp", "fp") and b[k] in ("tp", "fp")]
    if not keys:
        raise Tier3Error("no commonly labelled items")
    n = len(keys)
    po = sum(a[k] == b[k] for k in keys) / n
    pa = sum(a[k] == "tp" for k in keys) / n
    pb = sum(b[k] == "tp" for k in keys) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def evaluate(label_files: Sequence[Path], adjudication: Path | None = None) -> dict[str, Any]:
    """Precision/recall for one repository from two human label files."""
    docs = [_load(p) for p in label_files]
    if len(docs) != 2 or docs[0]["labeller"] == docs[1]["labeller"]:
        raise Tier3Error("exactly two label files from two different labellers are required")
    if any(d["labeller_kind"] != "human" for d in docs):
        raise Tier3Error("labels must come from human reviewers (labeller_kind: human)")
    if len({(d["repository"], d["commit"]) for d in docs}) != 1:
        raise Tier3Error("label files disagree on repository or commit")
    a, b = ({_key(i): i["label"] for i in d["items"]} for d in docs)
    if set(a) != set(b):
        raise Tier3Error("both labellers must label the same scanner findings")
    decided: dict[Key, str] = {}
    if adjudication is not None:
        adj = yaml.safe_load(adjudication.read_text(encoding="utf-8")) or {}
        if adj.get("commit") != docs[0]["commit"]:
            raise Tier3Error("adjudication commit does not match the label files")
        decided = {_key(x): x["label"] for x in adj.get("decisions", [])}
    final: dict[Key, str] = {}
    for k in a:
        if a[k] == b[k]:
            final[k] = a[k]
        elif k in decided:
            final[k] = decided[k]
        else:
            raise Tier3Error(f"disagreement on {k} needs an adjudication decision")
    missed = {_key(m) for d in docs for m in d.get("missed", [])}
    tp = sum(v == "tp" for v in final.values())
    fp = sum(v == "fp" for v in final.values())
    fn = len(missed)
    return {
        "repository": docs[0]["repository"],
        "commit": docs[0]["commit"],
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "excluded": sum(v == "unsure" for v in final.values()),
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "kappa": cohens_kappa(a, b),
    }
