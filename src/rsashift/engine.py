"""Scan orchestration: provider -> discovery -> analysis -> inventory -> policy -> score."""

from __future__ import annotations

import datetime as _dt
import hashlib
import os
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from rsashift import __version__
from rsashift.analyzers.pool import AnalyzerPool, CancellationToken
from rsashift.analyzers.registry import load_analyzer, resolve_analyzers, supported_kinds
from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.discovery import DiscoveryOptions, discover
from rsashift.fingerprint import FINGERPRINT_ALGO_VERSION
from rsashift.inventory import normalize
from rsashift.models import (
    AnalyzerInfo,
    FileEntry,
    Limits,
    Metadata,
    PolicyRef,
    RawDetection,
    Report,
    ReportBody,
    ScanUnit,
    ScoreResult,
    ScoreState,
    Target,
)
from rsashift.policy import evaluate, load_policy
from rsashift.providers.base import Snapshot
from rsashift.providers.local import LocalDirProvider
from rsashift.rules import Ruleset, load_ruleset
from rsashift.scoring import score
from rsashift.serialize import SCHEMA_VERSION, finalize
from rsashift.suppressions import (
    CONFIG_FILE,
    FileException,
    Suppressions,
    load_exceptions,
    unapplied_notes,
)

BASE_LIMITATIONS = (
    "Static source assessment only. Not a security certification.",
    "Runtime behaviour, deployed configuration and dependency internals are not assessed.",
)


class ScanConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    limits: Limits = Field(default_factory=Limits)
    output_format: Literal["text", "json", "sarif"] = "text"
    no_ignore_defaults: bool = False
    ruleset: str | None = None
    #: Policy profile name (e.g. "nist-2026") or path to a policy YAML file.
    policy: str | None = "nist-2026"
    jobs: int | None = None
    analyzers: tuple[str, ...] | None = None
    #: Explicit programmatic opt-in to extra analyzers: id -> "module:Class".
    analyzer_specs: dict[str, str] | None = None
    now: str | None = None


def _now(config: ScanConfig) -> str:
    if config.now is not None:
        return config.now
    return _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _default_jobs() -> int:
    return max(1, min(4, os.cpu_count() or 1))


def _analyze(
    snapshot: Snapshot,
    units: list[ScanUnit],
    specs: dict[str, str],
    ruleset: Ruleset,
    config: ScanConfig,
    guard: LimitGuard,
    ledger: CoverageLedger,
    cancel: CancellationToken | None,
) -> list[RawDetection]:
    kinds = supported_kinds(specs) if specs else frozenset()
    items: list[tuple[ScanUnit, bytes]] = []
    for u in units:
        if u.kind not in kinds:
            continue
        entry = FileEntry(path=u.path, size=u.size, blob_sha=u.blob_sha)
        items.append((u, snapshot.read(entry, config.limits.max_file_bytes)))
    pool = AnalyzerPool(
        specs,
        ruleset_root=ruleset.root,
        jobs=config.jobs or _default_jobs(),
        per_file_seconds=config.limits.per_file_seconds,
    )
    detections: list[RawDetection] = []
    for o in pool.run(items, cancel=cancel, should_continue=guard.time_ok):
        if o.failure == "cancelled":
            ledger.record_skip(o.unit.path, o.unit.size, "not-analyzed")
            ledger.mark_partial("cancelled" if cancel and cancel.cancelled else "wall-clock-limit")
            continue
        if o.failure is not None:
            ledger.record_failure(o.unit.path, o.failure)
            continue
        ledger.record_analyzed(o.unit.path, o.unit.size)
        ledger.record_parse_errors(o.parse_errors)
        detections.extend(o.detections)
    return detections


def scan(target: str, config: ScanConfig, cancel: CancellationToken | None = None) -> Report:
    ruleset = load_ruleset(config.ruleset)
    policy = load_policy(config.policy) if config.policy else None
    # analyzer_specs is an explicit injection hook; it replaces the default set.
    specs = (
        dict(config.analyzer_specs)
        if config.analyzer_specs
        else resolve_analyzers(config.analyzers)
    )
    ledger = CoverageLedger()
    guard = LimitGuard(config.limits, ledger)
    snapshot = LocalDirProvider().open(target, config.limits)
    try:
        h = hashlib.sha256()
        exceptions: tuple[FileException, ...] = ()
        for entry in snapshot.iter_files():
            h.update(f"{entry.path}\0{entry.blob_sha or entry.size}\n".encode())
            if entry.path == CONFIG_FILE:
                exceptions = load_exceptions(snapshot.read(entry, config.limits.max_file_bytes))
        input_hash = h.hexdigest()
        units = discover(
            snapshot,
            guard,
            ledger,
            DiscoveryOptions(no_ignore_defaults=config.no_ignore_defaults),
        )
        detections = _analyze(snapshot, units, specs, ruleset, config, guard, ledger, cancel)
        inventory = normalize(detections)
        revision = snapshot.revision or f"worktree:{input_hash[:16]}"
    finally:
        snapshot.close()

    meta_date = _now(config)
    meta = Metadata(
        generated_at=meta_date,
        engine_version=__version__,
        ruleset_version=ruleset.version,
        policy=(
            PolicyRef(profile=policy.profile, version=policy.version)
            if policy is not None
            else PolicyRef(profile="none", version="0")
        ),
        fingerprint_algo_version=FINGERPRINT_ALGO_VERSION,
        analyzers=tuple(
            AnalyzerInfo(id=i, version=load_analyzer(s).version) for i, s in sorted(specs.items())
        ),
        target=Target(kind="local", path_or_url=target, revision=revision),
        input_hash=input_hash,
        limits=config.limits,
    )
    coverage = ledger.to_model()
    inline = tuple(dict.fromkeys(x for d in detections for x in d.suppress))
    findings = (
        evaluate(
            inventory,
            coverage,
            policy,
            Suppressions(inline=inline, exceptions=exceptions),
            today=meta_date[:10],
        )
        if policy is not None
        else ()
    )
    body = ReportBody(
        coverage=coverage,
        inventory=inventory,
        findings=findings,
        suppressed_count=sum(
            1 for f in findings if f.suppression is not None and f.suppression.status == "accepted"
        ),
        score=(
            score(inventory, findings, coverage, policy, today=meta_date[:10])
            if policy is not None
            else ScoreResult(state=ScoreState.NO_ASSETS_DETECTED)
        ),
        limitations=BASE_LIMITATIONS + unapplied_notes(inline),
    )
    return finalize(Report(schema_version=SCHEMA_VERSION, metadata=meta, body=body))
