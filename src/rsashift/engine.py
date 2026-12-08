"""Scan orchestration: provider -> discovery -> analysis -> inventory -> policy -> score."""

from __future__ import annotations

import datetime as _dt
import hashlib
import os
import time
import uuid
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from rsashift import __version__
from rsashift.analyzers.pool import AnalyzerPool, CancellationToken
from rsashift.analyzers.registry import load_analyzer, resolve_analyzers, supported_kinds
from rsashift.analyzers.x509 import mark_expired
from rsashift.cache import Cache, CachedResult, CacheKey
from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.dependencies import tag_dependency_only
from rsashift.discovery import P0_SUPPORTED_KINDS, DiscoveryOptions, discover
from rsashift.errors import TargetError
from rsashift.fingerprint import FINGERPRINT_ALGO_VERSION
from rsashift.inventory import normalize
from rsashift.log import get_logger
from rsashift.models import (
    AnalyzerInfo,
    CryptoAsset,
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
from rsashift.providers.github import GitHubTarballProvider, canonical_url, parse_github_target
from rsashift.providers.local import LocalDirProvider
from rsashift.rules import Ruleset, load_ruleset
from rsashift.scoring import score
from rsashift.serialize import SCHEMA_VERSION, finalize
from rsashift.suppressions import (
    CONFIG_FILE,
    FileException,
    Suppressions,
    load_exceptions,
    opted_out,
    unapplied_notes,
)

BASE_LIMITATIONS = (
    "Static source assessment only. Not a security certification.",
    "Runtime behaviour, deployed configuration and dependency internals are not assessed.",
)


class ScanConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", arbitrary_types_allowed=True)

    limits: Limits = Field(default_factory=Limits)
    output_format: Literal["text", "json", "sarif", "markdown-summary", "cbom", "openvex"] = "text"
    no_ignore_defaults: bool = False
    ruleset: str | None = None
    #: Policy profile name (e.g. "nist-2026") or path to a policy YAML file.
    policy: str | None = "nist-2026"
    jobs: int | None = None
    analyzers: tuple[str, ...] | None = None
    #: Explicit programmatic opt-in to extra analyzers: id -> "module:Class".
    analyzer_specs: dict[str, str] | None = None
    #: Keep source line snippets in the report (off by default: snippets can
    #: contain secrets). Fingerprints are computed before snippets are dropped.
    snippets: bool = False
    now: str | None = None
    #: Optional analysis cache (MemoryCache, FsCache or any Cache); never changes results.
    cache: Cache | None = None
    #: Stop before analysis when the target's .rsashift.yml sets ``opt_out: true``.
    respect_opt_out: bool = False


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
    log: Any,
) -> list[RawDetection]:
    kinds = supported_kinds(specs) if specs else frozenset()
    cache = config.cache
    versions = {i: load_analyzer(s).version for i, s in specs.items()} if cache is not None else {}
    by_kind: dict[str, dict[str, str]] = {}
    detections: list[RawDetection] = []
    keys: dict[str, CacheKey] = {}
    items: list[tuple[ScanUnit, bytes]] = []
    for u in units:
        if u.kind not in kinds:
            continue
        if cache is not None:
            if u.kind not in by_kind:
                by_kind[u.kind] = {
                    i: versions[i] for i, s in specs.items() if u.kind in load_analyzer(s).kinds
                }
            key = CacheKey.for_unit(u, by_kind[u.kind], ruleset.version)
            hit = cache.get(key) if key is not None else None
            if hit is not None:
                ledger.record_analyzed(u.path, u.size)
                ledger.record_parse_errors(hit.parse_errors)
                detections.extend(hit.for_unit(u))
                continue
            if key is not None:
                keys[u.path] = key
        entry = FileEntry(path=u.path, size=u.size, blob_sha=u.blob_sha)
        items.append((u, snapshot.read(entry, config.limits.max_file_bytes)))
    pool = AnalyzerPool(
        specs,
        ruleset_root=ruleset.root,
        jobs=config.jobs or _default_jobs(),
        per_file_seconds=config.limits.per_file_seconds,
    )
    for o in pool.run(items, cancel=cancel, should_continue=guard.time_ok):
        log.debug(
            "analysis.unit",
            file=o.unit.path,
            kind=o.unit.kind,
            analyzer=",".join(o.analyzers) or None,
            status=o.failure or "ok",
            detections=len(o.detections),
        )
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
        if cache is not None and o.unit.path in keys:
            cache.put(
                keys[o.unit.path],
                CachedResult(detections=o.detections, parse_errors=o.parse_errors),
            )
    return detections


def default_github_provider() -> GitHubTarballProvider:
    """The production GitHub provider (api.github.com and codeload.github.com only)."""
    return GitHubTarballProvider()


def scan(target: str, config: ScanConfig, cancel: CancellationToken | None = None) -> Report:
    started = time.monotonic()
    log = get_logger(scan_id=uuid.uuid4().hex[:16])
    log.info("scan.start", policy=config.policy, jobs=config.jobs)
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
    remote = parse_github_target(target) is not None
    if not remote and target.lower().startswith(("gh:", "https://github.com/")):
        raise TargetError(
            f"not a valid GitHub target: {target!r} "
            "(expected gh:owner/repo[@ref] or https://github.com/owner/repo[@ref])"
        )
    snapshot: Snapshot = (
        default_github_provider().open(target, config.limits)
        if remote
        else LocalDirProvider().open(target, config.limits)
    )
    try:
        h = hashlib.sha256()
        exceptions: tuple[FileException, ...] = ()
        for entry in snapshot.iter_files():
            h.update(f"{entry.path}\0{entry.blob_sha or entry.size}\n".encode())
            if entry.path == CONFIG_FILE:
                content = snapshot.read(entry, config.limits.max_file_bytes)
                if config.respect_opt_out and opted_out(content):
                    raise TargetError(f"{target}: repository opted out of scanning ({CONFIG_FILE})")
                exceptions = load_exceptions(content)
        input_hash = h.hexdigest()
        units = discover(
            snapshot,
            guard,
            ledger,
            DiscoveryOptions(
                no_ignore_defaults=config.no_ignore_defaults,
                supported_kinds=P0_SUPPORTED_KINDS | supported_kinds(specs),
            ),
        )
        log.debug(
            "discovery.done",
            units=len(units),
            duration_ms=round((time.monotonic() - started) * 1000),
        )
        detections = _analyze(snapshot, units, specs, ruleset, config, guard, ledger, cancel, log)
        detections = tag_dependency_only(detections)
        detections = mark_expired(detections, _now(config))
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
        target=(
            Target(kind="github", path_or_url=canonical_url(target), revision=revision)
            if remote
            else Target(kind="local", path_or_url=target, revision=revision)
        ),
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
        inventory=inventory if config.snippets else _without_snippets(inventory),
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
        inline_suppressions=tuple(sorted(inline, key=lambda x: (x.path, x.line, x.target_id))),
    )
    report = finalize(Report(schema_version=SCHEMA_VERSION, metadata=meta, body=body))
    log.info(
        "scan.done",
        state=report.body.score.state.value,
        findings=len(findings),
        files_analyzed=coverage.files_analyzed,
        duration_ms=round((time.monotonic() - started) * 1000),
    )
    return report


def _without_snippets(inventory: tuple[CryptoAsset, ...]) -> tuple[CryptoAsset, ...]:
    return tuple(
        a.model_copy(
            update={
                "occurrences": tuple(
                    o.model_copy(
                        update={"evidence": o.evidence.model_copy(update={"snippet": None})}
                    )
                    for o in a.occurrences
                )
            }
        )
        for a in inventory
    )
