"""Scan orchestration: provider -> discovery -> analysis -> inventory -> policy -> score."""

from __future__ import annotations

import datetime as _dt
import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from rsashift import __version__
from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.discovery import DiscoveryOptions, discover
from rsashift.models import (
    Limits,
    Metadata,
    PolicyRef,
    Report,
    ReportBody,
    ScoreResult,
    ScoreState,
    Target,
)
from rsashift.providers.local import LocalDirProvider
from rsashift.rules import load_ruleset
from rsashift.serialize import SCHEMA_VERSION, finalize

FINGERPRINT_ALGO_VERSION = 1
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
    now: str | None = None


def _now(config: ScanConfig) -> str:
    if config.now is not None:
        return config.now
    return _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def scan(target: str, config: ScanConfig) -> Report:
    ledger = CoverageLedger()
    guard = LimitGuard(config.limits, ledger)
    snapshot = LocalDirProvider().open(target, config.limits)
    try:
        h = hashlib.sha256()
        for entry in snapshot.iter_files():
            h.update(f"{entry.path}\0{entry.blob_sha or entry.size}\n".encode())
        input_hash = h.hexdigest()
        units = discover(
            snapshot,
            guard,
            ledger,
            DiscoveryOptions(no_ignore_defaults=config.no_ignore_defaults),
        )
        del units  # analyzers are wired in step 5
        revision = snapshot.revision or f"worktree:{input_hash[:16]}"
    finally:
        snapshot.close()

    meta = Metadata(
        generated_at=_now(config),
        engine_version=__version__,
        ruleset_version=load_ruleset(config.ruleset).version,
        policy=PolicyRef(profile="none", version="0"),
        fingerprint_algo_version=FINGERPRINT_ALGO_VERSION,
        target=Target(kind="local", path_or_url=target, revision=revision),
        input_hash=input_hash,
        limits=config.limits,
    )
    body = ReportBody(
        coverage=ledger.to_model(),
        score=ScoreResult(state=ScoreState.NO_ASSETS_DETECTED),
        limitations=BASE_LIMITATIONS,
    )
    return finalize(Report(schema_version=SCHEMA_VERSION, metadata=meta, body=body))
