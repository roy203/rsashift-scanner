"""RSAShift Scanner: cryptographic resilience and post-quantum readiness assessment.

Public API (stable from 0.1; changes follow semver with one minor of
deprecation notice)::

    from rsashift import scan, render, load_policy, score
    report = scan("path/to/repo")
    print(render(report, "json"))
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("rsashift")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0+unknown"

from rsashift.analyzers.pool import CancellationToken
from rsashift.api import diff, render, scan
from rsashift.cache import Cache, FsCache, MemoryCache
from rsashift.diff import DiffResult
from rsashift.errors import (
    AnalyzerError,
    InternalError,
    LimitExceeded,
    PolicyError,
    RSAShiftError,
    TargetError,
    UsageError,
)
from rsashift.models import (
    Confidence,
    CryptoAsset,
    Finding,
    FindingClass,
    Limits,
    Report,
    ScoreResult,
    ScoreState,
    Severity,
)
from rsashift.policy import LoadedPolicy, load_policy
from rsashift.scoring import score

__all__ = [
    "AnalyzerError",
    "Cache",
    "CancellationToken",
    "Confidence",
    "CryptoAsset",
    "DiffResult",
    "Finding",
    "FindingClass",
    "FsCache",
    "InternalError",
    "LimitExceeded",
    "Limits",
    "LoadedPolicy",
    "MemoryCache",
    "PolicyError",
    "RSAShiftError",
    "Report",
    "ScoreResult",
    "ScoreState",
    "Severity",
    "TargetError",
    "UsageError",
    "__version__",
    "diff",
    "load_policy",
    "render",
    "scan",
    "score",
]
