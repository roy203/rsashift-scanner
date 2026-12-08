"""Coverage ledger and resource-limit guard (design sections 4.2 and 4.10)."""

from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Callable

from rsashift.models import ClassCount, Coverage, Limits, SkipCount

# Classes whose bytes count toward the coverage denominator: anything that could
# carry cryptographic evidence, whether or not this version can analyse it.
#: Skips caused by a global limit (Limits.max_depth) rather than file content;
#: content below the cap was never seen, so the scan is partial.
PARTIAL_SKIP_REASONS = frozenset({"depth-limit"})
_RELEVANT_PREFIXES = ("source:", "manifest:", "config:")
_RELEVANT_EXACT = {"cert-or-key", "unsupported"}


def is_relevant_class(cls: str) -> bool:
    return cls.startswith(_RELEVANT_PREFIXES) or cls in _RELEVANT_EXACT


class CoverageLedger:
    """Counts every discovery and analysis decision so coverage is reportable."""

    def __init__(self) -> None:
        self._classes: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        self._file_class: dict[str, str] = {}
        self._skips: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        self._analyzed: dict[str, int] = {}
        self._failures = 0
        self._parse_errors = 0
        self._partial: list[str] = []

    def record_file(self, path: str, size: int, cls: str) -> None:
        self._file_class[path] = cls
        c = self._classes[cls]
        c[0] += 1
        c[1] += size

    def record_skip(self, path: str, size: int, reason: str) -> None:
        s = self._skips[reason]
        s[0] += 1
        s[1] += size
        if reason in PARTIAL_SKIP_REASONS:
            self.mark_partial(reason)

    def record_analyzed(self, path: str, size: int) -> None:
        self._analyzed[path] = size

    def record_failure(self, path: str, reason: str) -> None:
        self._failures += 1
        size = self._analyzed.pop(path, 0)
        self.record_skip(path, size, f"analysis-failed:{reason}")

    def record_parse_errors(self, count: int) -> None:
        self._parse_errors += count

    def mark_partial(self, reason: str) -> None:
        if reason not in self._partial:
            self._partial.append(reason)

    @property
    def partial(self) -> bool:
        return bool(self._partial)

    def to_model(self) -> Coverage:
        relevant = sum(b for cls, (_, b) in self._classes.items() if is_relevant_class(cls))
        analysed_relevant = sum(
            size
            for path, size in self._analyzed.items()
            if is_relevant_class(self._file_class.get(path, ""))
        )
        share = round(analysed_relevant / relevant, 4) if relevant else 0.0
        return Coverage(
            files_total=sum(f for f, _ in self._classes.values()),
            files_analyzed=len(self._analyzed),
            bytes_analyzed=sum(self._analyzed.values()),
            by_class={
                k: ClassCount(files=v[0], bytes=v[1]) for k, v in sorted(self._classes.items())
            },
            skipped=tuple(
                SkipCount(reason=k, files=v[0], bytes=v[1]) for k, v in sorted(self._skips.items())
            ),
            supported_share=share,
            analysis_failures=self._failures,
            parse_errors=self._parse_errors,
            partial=bool(self._partial),
            partial_reasons=tuple(self._partial),
        )


class LimitGuard:
    """Enforces global limits; breaching one stops intake and marks the scan partial."""

    def __init__(
        self, limits: Limits, ledger: CoverageLedger, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.limits = limits
        self._ledger = ledger
        self._clock = clock
        self._start = clock()
        self._bytes = 0
        self._files = 0
        self._stopped = False
        self._timed_out = False

    def time_ok(self) -> bool:
        """True while the wall-clock budget lasts.

        Independent of intake: hitting a file-count or byte limit stops new
        files from being admitted, but files already admitted are analysed.
        """
        if self._timed_out:
            return False
        if self._clock() - self._start > self.limits.wall_clock_seconds:
            self._timed_out = True
            self._stop("wall-clock-limit")
            return False
        return True

    def admit(self, size: int) -> bool:
        if self._stopped or not self.time_ok():
            return False
        if self._files + 1 > self.limits.max_files:
            self._stop("file-count-limit")
            return False
        if self._bytes + size > self.limits.max_total_bytes:
            self._stop("total-bytes-limit")
            return False
        self._files += 1
        self._bytes += size
        return True

    def _stop(self, reason: str) -> None:
        self._stopped = True
        self._ledger.mark_partial(reason)
