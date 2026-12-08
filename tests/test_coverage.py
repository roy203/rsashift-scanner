import pytest

from rsashift import errors
from rsashift.coverage import CoverageLedger, LimitGuard
from rsashift.models import Limits


def test_counts_and_share() -> None:
    led = CoverageLedger()
    led.record_file("a.py", 100, "source:python")
    led.record_analyzed("a.py", 100)
    led.record_file("b.go", 300, "unsupported")
    led.record_file("img.png", 50, "binary")
    led.record_file("big.py", 600, "source:python")
    led.record_skip("big.py", 600, "too-large")
    cov = led.to_model()
    assert cov.files_total == 4
    assert cov.files_analyzed == 1
    assert cov.by_class["source:python"].files == 2
    assert cov.by_class["unsupported"].bytes == 300
    assert {s.reason: s.files for s in cov.skipped} == {"too-large": 1}
    # 100 analysed relevant bytes out of 100 + 300 + 600 relevant bytes; binaries excluded.
    assert cov.supported_share == pytest.approx(0.1)


def test_empty_share_is_zero() -> None:
    assert CoverageLedger().to_model().supported_share == 0.0


def test_failures_and_partial() -> None:
    led = CoverageLedger()
    led.record_failure("x.py", "timeout")
    led.mark_partial("total-bytes-limit")
    led.mark_partial("total-bytes-limit")
    cov = led.to_model()
    assert cov.analysis_failures == 1
    assert cov.partial is True
    assert cov.partial_reasons == ("total-bytes-limit",)
    assert any(s.reason == "analysis-failed:timeout" for s in cov.skipped)


def test_guard_total_bytes_marks_partial() -> None:
    led = CoverageLedger()
    guard = LimitGuard(Limits(max_total_bytes=150), led)
    assert guard.admit(100) is True
    assert guard.admit(100) is False
    assert guard.admit(1) is False
    cov = led.to_model()
    assert cov.partial and "total-bytes-limit" in cov.partial_reasons


def test_guard_file_count() -> None:
    led = CoverageLedger()
    guard = LimitGuard(Limits(max_files=1), led)
    assert guard.admit(1)
    assert not guard.admit(1)
    assert "file-count-limit" in led.to_model().partial_reasons


def test_guard_wall_clock() -> None:
    led = CoverageLedger()
    now = [0.0]
    guard = LimitGuard(Limits(wall_clock_seconds=5), led, clock=lambda: now[0])
    assert guard.admit(1)
    now[0] = 10.0
    assert not guard.time_ok()
    assert "wall-clock-limit" in led.to_model().partial_reasons


@pytest.mark.parametrize(
    ("exc", "code"),
    [
        (errors.UsageError, 3),
        (errors.TargetError, 2),
        (errors.LimitExceeded, 4),
        (errors.PolicyError, 3),
        (errors.InternalError, 2),
    ],
)
def test_exit_codes(exc: type[errors.RSAShiftError], code: int) -> None:
    assert exc("x").exit_code == code
