"""Error taxonomy with CLI exit codes (design section 7.3, FR-16)."""

from __future__ import annotations

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
EXIT_USAGE = 3
EXIT_PARTIAL = 4


class RSAShiftError(Exception):
    exit_code = EXIT_ERROR


class UsageError(RSAShiftError):
    """Invalid command-line usage or configuration."""

    exit_code = EXIT_USAGE


class TargetError(RSAShiftError):
    """The scan target is unreadable, invalid or unsafe."""

    exit_code = EXIT_ERROR


class LimitExceeded(RSAShiftError):
    """A resource limit prevented a complete scan."""

    exit_code = EXIT_PARTIAL


class AnalyzerError(RSAShiftError):
    """An analyzer failed on a single unit; recorded, never fatal."""

    exit_code = EXIT_ERROR


class PolicyError(RSAShiftError):
    """A policy or ruleset file is invalid."""

    exit_code = EXIT_USAGE


class InternalError(RSAShiftError):
    exit_code = EXIT_ERROR
