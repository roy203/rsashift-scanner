"""Structured logging (design section 4.10).

Logs go to stderr. Events carry identifiers (scan_id, file path, analyzer id,
timings), never file contents, snippets, tokens or credentials: a processor
drops any such key defensively before rendering.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import MutableMapping
from typing import Any, Literal

import structlog

LogLevel = Literal["debug", "info", "warning", "error"]
LogFormat = Literal["json", "console"]
LEVELS: dict[str, int] = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
}
_FORBIDDEN = {
    "content",
    "contents",
    "snippet",
    "source",
    "token",
    "password",
    "secret",
    "data",
    "line_text",
}


def _drop_sensitive(_: Any, __: str, event: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    for key in list(event):
        if key.lower() in _FORBIDDEN:
            del event[key]
    return event


class _StderrLogger:
    """Writes to the *current* sys.stderr; logging never breaks a scan."""

    def msg(self, message: str) -> None:
        try:
            sys.stderr.write(message + "\n")
            sys.stderr.flush()
        except (ValueError, OSError):
            pass

    log = debug = info = warning = warn = error = critical = exception = fatal = msg


def _factory(*_: Any) -> _StderrLogger:
    return _StderrLogger()


def configure(level: LogLevel = "warning", fmt: LogFormat = "console") -> None:
    renderer: Any = (
        structlog.processors.JSONRenderer(sort_keys=True)
        if fmt == "json"
        else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            _drop_sensitive,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(LEVELS[level]),
        logger_factory=_factory,
        cache_logger_on_first_use=False,
    )


def get_logger(**bind: Any) -> Any:
    return structlog.get_logger("rsashift").bind(**bind)


# Quiet by default for library use until the CLI configures logging.
configure()
