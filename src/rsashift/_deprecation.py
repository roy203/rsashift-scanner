"""Deprecation helper for the public API (semver from 0.x: one minor of notice)."""

from __future__ import annotations

import functools
import warnings
from collections.abc import Callable
from typing import ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")


def _minor(v: str) -> tuple[int, int]:
    major, minor = v.split(".")[:2]
    return int(major), int(minor)


def deprecated(
    since: str, removed_in: str, alternative: str | None = None
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Mark a public callable deprecated; it keeps working until ``removed_in``.

    Removal must be announced at least one minor release ahead, so
    ``removed_in`` must be a later minor (or major) than ``since``.
    """
    if _minor(removed_in) <= _minor(since):
        raise ValueError(f"removed_in {removed_in} must be at least one minor after {since}")

    def wrap(fn: Callable[P, R]) -> Callable[P, R]:
        msg = f"{fn.__qualname__} is deprecated since {since} and will be removed in {removed_in}"
        if alternative:
            msg += f"; use {alternative} instead"

        @functools.wraps(fn)
        def inner(*args: P.args, **kwargs: P.kwargs) -> R:
            warnings.warn(msg, DeprecationWarning, stacklevel=2)
            return fn(*args, **kwargs)

        inner.__deprecated__ = msg  # type: ignore[attr-defined]
        return inner

    return wrap
