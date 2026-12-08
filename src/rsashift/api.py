"""Public SDK: the stable entry points behind the CLI (design 4.9).

>>> from rsashift import scan, render
>>> report = scan(FIXTURE, jobs=1)          # doctest: +SKIP
>>> print(render(report, "text"))           # doctest: +SKIP
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from rsashift.analyzers.pool import CancellationToken
from rsashift.cache import Cache
from rsashift.diff import DiffResult
from rsashift.diff import diff as _diff
from rsashift.engine import ScanConfig
from rsashift.engine import scan as _engine_scan
from rsashift.models import Limits, Report
from rsashift.render.sarif import render as _render_sarif
from rsashift.render.text import render as _render_text
from rsashift.render.text import render_summary as _render_summary
from rsashift.serialize import canonical_json

Format = Literal["text", "json", "sarif", "markdown-summary", "cbom", "openvex"]


def scan(
    target: str,
    *,
    policy: str | None = "nist-2026",
    ruleset: str | None = None,
    limits: Limits | None = None,
    analyzers: Sequence[str] | None = None,
    jobs: int | None = None,
    snippets: bool = False,
    no_ignore_defaults: bool = False,
    cancel: CancellationToken | None = None,
    now: str | None = None,
    cache: Cache | None = None,
    respect_opt_out: bool = False,
) -> Report:
    """Scan a repository and return a frozen, finalised report.

    ``target`` is a local directory, or a public GitHub repository as
    ``gh:owner/repo[@ref]`` or ``https://github.com/owner/repo[@ref]`` (downloaded
    as a tarball at the resolved commit; see docs/security-model.md).
    ``respect_opt_out`` stops before analysis if the target's ``.rsashift.yml``
    sets ``opt_out: true``.

    ``policy`` is a profile name or a path to a policy YAML file; ``None``
    produces an inventory without findings or score. ``now`` (ISO 8601) fixes
    the scan time for reproducible output; it does not affect ``report_hash``
    except through date-dependent policy decisions. ``cache`` (``MemoryCache``,
    ``FsCache``) skips re-analysis of unchanged files and never changes results.
    """
    config = ScanConfig(
        policy=policy,
        ruleset=ruleset,
        limits=limits or Limits(),
        analyzers=tuple(analyzers) if analyzers is not None else None,
        jobs=jobs,
        snippets=snippets,
        no_ignore_defaults=no_ignore_defaults,
        now=now,
        cache=cache,
        respect_opt_out=respect_opt_out,
    )
    return _engine_scan(target, config, cancel)


def render(
    report: Report, format: Format = "text", *, color: bool = False, quiet: bool = False
) -> str:
    """Render a report as text, canonical JSON, SARIF 2.1.0, a bounded Markdown summary,
    CycloneDX 1.6 CBOM or OpenVEX."""
    if format == "json":
        return canonical_json(report)
    if format == "sarif":
        return _render_sarif(report)
    if format == "markdown-summary":
        from rsashift.render.markdown import render_markdown_summary

        return render_markdown_summary(report)
    if format == "cbom":
        from rsashift.render.cbom import render_cbom

        return render_cbom(report)
    if format == "openvex":
        from rsashift.render.openvex import render_openvex

        return render_openvex(report)
    if format == "text":
        return _render_summary(report) + "\n" if quiet else _render_text(report, color=color)
    raise ValueError(
        f"unknown format {format!r}; expected text, json, sarif, markdown-summary, cbom or openvex"
    )


def diff(old: Report, new: Report, policy: str | None = None) -> DiffResult:
    """Pair findings across two reports and attribute each change.

    States: new, unchanged, updated, absent, reclassified. Causes:
    code-change, ruleset-change, policy-change, or unknown when ``policy``
    (the policy that produced ``new``) cannot be determined.
    """
    return _diff(old, new, policy)
