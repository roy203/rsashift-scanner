"""Public GitHub repository provider via ``tarball/<sha>`` (design section 4.1, threat T10).

Network behaviour, all of it:

1. ``GET https://api.github.com/repos/{owner}/{repo}/commits/{ref}`` with
   ``Accept: application/vnd.github.sha`` resolves the ref to a commit SHA.
2. ``GET https://api.github.com/repos/{owner}/{repo}/tarball/{sha}`` must answer
   with one redirect, to ``codeload.github.com``; it is followed once, and the
   body is streamed into the hardened extractor
   (:func:`rsashift.providers.tarball.extract_tar_gz`).

Every URL's host is checked against an allow-list before connecting; any other
redirect is refused. ``GITHUB_TOKEN`` (if set) is sent only to the API host,
never to codeload, and never logged or stored. Rate limiting (403/429 with
``Retry-After`` or ``X-RateLimit-Reset``) is retried with bounded backoff.
Nothing in the archive is executed.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from rsashift import __version__
from rsashift.errors import TargetError
from rsashift.models import Limits
from rsashift.providers.base import Capability
from rsashift.providers.https import tls_context
from rsashift.providers.local import LocalSnapshot
from rsashift.providers.tarball import extract_tar_gz

API_BASE = "https://api.github.com"
ALLOWED_HOSTS = frozenset({"api.github.com", "codeload.github.com"})
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})"
_REF = r"[A-Za-z0-9._/-]{1,200}"
_TARGET_RES = (
    re.compile(rf"^gh:(?P<o>{_NAME})/(?P<r>{_NAME})(?:@(?P<ref>{_REF}))?$"),
    re.compile(rf"^https://github\.com/(?P<o>{_NAME})/(?P<r>{_NAME})/?(?:@(?P<ref>{_REF}))?$"),
)
_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_TIMEOUT = 30.0
_MAX_SHA_BYTES = 256


def parse_github_target(text: str) -> tuple[str, str, str | None] | None:
    """``gh:owner/repo[@ref]`` or ``https://github.com/owner/repo[@ref]``; None otherwise."""
    for rx in _TARGET_RES:
        m = rx.match(text)
        if m is None:
            continue
        owner, repo, ref = m.group("o"), m.group("r"), m.group("ref")
        repo = repo.removesuffix(".git")
        bad = {owner, repo} & {".", ".."} or (
            ref and (".." in ref.split("/") or ref.startswith("/"))
        )
        return None if bad or not repo else (owner, repo, ref)
    return None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # redirects are handled explicitly, never automatically


class GitHubSnapshot(LocalSnapshot):
    """Extracted tarball; the temporary directory is removed on close."""

    def __init__(
        self, root: Path, limits: Limits, sha: str, tmp: Path, skipped: list[tuple[str, int, str]]
    ) -> None:
        super().__init__(root, limits)
        self.revision = sha
        #: Every file came from a commit, so .gitignore does not apply.
        self.all_committed = True
        self._tmp = tmp
        self.skipped = sorted([*self.skipped, *skipped])

    def close(self) -> None:
        super().close()
        shutil.rmtree(self._tmp, ignore_errors=True)


class GitHubTarballProvider:
    capabilities = frozenset(
        {Capability.LIST_FILES, Capability.READ_BLOB, Capability.REVISION, Capability.REMOTE}
    )

    def __init__(
        self,
        *,
        api_base: str = API_BASE,
        allowed_hosts: frozenset[str] = ALLOWED_HOSTS,
        allow_http: bool = False,
        token: str | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 3,
        max_backoff: float = 60.0,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.allowed_hosts = allowed_hosts
        self.allow_http = allow_http
        self._token = token
        self._sleep = sleep
        self.max_retries = max_retries
        self.max_backoff = max_backoff
        self._opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=tls_context())
        )

    def __repr__(self) -> str:  # never show the token
        return f"GitHubTarballProvider(api_base={self.api_base!r})"

    # ------------------------------------------------------------------ http
    def _token_value(self) -> str | None:
        return self._token if self._token is not None else os.environ.get("GITHUB_TOKEN") or None

    def _check_url(self, url: str) -> urllib.parse.SplitResult:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" and not (self.allow_http and parts.scheme == "http"):
            raise TargetError(f"refusing non-https URL: {parts.scheme}://{parts.netloc}")
        if parts.netloc not in self.allowed_hosts or parts.username or parts.password:
            raise TargetError(f"host {parts.netloc!r} is not on the allow-list")
        return parts

    def _request(self, url: str, *, api: bool, accept: str | None = None) -> Any:
        self._check_url(url)
        headers = {"User-Agent": f"rsashift/{__version__}"}
        if accept:
            headers["Accept"] = accept
        token = self._token_value()
        if api and token:
            headers["Authorization"] = f"Bearer {token}"
        for attempt in range(self.max_retries + 1):
            # Scheme and host were checked against the allow-list above.
            req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
            try:
                return self._opener.open(req, timeout=_TIMEOUT)
            except urllib.error.HTTPError as exc:
                if exc.code in {301, 302, 303, 307, 308}:
                    return exc  # caller decides whether this redirect is allowed
                wait = self._retry_after(exc)
                exc.close()
                if wait is None:
                    raise TargetError(f"GitHub returned HTTP {exc.code} for {_path(url)}") from None
                if attempt == self.max_retries:
                    break
                self._sleep(wait)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                raise TargetError(f"network error for {_path(url)}: {reason}") from None
        raise TargetError("GitHub rate limit: retries exhausted")

    def _retry_after(self, exc: urllib.error.HTTPError) -> float | None:
        if exc.code not in {403, 429}:
            return None
        h = exc.headers
        if exc.code == 403 and h.get("X-RateLimit-Remaining") != "0" and not h.get("Retry-After"):
            return None  # a real permission error
        try:
            if h.get("Retry-After"):
                wait = float(h["Retry-After"])
            elif h.get("X-RateLimit-Reset"):
                wait = float(h["X-RateLimit-Reset"]) - time.time()
            else:
                wait = 1.0
        except ValueError:
            wait = 1.0
        return min(max(wait, 1.0), self.max_backoff)

    # ------------------------------------------------------------------ steps
    def resolve(self, owner: str, repo: str, ref: str | None) -> str:
        quoted = urllib.parse.quote(ref or "HEAD", safe="/")
        url = f"{self.api_base}/repos/{owner}/{repo}/commits/{quoted}"
        resp = self._request(url, api=True, accept="application/vnd.github.sha")
        with resp:
            if resp.status != 200:
                raise TargetError(f"unexpected HTTP {resp.status} resolving {owner}/{repo}")
            sha: str = resp.read(_MAX_SHA_BYTES).decode("ascii", "replace").strip()
        if not _SHA_RE.match(sha):
            raise TargetError(f"could not resolve {owner}/{repo}@{ref or 'HEAD'} to a commit")
        return sha

    def download(
        self, owner: str, repo: str, sha: str, dest: Path, limits: Limits
    ) -> list[tuple[str, int, str]]:
        url = f"{self.api_base}/repos/{owner}/{repo}/tarball/{sha}"
        first = self._request(url, api=True)
        with first:
            location = first.headers.get("Location") if first.status in {301, 302, 307} else None
        if not location:
            raise TargetError("expected exactly one redirect to the tarball download")
        location = urllib.parse.urljoin(url, location)
        resp = self._request(location, api=False)  # never send the token to codeload
        with resp:
            if resp.status != 200:
                raise TargetError("tarball download redirected again; refusing further redirects")
            result = extract_tar_gz(resp, dest, limits)
        if result.commit is not None and result.commit != sha:
            shutil.rmtree(dest, ignore_errors=True)
            raise TargetError("downloaded archive does not match the requested commit")
        return result.skipped

    def open(self, target: str, limits: Limits) -> GitHubSnapshot:
        parsed = parse_github_target(target)
        if parsed is None:
            raise TargetError(f"not a GitHub target: {target!r}")
        owner, repo, ref = parsed
        self._check_url(self.api_base)
        sha = self.resolve(owner, repo, ref)
        tmp = Path(tempfile.mkdtemp(prefix="rsashift-gh-"))
        try:
            skipped = self.download(owner, repo, sha, tmp / "src", limits)
            return GitHubSnapshot((tmp / "src").resolve(), limits, sha, tmp, skipped)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise


def canonical_url(target: str) -> str:
    parsed = parse_github_target(target)
    if parsed is None:
        raise TargetError(f"not a GitHub target: {target!r}")
    return f"https://github.com/{parsed[0]}/{parsed[1]}"


def _path(url: str) -> str:
    """URL without query or credentials, safe to show in errors."""
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.hostname}{p.path}"
