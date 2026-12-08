"""GitHub tarball provider against a loopback mock server; no live network (step25 task-02)."""

from __future__ import annotations

import io
import tarfile
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from rsashift.engine import ScanConfig, scan
from rsashift.errors import TargetError
from rsashift.models import Limits
from rsashift.providers.github import GitHubTarballProvider, parse_github_target

SHA = "0123456789abcdef0123456789abcdef01234567"
TOKEN = "ghp" + "_" + "FAKEtestTOKENnotREAL" + "0" * 16  # assembled: not a real credential


def _tarball(files: dict[str, bytes]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(
        fileobj=raw, mode="w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": SHA}
    ) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(f"octo-demo-{SHA[:7]}/{name}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return raw.getvalue()


class Mock:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {"app.py": b"import hashlib\nhashlib.md5(b'x')\n"}
        self.redirect_host: str | None = None  # None -> this server
        self.requests: list[tuple[str, dict[str, str]]] = []
        self.rate_limited = 0
        self.redirect_twice = False


@pytest.fixture
def mock() -> Iterator[tuple[Mock, str]]:
    state = Mock()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_GET(self) -> None:
            state.requests.append((self.path, dict(self.headers)))
            host = f"127.0.0.1:{self.server.server_address[1]}"
            if state.rate_limited:
                state.rate_limited -= 1
                self.send_response(403)
                self.send_header("X-RateLimit-Remaining", "0")
                self.send_header("Retry-After", "1")
                self.end_headers()
                return
            if self.path.startswith("/repos/octo/demo/commits/"):
                ref = self.path.rsplit("/", 1)[1]
                if ref not in {"main", "HEAD", SHA}:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(SHA.encode())
            elif self.path == f"/repos/octo/demo/tarball/{SHA}":
                self.send_response(302)
                target = state.redirect_host or host
                self.send_header("Location", f"http://{target}/codeload/{SHA}")
                self.end_headers()
            elif self.path.startswith("/codeload/"):
                if state.redirect_twice:
                    self.send_response(302)
                    self.send_header("Location", f"http://{host}/codeload/again")
                    self.end_headers()
                    return
                body = _tarball(state.files)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield state, f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()


def _provider(base: str, **kw: Any) -> GitHubTarballProvider:
    host = base.split("//", 1)[1]
    return GitHubTarballProvider(
        api_base=base, allowed_hosts=frozenset({host}), allow_http=True, sleep=lambda s: None, **kw
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("gh:octo/demo", ("octo", "demo", None)),
        ("gh:octo/demo@main", ("octo", "demo", "main")),
        ("https://github.com/octo/demo", ("octo", "demo", None)),
        ("https://github.com/octo/demo.git@v1.2", ("octo", "demo", "v1.2")),
        ("./octo/demo", None),
        ("https://evil.example/octo/demo", None),
        ("gh:octo/../demo", None),
        ("gh:octo/demo@../../x", None),
    ],
)
def test_parse_github_target(text: str, expected: tuple[str, str, str | None] | None) -> None:
    assert parse_github_target(text) == expected


def test_default_allow_list_is_github_only() -> None:
    p = GitHubTarballProvider()
    assert p.allowed_hosts == frozenset({"api.github.com", "codeload.github.com"})
    assert p.api_base == "https://api.github.com"


def test_pinned_revision_and_scan(
    mock: tuple[Mock, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, base = mock
    monkeypatch.setattr("rsashift.engine.default_github_provider", lambda: _provider(base))
    report = scan("gh:octo/demo@main", ScanConfig(output_format="json"))
    assert report.metadata.target.kind == "github"
    assert report.metadata.target.revision == SHA
    assert report.metadata.target.path_or_url == "https://github.com/octo/demo"
    assert report.body.inventory, "the downloaded source was analysed"
    assert any(p.endswith(f"/tarball/{SHA}") for p, _ in state.requests)  # downloaded by SHA


def test_snapshot_is_removed_on_close(mock: tuple[Mock, str]) -> None:
    _, base = mock
    snap = _provider(base).open("gh:octo/demo", Limits())
    root = snap.root
    assert [e.path for e in snap.iter_files()] == ["app.py"]
    snap.close()
    assert not root.exists()


def test_redirect_to_non_allow_listed_host_is_refused(mock: tuple[Mock, str]) -> None:
    state, base = mock
    state.redirect_host = "evil.example"
    with pytest.raises(TargetError, match="allow-list"):
        _provider(base).open("gh:octo/demo", Limits())
    assert not any(p.startswith("/codeload") for p, _ in state.requests)


def test_only_one_redirect_followed(mock: tuple[Mock, str]) -> None:
    state, base = mock
    state.redirect_twice = True
    with pytest.raises(TargetError, match="redirect"):
        _provider(base).open("gh:octo/demo", Limits())


def test_https_required_by_default() -> None:
    p = GitHubTarballProvider(api_base="http://api.github.com")
    with pytest.raises(TargetError, match="https"):
        p.open("gh:octo/demo", Limits())


def test_unknown_ref_is_target_error(mock: tuple[Mock, str]) -> None:
    _, base = mock
    with pytest.raises(TargetError):
        _provider(base).open("gh:octo/demo@nope", Limits())


def test_rate_limit_backoff_is_bounded(mock: tuple[Mock, str]) -> None:
    state, base = mock
    sleeps: list[float] = []
    state.rate_limited = 2
    p = GitHubTarballProvider(
        api_base=base,
        allowed_hosts=frozenset({base.split("//")[1]}),
        allow_http=True,
        sleep=sleeps.append,
    )
    p.open("gh:octo/demo", Limits()).close()
    assert sleeps == [1.0, 1.0]
    state.rate_limited = 99
    with pytest.raises(TargetError, match="rate limit"):
        p.open("gh:octo/demo", Limits())
    assert len(sleeps) <= 2 + p.max_retries


def test_token_sent_only_to_api_and_never_logged(
    mock: tuple[Mock, str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    state, base = mock
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setattr("rsashift.engine.default_github_provider", lambda: _provider(base))
    from rsashift.log import configure

    configure("debug", "json")
    try:
        report = scan("gh:octo/demo", ScanConfig(output_format="json"))
    finally:
        configure()
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err
    assert TOKEN not in report.model_dump_json()
    api_auth = [h.get("Authorization") for p, h in state.requests if p.startswith("/repos/")]
    assert api_auth and all(a == f"Bearer {TOKEN}" for a in api_auth)
    assert all("Authorization" not in h for p, h in state.requests if p.startswith("/codeload"))


def test_opt_out_stops_before_analysis(
    mock: tuple[Mock, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    state, base = mock
    state.files[".rsashift.yml"] = b"opt_out: true\n"
    monkeypatch.setattr("rsashift.engine.default_github_provider", lambda: _provider(base))
    with pytest.raises(TargetError, match="opted out"):
        scan("gh:octo/demo", ScanConfig(respect_opt_out=True))
    # without the flag the scan proceeds (the CLI scans only what the user asked for)
    assert scan("gh:octo/demo", ScanConfig()).metadata.target.revision == SHA


def test_local_targets_still_use_local_provider(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n")
    assert scan(str(tmp_path), ScanConfig()).metadata.target.kind == "local"


@pytest.mark.parametrize("target", ["gh:not-a-target", "gh:owner", "https://github.com/owner"])
def test_malformed_github_target_has_clear_error(target: str) -> None:
    from rsashift.engine import ScanConfig, scan
    from rsashift.errors import TargetError

    with pytest.raises(TargetError, match="GitHub target"):
        scan(target, ScanConfig(jobs=1))
