"""OpenSSL and nginx TLS directive analyzers (step16 task-02)."""

from __future__ import annotations

from pathlib import Path

from rsashift.analyzers.registry import BUILTIN
from rsashift.analyzers.tls import parse_nginx, parse_openssl
from rsashift.engine import ScanConfig, scan
from rsashift.models import Report

NOW = "2026-12-08T00:00:00Z"
LIMIT = "configuration intent; runtime behaviour not assessed"


def _scan(root: Path) -> Report:
    return scan(str(root), ScanConfig(jobs=1, now=NOW))


def _ids(rep: Report) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for f in rep.body.findings:
        out.setdefault(f.policy_id, []).extend(loc.line for loc in f.locations)
    return out


def test_registered() -> None:
    assert {"openssl-cnf", "nginx-tls"} <= set(BUILTIN)


def test_nginx_old_protocol_at_directive_line(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "# ssl_protocols SSLv3;\nserver {\n    listen 443 ssl;\n"
        "    ssl_protocols TLSv1 TLSv1.2; # legacy clients\n}\n"
    )
    rep = _scan(tmp_path)
    ids = _ids(rep)
    assert ids["TLS-001"] == [4]
    f = next(f for f in rep.body.findings if f.policy_id == "TLS-001")
    assert f.severity.value == "high"
    assert LIMIT in f.limitations


def test_nginx_modern_protocols_clean(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
    assert "TLS-001" not in _ids(_scan(tmp_path))


def test_openssl_weak_ciphers(tmp_path: Path) -> None:
    (tmp_path / "openssl.cnf").write_text(
        "[system_default_sect]\nMinProtocol = TLSv1.2\nCipherString = RC4-SHA\n"
    )
    ids = _ids(_scan(tmp_path))
    assert ids["TLS-002"] == [3]
    assert "TLS-001" not in ids


def test_openssl_old_min_protocol(tmp_path: Path) -> None:
    (tmp_path / "openssl.cnf").write_text("MinProtocol = TLSv1\n")
    assert _ids(_scan(tmp_path))["TLS-001"] == [1]


def test_excluded_weak_ciphers_not_reported(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_ciphers 'HIGH:!aNULL:!MD5:!RC4:!3DES:!EXPORT';\n")
    assert "TLS-002" not in _ids(_scan(tmp_path))


def test_hybrid_group(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
    )
    ids = _ids(_scan(tmp_path))
    assert "TLS-003" not in ids
    assert "PQ-010" in ids


def test_no_pq_group(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n")
    f = [f for f in _scan(tmp_path).body.findings if f.policy_id == "TLS-003"]
    assert len(f) == 1 and f[0].severity.value == "low"


def test_includes_recorded_not_followed() -> None:
    _dets, notes = parse_nginx("include /etc/nginx/ssl.conf;\nssl_protocols TLSv1.3;\n", "n.conf")
    assert any("include" in n for n in notes)
    _dets, notes = parse_openssl(".include /etc/ssl/other.cnf\n", "o.cnf")
    assert any("include" in n for n in notes)


def test_quoting_and_comments() -> None:
    dets, _ = parse_nginx('ssl_ciphers "RC4-SHA"; # ssl_protocols TLSv1;\n', "n.conf")
    settings = {(d.params.get("setting"), d.location.line) for d in dets}
    assert ("ciphers", 1) in settings
    assert all(d.params.get("setting") != "protocols" for d in dets)
