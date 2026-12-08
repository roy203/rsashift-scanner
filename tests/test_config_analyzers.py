"""Remaining configuration analyzers: OpenSSH, java.security, Apache mod_ssl,
Terraform and Kubernetes TLS attributes (step30 task-01)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsashift.analyzers.registry import BUILTIN
from rsashift.discovery.classify import classify
from rsashift.engine import ScanConfig, scan
from rsashift.models import Report

NOW = "2026-12-08T00:00:00Z"
LIMIT = "configuration intent; runtime behaviour not assessed"


def _scan(root: Path) -> Report:
    return scan(str(root), ScanConfig(jobs=1, now=NOW))


def _ids(rep: Report) -> dict[str, list[tuple[str, int]]]:
    out: dict[str, list[tuple[str, int]]] = {}
    for f in rep.body.findings:
        out.setdefault(f.policy_id, []).extend((loc.path, loc.line) for loc in f.locations)
    return out


def test_registered() -> None:
    assert {"ssh-config", "java-security", "apache-tls", "terraform-tls", "kubernetes-tls"} <= set(
        BUILTIN
    )


@pytest.mark.parametrize(
    ("path", "head", "kind"),
    [
        ("etc/ssh/sshd_config", b"", "config:ssh"),
        ("conf/java.security", b"", "config:java-security"),
        ("apache2/sites/ssl.conf", b"SSLProtocol all\n", "config:apache"),
        ("infra/main.tf", b'resource "x" "y" {}', "config:terraform"),
        ("k8s/ingress.yaml", b"apiVersion: v1\nkind: ConfigMap\n", "config:kubernetes"),
        ("k8s/values.yml", b"apiVersion: networking.istio.io/v1\n", "config:kubernetes"),
    ],
)
def test_classification(path: str, head: bytes, kind: str) -> None:
    assert classify(path, head).kind == kind


def test_plain_yaml_not_kubernetes() -> None:
    assert classify("ci/config.yaml", b"steps:\n  - run: x\n").kind != "config:kubernetes"


# --------------------------------------------------------------------------- OpenSSH
def test_ssh_hybrid_kex_transition_ready(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text(
        "# KexAlgorithms diffie-hellman-group1-sha1\n"
        "Port 22\n"
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"
    )
    rep = _scan(tmp_path)
    ids = _ids(rep)
    assert ("sshd_config", 3) in ids["PQ-010"]
    assert all(line != 1 for locs in ids.values() for _, line in locs)  # comment ignored
    params = {
        str(a.params.get("parameter_set"))
        for a in rep.body.inventory
        if a.primitive == "Hybrid-KEM"
    }
    assert {"mlkem768x25519-sha256", "sntrup761x25519-sha512"} <= params


def test_ssh_classical_and_weak_algorithms(tmp_path: Path) -> None:
    (tmp_path / "ssh_config").write_text(
        "Host legacy\n"
        "    KexAlgorithms +diffie-hellman-group1-sha1,-curve25519-sha256\n"
        "    Ciphers 3des-cbc,aes256-gcm@openssh.com\n"
        "    HostKeyAlgorithms ssh-dss\n"
        "    MACs hmac-md5\n"
    )
    rep = _scan(tmp_path)
    ids = _ids(rep)
    assert ("ssh_config", 3) in ids["WK-007"]  # 3DES
    assert ("ssh_config", 4) in ids["WK-003"]  # DSA
    prims = {(a.primitive, a.params.get("key_size")) for a in rep.body.inventory}
    assert ("DH", 1024) in prims
    curve = [a for a in rep.body.inventory if a.params.get("curve") == "X25519"]
    assert not curve  # "-curve25519-sha256" removes, it does not enable
    for f in rep.body.findings:
        assert LIMIT in f.limitations, f.policy_id


def test_ssh_classical_only_kex_has_quantum_exposure(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
    rep = _scan(tmp_path)
    assert "PQ-010" not in _ids(rep)
    kex = [a for a in rep.body.inventory if a.primitive in ("EC", "DH")]
    assert len(kex) == 2


# --------------------------------------------------------------------------- java.security
def test_java_security_missing_tlsv1(tmp_path: Path) -> None:
    (tmp_path / "java.security").write_text(
        "# Java security properties\n"
        "jdk.certpath.disabledAlgorithms=MD2, MD5\n"
        "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES, \\\n"
        "    MD5withRSA, DH keySize < 1024\n"
    )
    rep = _scan(tmp_path)
    ids = _ids(rep)
    assert ids["TLS-001"] == [("java.security", 3)]
    proto = next(a for a in rep.body.inventory if a.params.get("setting") == "protocols")
    assert proto.params["legacy"] == "TLSv1 TLSv1.1"


def test_java_security_tlsv1_disabled(tmp_path: Path) -> None:
    (tmp_path / "java.security").write_text(
        "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, NULL\n"
    )
    assert "TLS-001" not in _ids(_scan(tmp_path))


def test_java_security_without_tls_property_is_silent(tmp_path: Path) -> None:
    (tmp_path / "java.security").write_text("securerandom.source=file:/dev/random\n")
    assert _scan(tmp_path).body.findings == ()


# --------------------------------------------------------------------------- Apache
def test_apache_protocol_and_ciphers(tmp_path: Path) -> None:
    (tmp_path / "httpd.conf").write_text(
        "<VirtualHost *:443>\n"
        "    SSLEngine on\n"
        "    SSLProtocol all -SSLv3\n"
        '    SSLCipherSuite "HIGH:!aNULL:RC4-SHA"\n'
        "    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"
        "    # SSLProtocol +SSLv3\n"
        "</VirtualHost>\n"
    )
    ids = _ids(_scan(tmp_path))
    assert ids["TLS-001"] == [("httpd.conf", 3)]
    assert ids["TLS-002"] == [("httpd.conf", 4)]
    assert ("httpd.conf", 5) in ids["PQ-010"]
    assert "TLS-003" not in ids


def test_apache_modern_protocols(tmp_path: Path) -> None:
    (tmp_path / "httpd.conf").write_text(
        "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLProxyProtocol TLSv1.2\n"
        "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n"
    )
    ids = _ids(_scan(tmp_path))
    assert "TLS-001" not in ids and "TLS-002" not in ids


# --------------------------------------------------------------------------- Terraform
def test_terraform_tls_attributes(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(
        'resource "azurerm_storage_account" "a" {\n'
        '  min_tls_version = "TLS1_0"\n'
        "}\n"
        'resource "aws_cloudfront_distribution" "b" {\n'
        "  viewer_certificate {\n"
        '    minimum_protocol_version = "TLSv1.2_2021"\n'
        "  }\n"
        "}\n"
        'resource "aws_lb_listener" "c" {\n'
        '  ssl_policy = "ELBSecurityPolicy-2016-08"\n'
        "}\n"
        'resource "aws_lb_listener" "d" {\n'
        '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
        "}\n"
        '# min_tls_version = "1.0"\n'
        'resource "google_compute_ssl_policy" "e" {\n'
        '  min_tls_version = "TLS_1_1"\n'
        "}\n"
    )
    ids = _ids(_scan(tmp_path))
    assert sorted(ids["TLS-001"]) == [("main.tf", 2), ("main.tf", 10), ("main.tf", 17)]


def test_aws_elb_policies_follow_the_documented_table(tmp_path: Path) -> None:
    """DQ-020: legacy protocols and PQ groups come from the AWS tables, not names."""
    lines = [
        "ELBSecurityPolicy-FS-2018-06",  # 1: TLS 1.0, name has no "1-0"
        "ELBSecurityPolicy-FS-1-2-Res-2020-10",  # 2: TLS 1.2 only, classical groups
        "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",  # 3: hybrid ML-KEM groups
        "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",  # 4: hybrid, but allows TLS 1.0
        "ELBSecurityPolicy-Made-Up-2099-01",  # 5: unknown
    ]
    (tmp_path / "lb.tf").write_text("".join(f'ssl_policy = "{n}"\n' for n in lines))
    rep = _scan(tmp_path)
    ids = _ids(rep)
    assert sorted(ids["TLS-001"]) == [("lb.tf", 1), ("lb.tf", 4)]
    assert ("lb.tf", 3) in ids["PQ-010"] and ("lb.tf", 4) in ids["PQ-010"]
    assert ("lb.tf", 2) in ids["TLS-003"] and ("lb.tf", 3) not in ids.get("TLS-003", [])
    unknown = [
        a
        for a in rep.body.inventory
        for o in a.occurrences
        if o.location.line == 5 and a.params.get("setting") == "protocols"
    ]
    assert unknown and unknown[0].params.get("policy_resolved") is False
    assert "legacy_protocol" not in unknown[0].params
    assert all(("lb.tf", 5) not in v for k, v in ids.items() if k.startswith("TLS-"))


def test_aws_elb_table_is_versioned_and_sourced() -> None:
    from rsashift.analyzers.config import load_elb_policies

    table = load_elb_policies()
    assert table["ELBSecurityPolicy-2016-08"].protocols == ("TLSv1", "TLSv1.1", "TLSv1.2")
    assert all(n.startswith("ELBSecurityPolicy-") for n in table)
    text = (Path(__file__).parents[1] / "src/rsashift/ruleset/aws-elb-policies.yml").read_text()
    assert "docs.aws.amazon.com/elasticloadbalancing" in text and "retrieved:" in text


# --------------------------------------------------------------------------- Kubernetes
def test_kubernetes_tls_attributes(tmp_path: Path) -> None:
    (tmp_path / "ingress-nginx.yaml").write_text(
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "data:\n"
        '  ssl-protocols: "TLSv1 TLSv1.2"\n'
        '  ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"\n'
        "---\n"
        "apiVersion: networking.istio.io/v1\n"
        "kind: Gateway\n"
        "spec:\n"
        "  servers:\n"
        "    - tls:\n"
        "        minProtocolVersion: TLSV1_0\n"
        "---\n"
        "apiVersion: traefik.io/v1alpha1\n"
        "kind: TLSOption\n"
        "spec:\n"
        "  minVersion: VersionTLS12\n"
    )
    ids = _ids(_scan(tmp_path))
    assert sorted(ids["TLS-001"]) == [("ingress-nginx.yaml", 4), ("ingress-nginx.yaml", 12)]
    assert ids["TLS-002"] == [("ingress-nginx.yaml", 5)]


@pytest.mark.parametrize(
    ("value", "name"),
    [
        ("TLS1_0", "TLSv1"), ("1.1", "TLSv1.1"), ("TLS_1_2", "TLSv1.2"), ("TLSV1_3", "TLSv1.3"),
        ("TLSv1_2016", "TLSv1"), ("TLSv1.2_2021", "TLSv1.2"), ("VersionTLS10", "TLSv1"),
        ("SSLv3", "SSLv3"), ("TLS_AUTO", None), ("1.2.3", None), ("foo", None),
    ],
)  # fmt: skip
def test_tls_version_names(value: str, name: str | None) -> None:
    from rsashift.analyzers.config import tls_version_name

    assert tls_version_name(value) == name


def test_generic_yaml_min_version_not_tls(tmp_path: Path) -> None:
    (tmp_path / "crd.yaml").write_text("apiVersion: v1\nkind: X\nspec:\n  minVersion: 1\n")
    assert "TLS-001" not in _ids(_scan(tmp_path))


def test_parsers_never_raise_on_garbage() -> None:
    from rsashift.analyzers import config

    junk = "\x00\\\n\"unterminated 'quote\n=\n:\n" * 50
    for fn in (config.parse_ssh, config.parse_java_security, config.parse_apache,
               config.parse_terraform, config.parse_kubernetes):  # fmt: skip
        fn(junk, "x")


def test_kubernetes_parser_linear_on_long_whitespace() -> None:
    import time

    from rsashift.analyzers.config import parse_kubernetes

    start = time.perf_counter()
    parse_kubernetes("a: x" + " " * 40_000 + "y\nssl-protocols: TLSv1 # old\n", "k.yaml")
    assert time.perf_counter() - start < 1.0
    dets, _ = parse_kubernetes('ssl-protocols: "TLSv1 TLSv1.2" # legacy\n', "k.yaml")
    assert dets[0].params["legacy"] == "TLSv1"
