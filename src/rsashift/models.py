"""Typed data contract shared by every engine layer (design section 5).

All models are immutable and reject unknown fields. Sequences are tuples so
that model instances are hashable-friendly and cannot be mutated in place.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ParamValue = str | int | float | bool | None


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


# --------------------------------------------------------------------------- enums


class AssetType(StrEnum):
    ALGORITHM = "algorithm"
    PROTOCOL = "protocol"
    CERTIFICATE = "certificate"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"
    LIBRARY = "library"


class Primitive(StrEnum):
    RSA = "RSA"
    EC = "EC"
    DH = "DH"
    DSA = "DSA"
    EDDSA = "EdDSA"
    ML_KEM = "ML-KEM"
    ML_DSA = "ML-DSA"
    SLH_DSA = "SLH-DSA"
    HYBRID_KEM = "Hybrid-KEM"
    AES = "AES"
    CHACHA20 = "ChaCha20"
    TDEA = "3DES"
    DES = "DES"
    RC4 = "RC4"
    BLOWFISH = "Blowfish"
    SHA1 = "SHA-1"
    SHA2 = "SHA-2"
    SHA3 = "SHA-3"
    MD5 = "MD5"
    MD4 = "MD4"
    BLAKE2 = "BLAKE2"
    HMAC = "HMAC"
    PBKDF2 = "PBKDF2"
    BCRYPT = "bcrypt"
    SCRYPT = "scrypt"
    ARGON2 = "Argon2"
    HKDF = "HKDF"
    CSPRNG = "CSPRNG"
    PRNG = "PRNG"
    TLS = "TLS"
    SSH = "SSH"
    X509 = "X509"
    JWT = "JWT"
    UNKNOWN = "unknown"


class CryptoFunction(StrEnum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    SIGN = "sign"
    VERIFY = "verify"
    KEY_ESTABLISHMENT = "key-establishment"
    KEYGEN = "keygen"
    HASH = "hash"
    MAC = "mac"
    KDF = "kdf"
    PASSWORD_HASH = "password-hash"  # noqa: S105 - enum label, not a secret
    RANDOM = "random"
    UNKNOWN = "unknown"


class FindingClass(StrEnum):
    WEAKNESS = "weakness"
    POTENTIAL_MISUSE = "potential-misuse"
    PQ_MIGRATION = "pq-migration"
    INFORMATIONAL = "informational"
    INSUFFICIENT_EVIDENCE = "insufficient-evidence"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    VERY_HIGH = "very-high"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EvidenceKind(StrEnum):
    RESOLVED_CALL_LITERAL = "resolved-call+literal-args"
    CERT_METADATA = "cert-metadata"
    RESOLVED_CALL_CONSTANT = "resolved-call+constant-args"
    CONFIG_DIRECTIVE = "config-directive"
    WRAPPER_CALL = "wrapper-call"
    RESOLVED_CALL_UNRESOLVED = "resolved-call+unresolved-args"
    DECLARED_DEPENDENCY = "declared-dependency"
    #: Listed in a lockfile: installed, directly or transitively (schema 1.2).
    LOCKFILE_ENTRY = "lockfile-entry"
    STRING_LITERAL = "string-literal"
    COMMENT_OR_DOC = "comment-or-doc"


class ContextTag(StrEnum):
    TEST = "test"
    VENDORED = "vendored"
    GENERATED = "generated"
    DEPENDENCY_ONLY = "dependency-only"
    DOCS = "docs"
    EXAMPLE = "example"


class QuantumExposure(StrEnum):
    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    HYBRID = "hybrid"
    NOT_APPLICABLE = "not-applicable"
    UNKNOWN = "unknown"


class ScoreState(StrEnum):
    GRADED = "graded"
    INSUFFICIENT_COVERAGE = "insufficient-coverage"
    NO_ASSETS_DETECTED = "no-assets-detected"


class BaselineState(StrEnum):
    NEW = "new"
    UNCHANGED = "unchanged"
    UPDATED = "updated"
    ABSENT = "absent"
    RECLASSIFIED = "reclassified"


class ParamResolution(StrEnum):
    LITERAL = "literal"
    CONSTANT = "constant"
    UNRESOLVED = "unresolved"


# Strongest evidence first (design section 5.3).
EVIDENCE_LADDER: tuple[EvidenceKind, ...] = tuple(EvidenceKind)
_CONFIDENCE_ORDER: tuple[Confidence, ...] = (
    Confidence.LOW,
    Confidence.MEDIUM,
    Confidence.HIGH,
    Confidence.VERY_HIGH,
)
_SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


def evidence_rank(kind: EvidenceKind) -> int:
    """Higher is stronger evidence."""
    return len(EVIDENCE_LADDER) - EVIDENCE_LADDER.index(kind)


def confidence_rank(conf: Confidence) -> int:
    return _CONFIDENCE_ORDER.index(conf)


def severity_rank(sev: Severity) -> int:
    return _SEVERITY_ORDER.index(sev)


# --------------------------------------------------------------------------- inputs


class Limits(_Model):
    max_file_bytes: int = Field(default=1024 * 1024, ge=1)
    max_total_bytes: int = Field(default=2 * 1024**3, ge=1)
    max_files: int = Field(default=200_000, ge=1)
    max_depth: int = Field(default=64, ge=1)
    wall_clock_seconds: float = Field(default=900, gt=0)
    per_file_seconds: float = Field(default=10, gt=0)


class FileEntry(_Model):
    path: str
    size: int
    blob_sha: str


class ScanUnit(_Model):
    path: str
    kind: str
    language: str | None = None
    tags: tuple[ContextTag, ...] = ()
    size: int
    blob_sha: str


class Location(_Model):
    path: str
    line: int = Field(ge=1)
    column: int = Field(default=1, ge=1)
    end_line: int | None = None
    end_column: int | None = None


class Evidence(_Model):
    kind: EvidenceKind
    api: str | None = None
    rule_id: str
    resolution: dict[str, ParamResolution] = Field(default_factory=dict)
    snippet: str | None = Field(default=None, max_length=160)
    #: Digest of the normalised evidence line (schema 1.1); keeps fingerprints
    #: stable when snippets are omitted from the report.
    line_hash: str | None = None


class RawDetection(_Model):
    analyzer_id: str
    rule_id: str
    asset_type: AssetType
    primitive: Primitive
    functions: tuple[CryptoFunction, ...] = ()
    params: dict[str, ParamValue] = Field(default_factory=dict)
    library: str | None = None
    location: Location
    symbol: str | None = None
    evidence: Evidence
    context_tags: tuple[ContextTag, ...] = ()
    blob_sha: str = ""
    suppress: tuple[InlineSuppression, ...] = ()


class InlineSuppression(_Model):
    target_id: str
    reason: str | None = None
    until: str | None = None
    line: int
    path: str = ""


# --------------------------------------------------------------------------- inventory


class Occurrence(_Model):
    location: Location
    symbol: str | None = None
    evidence: Evidence
    context_tags: tuple[ContextTag, ...] = ()
    analyzer_id: str
    blob_sha: str


class CryptoAsset(_Model):
    asset_id: str
    asset_type: AssetType
    primitive: Primitive
    functions: tuple[CryptoFunction, ...] = ()
    params: dict[str, ParamValue] = Field(default_factory=dict)
    library: str | None = None
    classical_level: int | None = None
    quantum_exposure: QuantumExposure = QuantumExposure.UNKNOWN
    confidence: Confidence
    occurrences: tuple[Occurrence, ...] = ()


# --------------------------------------------------------------------------- findings


class Suppression(_Model):
    kind: Literal["inline", "file", "baseline"]
    justification: str
    expires: str | None = None
    status: Literal["accepted", "expired"]


class FindingDates(_Model):
    deprecated_after: str | None = None
    disallowed_after: str | None = None


class Finding(_Model):
    finding_id: str
    fingerprints: dict[str, str] = Field(default_factory=dict)
    policy_id: str
    rule_ids: tuple[str, ...] = ()
    finding_class: FindingClass = Field(alias="class")
    severity: Severity
    confidence: Confidence
    category: str
    asset_id: str | None = None
    locations: tuple[Location, ...] = ()
    title: str
    message: str
    rationale: str = ""
    remediation: str = ""
    standards: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    dates: FindingDates | None = None
    suppression: Suppression | None = None
    baseline_state: BaselineState | None = None
    context_tags: tuple[ContextTag, ...] = ()


# --------------------------------------------------------------------------- scoring


class CategoryScore(_Model):
    id: str
    score: int | None = None
    weight: float
    applicable: bool
    inputs: dict[str, ParamValue] = Field(default_factory=dict)


class CapApplied(_Model):
    policy_id: str
    cap: str
    reason: str


class ConfidenceSummary(_Model):
    overall: Confidence | None = None
    distribution: dict[str, int] = Field(default_factory=dict)


class ScoreResult(_Model):
    state: ScoreState
    composite: int | None = None
    grade: str | None = None
    categories: tuple[CategoryScore, ...] = ()
    caps_applied: tuple[CapApplied, ...] = ()
    would_cap: tuple[CapApplied, ...] = ()
    confidence: ConfidenceSummary = Field(default_factory=ConfidenceSummary)
    explanation: tuple[str, ...] = ()


# --------------------------------------------------------------------------- coverage


class ClassCount(_Model):
    files: int = 0
    bytes: int = 0


class SkipCount(_Model):
    reason: str
    files: int = 0
    bytes: int = 0


class Coverage(_Model):
    files_total: int = 0
    files_analyzed: int = 0
    bytes_analyzed: int = 0
    by_class: dict[str, ClassCount] = Field(default_factory=dict)
    skipped: tuple[SkipCount, ...] = ()
    supported_share: float = 0.0
    analysis_failures: int = 0
    parse_errors: int = 0
    partial: bool = False
    partial_reasons: tuple[str, ...] = ()


# --------------------------------------------------------------------------- report


class PolicyRef(_Model):
    profile: str
    version: str


class AnalyzerInfo(_Model):
    id: str
    version: str


class Target(_Model):
    kind: Literal["local", "github"]
    path_or_url: str
    revision: str | None = None


class Metadata(_Model):
    generated_at: str
    engine_version: str
    ruleset_version: str
    policy: PolicyRef
    fingerprint_algo_version: int
    analyzers: tuple[AnalyzerInfo, ...] = ()
    target: Target
    input_hash: str
    limits: Limits
    report_hash: str = ""
    notes: tuple[str, ...] = ()
    #: Set by `rsashift rescore`: the policy the stored findings were made with (schema 1.1).
    rescored_from: PolicyRef | None = None
    #: SHA-256 binding `report_hash` to the scanned revision, engine, ruleset,
    #: policy, analyzers, input hash and limits (schema 1.2). Integrity of the
    #: report's provenance claims, not authenticity: anyone can recompute it.
    provenance_hash: str = ""


class ReportBody(_Model):
    coverage: Coverage
    inventory: tuple[CryptoAsset, ...] = ()
    findings: tuple[Finding, ...] = ()
    score: ScoreResult
    suppressed_count: int = 0
    limitations: tuple[str, ...] = ()
    #: Inline ignores found in the scanned code (schema 1.1), kept so findings
    #: can be re-evaluated by `rsashift rescore` without the source.
    inline_suppressions: tuple[InlineSuppression, ...] = ()


class Report(_Model):
    schema_version: str
    metadata: Metadata
    body: ReportBody

    @classmethod
    def load(
        cls, source: str | bytes | Path | Mapping[str, Any], *, verify_hash: bool = True
    ) -> Report:
        """Load a stored JSON report (current major, newer minor or previous major).

        See ``rsashift.report_io`` for the compatibility rules.
        """
        from rsashift.report_io import load_report

        return load_report(source, verify_hash=verify_hash)


RawDetection.model_rebuild()
