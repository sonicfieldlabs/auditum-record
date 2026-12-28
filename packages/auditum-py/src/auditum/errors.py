"""Normative error codes and verification result types for Auditum Record (auditum/1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# --- Conformance matrix exact error codes (conformance/matrix.json) ---
AUDITUM_E_MIMETYPE_COMPRESSED = "AUDITUM_E_MIMETYPE_COMPRESSED"
AUDITUM_E_MIMETYPE_EXTRA_FIELD = "AUDITUM_E_MIMETYPE_EXTRA_FIELD"
AUDITUM_E_NON_CANONICAL_JCS = "AUDITUM_E_NON_CANONICAL_JCS"
AUDITUM_E_DIGEST_MISMATCH = "AUDITUM_E_DIGEST_MISMATCH"
AUDITUM_E_MISSING_PARENT = "AUDITUM_E_MISSING_PARENT"
AUDITUM_E_INVALID_SIGNATURE = "AUDITUM_E_INVALID_SIGNATURE"
AUDITUM_E_UNSAFE_PATH = "AUDITUM_E_UNSAFE_PATH"
AUDITUM_E_UNDECLARED_ENTRY = "AUDITUM_E_UNDECLARED_ENTRY"
AUDITUM_E_EPHEMERAL_MEDIA_EXPORT = "AUDITUM_E_EPHEMERAL_MEDIA_EXPORT"
AUDITUM_E_MISSING_MEDIA_RELEASE = "AUDITUM_E_MISSING_MEDIA_RELEASE"

# --- Additional container / ZIP safety error codes ---
AUDITUM_E_INVALID_ZIP = "AUDITUM_E_INVALID_ZIP"
AUDITUM_E_MIMETYPE_MISSING = "AUDITUM_E_MIMETYPE_MISSING"
AUDITUM_E_MIMETYPE_INVALID = "AUDITUM_E_MIMETYPE_INVALID"
AUDITUM_E_UNSUPPORTED_COMPRESSION = "AUDITUM_E_UNSUPPORTED_COMPRESSION"
AUDITUM_E_ENCRYPTED_ENTRY = "AUDITUM_E_ENCRYPTED_ENTRY"
AUDITUM_E_DUPLICATE_ENTRY = "AUDITUM_E_DUPLICATE_ENTRY"
AUDITUM_E_PROHIBITED_ENTRY_TYPE = "AUDITUM_E_PROHIBITED_ENTRY_TYPE"
AUDITUM_E_MEDIA_COMPRESSED = "AUDITUM_E_MEDIA_COMPRESSED"
AUDITUM_E_MANIFEST_MISSING = "AUDITUM_E_MANIFEST_MISSING"
AUDITUM_E_MANIFEST_NOT_LAST = "AUDITUM_E_MANIFEST_NOT_LAST"
AUDITUM_E_TAIL_TOO_LARGE = "AUDITUM_E_TAIL_TOO_LARGE"
AUDITUM_E_LIMIT_EXCEEDED = "AUDITUM_E_LIMIT_EXCEEDED"
AUDITUM_E_MISSING_DECLARED_ENTRY = "AUDITUM_E_MISSING_DECLARED_ENTRY"
AUDITUM_E_ENTRY_SIZE_MISMATCH = "AUDITUM_E_ENTRY_SIZE_MISMATCH"
AUDITUM_E_TARGET_EXISTS = "AUDITUM_E_TARGET_EXISTS"

# --- Schema, DAG, governance, disclosure, and signature error codes ---
AUDITUM_E_INVALID_JSON = "AUDITUM_E_INVALID_JSON"
AUDITUM_E_INVALID_MANIFEST = "AUDITUM_E_INVALID_MANIFEST"
AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE = "AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE"
AUDITUM_E_INVALID_MEDIA_ENTRY = "AUDITUM_E_INVALID_MEDIA_ENTRY"
AUDITUM_E_INVALID_LAYER = "AUDITUM_E_INVALID_LAYER"
AUDITUM_E_GENESIS_INVALID = "AUDITUM_E_GENESIS_INVALID"
AUDITUM_E_HEAD_INVALID = "AUDITUM_E_HEAD_INVALID"
AUDITUM_E_CYCLE_DETECTED = "AUDITUM_E_CYCLE_DETECTED"
AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN = "AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN"
AUDITUM_E_FORGETTING_INVALID = "AUDITUM_E_FORGETTING_INVALID"
AUDITUM_E_DISCLOSURE_INVALID = "AUDITUM_E_DISCLOSURE_INVALID"
AUDITUM_E_SIGNATURE_INVALID_FORMAT = "AUDITUM_E_SIGNATURE_INVALID_FORMAT"
AUDITUM_E_CRYPTO_UNAVAILABLE = "AUDITUM_E_CRYPTO_UNAVAILABLE"
AUDITUM_E_MARKDOWN_INVALID = "AUDITUM_E_MARKDOWN_INVALID"
AUDITUM_E_POLICY_VIOLATION = "AUDITUM_E_POLICY_VIOLATION"


class AuditumError(Exception):
    """Structured Auditum Record error carrying a normative AUDITUM_E_* code."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        path: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.path = path
        self.details = details or {}
        loc = f" ({path})" if path else ""
        super().__init__(f"[{code}]{loc}: {message}")


@dataclass(frozen=True)
class VerificationIssue:
    """Single error or warning reported during Auditum verification."""

    code: str
    message: str
    path: str | None = None
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.path is not None:
            out["path"] = self.path
        return out


@dataclass
class VerificationReport:
    """Structured result of verifying a packed .auditum or unpacked .auditum.d/ record."""

    ok: bool
    errors: list[VerificationIssue] = field(default_factory=list)
    warnings: list[VerificationIssue] = field(default_factory=list)
    manifest: dict[str, Any] | None = None
    layer_count: int = 0
    media_count: int = 0
    disclosure_count: int = 0
    signature_count: int = 0
    signatures_verified: int = 0
    assurance: str = "incomplete"
    pruning: str = "intact"
    registry_dependent: bool = False
    signed_media: list[str] = field(default_factory=list)
    authenticated_media: list[str] = field(default_factory=list)
    verified_targets: list[str] = field(default_factory=list)
    current_snapshot: bool = False
    policy_conformance: dict[str, Any] | None = None

    @property
    def error_codes(self) -> list[str]:
        return [issue.code for issue in self.errors]

    def raise_if_invalid(self) -> None:
        if not self.ok:
            first = self.errors[0]
            raise AuditumError(first.code, first.message, path=first.path)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": self.ok,
            "assurance": self.assurance,
            "pruning": self.pruning,
            "registry_dependent": self.registry_dependent,
            "signed_media": self.signed_media,
            "authenticated_media": self.authenticated_media,
            "current_snapshot": self.current_snapshot,
            "verified_targets": self.verified_targets,
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
            "layer_count": self.layer_count,
            "media_count": self.media_count,
            "disclosure_count": self.disclosure_count,
            "signature_count": self.signature_count,
            "signatures_verified": self.signatures_verified,
            "genesis_id": self.manifest.get("genesis_id") if self.manifest else None,
            "head_ids": self.manifest.get("head_ids") if self.manifest else None,
            "projection": self.manifest.get("projection") if self.manifest else None,
            "profiles": self.manifest.get("profiles") if self.manifest else None,
        }
        if self.policy_conformance is not None:
            out["policy_conformance"] = self.policy_conformance
        return out
