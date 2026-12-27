"""Tier 0 and Tier 1 semantic verifier, DAG operations, projection, diff, and AUDITUM.md renderer."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .container import (
    DEFAULT_LIMITS,
    MANIFEST_NAME,
    MARKDOWN_NAME,
    MIMETYPE_NAME,
    MIMETYPE_VALUE,
    ContainerData,
    ContainerLimits,
    default_compression_for_path,
    load_container,
    media_type_for_path,
    pack_dir_raw,
    role_for_path,
    unpack_archive_raw,
    validate_archive_path,
)
from .errors import (
    AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
    AUDITUM_E_CYCLE_DETECTED,
    AUDITUM_E_DIGEST_MISMATCH,
    AUDITUM_E_DISCLOSURE_INVALID,
    AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
    AUDITUM_E_FORGETTING_INVALID,
    AUDITUM_E_GENESIS_INVALID,
    AUDITUM_E_HEAD_INVALID,
    AUDITUM_E_INVALID_LAYER,
    AUDITUM_E_INVALID_MANIFEST,
    AUDITUM_E_INVALID_MEDIA_ENTRY,
    AUDITUM_E_INVALID_SIGNATURE,
    AUDITUM_E_MARKDOWN_INVALID,
    AUDITUM_E_MISSING_MEDIA_RELEASE,
    AUDITUM_E_MISSING_PARENT,
    AUDITUM_E_NON_CANONICAL_JCS,
    AUDITUM_E_SIGNATURE_INVALID_FORMAT,
    AUDITUM_E_TARGET_EXISTS,
    AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE,
    AuditumError,
    VerificationIssue,
    VerificationReport,
)
from .jcs import canonicalize_bytes, sha256_jcs, verify_canonical_jcs
from .sign import sign_layer_bytes, validate_signature_structure, verify_signature_object

SUPPORTED_PROFILES: frozenset[str] = frozenset(
    {
        "auditum.core/1",
        "auditum-core/1",
        "auditum.governance/1",
        "auditum-governance/1",
    }
)

PROSE_SUPPRESSION_RULES: frozenset[str] = frozenset(
    {
        "no-untyped-prose",
        "suppress-free-text",
        "no-free-text",
        "structured-headers-only",
    }
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]+/[0-9]+(\.[0-9]+)?(-[a-z0-9.-]+)?$")
_EXT_KIND_RE = re.compile(r"^[a-z0-9][a-z0-9.-]+/[a-z0-9][a-z0-9._-]*$")
_MEDIA_REF_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_MEDIA_PATH_RE = re.compile(r"^media/sha256/([0-9a-f]{64})\.[a-z0-9]{1,16}$")
_FEATURE_PATH_RE = re.compile(r"^features/sha256/([0-9a-f]{64})\.[a-z0-9]{1,16}$")
_LAYER_PATH_RE = re.compile(r"^layers/sha256/([0-9a-f]{64})\.json$")
_DISCLOSURE_PATH_RE = re.compile(r"^disclosures/sha256/([0-9a-f]{64})\.json$")
_SIG_PATH_RE = re.compile(r"^signatures/([0-9a-f]{64})\.([0-9a-f]{16})\.sig\.json$")
_SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)

_PROJECTIONS = frozenset({"full", "thin", "redacted", "absent"})
_MEDIA_STATUSES = frozenset({"embedded", "external", "ephemeral_local", "withheld", "absent"})
_ABSENCE_KINDS = frozenset({"refused", "not_retained", "unavailable", "forgotten", "non_audio"})
_ENTRY_ROLES = frozenset(
    {"media", "feature", "preview", "disclosure", "layer", "signature", "summary", "extension"}
)
_CORE_KINDS = frozenset(
    {"encounter", "observation", "annotation", "derivation", "dispute", "governance", "forgetting"}
)
_ACTOR_TYPES = frozenset({"human", "model", "sensor", "ensemble"})
_TIME_BASES = frozenset({"media_offset_ms", "utc_iso", "unanchored"})
_EVENT_BASES = frozenset({"observed", "measured", "inferred", "interpreted", "uncertain"})
_ANNOTATION_TYPES = frozenset({"curatorial", "evaluation", "relation", "attestation", "other"})
_REVERSIBILITIES = frozenset({"reversible", "lossy", "irreversible", "unknown"})
_DISPUTE_STATUSES = frozenset({"open", "resolved", "undetermined"})
_GOVERNANCE_SUBTYPES = frozenset({"policy_ref", "refusal", "media_release", "projection_receipt"})
_DISCLOSURE_CATEGORIES = frozenset(
    {"location", "identity", "private_note", "policy_prose", "ungranted_summary", "other"}
)

_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "format",
        "spec_revision",
        "profiles",
        "required_profiles",
        "genesis_id",
        "head_ids",
        "logical_ids",
        "projection",
        "media",
        "entries",
    }
)
_MANIFEST_REQUIRED_KEYS = _MANIFEST_ALLOWED_KEYS - {"spec_revision"}
_ARCHIVE_ENTRY_ALLOWED_KEYS = frozenset(
    {"bytes", "sha256", "role", "media_type", "compression", "aligned_64"}
)
_MEDIA_ENTRY_ALLOWED_KEYS = frozenset(
    {
        "id",
        "status",
        "sha256",
        "bytes",
        "mime",
        "duration_ms",
        "sample_rate_hz",
        "channels",
        "path",
        "resolvers",
        "seektable_present",
        "soft_bindings",
        "absence_kind",
        "attributed_to",
        "note",
        "ext",
    }
)
_UNIVERSAL_LAYER_KEYS = frozenset(
    {"schema", "kind", "parent_ids", "created_at", "disclosures", "legacy_digests", "ext"}
)
_DISCLOSURE_ALLOWED_KEYS = frozenset(
    {"schema", "audience", "category", "payload", "created_at", "retention_note", "redaction_hint", "ext"}
)


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _validate_ext_map(ext: Any, *, code: str, path: str | None) -> None:
    if not isinstance(ext, dict):
        raise AuditumError(code, "ext must be a JSON object", path=path)
    for k, v in ext.items():
        if not isinstance(k, str) or len(k) > 128 or not _PROFILE_ID_RE.match(k):
            raise AuditumError(code, f"Invalid reverse-DNS profile key in ext: {k!r}", path=path)
        if not isinstance(v, dict):
            raise AuditumError(code, f"ext[{k!r}] value must be a JSON object", path=path)


def _validate_absence_record(rec: Any, *, code: str, path: str | None, require_subject: bool = False) -> None:
    if not isinstance(rec, dict):
        raise AuditumError(code, "Absence record must be an object", path=path)
    allowed = {"absence_kind", "subject", "attributed_to", "note"}
    if set(rec.keys()) - allowed:
        raise AuditumError(code, f"Unexpected keys in absence record: {sorted(set(rec.keys()) - allowed)}", path=path)
    if rec.get("absence_kind") not in _ABSENCE_KINDS:
        raise AuditumError(code, f"Invalid absence_kind: {rec.get('absence_kind')!r}", path=path)
    attr = rec.get("attributed_to")
    if not isinstance(attr, str) or not (1 <= len(attr) <= 512):
        raise AuditumError(code, "Absence record requires non-empty attributed_to string", path=path)
    if require_subject:
        subj = rec.get("subject")
        if not isinstance(subj, str) or not (1 <= len(subj) <= 256):
            raise AuditumError(code, "Absence record requires non-empty subject string", path=path)
    elif "subject" in rec:
        if not isinstance(rec["subject"], str) or not (1 <= len(rec["subject"]) <= 256):
            raise AuditumError(code, "Invalid absence record subject", path=path)
    if "note" in rec and (not isinstance(rec["note"], str) or len(rec["note"]) > 2048):
        raise AuditumError(code, "Invalid absence record note", path=path)


def _validate_actor(actor: Any, *, path: str | None) -> None:
    if not isinstance(actor, dict):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "actor/listener must be an object", path=path)
    if set(actor.keys()) - {"type", "id", "label"}:
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "Unexpected fields in actor/listener", path=path)
    if actor.get("type") not in _ACTOR_TYPES:
        raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid actor type: {actor.get('type')!r}", path=path)
    aid = actor.get("id")
    if not isinstance(aid, str) or not (1 <= len(aid) <= 512):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "actor id must be a non-empty string", path=path)
    if "label" in actor and (not isinstance(actor["label"], str) or len(actor["label"]) > 256):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "actor label must be a string <= 256 chars", path=path)


def _validate_unique_str_list(
    val: Any,
    *,
    field_name: str,
    code: str,
    path: str | None,
    pattern: re.Pattern[str] | None = None,
    min_items: int = 0,
    max_len: int | None = None,
) -> list[str]:
    if not isinstance(val, list):
        raise AuditumError(code, f"{field_name} must be an array", path=path)
    if len(val) < min_items:
        raise AuditumError(code, f"{field_name} must contain at least {min_items} item(s)", path=path)
    seen: set[str] = set()
    for item in val:
        if not isinstance(item, str) or len(item) == 0:
            raise AuditumError(code, f"{field_name} items must be non-empty strings", path=path)
        if max_len is not None and len(item) > max_len:
            raise AuditumError(code, f"{field_name} item exceeds max length {max_len}", path=path)
        if pattern is not None and not pattern.match(item):
            raise AuditumError(code, f"Invalid {field_name} item: {item!r}", path=path)
        if item in seen:
            raise AuditumError(code, f"Duplicate item in {field_name}: {item!r}", path=path)
        seen.add(item)
    return val


def _validate_manifest(
    manifest: dict[str, Any],
    entry_digests: dict[str, tuple[int, str]],
    *,
    supported_profiles: frozenset[str] = SUPPORTED_PROFILES,
) -> None:
    """Validate manifest.json strictly against schemas/v1/manifest.schema.json and Tier 0/1 rules."""
    unknown = set(manifest.keys()) - _MANIFEST_ALLOWED_KEYS
    if unknown:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            f"Unexpected fields in manifest.json: {sorted(unknown)}",
            path=MANIFEST_NAME,
        )
    missing = _MANIFEST_REQUIRED_KEYS - set(manifest.keys())
    if missing:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            f"Missing required fields in manifest.json: {sorted(missing)}",
            path=MANIFEST_NAME,
        )

    if manifest["format"] != "auditum/1":
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            f"Unsupported manifest format {manifest['format']!r}; expected 'auditum/1'",
            path=MANIFEST_NAME,
        )
    if "spec_revision" in manifest:
        sr = manifest["spec_revision"]
        if not isinstance(sr, str) or not _SEMVER_RE.match(sr):
            raise AuditumError(
                AUDITUM_E_INVALID_MANIFEST,
                f"Invalid spec_revision: {sr!r}",
                path=MANIFEST_NAME,
            )

    profiles = _validate_unique_str_list(
        manifest["profiles"],
        field_name="profiles",
        code=AUDITUM_E_INVALID_MANIFEST,
        path=MANIFEST_NAME,
        pattern=_PROFILE_ID_RE,
        max_len=128,
    )
    required_profiles = _validate_unique_str_list(
        manifest["required_profiles"],
        field_name="required_profiles",
        code=AUDITUM_E_INVALID_MANIFEST,
        path=MANIFEST_NAME,
        pattern=_PROFILE_ID_RE,
        max_len=128,
    )
    for req_p in required_profiles:
        if req_p not in supported_profiles:
            raise AuditumError(
                AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE,
                f"Unsupported required profile (fail-closed): {req_p}",
                path=MANIFEST_NAME,
            )
    if not set(required_profiles).issubset(set(profiles)):
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            "required_profiles must be a subset of profiles",
            path=MANIFEST_NAME,
        )

    if not isinstance(manifest["genesis_id"], str) or not _SHA256_REF_RE.match(manifest["genesis_id"]):
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            f"Invalid genesis_id: {manifest['genesis_id']!r}",
            path=MANIFEST_NAME,
        )
    _validate_unique_str_list(
        manifest["head_ids"],
        field_name="head_ids",
        code=AUDITUM_E_INVALID_MANIFEST,
        path=MANIFEST_NAME,
        pattern=_SHA256_REF_RE,
        min_items=1,
    )
    _validate_unique_str_list(
        manifest["logical_ids"],
        field_name="logical_ids",
        code=AUDITUM_E_INVALID_MANIFEST,
        path=MANIFEST_NAME,
        max_len=512,
    )
    if manifest["projection"] not in _PROJECTIONS:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            f"Invalid projection posture: {manifest['projection']!r}",
            path=MANIFEST_NAME,
        )

    # Validate manifest.entries
    entries = manifest["entries"]
    if not isinstance(entries, dict):
        raise AuditumError(AUDITUM_E_INVALID_MANIFEST, "entries must be an object", path=MANIFEST_NAME)
    for ep, emeta in entries.items():
        if not isinstance(ep, str) or ep in (MIMETYPE_NAME, MANIFEST_NAME):
            raise AuditumError(
                AUDITUM_E_INVALID_MANIFEST,
                f"Invalid entry path in manifest.entries: {ep!r}",
                path=MANIFEST_NAME,
            )
        validate_archive_path(ep)
        if not isinstance(emeta, dict):
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"entries[{ep!r}] must be an object", path=ep)
        if set(emeta.keys()) - _ARCHIVE_ENTRY_ALLOWED_KEYS:
            raise AuditumError(
                AUDITUM_E_INVALID_MANIFEST,
                f"Unexpected keys in entries[{ep!r}]: {sorted(set(emeta.keys()) - _ARCHIVE_ENTRY_ALLOWED_KEYS)}",
                path=ep,
            )
        for req in ("bytes", "sha256", "role", "media_type"):
            if req not in emeta:
                raise AuditumError(
                    AUDITUM_E_INVALID_MANIFEST,
                    f"Missing required field {req!r} in entries[{ep!r}]",
                    path=ep,
                )
        if not _is_int(emeta["bytes"]) or emeta["bytes"] < 0:
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid bytes in entries[{ep!r}]", path=ep)
        if not isinstance(emeta["sha256"], str) or not _SHA256_HEX_RE.match(emeta["sha256"]):
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid sha256 in entries[{ep!r}]", path=ep)
        if emeta["role"] not in _ENTRY_ROLES:
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid role in entries[{ep!r}]", path=ep)
        if not isinstance(emeta["media_type"], str) or not (3 <= len(emeta["media_type"]) <= 255):
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid media_type in entries[{ep!r}]", path=ep)
        if "compression" in emeta and emeta["compression"] not in ("stored", "deflate"):
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid compression in entries[{ep!r}]", path=ep)
        if "aligned_64" in emeta and not isinstance(emeta["aligned_64"], bool):
            raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"aligned_64 must be bool in entries[{ep!r}]", path=ep)

    # Validate manifest.media[] (5-state model; check ephemeral_local fail-closed FIRST)
    media_list = manifest["media"]
    if not isinstance(media_list, list):
        raise AuditumError(AUDITUM_E_INVALID_MANIFEST, "media must be an array", path=MANIFEST_NAME)

    embedded_media_paths = {p for p in entries if p.startswith("media/")}
    declared_embedded_paths: set[str] = set()
    has_ephemeral_local = False

    for idx, m in enumerate(media_list):
        m_loc = f"manifest.json#media[{idx}]"
        if not isinstance(m, dict):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "MediaEntry must be an object", path=m_loc)
        if set(m.keys()) - _MEDIA_ENTRY_ALLOWED_KEYS:
            raise AuditumError(
                AUDITUM_E_INVALID_MEDIA_ENTRY,
                f"Unexpected fields in MediaEntry: {sorted(set(m.keys()) - _MEDIA_ENTRY_ALLOWED_KEYS)}",
                path=m_loc,
            )
        mid = m.get("id")
        if not isinstance(mid, str) or not _MEDIA_REF_ID_RE.match(mid):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, f"Invalid media id: {mid!r}", path=m_loc)
        status = m.get("status")
        if status not in _MEDIA_STATUSES:
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, f"Invalid media status: {status!r}", path=m_loc)

        # Fail-closed check for ephemeral_local BEFORE generic schema checks so neg-09 is exact
        if status == "ephemeral_local":
            has_ephemeral_local = True
            if "path" in m:
                raise AuditumError(
                    AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
                    f"ephemeral_local media {mid!r} MUST NOT include embedded or local path",
                    path=m_loc,
                )
            if "resolvers" in m:
                raise AuditumError(
                    AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
                    f"ephemeral_local media {mid!r} MUST NOT include resolvers",
                    path=m_loc,
                )
            m_sha = m.get("sha256")
            if isinstance(m_sha, str):
                for ep in embedded_media_paths:
                    if ep.startswith(f"media/sha256/{m_sha}."):
                        raise AuditumError(
                            AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
                            f"ephemeral_local media {mid!r} bytes MUST NOT be embedded at {ep}",
                            path=ep,
                        )
            if m.get("absence_kind") not in _ABSENCE_KINDS:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"ephemeral_local media {mid!r} requires valid absence_kind",
                    path=m_loc,
                )
            attr = m.get("attributed_to")
            if not isinstance(attr, str) or not (1 <= len(attr) <= 512):
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"ephemeral_local media {mid!r} requires non-empty attributed_to",
                    path=m_loc,
                )
        elif status == "embedded":
            if "absence_kind" in m:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"embedded media {mid!r} MUST NOT declare absence_kind",
                    path=m_loc,
                )
            for req in ("sha256", "bytes", "mime", "path"):
                if req not in m:
                    raise AuditumError(
                        AUDITUM_E_INVALID_MEDIA_ENTRY,
                        f"embedded media {mid!r} missing required field {req!r}",
                        path=m_loc,
                    )
            if not isinstance(m["sha256"], str) or not _SHA256_HEX_RE.match(m["sha256"]):
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid embedded media sha256", path=m_loc)
            if not _is_int(m["bytes"]) or m["bytes"] < 0:
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid embedded media bytes", path=m_loc)
            if not isinstance(m["mime"], str) or not (3 <= len(m["mime"]) <= 255):
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid embedded media mime", path=m_loc)
            mpath = m["path"]
            if not isinstance(mpath, str):
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid embedded media path", path=m_loc)
            match = _MEDIA_PATH_RE.match(mpath)
            if not match:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"Embedded media path must match media/sha256/<64-hex>.<ext>: {mpath!r}",
                    path=mpath,
                )
            if match.group(1) != m["sha256"]:
                raise AuditumError(
                    AUDITUM_E_DIGEST_MISMATCH,
                    f"Embedded media path digest {match.group(1)} != media.sha256 {m['sha256']}",
                    path=mpath,
                )
            if mpath not in entries or mpath not in entry_digests:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"Embedded media path {mpath!r} missing from archive entries",
                    path=mpath,
                )
            actual_bytes, actual_hex = entry_digests[mpath]
            if actual_hex != m["sha256"]:
                raise AuditumError(
                    AUDITUM_E_DIGEST_MISMATCH,
                    f"Embedded media payload digest {actual_hex} != media.sha256 {m['sha256']}",
                    path=mpath,
                )
            if actual_bytes != m["bytes"]:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"Embedded media byte count {actual_bytes} != media.bytes {m['bytes']}",
                    path=mpath,
                )
            declared_embedded_paths.add(mpath)
        elif status == "external":
            if "path" in m:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"external media {mid!r} MUST NOT include path",
                    path=m_loc,
                )
            for req in ("sha256", "bytes", "mime", "resolvers"):
                if req not in m:
                    raise AuditumError(
                        AUDITUM_E_INVALID_MEDIA_ENTRY,
                        f"external media {mid!r} missing required field {req!r}",
                        path=m_loc,
                    )
            if not isinstance(m["sha256"], str) or not _SHA256_HEX_RE.match(m["sha256"]):
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid external media sha256", path=m_loc)
            if not _is_int(m["bytes"]) or m["bytes"] < 0:
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid external media bytes", path=m_loc)
            if not isinstance(m["mime"], str) or not (3 <= len(m["mime"]) <= 255):
                raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid external media mime", path=m_loc)
            _validate_unique_str_list(
                m["resolvers"],
                field_name="resolvers",
                code=AUDITUM_E_INVALID_MEDIA_ENTRY,
                path=m_loc,
                min_items=1,
                max_len=2048,
            )
        elif status in ("withheld", "absent"):
            if "path" in m:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"{status} media {mid!r} MUST NOT include path",
                    path=m_loc,
                )
            if m.get("absence_kind") not in _ABSENCE_KINDS:
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"{status} media {mid!r} requires valid absence_kind",
                    path=m_loc,
                )
            attr = m.get("attributed_to")
            if not isinstance(attr, str) or not (1 <= len(attr) <= 512):
                raise AuditumError(
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    f"{status} media {mid!r} requires non-empty attributed_to",
                    path=m_loc,
                )
            m_sha = m.get("sha256")
            if isinstance(m_sha, str):
                for ep in embedded_media_paths:
                    if ep.startswith(f"media/sha256/{m_sha}."):
                        raise AuditumError(
                            AUDITUM_E_INVALID_MEDIA_ENTRY,
                            f"{status} media {mid!r} MUST NOT have embedded bytes at {ep}",
                            path=ep,
                        )

        # Optional numeric / ext fields common to MediaEntry
        if "duration_ms" in m and (not _is_num(m["duration_ms"]) or m["duration_ms"] < 0):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid duration_ms", path=m_loc)
        if "sample_rate_hz" in m and (not _is_num(m["sample_rate_hz"]) or m["sample_rate_hz"] <= 0):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid sample_rate_hz", path=m_loc)
        if "channels" in m and (not _is_int(m["channels"]) or m["channels"] < 1):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid channels", path=m_loc)
        if "seektable_present" in m and not isinstance(m["seektable_present"], bool):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "seektable_present must be bool", path=m_loc)
        if "note" in m and (not isinstance(m["note"], str) or len(m["note"]) > 2048):
            raise AuditumError(AUDITUM_E_INVALID_MEDIA_ENTRY, "Invalid media note", path=m_loc)
        if "ext" in m:
            _validate_ext_map(m["ext"], code=AUDITUM_E_INVALID_MEDIA_ENTRY, path=m_loc)

    # Reject any embedded media/ file not tied to a status=="embedded" MediaEntry
    orphan_media = sorted(embedded_media_paths - declared_embedded_paths)
    if orphan_media:
        if has_ephemeral_local:
            raise AuditumError(
                AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
                f"Embedded media file {orphan_media[0]} present alongside ephemeral_local declaration",
                path=orphan_media[0],
            )
        raise AuditumError(
            AUDITUM_E_INVALID_MEDIA_ENTRY,
            f"Embedded media file {orphan_media[0]} has no matching status=='embedded' MediaEntry",
            path=orphan_media[0],
        )


def _validate_layer_object(layer: Any, *, path: str) -> None:
    """Validate one parsed layer object against schemas/v1/layer.schema.json."""
    if not isinstance(layer, dict):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "Layer JSON must be an object", path=path)

    for req in ("schema", "kind", "parent_ids", "created_at"):
        if req not in layer:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Missing required layer field {req!r}", path=path)

    if layer["schema"] != "auditum.layer/1":
        raise AuditumError(
            AUDITUM_E_INVALID_LAYER,
            f"Unsupported layer schema {layer['schema']!r}; expected 'auditum.layer/1'",
            path=path,
        )

    kind = layer["kind"]
    is_core = isinstance(kind, str) and kind in _CORE_KINDS
    is_ext_kind = isinstance(kind, str) and len(kind) <= 128 and bool(_EXT_KIND_RE.match(kind))
    if not (is_core or is_ext_kind):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid layer kind {kind!r}", path=path)

    parent_ids = _validate_unique_str_list(
        layer["parent_ids"],
        field_name="parent_ids",
        code=AUDITUM_E_INVALID_LAYER,
        path=path,
        pattern=_SHA256_REF_RE,
    )
    created_at = layer["created_at"]
    if not isinstance(created_at, str) or not _RFC3339_RE.match(created_at):
        raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid created_at timestamp {created_at!r}", path=path)

    if "disclosures" in layer:
        _validate_unique_str_list(
            layer["disclosures"],
            field_name="disclosures",
            code=AUDITUM_E_INVALID_LAYER,
            path=path,
            pattern=_SHA256_REF_RE,
        )
    if "legacy_digests" in layer:
        ld = layer["legacy_digests"]
        if not isinstance(ld, list):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "legacy_digests must be an array", path=path)
        for item in ld:
            if not isinstance(item, dict) or set(item.keys()) != {"alg", "digest", "canonicalization"}:
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid legacy_digests item", path=path)
            if not all(isinstance(item[k], str) and len(item[k]) >= 1 for k in ("alg", "digest", "canonicalization")):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "legacy_digests values must be non-empty strings", path=path)
    if "ext" in layer:
        _validate_ext_map(layer["ext"], code=AUDITUM_E_INVALID_LAYER, path=path)

    # Extension kinds preserve all domain-specific fields verbatim
    if not is_core:
        return

    if kind == "encounter":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "subject",
            "occurred_at",
            "time_zone",
            "media_refs",
            "media_absence",
            "capture_apparatus",
            "environment",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected encounter keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) != 0:
            raise AuditumError(AUDITUM_E_GENESIS_INVALID, "encounter layer MUST have empty parent_ids", path=path)
        subj = layer.get("subject")
        if not isinstance(subj, str) or not (1 <= len(subj) <= 2048):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "encounter requires non-empty subject", path=path)
        if "occurred_at" in layer and (
            not isinstance(layer["occurred_at"], str) or not _RFC3339_RE.match(layer["occurred_at"])
        ):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid encounter occurred_at", path=path)
        if "media_refs" in layer:
            _validate_unique_str_list(
                layer["media_refs"],
                field_name="media_refs",
                code=AUDITUM_E_INVALID_LAYER,
                path=path,
                pattern=_MEDIA_REF_ID_RE,
            )
        if "media_absence" in layer:
            _validate_absence_record(layer["media_absence"], code=AUDITUM_E_INVALID_LAYER, path=path)

    elif kind == "observation":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "listener",
            "time_basis",
            "media_ref",
            "apparatus",
            "tiers",
            "feature_refs",
            "summary",
            "limits",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected observation keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "observation requires at least 1 parent_id", path=path)
        for req in ("listener", "time_basis", "tiers"):
            if req not in layer:
                raise AuditumError(AUDITUM_E_INVALID_LAYER, f"observation missing {req!r}", path=path)
        _validate_actor(layer["listener"], path=path)
        if layer["time_basis"] not in _TIME_BASES:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid time_basis: {layer['time_basis']!r}", path=path)
        if "media_ref" in layer and (
            not isinstance(layer["media_ref"], str) or not _MEDIA_REF_ID_RE.match(layer["media_ref"])
        ):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid observation media_ref", path=path)
        tiers = layer["tiers"]
        if not isinstance(tiers, list):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "observation tiers must be an array", path=path)
        for tier in tiers:
            if not isinstance(tier, dict) or set(tier.keys()) - {"name", "description", "events"}:
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid tier object", path=path)
            if not isinstance(tier.get("name"), str) or not (1 <= len(tier["name"]) <= 128):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "Tier requires non-empty name", path=path)
            events = tier.get("events")
            if not isinstance(events, list):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "Tier requires events array", path=path)
            ev_allowed = {
                "label",
                "start_ms",
                "end_ms",
                "start_utc",
                "end_utc",
                "value",
                "confidence",
                "uncertainty",
                "basis",
                "notes",
            }
            for ev in events:
                if not isinstance(ev, dict) or set(ev.keys()) - ev_allowed:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid tier event object", path=path)
                if not isinstance(ev.get("label"), str) or not (1 <= len(ev["label"]) <= 1024):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Tier event requires non-empty label", path=path)
                if "confidence" in ev and (not _is_num(ev["confidence"]) or not (0 <= ev["confidence"] <= 1)):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Event confidence must be in [0, 1]", path=path)
                if "basis" in ev and ev["basis"] not in _EVENT_BASES:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid event basis: {ev['basis']!r}", path=path)
        if "feature_refs" in layer:
            frefs = layer["feature_refs"]
            if not isinstance(frefs, list):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "feature_refs must be an array", path=path)
            for fref in frefs:
                if not isinstance(fref, dict) or set(fref.keys()) - {"sha256", "mime", "kind", "path"}:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid feature_ref object", path=path)
                if not isinstance(fref.get("sha256"), str) or not _SHA256_HEX_RE.match(fref["sha256"]):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid feature_ref sha256", path=path)
                if not isinstance(fref.get("mime"), str) or len(fref["mime"]) < 3:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid feature_ref mime", path=path)
                if not isinstance(fref.get("kind"), str) or len(fref["kind"]) < 1:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid feature_ref kind", path=path)
                if "path" in fref and (
                    not isinstance(fref["path"], str) or not _FEATURE_PATH_RE.match(fref["path"])
                ):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid feature_ref path", path=path)

    elif kind == "annotation":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "target_layer_ids",
            "annotation_type",
            "actor",
            "title",
            "tags",
            "relations",
            "evaluations",
            "note",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected annotation keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "annotation requires at least 1 parent_id", path=path)
        _validate_unique_str_list(
            layer.get("target_layer_ids"),
            field_name="target_layer_ids",
            code=AUDITUM_E_INVALID_LAYER,
            path=path,
            pattern=_SHA256_REF_RE,
            min_items=1,
        )
        if layer.get("annotation_type") not in _ANNOTATION_TYPES:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Invalid annotation_type: {layer.get('annotation_type')!r}",
                path=path,
            )
        if "actor" in layer:
            _validate_actor(layer["actor"], path=path)

    elif kind == "derivation":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "operation",
            "reversibility",
            "new_subject",
            "actor",
            "parameters",
            "input_media_refs",
            "output_media_refs",
            "software",
            "note",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected derivation keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "derivation requires at least 1 parent_id", path=path)
        if not isinstance(layer.get("operation"), str) or not (1 <= len(layer["operation"]) <= 256):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "derivation requires non-empty operation", path=path)
        if layer.get("reversibility") not in _REVERSIBILITIES:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid derivation reversibility", path=path)
        if not isinstance(layer.get("new_subject"), bool):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "derivation requires boolean new_subject", path=path)

    elif kind == "dispute":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "target_layer_ids",
            "status",
            "actor",
            "subject",
            "time_range_ms",
            "note",
            "resolution_note",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected dispute keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "dispute requires at least 1 parent_id", path=path)
        _validate_unique_str_list(
            layer.get("target_layer_ids"),
            field_name="target_layer_ids",
            code=AUDITUM_E_INVALID_LAYER,
            path=path,
            pattern=_SHA256_REF_RE,
            min_items=1,
        )
        if layer.get("status") not in _DISPUTE_STATUSES:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid dispute status: {layer.get('status')!r}", path=path)
        _validate_actor(layer.get("actor"), path=path)
        if not isinstance(layer.get("note"), str) or not (1 <= len(layer["note"]) <= 8192):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "dispute requires non-empty note", path=path)
        if layer["status"] == "resolved":
            rnote = layer.get("resolution_note")
            if not isinstance(rnote, str) or not (1 <= len(rnote) <= 8192):
                raise AuditumError(
                    AUDITUM_E_INVALID_LAYER,
                    "Resolved dispute MUST include non-empty resolution_note",
                    path=path,
                )

    elif kind == "governance":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "subtype",
            "authority",
            "policy_id",
            "policy_sha256",
            "content_included",
            "rules_applied",
            "withheld",
            "absence_kind",
            "attributed_to",
            "reason",
            "media_releases",
            "target_projection",
            "stripped_disclosure_ids",
            "stripped_media_sha256",
            "absences",
            "note",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_INVALID_LAYER,
                f"Unexpected governance keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "governance requires at least 1 parent_id", path=path)
        subtype = layer.get("subtype")
        if subtype not in _GOVERNANCE_SUBTYPES:
            raise AuditumError(AUDITUM_E_INVALID_LAYER, f"Invalid governance subtype: {subtype!r}", path=path)
        auth = layer.get("authority")
        if not isinstance(auth, str) or not (1 <= len(auth) <= 512):
            raise AuditumError(AUDITUM_E_INVALID_LAYER, "governance requires non-empty authority", path=path)

        if "content_included" in layer and layer["content_included"] is not False:
            raise AuditumError(
                AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
                "governance content_included MUST be false (verbatim policy prose forbidden in public layers)",
                path=path,
            )

        if subtype == "policy_ref":
            if layer.get("content_included") is not False:
                raise AuditumError(
                    AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
                    "governance policy_ref MUST explicitly set content_included: false",
                    path=path,
                )
            if not isinstance(layer.get("policy_id"), str) or not (1 <= len(layer["policy_id"]) <= 256):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "policy_ref requires non-empty policy_id", path=path)
            if not isinstance(layer.get("policy_sha256"), str) or not _SHA256_HEX_RE.match(layer["policy_sha256"]):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "policy_ref requires valid policy_sha256", path=path)
            if "withheld" in layer:
                if not isinstance(layer["withheld"], list):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "withheld must be an array", path=path)
                for w in layer["withheld"]:
                    _validate_absence_record(w, code=AUDITUM_E_INVALID_LAYER, path=path)

        elif subtype == "refusal":
            if layer.get("absence_kind") != "refused":
                raise AuditumError(
                    AUDITUM_E_INVALID_LAYER,
                    "governance refusal requires absence_kind == 'refused'",
                    path=path,
                )
            if not isinstance(layer.get("attributed_to"), str) or not (1 <= len(layer["attributed_to"]) <= 512):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "refusal requires non-empty attributed_to", path=path)
            if not isinstance(layer.get("reason"), str) or not (1 <= len(layer["reason"]) <= 2048):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "refusal requires non-empty reason", path=path)

        elif subtype == "media_release":
            mrs = layer.get("media_releases")
            if not isinstance(mrs, list) or len(mrs) < 1:
                raise AuditumError(
                    AUDITUM_E_INVALID_LAYER,
                    "governance media_release requires non-empty media_releases array",
                    path=path,
                )
            mr_allowed = {"media_sha256", "genesis_id", "audience", "authorized_by", "basis", "expires_at", "revoked"}
            for mr in mrs:
                if not isinstance(mr, dict) or set(mr.keys()) - mr_allowed:
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid media_release item", path=path)
                if not isinstance(mr.get("media_sha256"), str) or not _SHA256_HEX_RE.match(mr["media_sha256"]):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid media_release media_sha256", path=path)
                if not isinstance(mr.get("genesis_id"), str) or not _SHA256_REF_RE.match(mr["genesis_id"]):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid media_release genesis_id", path=path)
                for req in ("audience", "authorized_by", "basis"):
                    if not isinstance(mr.get(req), str) or len(mr[req]) == 0:
                        raise AuditumError(AUDITUM_E_INVALID_LAYER, f"media_release missing {req!r}", path=path)
                if "expires_at" in mr and (
                    not isinstance(mr["expires_at"], str) or not _RFC3339_RE.match(mr["expires_at"])
                ):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "Invalid media_release expires_at", path=path)
                if "revoked" in mr and not isinstance(mr["revoked"], bool):
                    raise AuditumError(AUDITUM_E_INVALID_LAYER, "media_release revoked must be bool", path=path)

        elif subtype == "projection_receipt":
            if layer.get("target_projection") not in _PROJECTIONS:
                raise AuditumError(
                    AUDITUM_E_INVALID_LAYER,
                    f"Invalid target_projection: {layer.get('target_projection')!r}",
                    path=path,
                )
            _validate_unique_str_list(
                layer.get("stripped_disclosure_ids"),
                field_name="stripped_disclosure_ids",
                code=AUDITUM_E_INVALID_LAYER,
                path=path,
                pattern=_SHA256_REF_RE,
            )
            _validate_unique_str_list(
                layer.get("stripped_media_sha256"),
                field_name="stripped_media_sha256",
                code=AUDITUM_E_INVALID_LAYER,
                path=path,
                pattern=_SHA256_HEX_RE,
            )
            absences = layer.get("absences")
            if not isinstance(absences, list):
                raise AuditumError(AUDITUM_E_INVALID_LAYER, "projection_receipt requires absences array", path=path)
            for ab in absences:
                _validate_absence_record(ab, code=AUDITUM_E_INVALID_LAYER, path=path)

    elif kind == "forgetting":
        allowed = _UNIVERSAL_LAYER_KEYS | {
            "pruned_layer_ids",
            "pruned_media_sha256",
            "pruned_disclosure_ids",
            "authority",
            "reason",
            "content_included",
        }
        if set(layer.keys()) - allowed:
            raise AuditumError(
                AUDITUM_E_FORGETTING_INVALID,
                f"Unexpected forgetting keys: {sorted(set(layer.keys()) - allowed)}",
                path=path,
            )
        if len(parent_ids) < 1:
            raise AuditumError(AUDITUM_E_FORGETTING_INVALID, "forgetting requires at least 1 parent_id", path=path)
        if layer.get("content_included") is not False:
            raise AuditumError(
                AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
                "forgetting layer MUST explicitly set content_included: false",
                path=path,
            )
        pl = _validate_unique_str_list(
            layer.get("pruned_layer_ids"),
            field_name="pruned_layer_ids",
            code=AUDITUM_E_FORGETTING_INVALID,
            path=path,
            pattern=_SHA256_REF_RE,
        )
        pm = _validate_unique_str_list(
            layer.get("pruned_media_sha256"),
            field_name="pruned_media_sha256",
            code=AUDITUM_E_FORGETTING_INVALID,
            path=path,
            pattern=_SHA256_HEX_RE,
        )
        pd = _validate_unique_str_list(
            layer.get("pruned_disclosure_ids"),
            field_name="pruned_disclosure_ids",
            code=AUDITUM_E_FORGETTING_INVALID,
            path=path,
            pattern=_SHA256_REF_RE,
        )
        if not (pl or pm or pd):
            raise AuditumError(
                AUDITUM_E_FORGETTING_INVALID,
                "forgetting layer must name at least one pruned layer, media, or disclosure hash",
                path=path,
            )
        if not isinstance(layer.get("authority"), str) or not (1 <= len(layer["authority"]) <= 512):
            raise AuditumError(AUDITUM_E_FORGETTING_INVALID, "forgetting requires non-empty authority", path=path)
        if not isinstance(layer.get("reason"), str) or not (1 <= len(layer["reason"]) <= 2048):
            raise AuditumError(AUDITUM_E_FORGETTING_INVALID, "forgetting requires non-empty reason", path=path)


def _validate_disclosure_object(obj: Any, *, path: str) -> None:
    if not isinstance(obj, dict):
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, "Disclosure JSON must be an object", path=path)
    if set(obj.keys()) - _DISCLOSURE_ALLOWED_KEYS:
        raise AuditumError(
            AUDITUM_E_DISCLOSURE_INVALID,
            f"Unexpected fields in disclosure: {sorted(set(obj.keys()) - _DISCLOSURE_ALLOWED_KEYS)}",
            path=path,
        )
    if obj.get("schema") != "auditum.disclosure/1":
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, f"Invalid disclosure schema: {obj.get('schema')!r}", path=path)
    if not isinstance(obj.get("audience"), str) or not (1 <= len(obj["audience"]) <= 256):
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, "Disclosure requires non-empty audience", path=path)
    if obj.get("category") not in _DISCLOSURE_CATEGORIES:
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, f"Invalid disclosure category: {obj.get('category')!r}", path=path)
    if not isinstance(obj.get("payload"), dict):
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, "Disclosure payload must be an object", path=path)
    if "created_at" in obj and (not isinstance(obj["created_at"], str) or not _RFC3339_RE.match(obj["created_at"])):
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, "Invalid disclosure created_at", path=path)
    if "retention_note" in obj and (not isinstance(obj["retention_note"], str) or len(obj["retention_note"]) > 1024):
        raise AuditumError(AUDITUM_E_DISCLOSURE_INVALID, "Invalid disclosure retention_note", path=path)
    if "redaction_hint" in obj:
        _validate_absence_record(
            obj["redaction_hint"],
            code=AUDITUM_E_DISCLOSURE_INVALID,
            path=path,
            require_subject=True,
        )
    if "ext" in obj:
        _validate_ext_map(obj["ext"], code=AUDITUM_E_DISCLOSURE_INVALID, path=path)


def _topological_order(layers: dict[str, dict[str, Any]]) -> list[str]:
    """Return deterministic topological order (parents before children); raises on cycle."""
    # 0=unvisited, 1=visiting, 2=visited
    state: dict[str, int] = {}
    order: list[str] = []

    def dfs(lid: str) -> None:
        st = state.get(lid, 0)
        if st == 2:
            return
        if st == 1:
            raise AuditumError(
                AUDITUM_E_CYCLE_DETECTED,
                f"Cycle detected in layer parent_ids DAG involving {lid}",
                path=f"layers/sha256/{lid.removeprefix('sha256:')}.json",
            )
        state[lid] = 1
        for pid in sorted(layers[lid]["parent_ids"]):
            if pid in layers:
                dfs(pid)
        state[lid] = 2
        order.append(lid)

    for lid in sorted(layers.keys()):
        if state.get(lid, 0) == 0:
            dfs(lid)
    return order


def _has_active_media_release(
    layers: dict[str, dict[str, Any]],
    topo_ids: list[str],
    *,
    genesis_id: str,
    media_sha256: str,
) -> bool:
    """Check whether (media_sha256, genesis_id) has an active non-revoked media_release in DAG."""
    # Track per-layer ancestry for release/revocation precedence
    ancestors: dict[str, set[str]] = {}
    release_nodes: list[str] = []
    revoke_nodes: list[str] = []

    for lid in topo_ids:
        anc: set[str] = set()
        for pid in layers[lid]["parent_ids"]:
            if pid in layers:
                anc.add(pid)
                anc.update(ancestors[pid])
        ancestors[lid] = anc

        layer = layers[lid]
        if layer.get("kind") == "governance" and layer.get("subtype") == "media_release":
            for mr in layer.get("media_releases", []):
                if mr.get("media_sha256") == media_sha256 and mr.get("genesis_id") == genesis_id:
                    if mr.get("revoked") is True:
                        revoke_nodes.append(lid)
                    else:
                        release_nodes.append(lid)

    if not release_nodes:
        return False

    # Fail closed if any revocation is not superseded by a descendant release
    for rev_id in revoke_nodes:
        superseded = any(rev_id in ancestors[rel_id] for rel_id in release_nodes)
        if not superseded:
            return False
    return True


def _prose_suppressed(layers: dict[str, dict[str, Any]]) -> bool:
    """Return True if any governance policy_ref layer declares a free-text suppression rule."""
    for layer in layers.values():
        if layer.get("kind") == "governance" and layer.get("subtype") == "policy_ref":
            rules = layer.get("rules_applied") or []
            if any(r in PROSE_SUPPRESSION_RULES for r in rules):
                return True
    return False


def _validate_auditum_md(
    md_bytes: bytes,
    manifest: dict[str, Any],
    layers: dict[str, dict[str, Any]],
) -> None:
    """Validate AUDITUM.md YAML frontmatter binding and prose-suppression compliance."""
    try:
        text = md_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditumError(AUDITUM_E_MARKDOWN_INVALID, f"AUDITUM.md is not valid UTF-8: {exc}", path=MARKDOWN_NAME) from exc

    if not text.startswith("---\n"):
        raise AuditumError(
            AUDITUM_E_MARKDOWN_INVALID,
            "AUDITUM.md MUST start with YAML frontmatter ('---')",
            path=MARKDOWN_NAME,
        )
    end_idx = text.find("\n---", 4)
    if end_idx < 0:
        raise AuditumError(
            AUDITUM_E_MARKDOWN_INVALID,
            "AUDITUM.md frontmatter closing delimiter '---' not found",
            path=MARKDOWN_NAME,
        )
    fm_text = text[4:end_idx]
    body_text = text[end_idx + 4 :]

    # Verify required frontmatter keys are present and bind manifest values
    required_fm_keys = ("format", "genesis_id", "head_ids", "projection", "profiles", "media_status")
    for key in required_fm_keys:
        if not re.search(rf"(?m)^{re.escape(key)}:", fm_text):
            raise AuditumError(
                AUDITUM_E_MARKDOWN_INVALID,
                f"AUDITUM.md frontmatter missing required key {key!r}",
                path=MARKDOWN_NAME,
            )

    def _scalar(key: str) -> str | None:
        m = re.search(rf"(?m)^{re.escape(key)}:\s*([^\n]+)$", fm_text)
        return m.group(1).strip().strip('"').strip("'") if m else None

    if _scalar("format") != manifest["format"]:
        raise AuditumError(AUDITUM_E_MARKDOWN_INVALID, "AUDITUM.md frontmatter format mismatch", path=MARKDOWN_NAME)
    if _scalar("genesis_id") != manifest["genesis_id"]:
        raise AuditumError(AUDITUM_E_MARKDOWN_INVALID, "AUDITUM.md frontmatter genesis_id mismatch", path=MARKDOWN_NAME)
    if _scalar("projection") != manifest["projection"]:
        raise AuditumError(AUDITUM_E_MARKDOWN_INVALID, "AUDITUM.md frontmatter projection mismatch", path=MARKDOWN_NAME)
    for hid in manifest["head_ids"]:
        if hid not in fm_text:
            raise AuditumError(
                AUDITUM_E_MARKDOWN_INVALID,
                f"AUDITUM.md frontmatter missing head_id {hid}",
                path=MARKDOWN_NAME,
            )

    if _prose_suppressed(layers):
        for layer in layers.values():
            if layer.get("kind") == "observation":
                summary = layer.get("summary")
                if isinstance(summary, str) and len(summary.strip()) >= 8 and summary.strip() in body_text:
                    raise AuditumError(
                        AUDITUM_E_MARKDOWN_INVALID,
                        "AUDITUM.md leaked untyped observation summary prohibited by active governance policy",
                        path=MARKDOWN_NAME,
                    )


def render_auditum_md(
    manifest: dict[str, Any],
    layers: dict[str, dict[str, Any]],
    *,
    present_disclosure_ids: set[str] | None = None,
    signature_count: int = 0,
) -> str:
    """Deterministically render projection-safe AUDITUM.md strictly from permitted public fields."""
    topo_ids = _topological_order(layers)
    suppress_prose = _prose_suppressed(layers)
    present_disc = present_disclosure_ids or set()

    lines: list[str] = ["---"]
    lines.append(f"format: {manifest['format']}")
    lines.append(f"genesis_id: {manifest['genesis_id']}")
    lines.append("head_ids:")
    for hid in sorted(manifest["head_ids"]):
        lines.append(f"  - {hid}")
    lines.append(f"projection: {manifest['projection']}")
    if manifest["profiles"]:
        lines.append("profiles:")
        for prof in sorted(manifest["profiles"]):
            lines.append(f"  - {prof}")
    else:
        lines.append("profiles: []")
    if manifest["media"]:
        lines.append("media_status:")
        for m in manifest["media"]:
            extra = f" ({m['absence_kind']})" if "absence_kind" in m else ""
            lines.append(f"  - {m['id']}: {m['status']}{extra}")
    else:
        lines.append("media_status: []")
    lines.append("---")
    lines.append("")

    genesis = layers.get(manifest["genesis_id"])
    if genesis is not None:
        title = genesis.get("subject", "Auditum Encounter")
    else:
        title = "Auditum Record (Genesis Pruned)"
    lines.append(f"# {title}")
    lines.append("")

    # Structured Overview
    all_referenced_disclosures: set[str] = set()
    for lid in topo_ids:
        all_referenced_disclosures.update(layers[lid].get("disclosures") or [])
    stripped_or_missing_disc = len(all_referenced_disclosures - present_disc)

    lines.append("## Record Summary")
    lines.append("")
    lines.append(f"- **Format**: `{manifest['format']}`")
    lines.append(f"- **Projection**: `{manifest['projection']}`")
    lines.append(f"- **Genesis**: `{manifest['genesis_id']}`")
    lines.append(f"- **Heads**: {len(manifest['head_ids'])}")
    lines.append(f"- **Layers**: {len(layers)}")
    lines.append(
        f"- **Disclosures**: {len(present_disc)} present, {stripped_or_missing_disc} omitted/redacted"
    )
    lines.append(f"- **Signatures**: {signature_count}")
    if suppress_prose:
        lines.append("- **Prose Policy**: untyped free-text summaries suppressed by active governance rule")
    lines.append("")

    # Media and Attributed Absences
    lines.append("## Media & Absences")
    lines.append("")
    if not manifest["media"]:
        if genesis and isinstance(genesis.get("media_absence"), dict):
            ma = genesis["media_absence"]
            lines.append(
                f"- **Media absent** (`{ma['absence_kind']}`), attributed to `{ma['attributed_to']}`"
            )
        else:
            lines.append("- No media entries declared.")
    else:
        for m in manifest["media"]:
            status = m["status"]
            if status == "embedded":
                lines.append(
                    f"- `{m['id']}`: **embedded** (`{m['mime']}`, {m['bytes']} B, `{m['path']}`)"
                )
            elif status == "external":
                lines.append(
                    f"- `{m['id']}`: **external** (`{m['mime']}`, {m['bytes']} B, {len(m['resolvers'])} resolver(s))"
                )
            else:
                lines.append(
                    f"- `{m['id']}`: **{status}** (`{m['absence_kind']}`), attributed to `{m['attributed_to']}`"
                )

    # Collect attributed absences from governance layers (refusal, withheld, projection_receipt)
    gov_absences: list[tuple[str, str, str]] = []
    for lid in topo_ids:
        layer = layers[lid]
        if layer.get("kind") != "governance":
            continue
        sub = layer.get("subtype")
        if sub == "refusal":
            gov_absences.append((layer["absence_kind"], "capture", layer["attributed_to"]))
        elif sub == "policy_ref":
            for w in layer.get("withheld") or []:
                gov_absences.append((w["absence_kind"], w.get("subject", "unspecified"), w["attributed_to"]))
        elif sub == "projection_receipt":
            for ab in layer.get("absences") or []:
                gov_absences.append((ab["absence_kind"], ab.get("subject", "unspecified"), ab["attributed_to"]))

    if gov_absences:
        lines.append("")
        lines.append("### Attributed Governance Absences")
        lines.append("")
        for ak, subj, attr in gov_absences:
            lines.append(f"- `{ak}` on `{subj}` — attributed to `{attr}`")
    lines.append("")

    # Layer History
    lines.append("## Layer History")
    lines.append("")
    for lid in topo_ids:
        layer = layers[lid]
        short_id = lid.removeprefix("sha256:")[:12]
        kind = layer["kind"]
        created_at = layer["created_at"]
        detail_parts: list[str] = []

        if kind == "encounter":
            if "occurred_at" in layer:
                detail_parts.append(f"occurred `{layer['occurred_at']}`")
            if isinstance(layer.get("environment"), dict) and layer["environment"].get("coarse_region"):
                detail_parts.append(f"region `{layer['environment']['coarse_region']}`")
        elif kind == "observation":
            listener = layer["listener"]
            detail_parts.append(f"listener `{listener['type']}:{listener['id']}`")
            total_events = sum(len(t.get("events", [])) for t in layer.get("tiers", []))
            detail_parts.append(f"{len(layer.get('tiers', []))} tier(s), {total_events} event(s)")
            if not suppress_prose and layer.get("summary"):
                detail_parts.append(f"summary: {layer['summary']}")
        elif kind == "annotation":
            detail_parts.append(f"type `{layer['annotation_type']}`")
            if layer.get("title"):
                detail_parts.append(f"title: {layer['title']}")
        elif kind == "derivation":
            detail_parts.append(
                f"op `{layer['operation']}` ({layer['reversibility']}, new_subject={str(layer['new_subject']).lower()})"
            )
        elif kind == "dispute":
            detail_parts.append(f"status `{layer['status']}` over {len(layer['target_layer_ids'])} layer(s)")
        elif kind == "governance":
            detail_parts.append(f"subtype `{layer['subtype']}` by `{layer['authority']}`")
            if layer["subtype"] == "projection_receipt":
                detail_parts.append(
                    f"stripped {len(layer['stripped_disclosure_ids'])} disclosure(s), {len(layer['stripped_media_sha256'])} media"
                )
        elif kind == "forgetting":
            detail_parts.append(
                f"pruned {len(layer['pruned_layer_ids'])} layer(s), "
                f"{len(layer['pruned_media_sha256'])} media, "
                f"{len(layer['pruned_disclosure_ids'])} disclosure(s) by `{layer['authority']}`"
            )

        suffix = f" — {'; '.join(detail_parts)}" if detail_parts else ""
        lines.append(f"- `{short_id}` **{kind}** ({created_at}){suffix}")

    lines.append("")
    return "\n".join(lines)


def verify_container(
    container: ContainerData,
    *,
    verify_signatures: bool = True,
    supported_profiles: frozenset[str] = SUPPORTED_PROFILES,
    tombstone_layer_ids: set[str] | None = None,
    tombstone_media_sha256: set[str] | None = None,
    tombstone_disclosure_ids: set[str] | None = None,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> VerificationReport:
    """Perform full Tier 0 and Tier 1 semantic verification on a structurally loaded container."""
    warnings = list(container.warnings)
    manifest = container.manifest

    try:
        # 1. Validate manifest + 5-state media[] (including ephemeral_local fail-closed)
        _validate_manifest(manifest, container.entry_digests, supported_profiles=supported_profiles)

        # 2. Parse and validate all layers/
        layers: dict[str, dict[str, Any]] = {}
        layer_raw_bytes: dict[str, bytes] = {}
        for rel_path in sorted(manifest["entries"].keys()):
            if not rel_path.startswith("layers/"):
                continue
            m = _LAYER_PATH_RE.match(rel_path)
            if not m:
                raise AuditumError(
                    AUDITUM_E_INVALID_LAYER,
                    f"Layer path must match layers/sha256/<64-hex>.json: {rel_path}",
                    path=rel_path,
                )
            filename_hex = m.group(1)
            raw = container.payloads[rel_path]
            actual_hex = hashlib.sha256(raw).hexdigest()
            if actual_hex != filename_hex:
                raise AuditumError(
                    AUDITUM_E_DIGEST_MISMATCH,
                    f"Layer SHA-256 {actual_hex} does not match filename digest {filename_hex}",
                    path=rel_path,
                )
            is_jcs, layer_obj = verify_canonical_jcs(raw, path=rel_path, max_depth=limits.max_json_depth)
            if not is_jcs:
                raise AuditumError(
                    AUDITUM_E_NON_CANONICAL_JCS,
                    "Layer JSON is not canonical RFC 8785 JCS",
                    path=rel_path,
                )
            _validate_layer_object(layer_obj, path=rel_path)
            lid = f"sha256:{filename_hex}"
            layers[lid] = layer_obj
            layer_raw_bytes[lid] = raw

        if not layers:
            raise AuditumError(AUDITUM_E_GENESIS_INVALID, "Archive must contain at least one layer")

        # 3. Validate disclosures/
        disclosures: dict[str, dict[str, Any]] = {}
        for rel_path in sorted(manifest["entries"].keys()):
            if not rel_path.startswith("disclosures/"):
                continue
            m = _DISCLOSURE_PATH_RE.match(rel_path)
            if not m:
                raise AuditumError(
                    AUDITUM_E_DISCLOSURE_INVALID,
                    f"Disclosure path must match disclosures/sha256/<64-hex>.json: {rel_path}",
                    path=rel_path,
                )
            filename_hex = m.group(1)
            raw = container.payloads[rel_path]
            actual_hex = hashlib.sha256(raw).hexdigest()
            if actual_hex != filename_hex:
                raise AuditumError(
                    AUDITUM_E_DIGEST_MISMATCH,
                    f"Disclosure SHA-256 {actual_hex} does not match filename digest {filename_hex}",
                    path=rel_path,
                )
            is_jcs, disc_obj = verify_canonical_jcs(raw, path=rel_path, max_depth=limits.max_json_depth)
            if not is_jcs:
                raise AuditumError(
                    AUDITUM_E_NON_CANONICAL_JCS,
                    "Disclosure JSON is not canonical RFC 8785 JCS",
                    path=rel_path,
                )
            _validate_disclosure_object(disc_obj, path=rel_path)
            disclosures[f"sha256:{filename_hex}"] = disc_obj

        # 4. Collect forgetting tombstones + enforce non-resurrection
        pruned_layers: set[str] = set(tombstone_layer_ids or ())
        pruned_media: set[str] = set(tombstone_media_sha256 or ())
        pruned_disclosures: set[str] = set(tombstone_disclosure_ids or ())
        has_forgetting = False

        for lid, layer in layers.items():
            if layer.get("kind") == "forgetting":
                has_forgetting = True
                pruned_layers.update(layer["pruned_layer_ids"])
                pruned_media.update(layer["pruned_media_sha256"])
                pruned_disclosures.update(layer["pruned_disclosure_ids"])

        for pl in sorted(pruned_layers):
            if pl in layers:
                raise AuditumError(
                    AUDITUM_E_FORGETTING_INVALID,
                    f"Pruned layer {pl} is still present in archive (non-resurrection violation)",
                    path=f"layers/sha256/{pl.removeprefix('sha256:')}.json",
                )
        for pm in sorted(pruned_media):
            for ep in manifest["entries"]:
                if ep.startswith(f"media/sha256/{pm}."):
                    raise AuditumError(
                        AUDITUM_E_FORGETTING_INVALID,
                        f"Pruned media {pm} is still embedded at {ep} (non-resurrection violation)",
                        path=ep,
                    )
        for pd in sorted(pruned_disclosures):
            if pd in disclosures:
                raise AuditumError(
                    AUDITUM_E_FORGETTING_INVALID,
                    f"Pruned disclosure {pd} is still present in archive (non-resurrection violation)",
                    path=f"disclosures/sha256/{pd.removeprefix('sha256:')}.json",
                )

        # 5. Genesis invariant
        genesis_id = manifest["genesis_id"]
        encounter_ids = [lid for lid, layer in layers.items() if layer.get("kind") == "encounter"]
        if len(encounter_ids) > 1:
            raise AuditumError(
                AUDITUM_E_GENESIS_INVALID,
                f"Archive must have at most one genesis encounter layer, found {len(encounter_ids)}",
            )
        if genesis_id in layers:
            if layers[genesis_id].get("kind") != "encounter":
                raise AuditumError(
                    AUDITUM_E_GENESIS_INVALID,
                    f"manifest.genesis_id {genesis_id} does not reference an encounter layer",
                )
        elif genesis_id not in pruned_layers:
            raise AuditumError(
                AUDITUM_E_GENESIS_INVALID,
                f"manifest.genesis_id {genesis_id} is missing and not covered by a forgetting tombstone",
            )
        if encounter_ids and encounter_ids[0] != genesis_id:
            raise AuditumError(
                AUDITUM_E_GENESIS_INVALID,
                f"Encounter layer {encounter_ids[0]} does not match manifest.genesis_id {genesis_id}",
            )

        # 6. DAG cycle detection, parent_ids integrity, and pruned-ancestor tombstone validation
        topo_ids = _topological_order(layers)
        all_referenced_parents: set[str] = set()
        for lid in topo_ids:
            layer = layers[lid]
            lpath = f"layers/sha256/{lid.removeprefix('sha256:')}.json"
            for pid in layer["parent_ids"]:
                all_referenced_parents.add(pid)
                if pid not in layers and pid not in pruned_layers:
                    raise AuditumError(
                        AUDITUM_E_MISSING_PARENT,
                        f"Layer {lid} cites missing parent_id {pid} with no covering forgetting receipt",
                        path=lpath,
                    )

        # 7. Head tips validation
        head_ids = manifest["head_ids"]
        for hid in head_ids:
            if hid not in layers:
                raise AuditumError(
                    AUDITUM_E_HEAD_INVALID,
                    f"manifest.head_ids references missing layer {hid}",
                    path=MANIFEST_NAME,
                )
            if hid in all_referenced_parents:
                raise AuditumError(
                    AUDITUM_E_HEAD_INVALID,
                    f"manifest.head_ids entry {hid} is not a DAG tip (referenced as parent by another layer)",
                    path=MANIFEST_NAME,
                )

        if not has_forgetting:
            expected_tips = set(layers.keys()) - all_referenced_parents
            if set(head_ids) != expected_tips:
                raise AuditumError(
                    AUDITUM_E_HEAD_INVALID,
                    f"manifest.head_ids {sorted(head_ids)} does not match DAG tips {sorted(expected_tips)}",
                    path=MANIFEST_NAME,
                )

        # 8. Decoupled media_releases[] gating for non-local embedded audio
        if manifest["projection"] != "full":
            for m in manifest["media"]:
                if m["status"] == "embedded":
                    m_sha = m["sha256"]
                    if not _has_active_media_release(
                        layers,
                        topo_ids,
                        genesis_id=genesis_id,
                        media_sha256=m_sha,
                    ):
                        raise AuditumError(
                            AUDITUM_E_MISSING_MEDIA_RELEASE,
                            f"Embedded media {m['id']} ({m_sha}) in non-local projection "
                            f"'{manifest['projection']}' requires a matching non-revoked governance media_release",
                            path=m["path"],
                        )

        # 9. Detached Ed25519 signatures validation
        sig_paths = [p for p in sorted(manifest["entries"].keys()) if p.startswith("signatures/")]
        signatures_verified = 0
        for sp in sig_paths:
            sm = _SIG_PATH_RE.match(sp)
            if not sm:
                raise AuditumError(
                    AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                    f"Signature path must match signatures/<64-hex>.<16-hex>.sig.json: {sp}",
                    path=sp,
                )
            fname_layer_hex, fname_fp = sm.group(1), sm.group(2)
            raw_sig = container.payloads[sp]
            is_jcs, sig_obj = verify_canonical_jcs(raw_sig, path=sp, max_depth=limits.max_json_depth)
            if not is_jcs:
                raise AuditumError(
                    AUDITUM_E_NON_CANONICAL_JCS,
                    "Signature JSON is not canonical RFC 8785 JCS",
                    path=sp,
                )
            validate_signature_structure(sig_obj, path=sp)
            expected_lid = f"sha256:{fname_layer_hex}"
            if sig_obj["target_layer_id"] != expected_lid or sig_obj["key_fingerprint"] != fname_fp:
                raise AuditumError(
                    AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                    f"Signature filename {sp} does not match target_layer_id/key_fingerprint",
                    path=sp,
                )
            if expected_lid in layers:
                if verify_signatures:
                    verify_signature_object(sig_obj, layer_raw_bytes[expected_lid], path=sp)
                    signatures_verified += 1
                else:
                    warnings.append(
                        VerificationIssue(
                            code="AUDITUM_W_SIGNATURE_SKIPPED",
                            severity="warning",
                            path=sp,
                            message="Cryptographic Ed25519 verification skipped by caller",
                        )
                    )
            elif expected_lid not in pruned_layers:
                raise AuditumError(
                    AUDITUM_E_INVALID_SIGNATURE,
                    f"Signature references absent non-pruned target layer {expected_lid}",
                    path=sp,
                )

        # 10. AUDITUM.md frontmatter & prose-suppression check (when present)
        if MARKDOWN_NAME in container.payloads:
            _validate_auditum_md(container.payloads[MARKDOWN_NAME], manifest, layers)

        return VerificationReport(
            ok=True,
            errors=[],
            warnings=warnings,
            manifest=manifest,
            layer_count=len(layers),
            media_count=len(manifest["media"]),
            disclosure_count=len(disclosures),
            signature_count=len(sig_paths),
            signatures_verified=signatures_verified,
        )
    except AuditumError as exc:
        return VerificationReport(
            ok=False,
            errors=[VerificationIssue(code=exc.code, message=exc.message, path=exc.path, severity="error")],
            warnings=warnings,
            manifest=manifest if isinstance(manifest, dict) else None,
        )


def verify(
    path: Path | str,
    *,
    verify_signatures: bool = True,
    supported_profiles: frozenset[str] = SUPPORTED_PROFILES,
    tombstone_layer_ids: set[str] | None = None,
    tombstone_media_sha256: set[str] | None = None,
    tombstone_disclosure_ids: set[str] | None = None,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> VerificationReport:
    """Verify a packed .auditum archive or unpacked .auditum.d/ bundle end-to-end."""
    try:
        container = load_container(path, limits=limits)
    except AuditumError as exc:
        return VerificationReport(
            ok=False,
            errors=[VerificationIssue(code=exc.code, message=exc.message, path=exc.path, severity="error")],
        )
    return verify_container(
        container,
        verify_signatures=verify_signatures,
        supported_profiles=supported_profiles,
        tombstone_layer_ids=tombstone_layer_ids,
        tombstone_media_sha256=tombstone_media_sha256,
        tombstone_disclosure_ids=tombstone_disclosure_ids,
        limits=limits,
    )


def pack(
    source_dir: Path | str,
    output_archive: Path | str,
    *,
    overwrite: bool = False,
    verify_signatures: bool = True,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Verify an unpacked .auditum.d/ bundle (Tier 0 & Tier 1) and deterministically pack it to .auditum."""
    report = verify(source_dir, verify_signatures=verify_signatures, limits=limits)
    report.raise_if_invalid()
    out = pack_dir_raw(source_dir, output_archive, overwrite=overwrite, limits=limits)
    packed_report = verify(out, verify_signatures=verify_signatures, limits=limits)
    if not packed_report.ok:
        try:
            out.unlink(missing_ok=True)
        except OSError:
            pass
        packed_report.raise_if_invalid()
    return out


def unpack(
    archive_path: Path | str,
    output_dir: Path | str,
    *,
    overwrite: bool = False,
    verify_signatures: bool = True,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Verify a packed .auditum archive and losslessly unpack it into .auditum.d/."""
    report = verify(archive_path, verify_signatures=verify_signatures, limits=limits)
    report.raise_if_invalid()
    return unpack_archive_raw(archive_path, output_dir, overwrite=overwrite, limits=limits)


def _rebuild_entries_map(
    bundle_dir: Path,
    existing_entries: dict[str, dict[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Scan a bundle directory and build the canonical manifest.entries coverage map."""
    prev = existing_entries or {}
    out: dict[str, dict[str, Any]] = {}
    for current_root, dirnames, filenames in os.walk(bundle_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            fpath = Path(current_root) / fname
            rel = fpath.relative_to(bundle_dir).as_posix()
            if rel in (MIMETYPE_NAME, MANIFEST_NAME):
                continue
            hasher = hashlib.sha256()
            size = 0
            with fpath.open("rb") as fp:
                while True:
                    chunk = fp.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    hasher.update(chunk)
            prev_meta = prev.get(rel, {})
            declared_comp = prev_meta.get("compression")
            method = default_compression_for_path(rel, declared=declared_comp)
            meta: dict[str, Any] = {
                "bytes": size,
                "sha256": hasher.hexdigest(),
                "role": prev_meta.get("role") or role_for_path(rel),
                "media_type": prev_meta.get("media_type") or media_type_for_path(rel),
                "compression": "stored" if method == 0 else "deflate",
            }
            if rel.startswith("media/"):
                meta["aligned_64"] = True
            out[rel] = meta
    return out


def _load_layers_from_dir(bundle_dir: Path) -> tuple[dict[str, dict[str, Any]], set[str], int]:
    layers: dict[str, dict[str, Any]] = {}
    layers_dir = bundle_dir / "layers" / "sha256"
    if layers_dir.is_dir():
        for fpath in sorted(layers_dir.glob("*.json")):
            _, obj = verify_canonical_jcs(fpath.read_bytes(), path=str(fpath))
            layers[f"sha256:{fpath.stem}"] = obj
    disc_ids: set[str] = set()
    disc_dir = bundle_dir / "disclosures" / "sha256"
    if disc_dir.is_dir():
        for fpath in sorted(disc_dir.glob("*.json")):
            disc_ids.add(f"sha256:{fpath.stem}")
    sig_dir = bundle_dir / "signatures"
    sig_count = len(list(sig_dir.glob("*.sig.json"))) if sig_dir.is_dir() else 0
    return layers, disc_ids, sig_count


def _sync_bundle_metadata(
    bundle_dir: Path,
    manifest: dict[str, Any],
    *,
    include_markdown: bool,
) -> dict[str, Any]:
    """Deterministically regenerate AUDITUM.md (if enabled) and write canonical manifest.json."""
    layers, disc_ids, sig_count = _load_layers_from_dir(bundle_dir)
    md_path = bundle_dir / MARKDOWN_NAME
    if include_markdown:
        md_text = render_auditum_md(
            manifest,
            layers,
            present_disclosure_ids=disc_ids,
            signature_count=sig_count,
        )
        md_path.write_bytes(md_text.encode("utf-8"))
        os.chmod(md_path, 0o644)
    elif md_path.exists():
        md_path.unlink()

    manifest["entries"] = _rebuild_entries_map(bundle_dir, manifest.get("entries"))
    manifest_bytes = canonicalize_bytes(manifest)
    mf_path = bundle_dir / MANIFEST_NAME
    mf_path.write_bytes(manifest_bytes)
    os.chmod(mf_path, 0o644)
    return manifest


def init_bundle(
    output_dir: Path | str,
    *,
    subject: str,
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    projection: str | None = None,
    profiles: list[str] | None = None,
    required_profiles: list[str] | None = None,
    logical_ids: list[str] | None = None,
    media_entries: list[dict[str, Any]] | None = None,
    media_files: list[tuple[str, Path | bytes, str, str]] | None = None,
    media_absence: dict[str, Any] | None = None,
    capture_apparatus: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    disclosures: list[dict[str, Any]] | None = None,
    ext: dict[str, dict[str, Any]] | None = None,
    spec_revision: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any], str]:
    """Initialize a new unpacked .auditum.d/ encounter bundle.

    `media_files`: optional list of (media_id, file_path_or_bytes, ext_without_dot, mime).
    Returns (bundle_path, manifest, genesis_id).
    """
    dst = Path(output_dir)
    if dst.exists():
        if not overwrite:
            raise AuditumError(
                AUDITUM_E_TARGET_EXISTS,
                f"Target directory already exists: {dst}",
                path=str(dst),
            )
        shutil.rmtree(dst)

    dst.mkdir(parents=True, exist_ok=True)
    mt_path = dst / MIMETYPE_NAME
    mt_path.write_bytes(MIMETYPE_VALUE)
    os.chmod(mt_path, 0o644)

    media_list: list[dict[str, Any]] = [dict(m) for m in (media_entries or [])]
    media_refs: list[str] = [m["id"] for m in media_list]

    if media_files:
        for mid, src, file_ext, mime in media_files:
            raw_bytes = src.read_bytes() if isinstance(src, Path) else src
            sha_hex = hashlib.sha256(raw_bytes).hexdigest()
            clean_ext = file_ext.lstrip(".").lower()
            rel_path = f"media/sha256/{sha_hex}.{clean_ext}"
            target = dst / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_bytes)
            os.chmod(target, 0o644)
            media_list.append(
                {
                    "id": mid,
                    "status": "embedded",
                    "sha256": sha_hex,
                    "bytes": len(raw_bytes),
                    "mime": mime,
                    "path": rel_path,
                }
            )
            if mid not in media_refs:
                media_refs.append(mid)

    disclosure_refs: list[str] = []
    if disclosures:
        for disc in disclosures:
            d_bytes = canonicalize_bytes(disc)
            d_hex = hashlib.sha256(d_bytes).hexdigest()
            d_path = dst / "disclosures" / "sha256" / f"{d_hex}.json"
            d_path.parent.mkdir(parents=True, exist_ok=True)
            d_path.write_bytes(d_bytes)
            os.chmod(d_path, 0o644)
            disclosure_refs.append(f"sha256:{d_hex}")

    ts = created_at or _now_utc_iso()
    encounter: dict[str, Any] = {
        "schema": "auditum.layer/1",
        "kind": "encounter",
        "parent_ids": [],
        "created_at": ts,
        "subject": subject,
    }
    if occurred_at is not None:
        encounter["occurred_at"] = occurred_at
    if time_zone is not None:
        encounter["time_zone"] = time_zone
    if media_refs:
        encounter["media_refs"] = media_refs
    if media_absence is not None:
        encounter["media_absence"] = media_absence
    if capture_apparatus is not None:
        encounter["capture_apparatus"] = capture_apparatus
    if environment is not None:
        encounter["environment"] = environment
    if disclosure_refs:
        encounter["disclosures"] = sorted(set(disclosure_refs))
    if ext is not None:
        encounter["ext"] = ext

    enc_bytes = canonicalize_bytes(encounter)
    enc_hex = hashlib.sha256(enc_bytes).hexdigest()
    genesis_id = f"sha256:{enc_hex}"
    lpath = dst / "layers" / "sha256" / f"{enc_hex}.json"
    lpath.parent.mkdir(parents=True, exist_ok=True)
    lpath.write_bytes(enc_bytes)
    os.chmod(lpath, 0o644)

    prof_set = set(profiles or [])
    if ext:
        prof_set.update(ext.keys())
    if projection is None:
        has_embedded = any(m["status"] == "embedded" for m in media_list)
        has_external = any(m["status"] == "external" for m in media_list)
        projection = "full" if has_embedded else ("thin" if has_external else "absent")

    manifest: dict[str, Any] = {
        "format": "auditum/1",
        "profiles": sorted(prof_set),
        "required_profiles": sorted(set(required_profiles or [])),
        "genesis_id": genesis_id,
        "head_ids": [genesis_id],
        "logical_ids": list(logical_ids or []),
        "projection": projection,
        "media": media_list,
        "entries": {},
    }
    if spec_revision is not None:
        manifest["spec_revision"] = spec_revision

    manifest = _sync_bundle_metadata(dst, manifest, include_markdown=include_markdown)
    return dst, manifest, genesis_id


def append_layer(
    bundle_dir: Path | str,
    layer_payload: dict[str, Any],
    *,
    parent_ids: list[str] | None = None,
    created_at: str | None = None,
    disclosures: list[dict[str, Any]] | None = None,
    features: list[tuple[bytes | Path, str, str]] | None = None,
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    signature_purpose: str | None = None,
    include_markdown: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Append a new immutable layer to an unpacked .auditum.d/ bundle.

    `features`: optional list of (bytes_or_path, ext_without_dot, mime).
    Returns (new_layer_id, updated_manifest).
    """
    root = Path(bundle_dir)
    container = load_container(root)
    if container.is_packed:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            "Packed .auditum snapshots are immutable; unpack to .auditum.d/ before appending",
            path=str(root),
        )

    manifest = dict(container.manifest)
    layer = dict(layer_payload)
    layer.setdefault("schema", "auditum.layer/1")
    layer.setdefault("created_at", created_at or _now_utc_iso())

    if parent_ids is not None:
        layer["parent_ids"] = list(parent_ids)
    elif "parent_ids" not in layer or not layer["parent_ids"]:
        layer["parent_ids"] = list(manifest["head_ids"])

    disc_refs = list(layer.get("disclosures") or [])
    if disclosures:
        for disc in disclosures:
            d_bytes = canonicalize_bytes(disc)
            d_hex = hashlib.sha256(d_bytes).hexdigest()
            d_path = root / "disclosures" / "sha256" / f"{d_hex}.json"
            d_path.parent.mkdir(parents=True, exist_ok=True)
            d_path.write_bytes(d_bytes)
            os.chmod(d_path, 0o644)
            d_ref = f"sha256:{d_hex}"
            if d_ref not in disc_refs:
                disc_refs.append(d_ref)
    if disc_refs:
        layer["disclosures"] = sorted(set(disc_refs))

    if features:
        for src, file_ext, _mime in features:
            raw = src.read_bytes() if isinstance(src, Path) else src
            f_hex = hashlib.sha256(raw).hexdigest()
            clean_ext = file_ext.lstrip(".").lower()
            fpath = root / "features" / "sha256" / f"{f_hex}.{clean_ext}"
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(raw)
            os.chmod(fpath, 0o644)

    layer_bytes = canonicalize_bytes(layer)
    layer_hex = hashlib.sha256(layer_bytes).hexdigest()
    new_layer_id = f"sha256:{layer_hex}"
    lpath = root / "layers" / "sha256" / f"{layer_hex}.json"
    _validate_layer_object(layer, path=f"layers/sha256/{layer_hex}.json")

    lpath.parent.mkdir(parents=True, exist_ok=True)
    lpath.write_bytes(layer_bytes)
    os.chmod(lpath, 0o644)

    if signing_private_key is not None:
        sig_rel, _sig_obj, sig_bytes = sign_layer_bytes(
            layer_bytes,
            signing_private_key,
            signed_at=layer["created_at"],
            signer_label=signer_label,
            purpose=signature_purpose,
        )
        spath = root / sig_rel
        spath.parent.mkdir(parents=True, exist_ok=True)
        spath.write_bytes(sig_bytes)
        os.chmod(spath, 0o644)

    # Update head_ids: drop parents replaced by this child, keep concurrent sibling tips
    new_heads = (set(manifest["head_ids"]) - set(layer["parent_ids"])) | {new_layer_id}
    manifest["head_ids"] = sorted(new_heads)

    # Update profiles if new ext namespaces or governance/forgetting added
    prof_set = set(manifest["profiles"])
    if isinstance(layer.get("ext"), dict):
        prof_set.update(layer["ext"].keys())
    if layer.get("kind") in ("governance", "forgetting") or signing_private_key is not None or disclosures:
        prof_set.add("auditum.governance/1")
    manifest["profiles"] = sorted(prof_set)

    keep_md = (root / MARKDOWN_NAME).exists() if include_markdown is None else include_markdown
    manifest = _sync_bundle_metadata(root, manifest, include_markdown=keep_md)
    return new_layer_id, manifest


def fork_branch(
    source_path: Path | str,
    layer_payload: dict[str, Any],
    *,
    parent_ids: list[str],
    output_dir: Path | str | None = None,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    overwrite: bool = False,
) -> tuple[Path, str, dict[str, Any]]:
    """Create a plural branch by appending a child layer off an explicit ancestor parent_id(s)."""
    if not parent_ids:
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "fork requires at least one explicit parent_id")
    src = Path(source_path)
    if output_dir is not None:
        dst = Path(output_dir)
        if src.is_dir():
            if dst.exists():
                if not overwrite:
                    raise AuditumError(AUDITUM_E_TARGET_EXISTS, f"Target exists: {dst}", path=str(dst))
                shutil.rmtree(dst)
            shutil.copytree(src, dst, symlinks=False)
        else:
            unpack(src, dst, overwrite=overwrite)
        target_dir = dst
    else:
        if not src.is_dir():
            raise AuditumError(
                AUDITUM_E_INVALID_MANIFEST,
                "Cannot fork a packed .auditum archive in-place; supply output_dir",
                path=str(src),
            )
        target_dir = src

    new_lid, manifest = append_layer(
        target_dir,
        layer_payload,
        parent_ids=parent_ids,
        created_at=created_at,
        signing_private_key=signing_private_key,
    )
    return target_dir, new_lid, manifest


def project(
    source_path: Path | str,
    output_path: Path | str,
    *,
    target_projection: str,
    authority: str,
    strip_audiences: list[str] | None = None,
    strip_disclosure_ids: list[str] | None = None,
    strip_media: bool = False,
    media_absence_kind: str = "refused",
    external_resolvers: dict[str, list[str]] | None = None,
    media_release_layer: dict[str, Any] | None = None,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    note: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
    verify_signatures: bool = True,
) -> tuple[Path, dict[str, Any], str]:
    """Create a projected snapshot (.auditum.d/ or .auditum) without mutating ancestor layer hashes.

    Strips targeted Merkle-isolated disclosures/ (by audience and/or hash) and optionally
    media/, appends a governance projection_receipt layer, and regenerates projection-safe AUDITUM.md.
    """
    if target_projection not in _PROJECTIONS:
        raise AuditumError(AUDITUM_E_INVALID_MANIFEST, f"Invalid target_projection: {target_projection!r}")

    src = Path(source_path)
    out = Path(output_path)
    want_packed = out.suffix == ".auditum"

    if out.exists() and not overwrite:
        raise AuditumError(AUDITUM_E_TARGET_EXISTS, f"Target already exists: {out}", path=str(out))

    # Verify source before projecting
    src_report = verify(src, verify_signatures=verify_signatures)
    src_report.raise_if_invalid()

    out.parent.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix=".auditum-project-", dir=str(out.parent)))

    try:
        if src.is_dir():
            shutil.rmtree(work_dir)
            shutil.copytree(src, work_dir, symlinks=False)
        else:
            unpack_archive_raw(src, work_dir, overwrite=True)

        container = load_container(work_dir)
        manifest = dict(container.manifest)
        manifest["media"] = [dict(m) for m in manifest["media"]]

        # 1. Strip targeted disclosures while leaving ancestor layer files 100% untouched
        aud_set = set(strip_audiences or [])
        id_set = set(strip_disclosure_ids or [])
        stripped_disc_ids: list[str] = []
        absences: list[dict[str, Any]] = []

        disc_dir = work_dir / "disclosures" / "sha256"
        if disc_dir.is_dir():
            for dfile in sorted(disc_dir.glob("*.json")):
                did = f"sha256:{dfile.stem}"
                _, dobj = verify_canonical_jcs(dfile.read_bytes(), path=str(dfile))
                should_strip = (did in id_set) or (dobj.get("audience") in aud_set)
                if should_strip:
                    dfile.unlink()
                    stripped_disc_ids.append(did)
                    hint = dobj.get("redaction_hint")
                    if isinstance(hint, dict):
                        absences.append(dict(hint))
                    else:
                        absences.append(
                            {
                                "absence_kind": "refused",
                                "subject": dobj.get("category", "disclosure"),
                                "attributed_to": authority,
                            }
                        )

        # Clean empty disclosures dirs
        if disc_dir.is_dir() and not any(disc_dir.iterdir()):
            disc_dir.rmdir()
            if (work_dir / "disclosures").is_dir() and not any((work_dir / "disclosures").iterdir()):
                (work_dir / "disclosures").rmdir()

        # 2. Handle media according to target_projection / strip_media / external_resolvers
        stripped_media_shas: list[str] = []
        ext_map = external_resolvers or {}
        new_media: list[dict[str, Any]] = []

        for m in manifest["media"]:
            m = dict(m)
            status = m["status"]
            if status == "ephemeral_local":
                if "path" in m or "resolvers" in m:
                    raise AuditumError(
                        AUDITUM_E_EPHEMERAL_MEDIA_EXPORT,
                        f"Cannot export ephemeral_local media {m['id']!r} with path/resolvers",
                    )
                new_media.append(m)
                continue

            if status == "embedded":
                m_sha = m["sha256"]
                m_path = work_dir / m["path"]
                if target_projection == "thin" and m["id"] in ext_map:
                    if m_path.exists():
                        m_path.unlink()
                    stripped_media_shas.append(m_sha)
                    m.pop("path", None)
                    m["status"] = "external"
                    m["resolvers"] = list(ext_map[m["id"]])
                    new_media.append(m)
                elif strip_media or target_projection == "absent":
                    if m_path.exists():
                        m_path.unlink()
                    stripped_media_shas.append(m_sha)
                    new_m: dict[str, Any] = {
                        "id": m["id"],
                        "status": "withheld" if target_projection == "redacted" else "absent",
                        "absence_kind": media_absence_kind,
                        "attributed_to": authority,
                    }
                    if "duration_ms" in m:
                        new_m["duration_ms"] = m["duration_ms"]
                    new_media.append(new_m)
                    absences.append(
                        {
                            "absence_kind": media_absence_kind,
                            "subject": f"media:{m['id']}",
                            "attributed_to": authority,
                        }
                    )
                else:
                    new_media.append(m)
            else:
                new_media.append(m)

        media_dir = work_dir / "media" / "sha256"
        if media_dir.is_dir() and not any(media_dir.iterdir()):
            media_dir.rmdir()
            if (work_dir / "media").is_dir() and not any((work_dir / "media").iterdir()):
                (work_dir / "media").rmdir()

        manifest["media"] = new_media
        manifest["projection"] = target_projection
        prof_set = set(manifest["profiles"])
        prof_set.add("auditum.governance/1")
        manifest["profiles"] = sorted(prof_set)
        manifest = _sync_bundle_metadata(work_dir, manifest, include_markdown=include_markdown)

        # Optional media_release layer appended before projection_receipt if caller supplied one
        ts = created_at or _now_utc_iso()
        if media_release_layer is not None:
            _, manifest = append_layer(
                work_dir,
                media_release_layer,
                created_at=ts,
                signing_private_key=signing_private_key,
                signer_label=signer_label,
                signature_purpose="governance",
                include_markdown=include_markdown,
            )

        # 3. Append governance projection_receipt layer citing current head_ids
        receipt: dict[str, Any] = {
            "schema": "auditum.layer/1",
            "kind": "governance",
            "subtype": "projection_receipt",
            "authority": authority,
            "target_projection": target_projection,
            "stripped_disclosure_ids": sorted(set(stripped_disc_ids)),
            "stripped_media_sha256": sorted(set(stripped_media_shas)),
            "absences": absences,
        }
        if note is not None:
            receipt["note"] = note

        receipt_id, manifest = append_layer(
            work_dir,
            receipt,
            created_at=ts,
            signing_private_key=signing_private_key,
            signer_label=signer_label,
            signature_purpose="governance",
            include_markdown=include_markdown,
        )

        # Fail closed if target projection violates Tier 1 media_release or any invariant
        proj_report = verify(work_dir, verify_signatures=verify_signatures)
        proj_report.raise_if_invalid()

        if want_packed:
            pack(work_dir, out, overwrite=overwrite, verify_signatures=verify_signatures)
            shutil.rmtree(work_dir, ignore_errors=True)
            return out, manifest, receipt_id

        if out.exists() and overwrite:
            shutil.rmtree(out)
        os.replace(work_dir, out)
        return out, manifest, receipt_id
    except Exception:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise


def forget_items(
    bundle_dir: Path | str,
    *,
    pruned_layer_ids: list[str] | None = None,
    pruned_media_sha256: list[str] | None = None,
    pruned_disclosure_ids: list[str] | None = None,
    authority: str,
    reason: str,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    include_markdown: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Prune specified layers/media/disclosures from .auditum.d/ and append a content-free forgetting tombstone."""
    root = Path(bundle_dir)
    container = load_container(root)
    if container.is_packed:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            "Packed .auditum snapshots are immutable; unpack before applying forgetting",
            path=str(root),
        )

    pl = sorted(set(pruned_layer_ids or []))
    pm = sorted(set(pruned_media_sha256 or []))
    pd = sorted(set(pruned_disclosure_ids or []))
    if not (pl or pm or pd):
        raise AuditumError(
            AUDITUM_E_FORGETTING_INVALID,
            "Must specify at least one layer, media, or disclosure hash to prune",
        )

    manifest = dict(container.manifest)
    manifest["media"] = [dict(m) for m in manifest["media"]]

    # Remove pruned layer files
    for lid in pl:
        lhex = lid.removeprefix("sha256:")
        lfile = root / "layers" / "sha256" / f"{lhex}.json"
        if lfile.exists():
            lfile.unlink()

    # Remove pruned disclosure files
    for did in pd:
        dhex = did.removeprefix("sha256:")
        dfile = root / "disclosures" / "sha256" / f"{dhex}.json"
        if dfile.exists():
            dfile.unlink()
    disc_dir = root / "disclosures" / "sha256"
    if disc_dir.is_dir() and not any(disc_dir.iterdir()):
        disc_dir.rmdir()
        if (root / "disclosures").is_dir() and not any((root / "disclosures").iterdir()):
            (root / "disclosures").rmdir()

    # Remove pruned media files and mark status == absent, absence_kind == forgotten
    pm_set = set(pm)
    updated_media: list[dict[str, Any]] = []
    for m in manifest["media"]:
        if m.get("sha256") in pm_set:
            if m.get("status") == "embedded" and "path" in m:
                mfile = root / m["path"]
                if mfile.exists():
                    mfile.unlink()
            updated_media.append(
                {
                    "id": m["id"],
                    "status": "absent",
                    "absence_kind": "forgotten",
                    "attributed_to": authority,
                }
            )
        else:
            updated_media.append(m)
    manifest["media"] = updated_media

    media_dir = root / "media" / "sha256"
    if media_dir.is_dir() and not any(media_dir.iterdir()):
        media_dir.rmdir()
        if (root / "media").is_dir() and not any((root / "media").iterdir()):
            (root / "media").rmdir()

    # Keep remaining heads as parents for forgetting layer
    remaining_heads = [h for h in manifest["head_ids"] if h not in set(pl)]
    if not remaining_heads:
        # Fall back to any surviving layer
        surviving_layers, _, _ = _load_layers_from_dir(root)
        remaining_heads = sorted(surviving_layers.keys())
    if not remaining_heads:
        raise AuditumError(AUDITUM_E_FORGETTING_INVALID, "Cannot prune every layer without a surviving parent")

    manifest["head_ids"] = sorted(remaining_heads)
    keep_md = (root / MARKDOWN_NAME).exists() if include_markdown is None else include_markdown
    manifest = _sync_bundle_metadata(root, manifest, include_markdown=keep_md)

    forgetting_layer: dict[str, Any] = {
        "schema": "auditum.layer/1",
        "kind": "forgetting",
        "parent_ids": sorted(remaining_heads),
        "pruned_layer_ids": pl,
        "pruned_media_sha256": pm,
        "pruned_disclosure_ids": pd,
        "authority": authority,
        "reason": reason,
        "content_included": False,
    }
    return append_layer(
        root,
        forgetting_layer,
        parent_ids=sorted(remaining_heads),
        created_at=created_at,
        signing_private_key=signing_private_key,
        signature_purpose="governance",
        include_markdown=keep_md,
    )


def _extract_layers(container: ContainerData) -> dict[str, dict[str, Any]]:
    layers: dict[str, dict[str, Any]] = {}
    for rel_path, raw in container.payloads.items():
        m = _LAYER_PATH_RE.match(rel_path)
        if m:
            _, obj = verify_canonical_jcs(raw, path=rel_path)
            layers[f"sha256:{m.group(1)}"] = obj
    return layers


def inspect_record(path: Path | str, *, verify_signatures: bool = True) -> dict[str, Any]:
    """Return a structured inspection summary of a .auditum archive or .auditum.d/ bundle."""
    report = verify(path, verify_signatures=verify_signatures)
    container = load_container(path)
    layers = _extract_layers(container)
    topo = _topological_order(layers) if layers else []

    layer_summaries = []
    for lid in topo:
        layer = layers[lid]
        entry: dict[str, Any] = {
            "id": lid,
            "kind": layer.get("kind"),
            "parent_ids": layer.get("parent_ids", []),
            "created_at": layer.get("created_at"),
        }
        if "subtype" in layer:
            entry["subtype"] = layer["subtype"]
        if "listener" in layer:
            entry["listener"] = layer["listener"]
        if "status" in layer:
            entry["status"] = layer["status"]
        if "disclosures" in layer:
            entry["disclosures"] = layer["disclosures"]
        if "ext" in layer:
            entry["ext_profiles"] = sorted(layer["ext"].keys())
        layer_summaries.append(entry)

    return {
        "path": str(path),
        "is_packed": container.is_packed,
        "verification": report.to_dict(),
        "manifest": {
            "format": container.manifest.get("format"),
            "spec_revision": container.manifest.get("spec_revision"),
            "genesis_id": container.manifest.get("genesis_id"),
            "head_ids": container.manifest.get("head_ids"),
            "projection": container.manifest.get("projection"),
            "profiles": container.manifest.get("profiles"),
            "required_profiles": container.manifest.get("required_profiles"),
            "logical_ids": container.manifest.get("logical_ids"),
            "media": container.manifest.get("media"),
        },
        "layers": layer_summaries,
        "disclosures_present": sorted(
            f"sha256:{_DISCLOSURE_PATH_RE.match(p).group(1)}"
            for p in container.payloads
            if _DISCLOSURE_PATH_RE.match(p)
        ),
        "signatures": sorted(p for p in container.payloads if p.startswith("signatures/")),
        "has_markdown": MARKDOWN_NAME in container.payloads,
    }


def _ancestors_of(layers: dict[str, dict[str, Any]], start_id: str) -> set[str]:
    visited: set[str] = set()
    stack = [start_id]
    while stack:
        cur = stack.pop()
        if cur in visited or cur not in layers:
            continue
        visited.add(cur)
        stack.extend(layers[cur].get("parent_ids", []))
    return visited


def diff_records(
    path_a: Path | str,
    path_b: Path | str | None = None,
    *,
    layer_a: str | None = None,
    layer_b: str | None = None,
) -> dict[str, Any]:
    """Compare either two snapshots/records OR two branches/layers within one record."""
    cont_a = load_container(path_a)
    layers_a = _extract_layers(cont_a)

    if path_b is None:
        # Intra-record plural branch / layer comparison
        heads = cont_a.manifest["head_ids"]
        id_a = layer_a or (heads[0] if len(heads) >= 1 else None)
        id_b = layer_b or (heads[1] if len(heads) >= 2 else id_a)
        if not id_a or not id_b or id_a not in layers_a or id_b not in layers_a:
            raise AuditumError(
                AUDITUM_E_HEAD_INVALID,
                "Intra-record diff requires two valid layer IDs or at least two head_ids",
            )
        anc_a = _ancestors_of(layers_a, id_a)
        anc_b = _ancestors_of(layers_a, id_b)
        disputes = [
            {
                "id": lid,
                "status": lobj.get("status"),
                "target_layer_ids": lobj.get("target_layer_ids"),
                "time_range_ms": lobj.get("time_range_ms"),
            }
            for lid, lobj in sorted(layers_a.items())
            if lobj.get("kind") == "dispute"
        ]
        return {
            "mode": "branches",
            "genesis_id": cont_a.manifest["genesis_id"],
            "layer_a": id_a,
            "layer_b": id_b,
            "common_ancestors": sorted(anc_a & anc_b),
            "only_in_a": sorted(anc_a - anc_b),
            "only_in_b": sorted(anc_b - anc_a),
            "disputes": disputes,
        }

    # Cross-record snapshot diff
    cont_b = load_container(path_b)
    layers_b = _extract_layers(cont_b)
    ids_a = set(layers_a.keys())
    ids_b = set(layers_b.keys())
    shared = sorted(ids_a & ids_b)

    disc_a = {p for p in cont_a.payloads if p.startswith("disclosures/")}
    disc_b = {p for p in cont_b.payloads if p.startswith("disclosures/")}
    sig_a = {p for p in cont_a.payloads if p.startswith("signatures/")}
    sig_b = {p for p in cont_b.payloads if p.startswith("signatures/")}

    media_a = {m["id"]: m["status"] for m in cont_a.manifest["media"]}
    media_b = {m["id"]: m["status"] for m in cont_b.manifest["media"]}

    return {
        "mode": "snapshots",
        "same_genesis": cont_a.manifest["genesis_id"] == cont_b.manifest["genesis_id"],
        "genesis_a": cont_a.manifest["genesis_id"],
        "genesis_b": cont_b.manifest["genesis_id"],
        "projection_a": cont_a.manifest["projection"],
        "projection_b": cont_b.manifest["projection"],
        "head_ids_a": cont_a.manifest["head_ids"],
        "head_ids_b": cont_b.manifest["head_ids"],
        "shared_layers": shared,
        "layers_only_in_a": sorted(ids_a - ids_b),
        "layers_only_in_b": sorted(ids_b - ids_a),
        "disclosures_removed_in_b": sorted(disc_a - disc_b),
        "disclosures_added_in_b": sorted(disc_b - disc_a),
        "signatures_only_in_a": sorted(sig_a - sig_b),
        "signatures_only_in_b": sorted(sig_b - sig_a),
        "media_status_a": media_a,
        "media_status_b": media_b,
    }
