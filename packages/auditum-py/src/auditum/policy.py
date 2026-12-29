"""Deterministic listening-policy compiler (auditum.policy/1) and conformance enforcer."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import errors as E
from .errors import AuditumError
from .jcs import parse_json_strict, sha256_jcs_hex
from .schema import instant, validate
from .tensors import effective_reconstructability

POLICY_SCHEMA = "auditum.policy/1"
SUPPORTED_POLICY_FENCES = ("auditum-policy-v1", "listening-controls-v1")

_REID_RANK = {"low": 0, "medium": 1, "high": 2, "unknown": 3}
_CLAIM_PERMISSION_BASIS = (
    ("heard_allowed", "observed"),
    ("measured_allowed", "measured"),
    ("inferred_allowed", "inferred"),
    ("interpreted_allowed", "interpreted"),
    ("speculative_allowed", "speculative"),
)
_FENCE_LINE_RE = re.compile(r"^([`~]{3,})([^\r\n]*)$")
_COORD_RE = re.compile(
    r"(?:^|[^0-9.-])-?(?:[0-8]?[0-9]\.[0-9]{3,}|90\.0+)\s*,\s*-?(?:1?[0-7]?[0-9]\.[0-9]{3,}|180\.0+)"
)
_ABSENT_VALUE_STATUSES = frozenset(("unknown", "withheld", "unavailable", "not_applicable"))
_PRECISE_LOC_KEYS = frozenset(
    (
        "lat",
        "lon",
        "lng",
        "latitude",
        "longitude",
        "latitude_deg",
        "longitude_deg",
        "gps",
        "coordinates",
        "point",
        "bbox",
        "exact_location",
    )
)
_COARSEN_KEYS = ("coarsening_km", "grid_km", "radius_km", "precision_km", "uncertainty_km")
_REFUSAL_ROUTE_OUTCOMES = frozenset(
    ("refuse", "withhold", "abstain", "defer", "forget", "do_not_act")
)
_STRING_SCALAR_KEYS = frozenset(
    (
        "policy_id",
        "id",
        "profile_id",
        "policy_version",
        "version",
        "source_grammar",
        "source_document_sha256",
        "coded_silence_default_outcome",
        "max_reidentification_risk",
    )
)
_SPEECH_RULE_IDS = frozenset(
    (
        "require_speech_free",
        "require-speech-free",
        "speech_free",
        "speech-free",
        "speech_privacy",
        "speech-privacy",
        "speech_screen",
        "speech-screen",
    )
)

_EXTRACTION_KEYWORDS: dict[str, tuple[str, ...]] = {
    "speech_transcript": ("transcript", "speech_transcript", "verbatim_speech", "utterance", "asr_text"),
    "speaker_identity": ("speaker_id", "speaker_identity", "speaker_name", "voiceprint_id"),
    "speaker_biometrics": ("speaker_embedding", "biometric", "voiceprint", "xvector", "ecapa", "dvector"),
    "affect": ("affect", "emotion", "sentiment", "mood"),
    "song_identity": ("song_id", "song_identity", "track_identity", "acoustid", "chromaprint", "music_fingerprint"),
    "exact_location": ("exact_location", "gps", "latitude", "longitude", "coordinates"),
}

_CANONICAL_CONSTRAINT_KEYS = frozenset(
    (
        "listening_modes",
        "claim_permissions",
        "forbidden_extractions",
        "denied_tier_names",
        "media_policy",
        "feature_policy",
        "redaction_policy",
        "opacity_and_silence",
        "custody_policy",
    )
)
_CONTROLS_ALIAS_KEYS = frozenset(
    (
        "modes",
        "allow_modes",
        "allowed_modes",
        "deny_modes",
        "denied_modes",
        "claims",
        "forbid",
        "forbidden",
        "never_extract",
        "denied_tiers",
        "media",
        "features",
        "redaction",
        "opacity",
        "custody",
    )
)
_TOP_KEYS_POLICY_V1 = frozenset(("policy_id", "policy_version", "constraints", "ext")) | _CANONICAL_CONSTRAINT_KEYS
_TOP_KEYS_CONTROLS_V1 = (
    frozenset(("policy_id", "id", "profile_id", "policy_version", "version", "constraints", "ext"))
    | _CANONICAL_CONSTRAINT_KEYS
    | _CONTROLS_ALIAS_KEYS
)

_ALLOWED_NESTED: dict[str, frozenset[str]] = {
    "listening_modes": frozenset(("allow", "deny")),
    "claim_permissions": frozenset(
        (
            "heard_allowed",
            "measured_allowed",
            "inferred_allowed",
            "interpreted_allowed",
            "speculative_allowed",
            "must_include_undetermined",
        )
    ),
    "media_policy": frozenset(
        (
            "allowed_statuses",
            "max_window_ms",
            "quiet_hours_utc",
            "require_speech_free",
            "require_media_binding",
            "forbid_audio_previews",
        )
    ),
    "media_policy_controls": frozenset(
        (
            "allowed_statuses",
            "max_window_ms",
            "quiet_hours_utc",
            "require_speech_free",
            "require_media_binding",
            "forbid_audio_previews",
            "retain_audio",
            "speech_free",
        )
    ),
    "quiet_hours_item": frozenset(("start_hour", "end_hour", "start_minute", "end_minute")),
    "feature_policy": frozenset(
        (
            "max_reidentification_risk",
            "denied_feature_kinds",
            "max_embedding_dimensions",
            "allowed_embedding_spaces_sha256",
            "forbid_reconstructable_features",
            "allow_low_res_spectral",
        )
    ),
    "redaction_policy": frozenset(
        (
            "forbid_public_prose",
            "isolate_categories",
            "location_coarsening_km",
            "allowed_projections",
            "allowed_audiences",
            "denied_audiences",
        )
    ),
    "redaction_policy_controls": frozenset(
        (
            "forbid_public_prose",
            "isolate_categories",
            "location_coarsening_km",
            "allowed_projections",
            "allowed_audiences",
            "denied_audiences",
            "no_untyped_prose",
        )
    ),
    "opacity_and_silence": frozenset(
        (
            "forbid_policy_prose_in_public_layers",
            "coded_silence_default_outcome",
            "require_attributed_refusal",
            "require_coded_silence_on_violation",
            "forbid_silent_omission",
            "require_policy_layer_binding",
        )
    ),
    "custody_policy": frozenset(
        (
            "require_signed_governance",
            "require_signed_observations",
            "require_snapshot_attestation",
            "require_timestamps",
        )
    ),
}


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1] in (" ", "\t"):
                return line[:idx].rstrip()
    return line.rstrip()


def _split_inline_csv(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
                if depth < 0:
                    raise ValueError(f"Unbalanced closing delimiter in inline expression: {text!r}")
            elif ch == "," and depth == 0:
                part = "".join(buf).strip()
                if not part:
                    raise ValueError(f"Empty item in inline list/mapping: {text!r}")
                parts.append(part)
                buf = []
                continue
        buf.append(ch)
    if escaped or in_single or in_double or depth != 0:
        raise ValueError(f"Unterminated inline expression: {text!r}")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    elif parts:
        raise ValueError(f"Trailing comma in inline expression: {text!r}")
    return parts


def _parse_string_scalar(raw: str) -> str:
    s = raw.strip()
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise ValueError(f"Unterminated double-quoted string: {raw!r}")
        try:
            val = parse_json_strict(s.encode("utf-8"))
        except AuditumError as exc:
            raise ValueError(f"Invalid double-quoted string: {raw!r}") from exc
        if not isinstance(val, str):
            raise ValueError(f"Expected string scalar: {raw!r}")
        return val
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError(f"Unterminated single-quoted string: {raw!r}")
        return s[1:-1].replace("''", "'")
    if s.startswith("[") or s.startswith("{"):
        raise ValueError(f"Expected string scalar, got collection syntax: {raw!r}")
    return s


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "":
        return ""
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise ValueError(f"Unterminated double-quoted string: {raw!r}")
        try:
            return parse_json_strict(s.encode("utf-8"))
        except AuditumError as exc:
            raise ValueError(f"Invalid double-quoted string: {raw!r}") from exc
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError(f"Unterminated single-quoted string: {raw!r}")
        return s[1:-1].replace("''", "'")
    if s.startswith("["):
        if not s.endswith("]"):
            raise ValueError(f"Unterminated inline list: {raw!r}")
        inner = s[1:-1].strip()
        if not inner:
            return []
        try:
            return parse_json_strict(s.encode("utf-8"))
        except AuditumError:
            return [_parse_scalar(part) for part in _split_inline_csv(inner)]
    if s.startswith("{"):
        if not s.endswith("}"):
            raise ValueError(f"Unterminated inline mapping: {raw!r}")
        try:
            return parse_json_strict(s.encode("utf-8"))
        except AuditumError as exc:
            if "Duplicate" in exc.message or "duplicate" in exc.message:
                raise ValueError(exc.message) from exc
            inner = s[1:-1].strip()
            out: dict[str, Any] = {}
            if inner:
                for part in _split_inline_csv(inner):
                    if ":" not in part:
                        raise ValueError(f"Invalid inline mapping item: {part!r}")
                    k_raw, v_raw = part.split(":", 1)
                    k = _parse_string_scalar(k_raw)
                    if not k:
                        raise ValueError("Empty key in inline mapping")
                    if k in out:
                        raise ValueError(f"Duplicate key {k!r} in inline mapping")
                    out[k] = _parse_string_scalar(v_raw) if k in _STRING_SCALAR_KEYS else _parse_scalar(v_raw)
            return out
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", s):
        return int(s)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?", s):
        return float(s)
    return s


def _parse_yaml_block(lines: list[tuple[int, str]], start: int, min_indent: int) -> tuple[Any, int]:
    if start >= len(lines):
        return {}, start
    first_indent, first_text = lines[start]
    if first_indent < min_indent:
        return {}, start

    if first_text.startswith("- ") or first_text == "-":
        items: list[Any] = []
        idx = start
        while idx < len(lines):
            indent, text = lines[idx]
            if indent < first_indent:
                break
            if indent > first_indent:
                raise ValueError(f"Unexpected list indentation near {text!r}")
            if not (text.startswith("- ") or text == "-"):
                break
            rest = text[2:].strip() if text.startswith("- ") else ""
            idx += 1
            if not rest:
                if idx < len(lines) and lines[idx][0] > indent:
                    val, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    items.append(val)
                else:
                    items.append(None)
            elif ":" in rest and not rest.startswith(('"', "'", "[", "{")):
                key, _, vraw = rest.partition(":")
                item_obj: dict[str, Any] = {}
                key = key.strip()
                vraw = vraw.strip()
                if vraw:
                    item_obj[key] = _parse_string_scalar(vraw) if key in _STRING_SCALAR_KEYS else _parse_scalar(vraw)
                elif idx < len(lines) and lines[idx][0] > indent + 2:
                    item_obj[key], idx = _parse_yaml_block(lines, idx, lines[idx][0])
                else:
                    item_obj[key] = None
                if idx < len(lines) and lines[idx][0] > indent:
                    more, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    if not isinstance(more, dict):
                        raise ValueError("Expected mapping continuation in list item")
                    for mk, mv in more.items():
                        if mk in item_obj:
                            raise ValueError(f"Duplicate key {mk!r} in list item mapping")
                        item_obj[mk] = mv
                items.append(item_obj)
            else:
                items.append(_parse_scalar(rest))
        return items, idx

    mapping: dict[str, Any] = {}
    idx = start
    while idx < len(lines):
        indent, text = lines[idx]
        if indent < first_indent:
            break
        if indent > first_indent:
            raise ValueError(f"Unexpected mapping indentation near {text!r}")
        if ":" not in text:
            raise ValueError(f"Expected key: value line, got {text!r}")
        key, _, vraw = text.partition(":")
        key = key.strip()
        if not key:
            raise ValueError("Empty key in policy control block")
        if key in mapping:
            raise ValueError(f"Duplicate key {key!r} in policy control block")
        vraw = vraw.strip()
        idx += 1
        if vraw:
            mapping[key] = _parse_string_scalar(vraw) if key in _STRING_SCALAR_KEYS else _parse_scalar(vraw)
        elif idx < len(lines) and lines[idx][0] > indent:
            val, idx = _parse_yaml_block(lines, idx, lines[idx][0])
            mapping[key] = val
        else:
            mapping[key] = {}
    return mapping, idx


def _parse_control_block(block_text: str) -> dict[str, Any]:
    stripped = block_text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        try:
            parsed = parse_json_strict(stripped.encode("utf-8"))
        except AuditumError as exc:
            raise ValueError(f"Invalid JSON in policy control block: {exc.message}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Policy control JSON block must be an object")
        return parsed
    tokenized: list[tuple[int, str]] = []
    for raw_line in block_text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError("Tabs are not permitted for indentation in policy blocks")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokenized.append((indent, cleaned.strip()))
    if not tokenized:
        return {}
    result, next_idx = _parse_yaml_block(tokenized, 0, tokenized[0][0])
    if next_idx != len(tokenized) or not isinstance(result, dict):
        raise ValueError("Policy control block must parse to a top-level object")
    return result


def _require_list(val: Any, name: str) -> list[Any]:
    if not isinstance(val, list):
        raise ValueError(f"Policy field {name!r} must be a list/array, got {type(val).__name__}")
    return list(val)


def _require_dict(val: Any, name: str, allowed_keys: frozenset[str] | None = None) -> dict[str, Any]:
    if not isinstance(val, Mapping):
        raise ValueError(f"Policy field {name!r} must be an object/mapping, got {type(val).__name__}")
    out = dict(val)
    if allowed_keys is not None:
        unknown = sorted(set(out.keys()) - allowed_keys)
        if unknown:
            raise ValueError(f"Unrecognized key(s) in policy section {name!r}: {unknown}")
    return out


def _pick_unique_alias(
    src: Mapping[str, Any], keys: Sequence[str], label: str
) -> tuple[bool, str | None, Any]:
    present = [k for k in keys if k in src]
    if len(present) > 1:
        raise ValueError(f"Conflicting alias keys for {label}: {', '.join(present)}")
    if not present:
        return False, None, None
    key = present[0]
    return True, key, src[key]


def _normalize_constraints(raw_cfg: Mapping[str, Any], grammar: str) -> tuple[str | None, str | None, dict[str, Any], dict[str, Any] | None]:
    is_controls = grammar == "listening-controls-v1"
    allowed_top = _TOP_KEYS_CONTROLS_V1 if is_controls else _TOP_KEYS_POLICY_V1
    unknown_top = sorted(set(raw_cfg.keys()) - allowed_top)
    if unknown_top:
        raise ValueError(f"Unrecognized top-level policy key(s): {unknown_top}")

    pid_found, pid_key, pid = _pick_unique_alias(
        raw_cfg,
        ("policy_id", "id", "profile_id") if is_controls else ("policy_id",),
        "policy_id",
    )
    if pid_found and not isinstance(pid, str):
        raise ValueError(f"{pid_key} must be a string, got {type(pid).__name__}")

    pver_found, pver_key, pver = _pick_unique_alias(
        raw_cfg,
        ("policy_version", "version") if is_controls else ("policy_version",),
        "policy_version",
    )
    if pver_found and not isinstance(pver, str):
        raise ValueError(f"{pver_key} must be a string, got {type(pver).__name__}")

    ext_val = raw_cfg.get("ext")
    if ext_val is not None:
        if not isinstance(ext_val, Mapping):
            raise ValueError("Policy ext must be an object")
        ext_val = dict(ext_val)

    if "constraints" in raw_cfg:
        for k in sorted(raw_cfg.keys()):
            if k in _CANONICAL_CONSTRAINT_KEYS or k in _CONTROLS_ALIAS_KEYS:
                raise ValueError(
                    f"Constraint key {k!r} cannot be combined with top-level 'constraints' object"
                )
        allowed_c = _CANONICAL_CONSTRAINT_KEYS | (_CONTROLS_ALIAS_KEYS if is_controls else frozenset())
        src = _require_dict(raw_cfg["constraints"], "constraints", allowed_c)
    else:
        src = raw_cfg

    constraints: dict[str, Any] = {}

    # 1. listening_modes
    lm: dict[str, Any] = {}
    lm_found, lm_key, raw_lm = _pick_unique_alias(
        src,
        ("listening_modes", "modes") if is_controls else ("listening_modes",),
        "listening_modes",
    )
    if lm_found:
        if isinstance(raw_lm, Mapping):
            lm_obj = _require_dict(raw_lm, lm_key or "listening_modes", _ALLOWED_NESTED["listening_modes"])
            if "allow" in lm_obj:
                lm["allow"] = _require_list(lm_obj["allow"], "listening_modes.allow")
            if "deny" in lm_obj:
                lm["deny"] = _require_list(lm_obj["deny"], "listening_modes.deny")
        elif is_controls and isinstance(raw_lm, list):
            lm["allow"] = list(raw_lm)
        else:
            raise ValueError("listening_modes must be a mapping (or list of modes in listening-controls-v1)")
    if is_controls:
        allow_found, allow_key, allow_val = _pick_unique_alias(
            src, ("allow_modes", "allowed_modes"), "listening_modes.allow"
        )
        if allow_found:
            if "allow" in lm:
                raise ValueError("Duplicate listening_modes.allow specification")
            lm["allow"] = _require_list(allow_val, allow_key or "allow_modes")
        deny_found, deny_key, deny_val = _pick_unique_alias(
            src, ("deny_modes", "denied_modes"), "listening_modes.deny"
        )
        if deny_found:
            if "deny" in lm:
                raise ValueError("Duplicate listening_modes.deny specification")
            lm["deny"] = _require_list(deny_val, deny_key or "deny_modes")
    if lm:
        constraints["listening_modes"] = lm

    # 2. claim_permissions
    cp_found, _cp_key, raw_cp = _pick_unique_alias(
        src,
        ("claim_permissions", "claims") if is_controls else ("claim_permissions",),
        "claim_permissions",
    )
    if cp_found:
        cp_obj = _require_dict(raw_cp, "claim_permissions", _ALLOWED_NESTED["claim_permissions"])
        for ck, cv in cp_obj.items():
            if not isinstance(cv, bool):
                raise ValueError(f"claim_permissions.{ck} must be boolean")
        constraints["claim_permissions"] = cp_obj

    # 3. forbidden_extractions
    fe_found, fe_key, fe_val = _pick_unique_alias(
        src,
        ("forbidden_extractions", "forbid", "forbidden", "never_extract")
        if is_controls
        else ("forbidden_extractions",),
        "forbidden_extractions",
    )
    if fe_found:
        constraints["forbidden_extractions"] = _require_list(fe_val, fe_key or "forbidden_extractions")

    # 4. denied_tier_names
    dt_found, dt_key, dt_val = _pick_unique_alias(
        src,
        ("denied_tier_names", "denied_tiers") if is_controls else ("denied_tier_names",),
        "denied_tier_names",
    )
    if dt_found:
        constraints["denied_tier_names"] = _require_list(dt_val, dt_key or "denied_tier_names")

    # 5. media_policy
    mp_found, _mp_key, raw_mp = _pick_unique_alias(
        src,
        ("media_policy", "media") if is_controls else ("media_policy",),
        "media_policy",
    )
    if mp_found:
        mp_obj = _require_dict(
            raw_mp,
            "media_policy",
            _ALLOWED_NESTED["media_policy_controls" if is_controls else "media_policy"],
        )
        mp: dict[str, Any] = {}
        if "allowed_statuses" in mp_obj:
            mp["allowed_statuses"] = _require_list(mp_obj["allowed_statuses"], "media_policy.allowed_statuses")
        if "max_window_ms" in mp_obj:
            mp["max_window_ms"] = mp_obj["max_window_ms"]
        if "quiet_hours_utc" in mp_obj:
            qh_list = _require_list(mp_obj["quiet_hours_utc"], "media_policy.quiet_hours_utc")
            mp["quiet_hours_utc"] = [
                _require_dict(item, "media_policy.quiet_hours_utc[]", _ALLOWED_NESTED["quiet_hours_item"])
                for item in qh_list
            ]
        for bk in ("require_speech_free", "require_media_binding", "forbid_audio_previews"):
            if bk in mp_obj:
                if not isinstance(mp_obj[bk], bool):
                    raise ValueError(f"media_policy.{bk} must be boolean")
                mp[bk] = mp_obj[bk]
        if is_controls and "retain_audio" in mp_obj:
            if not isinstance(mp_obj["retain_audio"], bool):
                raise ValueError("media_policy.retain_audio must be boolean")
            if "allowed_statuses" in mp_obj:
                raise ValueError(
                    "Conflicting alias keys in media_policy: allowed_statuses, retain_audio"
                )
            if mp_obj["retain_audio"] is False:
                mp["allowed_statuses"] = ["ephemeral_local", "withheld", "absent"]
        if is_controls and "speech_free" in mp_obj:
            if not isinstance(mp_obj["speech_free"], bool):
                raise ValueError("media_policy.speech_free must be boolean")
            if "require_speech_free" in mp_obj:
                raise ValueError(
                    "Conflicting alias keys in media_policy: require_speech_free, speech_free"
                )
            mp["require_speech_free"] = mp_obj["speech_free"]
        if mp:
            constraints["media_policy"] = mp

    # 6. feature_policy
    fp_found, _fp_key, raw_fp = _pick_unique_alias(
        src,
        ("feature_policy", "features") if is_controls else ("feature_policy",),
        "feature_policy",
    )
    if fp_found:
        fp_obj = _require_dict(raw_fp, "feature_policy", _ALLOWED_NESTED["feature_policy"])
        fp: dict[str, Any] = {}
        if "max_reidentification_risk" in fp_obj:
            fp["max_reidentification_risk"] = fp_obj["max_reidentification_risk"]
        if "denied_feature_kinds" in fp_obj:
            fp["denied_feature_kinds"] = _require_list(fp_obj["denied_feature_kinds"], "feature_policy.denied_feature_kinds")
        if "max_embedding_dimensions" in fp_obj:
            fp["max_embedding_dimensions"] = fp_obj["max_embedding_dimensions"]
        if "allowed_embedding_spaces_sha256" in fp_obj:
            fp["allowed_embedding_spaces_sha256"] = _require_list(
                fp_obj["allowed_embedding_spaces_sha256"],
                "feature_policy.allowed_embedding_spaces_sha256",
            )
        for bk in ("forbid_reconstructable_features", "allow_low_res_spectral"):
            if bk in fp_obj:
                if not isinstance(fp_obj[bk], bool):
                    raise ValueError(f"feature_policy.{bk} must be boolean")
                fp[bk] = fp_obj[bk]
        if fp:
            constraints["feature_policy"] = fp

    # 7. redaction_policy
    rp_found, _rp_key, raw_rp = _pick_unique_alias(
        src,
        ("redaction_policy", "redaction") if is_controls else ("redaction_policy",),
        "redaction_policy",
    )
    if rp_found:
        rp_obj = _require_dict(
            raw_rp,
            "redaction_policy",
            _ALLOWED_NESTED["redaction_policy_controls" if is_controls else "redaction_policy"],
        )
        rp: dict[str, Any] = {}
        if "forbid_public_prose" in rp_obj:
            if not isinstance(rp_obj["forbid_public_prose"], bool):
                raise ValueError("redaction_policy.forbid_public_prose must be boolean")
            rp["forbid_public_prose"] = rp_obj["forbid_public_prose"]
        if is_controls and "no_untyped_prose" in rp_obj:
            if not isinstance(rp_obj["no_untyped_prose"], bool):
                raise ValueError("redaction_policy.no_untyped_prose must be boolean")
            if "forbid_public_prose" in rp_obj:
                raise ValueError(
                    "Conflicting alias keys in redaction_policy: forbid_public_prose, no_untyped_prose"
                )
            rp["forbid_public_prose"] = rp_obj["no_untyped_prose"]
        for lk in ("isolate_categories", "allowed_projections", "allowed_audiences", "denied_audiences"):
            if lk in rp_obj:
                rp[lk] = _require_list(rp_obj[lk], f"redaction_policy.{lk}")
        if "location_coarsening_km" in rp_obj:
            rp["location_coarsening_km"] = rp_obj["location_coarsening_km"]
        if rp:
            constraints["redaction_policy"] = rp

    # 8. opacity_and_silence
    os_found, _os_key, raw_os = _pick_unique_alias(
        src,
        ("opacity_and_silence", "opacity") if is_controls else ("opacity_and_silence",),
        "opacity_and_silence",
    )
    if os_found:
        os_obj = _require_dict(raw_os, "opacity_and_silence", _ALLOWED_NESTED["opacity_and_silence"])
        for bk in (
            "forbid_policy_prose_in_public_layers",
            "require_attributed_refusal",
            "require_coded_silence_on_violation",
            "forbid_silent_omission",
            "require_policy_layer_binding",
        ):
            if bk in os_obj and not isinstance(os_obj[bk], bool):
                raise ValueError(f"opacity_and_silence.{bk} must be boolean")
        if os_obj:
            constraints["opacity_and_silence"] = os_obj

    # 9. custody_policy
    cu_found, _cu_key, raw_cu = _pick_unique_alias(
        src,
        ("custody_policy", "custody") if is_controls else ("custody_policy",),
        "custody_policy",
    )
    if cu_found:
        cu_obj = _require_dict(raw_cu, "custody_policy", _ALLOWED_NESTED["custody_policy"])
        for bk in cu_obj:
            if not isinstance(cu_obj[bk], bool):
                raise ValueError(f"custody_policy.{bk} must be boolean")
        if cu_obj:
            constraints["custody_policy"] = cu_obj

    return pid, pver, constraints, ext_val


def validate_policy(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a compiled auditum.policy/1 document against policy.schema.json and span checks."""
    if not isinstance(doc, Mapping):
        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Policy must be a JSON object")
    obj = dict(doc)
    validate(obj, "policy", E.AUDITUM_E_POLICY_VIOLATION)
    for span in obj.get("commitment_spans", []):
        if span["start_byte"] > span["end_byte"]:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Reversed policy commitment_span byte range")
    return obj


def policy_profile_sha256(doc: Mapping[str, Any]) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 hex digest of a compiled auditum.policy/1 document."""
    return sha256_jcs_hex(validate_policy(doc))


def compile_listening_markdown(
    raw_markdown: str | bytes,
    *,
    policy_id: str | None = None,
) -> dict[str, Any]:
    """Deterministically compile a listening Markdown document into auditum.policy/1 + profile hash.

    Preserves exact raw UTF-8 bytes (including BOM if present) for source_document_sha256 and
    commitment_spans[], tracks both backtick (```) and tilde (~~~) outer Markdown fences so
    nested example fences are ignored, rejects unknown/malformed keys with ValueError, and
    returns {policy, policy_id, source_document_sha256, policy_profile_sha256}.
    """
    if isinstance(raw_markdown, bytes):
        raw_bytes = raw_markdown
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Policy Markdown must be valid UTF-8") from exc
    elif isinstance(raw_markdown, str):
        text = raw_markdown
        raw_bytes = text.encode("utf-8")
    else:
        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Policy Markdown must be str or bytes")

    source_sha = hashlib.sha256(raw_bytes).hexdigest()

    lines = text.splitlines(keepends=True)
    matches: list[tuple[str, int, int, str]] = []
    pos = 0
    outer_fence: tuple[str, int] | None = None  # (fence_char, fence_len)
    active_fence: tuple[str, str, int, int, list[str]] | None = None  # (grammar, char, len, start_byte, body)

    for line_idx, line in enumerate(lines):
        line_bytes = line.encode("utf-8")
        line_start = pos
        line_end = pos + len(line_bytes)
        pos = line_end
        stripped_nl = line.rstrip("\r\n")
        # Strip BOM only when checking whether line 0 opens a fence; preserve exact raw_bytes offsets!
        match_line = stripped_nl[1:] if (line_idx == 0 and stripped_nl.startswith("\ufeff")) else stripped_nl

        if active_fence is not None:
            grammar, fchar, flen, open_start, body_lines = active_fence
            cm = _FENCE_LINE_RE.fullmatch(match_line)
            if cm and cm.group(1)[0] == fchar and len(cm.group(1)) >= flen and cm.group(2).strip() == "":
                matches.append((grammar, open_start, line_end, "".join(body_lines)))
                active_fence = None
            else:
                active_fence[4].append(line)
            continue

        if outer_fence is not None:
            ochar, olen = outer_fence
            cm = _FENCE_LINE_RE.fullmatch(match_line)
            if cm and cm.group(1)[0] == ochar and len(cm.group(1)) >= olen and cm.group(2).strip() == "":
                outer_fence = None
            continue

        fm = _FENCE_LINE_RE.fullmatch(match_line)
        if fm:
            marker, info = fm.group(1), fm.group(2).strip()
            fchar, flen = marker[0], len(marker)
            if fchar == "`" and info in SUPPORTED_POLICY_FENCES:
                active_fence = (info, fchar, flen, line_start, [])
            else:
                outer_fence = (fchar, flen)

    if active_fence is not None:
        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Unterminated policy control fence")
    if len(matches) == 0:
        raise AuditumError(
            E.AUDITUM_E_POLICY_VIOLATION,
            "No top-level auditum-policy-v1 or listening-controls-v1 fence found",
        )
    if len(matches) > 1:
        raise AuditumError(
            E.AUDITUM_E_POLICY_VIOLATION,
            "Multiple top-level policy control fences found; policy must be unambiguous",
        )

    grammar, fence_start, fence_end, body_text = matches[0]
    parsed_cfg = _parse_control_block(body_text)
    parsed_pid, parsed_ver, constraints, ext_val = _normalize_constraints(parsed_cfg, grammar)
    resolved_pid = policy_id or parsed_pid or f"policy:{source_sha[:16]}"

    commitment_spans: list[dict[str, Any]] = []
    for s_byte, e_byte in ((0, fence_start), (fence_end, len(raw_bytes))):
        if e_byte > s_byte and raw_bytes[s_byte:e_byte].strip():
            commitment_spans.append(
                {
                    "start_byte": s_byte,
                    "end_byte": e_byte,
                    "sha256": hashlib.sha256(raw_bytes[s_byte:e_byte]).hexdigest(),
                }
            )

    policy_doc: dict[str, Any] = {
        "schema": POLICY_SCHEMA,
        "policy_id": resolved_pid,
        "source_grammar": grammar,
        "source_document_sha256": source_sha,
        "constraints": constraints,
    }
    if parsed_ver is not None:
        policy_doc["policy_version"] = parsed_ver
    if commitment_spans:
        policy_doc["commitment_spans"] = commitment_spans
    if ext_val is not None:
        policy_doc["ext"] = ext_val

    validate_policy(policy_doc)
    profile_sha = sha256_jcs_hex(policy_doc)
    return {
        "policy": policy_doc,
        "policy_id": resolved_pid,
        "source_document_sha256": source_sha,
        "policy_profile_sha256": profile_sha,
    }


def _coerce_policy(item: Any) -> tuple[dict[str, Any], str]:
    """Accept compiled auditum.policy/1 dict, compile_listening_markdown() result, raw Markdown, or Path."""
    if isinstance(item, Path):
        raw = item.read_bytes()
        stripped = raw.lstrip()
        if stripped.startswith(b"{"):
            obj = parse_json_strict(raw, path=str(item))
            return _coerce_policy(obj)
        compiled = compile_listening_markdown(raw)
        return compiled["policy"], compiled["policy_profile_sha256"]
    if isinstance(item, str):
        if item.lstrip().startswith("{"):
            obj = parse_json_strict(item.encode("utf-8"))
            return _coerce_policy(obj)
        compiled = compile_listening_markdown(item)
        return compiled["policy"], compiled["policy_profile_sha256"]
    if isinstance(item, Mapping):
        if "policy" in item and isinstance(item["policy"], Mapping):
            pol = validate_policy(item["policy"])
            actual_profile_sha = sha256_jcs_hex(pol)
            if "policy_profile_sha256" in item and item["policy_profile_sha256"] != actual_profile_sha:
                raise ValueError(
                    f"policy_profile_sha256 mismatch: wrapper has {item['policy_profile_sha256']!r}, "
                    f"computed {actual_profile_sha!r}"
                )
            if "policy_id" in item and item["policy_id"] != pol["policy_id"]:
                raise ValueError(
                    f"policy_id mismatch: wrapper has {item['policy_id']!r}, policy has {pol['policy_id']!r}"
                )
            if (
                "source_document_sha256" in item
                and item["source_document_sha256"] != pol["source_document_sha256"]
            ):
                raise ValueError(
                    "source_document_sha256 mismatch between wrapper and policy document"
                )
            return pol, actual_profile_sha
        pol = validate_policy(item)
        return pol, sha256_jcs_hex(pol)
    raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Unsupported policy input type: {type(item).__name__}")


def _in_quiet_hours(ts: str, quiet_hours: Sequence[Mapping[str, Any]]) -> bool:
    inst = instant(ts)
    if inst is None:
        return False
    hh = int(inst[11:13])
    mm = int(inst[14:16])
    cur_min = hh * 60 + mm
    for win in quiet_hours:
        sh = int(win["start_hour"])
        eh = int(win["end_hour"])
        sm = int(win.get("start_minute", 0))
        em = int(win.get("end_minute", 0))
        start_min = sh * 60 + sm
        end_min = eh * 60 + em
        if start_min == end_min:
            return True
        if start_min < end_min:
            if start_min <= cur_min < end_min:
                return True
        else:
            if cur_min >= start_min or cur_min < end_min:
                return True
    return False


def _event_is_absent_or_undetermined(event: Mapping[str, Any]) -> bool:
    if event.get("value_status") in _ABSENT_VALUE_STATUSES:
        return True
    if event.get("basis") == "undetermined" and "value" not in event:
        return True
    return False


def _matches_keywords(text: str, keywords: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(kw in low for kw in keywords)


def _is_speech_screening_rule(rule_id: str) -> bool:
    norm = rule_id.strip().lower()
    if norm.startswith("media_policy."):
        norm = norm[len("media_policy.") :]
    return norm in _SPEECH_RULE_IDS


def _is_coord_too_precise(val: int | float, min_coarsening_km: float) -> bool:
    if not math.isfinite(val):
        return True
    if min_coarsening_km <= 0:
        return False
    decimals = max(0, min(6, math.floor(math.log10(111.32 / min_coarsening_km))))
    scale = 10**decimals
    return abs(val * scale - round(val * scale)) > 1e-6


def _extract_coarsening_km(mapping: Mapping[str, Any]) -> float | None:
    for ck in _COARSEN_KEYS:
        v = mapping.get(ck)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            return float(v)
    return None


def _has_precise_coord_value(
    val: Any,
    *,
    allow_coarsened: bool,
    min_coarsening_km: float | None,
    explicitly_coarsened: bool,
    meets_km: bool,
) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        if not allow_coarsened or not explicitly_coarsened or not meets_km:
            return True
        if min_coarsening_km is not None and min_coarsening_km > 0:
            return _is_coord_too_precise(val, min_coarsening_km)
        return False
    if isinstance(val, str):
        return bool(_COORD_RE.search(val))
    if isinstance(val, list):
        return any(
            _has_precise_coord_value(
                item,
                allow_coarsened=allow_coarsened,
                min_coarsening_km=min_coarsening_km,
                explicitly_coarsened=explicitly_coarsened,
                meets_km=meets_km,
            )
            for item in val
        )
    if isinstance(val, Mapping):
        return _has_precise_location(
            val,
            allow_coarsened=allow_coarsened,
            min_coarsening_km=min_coarsening_km,
            parent_coarsened=explicitly_coarsened,
            parent_meets_km=meets_km,
        )
    return False


def _has_precise_location(
    obj: Any,
    *,
    allow_coarsened: bool = False,
    min_coarsening_km: float | None = None,
    parent_coarsened: bool = False,
    parent_meets_km: bool = False,
    is_coord_root: bool = False,
) -> bool:
    """Detect precise un-coarsened geographic point coordinates or arrays anywhere in a value."""
    if isinstance(obj, str):
        return bool(_COORD_RE.search(obj))
    if isinstance(obj, list):
        if is_coord_root:
            return _has_precise_coord_value(
                obj,
                allow_coarsened=allow_coarsened,
                min_coarsening_km=min_coarsening_km,
                explicitly_coarsened=parent_coarsened,
                meets_km=parent_meets_km,
            )
        return any(
            _has_precise_location(
                x,
                allow_coarsened=allow_coarsened,
                min_coarsening_km=min_coarsening_km,
                parent_coarsened=parent_coarsened,
                parent_meets_km=parent_meets_km,
            )
            for x in obj
        )
    if isinstance(obj, Mapping):
        coarsened_km = _extract_coarsening_km(obj)
        explicitly_coarsened = (
            parent_coarsened
            or bool(obj.get("coarsened") is True)
            or (coarsened_km is not None and coarsened_km > 0.0)
        )
        meets_km = (
            min_coarsening_km is None
            or min_coarsening_km == 0
            or parent_meets_km
            or (coarsened_km is not None and coarsened_km >= min_coarsening_km)
        )
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _PRECISE_LOC_KEYS:
                if _has_precise_coord_value(
                    v,
                    allow_coarsened=allow_coarsened,
                    min_coarsening_km=min_coarsening_km,
                    explicitly_coarsened=explicitly_coarsened,
                    meets_km=meets_km,
                ):
                    return True
            elif isinstance(v, (Mapping, list, str)):
                if _has_precise_location(
                    v,
                    allow_coarsened=allow_coarsened,
                    min_coarsening_km=min_coarsening_km,
                    parent_coarsened=explicitly_coarsened,
                    parent_meets_km=meets_km,
                    is_coord_root=is_coord_root,
                ):
                    return True
    return False


def _resolve_sample_rate(
    layer: Mapping[str, Any],
    media_entries: Sequence[Mapping[str, Any]],
    encounters: Sequence[Mapping[str, Any]],
) -> float | None:
    rend = layer.get("input_rendition")
    if isinstance(rend, Mapping):
        sr = rend.get("sample_rate_hz")
        if isinstance(sr, (int, float)) and not isinstance(sr, bool) and sr > 0:
            return float(sr)
    mref = layer.get("media_ref")
    if mref:
        for m in media_entries:
            if m.get("id") == mref:
                sr = m.get("sample_rate_hz")
                if isinstance(sr, (int, float)) and not isinstance(sr, bool) and sr > 0:
                    return float(sr)
    for enc in encounters:
        app = enc.get("capture_apparatus")
        if isinstance(app, Mapping):
            sr = app.get("sample_rate_hz")
            if isinstance(sr, (int, float)) and not isinstance(sr, bool) and sr > 0:
                return float(sr)
    return None


class PolicyEnforcer:
    """Enforce one or more compiled auditum.policy/1 policies on input windows, layers, and archives."""

    def __init__(self, policies: Sequence[Any]) -> None:
        self._entries: list[tuple[dict[str, Any], str]] = [_coerce_policy(p) for p in policies]

    @property
    def policies(self) -> list[dict[str, Any]]:
        return [p for p, _ in self._entries]

    def check_input_window(
        self,
        *,
        occurred_at: str | None = None,
        duration_ms: float | None = None,
        speech_detected: bool | None = None,
    ) -> dict[str, Any]:
        """Gate 1 pre-capture check (quiet_hours_utc, max_window_ms, require_speech_free fail-closed)."""
        violations: list[dict[str, Any]] = []
        recommended = "proceed"
        for pol, _ in self._entries:
            pid = pol["policy_id"]
            mp = pol.get("constraints", {}).get("media_policy", {})
            os_cfg = pol.get("constraints", {}).get("opacity_and_silence", {})
            if occurred_at and mp.get("quiet_hours_utc") and _in_quiet_hours(occurred_at, mp["quiet_hours_utc"]):
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "media_policy.quiet_hours_utc",
                        "message": f"Capture timestamp {occurred_at} falls within quiet_hours_utc",
                    }
                )
                recommended = os_cfg.get("coded_silence_default_outcome", "refuse")
            if duration_ms is not None and "max_window_ms" in mp and duration_ms > mp["max_window_ms"]:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "media_policy.max_window_ms",
                        "message": f"Window {duration_ms}ms exceeds max_window_ms {mp['max_window_ms']}ms",
                    }
                )
                recommended = os_cfg.get("coded_silence_default_outcome", "refuse")
            if mp.get("require_speech_free") is True:
                if speech_detected is True:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.require_speech_free",
                            "message": "Speech detected under require_speech_free policy",
                        }
                    )
                    recommended = os_cfg.get("coded_silence_default_outcome", "refuse")
                elif speech_detected is None:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.require_speech_free",
                            "message": "Speech screening result (speech_detected=False) is required under require_speech_free policy",
                        }
                    )
                    recommended = os_cfg.get("coded_silence_default_outcome", "refuse")
        return {
            "allowed": not violations,
            "violations": violations,
            "recommended_outcome": "proceed" if not violations else recommended,
        }

    def check_layer(
        self,
        layer: Mapping[str, Any],
        *,
        layer_id: str | None = None,
        media_entries: Sequence[Mapping[str, Any]] = (),
        encounters: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, Any]]:
        """Check a single layer against all loaded policies."""
        violations: list[dict[str, Any]] = []
        for pol, _ in self._entries:
            violations.extend(
                _check_layer_against_policy(
                    layer,
                    pol,
                    layer_id=layer_id,
                    media_entries=media_entries,
                    encounters=encounters,
                )
            )
        return violations

    def check_archive(
        self,
        manifest: Mapping[str, Any],
        layers: Mapping[str, Mapping[str, Any]],
        disclosures: Mapping[str, Mapping[str, Any]] | None = None,
        signatures: Iterable[Mapping[str, Any]] = (),
        *,
        verified_targets: Iterable[str] = (),
        current_snapshot: bool = False,
    ) -> dict[str, Any]:
        return evaluate_policy_conformance(
            manifest,
            layers,
            disclosures or {},
            signatures,
            policies=[p for p, _ in self._entries],
            verified_targets=verified_targets,
            current_snapshot=current_snapshot,
        )


def _check_layer_against_policy(
    layer: Mapping[str, Any],
    pol: Mapping[str, Any],
    *,
    layer_id: str | None = None,
    media_entries: Sequence[Mapping[str, Any]] = (),
    encounters: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    violations: list[dict[str, Any]] = []
    pid = pol["policy_id"]
    constraints = pol.get("constraints", {})
    kind = layer.get("kind")

    def add(rule: str, message: str) -> None:
        item: dict[str, Any] = {
            "code": E.AUDITUM_E_POLICY_VIOLATION,
            "policy_id": pid,
            "rule": rule,
            "message": message,
        }
        if layer_id is not None:
            item["layer_id"] = layer_id
        violations.append(item)

    forbid_ext = set(constraints.get("forbidden_extractions", []))
    rp = constraints.get("redaction_policy", {})
    isolate_cats = set(rp.get("isolate_categories", []))
    forbid_prose = rp.get("forbid_public_prose") is True
    coarsen_km = rp.get("location_coarsening_km")

    # Public-layer exact_location / location_coarsening_km check
    if "exact_location" in forbid_ext or "location" in isolate_cats:
        if _has_precise_location(layer, allow_coarsened=False):
            rule = (
                "forbidden_extractions.exact_location"
                if "exact_location" in forbid_ext
                else "redaction_policy.isolate_categories.location"
            )
            add(rule, f"Public {kind} layer contains precise geographic coordinates")
    elif coarsen_km is not None and coarsen_km > 0:
        if _has_precise_location(layer, allow_coarsened=True, min_coarsening_km=float(coarsen_km)):
            add(
                "redaction_policy.location_coarsening_km",
                f"Public {kind} layer carries coordinates finer than location_coarsening_km={coarsen_km}",
            )

    if kind == "observation":
        # listening_modes allow/deny (explicit [] allowlist denies ALL!)
        lm = constraints.get("listening_modes")
        if isinstance(lm, Mapping):
            mode_frame = layer.get("mode_frame") if isinstance(layer.get("mode_frame"), Mapping) else {}
            candidates = [
                x
                for x in (
                    layer.get("listening_mode"),
                    mode_frame.get("mode_id"),
                    mode_frame.get("family"),
                )
                if isinstance(x, str)
            ]
            deny_list = set(lm.get("deny", []))
            for mode_val in candidates:
                if mode_val in deny_list:
                    add("listening_modes.deny", f"Listening mode {mode_val!r} is denied by policy {pid}")
            if "allow" in lm and lm["allow"] is not None:
                allow_list = set(lm["allow"])
                if not candidates or not any(c in allow_list for c in candidates):
                    add(
                        "listening_modes.allow",
                        f"Observation listening mode {candidates or ['(unset)']} not in allowed set",
                    )

        # claim_permissions ceiling
        cp = constraints.get("claim_permissions")
        if isinstance(cp, Mapping):
            obs_cp = layer.get("claim_permissions") if isinstance(layer.get("claim_permissions"), Mapping) else {}
            for perm_key, blocked_basis in _CLAIM_PERMISSION_BASIS:
                if cp.get(perm_key) is False:
                    if obs_cp.get(perm_key) is True:
                        add(
                            f"claim_permissions.{perm_key}",
                            f"Observation sets {perm_key}=true, exceeding policy ceiling",
                        )
                    for tier in layer.get("tiers", []):
                        for ev in tier.get("events", []):
                            if ev.get("basis") == blocked_basis:
                                add(
                                    f"claim_permissions.{perm_key}",
                                    f"Event {ev.get('label')!r} uses basis {blocked_basis!r} disallowed by policy",
                                )
            if cp.get("must_include_undetermined") is True:
                has_undet = any(
                    tier.get("category") == "undetermined_limits"
                    or any(ev.get("basis") == "undetermined" for ev in tier.get("events", []))
                    for tier in layer.get("tiers", [])
                )
                if not has_undet:
                    add(
                        "claim_permissions.must_include_undetermined",
                        "Policy requires at least one undetermined event or undetermined_limits tier",
                    )

        # denied_tier_names
        denied_tiers = set(constraints.get("denied_tier_names", []))
        if denied_tiers:
            for tier in layer.get("tiers", []):
                if tier.get("name") in denied_tiers:
                    add("denied_tier_names", f"Tier name {tier.get('name')!r} is denied by policy")

        # Prose prohibition (NEVER bypassed by Markdown no-untyped-prose!)
        if layer.get("summary"):
            if "untyped_prose" in forbid_ext:
                add("forbidden_extractions.untyped_prose", "Observation summary violates forbidden untyped_prose")
            if forbid_prose:
                add("redaction_policy.forbid_public_prose", "Public observation summary forbidden by redaction_policy")

        if "raw_events" in forbid_ext:
            for tier in layer.get("tiers", []):
                for ev in tier.get("events", []):
                    if not _event_is_absent_or_undetermined(ev) and (
                        "start_ms" in ev or "start_sample" in ev or "start_utc" in ev
                    ):
                        add("forbidden_extractions.raw_events", "Timed raw events forbidden by policy")
                        break

        for tier in layer.get("tiers", []):
            tname = str(tier.get("name", ""))
            tcat = tier.get("category")
            if "speech_transcript" in forbid_ext or "transcript" in isolate_cats:
                rule_name = (
                    "forbidden_extractions.speech_transcript"
                    if "speech_transcript" in forbid_ext
                    else "redaction_policy.isolate_categories.transcript"
                )
                if tcat == "voice_speech" or _matches_keywords(tname, _EXTRACTION_KEYWORDS["speech_transcript"]):
                    if any(not _event_is_absent_or_undetermined(ev) for ev in tier.get("events", [])):
                        add(rule_name, f"Tier {tname!r} exposes speech/transcript data in public observation")
            if "affect" in forbid_ext:
                if tcat == "affect_embodiment" or _matches_keywords(tname, _EXTRACTION_KEYWORDS["affect"]):
                    if any(not _event_is_absent_or_undetermined(ev) for ev in tier.get("events", [])):
                        add("forbidden_extractions.affect", f"Tier {tname!r} extracts forbidden affect data")
            if "spectral_detail" in forbid_ext and tcat == "spectral_morphology":
                if any(not _event_is_absent_or_undetermined(ev) for ev in tier.get("events", [])):
                    add("forbidden_extractions.spectral_detail", f"Tier {tname!r} extracts forbidden spectral_detail")
            for ev in tier.get("events", []):
                if ev.get("notes"):
                    if "untyped_prose" in forbid_ext:
                        add("forbidden_extractions.untyped_prose", f"Event {ev.get('label')!r} notes violate untyped_prose prohibition")
                    if forbid_prose:
                        add("redaction_policy.forbid_public_prose", f"Event {ev.get('label')!r} notes forbidden by redaction_policy")
                if _event_is_absent_or_undetermined(ev):
                    continue
                elabel = str(ev.get("label", ""))
                for ext_key in ("speech_transcript", "speaker_identity", "speaker_biometrics", "affect", "song_identity", "exact_location"):
                    if ext_key in forbid_ext and _matches_keywords(elabel, _EXTRACTION_KEYWORDS[ext_key]):
                        add(f"forbidden_extractions.{ext_key}", f"Event {elabel!r} violates forbidden extraction {ext_key}")
                if "biometric" in isolate_cats and _matches_keywords(elabel, _EXTRACTION_KEYWORDS["speaker_biometrics"]):
                    add("redaction_policy.isolate_categories.biometric", f"Event {elabel!r} leaks biometric data into public tier")
                if "identity" in isolate_cats and _matches_keywords(elabel, _EXTRACTION_KEYWORDS["speaker_identity"]):
                    add("redaction_policy.isolate_categories.identity", f"Event {elabel!r} leaks identity data into public tier")
                if "location" in isolate_cats and _matches_keywords(elabel, _EXTRACTION_KEYWORDS["exact_location"]):
                    add("redaction_policy.isolate_categories.location", f"Event {elabel!r} leaks exact location into public tier")

        # media_policy.max_window_ms on input_rendition (ms AND sample-based!) and media_sample events
        mp = constraints.get("media_policy", {})
        if "max_window_ms" in mp:
            max_win = float(mp["max_window_ms"])
            rend = layer.get("input_rendition")
            if isinstance(rend, Mapping):
                if "start_ms" in rend and "end_ms" in rend:
                    span = float(rend["end_ms"]) - float(rend["start_ms"])
                    if span > max_win:
                        add(
                            "media_policy.max_window_ms",
                            f"input_rendition window {span}ms exceeds max_window_ms {max_win}ms",
                        )
                if "start_sample" in rend and "end_sample" in rend:
                    sr = _resolve_sample_rate(layer, media_entries, encounters)
                    if sr is None:
                        add(
                            "media_policy.max_window_ms",
                            "Cannot verify sample-based input_rendition against max_window_ms without sample_rate_hz",
                        )
                    else:
                        span_ms = ((int(rend["end_sample"]) - int(rend["start_sample"])) / sr) * 1000.0
                        if span_ms > max_win:
                            add(
                                "media_policy.max_window_ms",
                                f"input_rendition sample window {span_ms:.3f}ms exceeds max_window_ms {max_win}ms",
                            )
            if layer.get("time_basis") == "media_sample":
                sample_events = [
                    ev
                    for tier in layer.get("tiers", [])
                    for ev in tier.get("events", [])
                    if "start_sample" in ev and "end_sample" in ev
                ]
                if sample_events:
                    sr = _resolve_sample_rate(layer, media_entries, encounters)
                    if sr is None:
                        add(
                            "media_policy.max_window_ms",
                            "Cannot verify media_sample event intervals against max_window_ms without sample_rate_hz",
                        )
                    else:
                        for ev in sample_events:
                            ev_ms = ((int(ev["end_sample"]) - int(ev["start_sample"])) / sr) * 1000.0
                            if ev_ms > max_win:
                                add(
                                    "media_policy.max_window_ms",
                                    f"Event {ev.get('label')!r} sample window {ev_ms:.3f}ms exceeds max_window_ms {max_win}ms",
                                )

        # feature_policy + feature-level forbidden_extractions
        fp = constraints.get("feature_policy", {})
        max_reid = fp.get("max_reidentification_risk")
        denied_kinds = set(fp.get("denied_feature_kinds", []))
        max_dims = fp.get("max_embedding_dimensions")
        has_allowed_spaces = "allowed_embedding_spaces_sha256" in fp and fp["allowed_embedding_spaces_sha256"] is not None
        allowed_spaces = set(fp.get("allowed_embedding_spaces_sha256") or [])
        forbid_recon = fp.get("forbid_reconstructable_features") is True
        allow_low_res = fp.get("allow_low_res_spectral")

        for fref in layer.get("feature_refs", []):
            fkind = str(fref.get("kind", ""))
            if fkind in denied_kinds:
                add("feature_policy.denied_feature_kinds", f"Feature kind {fkind!r} is denied by policy")
            if max_reid is not None:
                actual_reid = str(fref.get("reidentification_risk", "unknown"))
                if _REID_RANK[actual_reid] > _REID_RANK[max_reid]:
                    add(
                        "feature_policy.max_reidentification_risk",
                        f"Feature {fkind!r} reidentification_risk={actual_reid!r} exceeds ceiling {max_reid!r}",
                    )
            space = fref.get("embedding_space")
            if isinstance(space, Mapping):
                if max_dims is not None and space.get("dimensions", 0) > max_dims:
                    add(
                        "feature_policy.max_embedding_dimensions",
                        f"Embedding dimensions {space['dimensions']} exceed max_embedding_dimensions {max_dims}",
                    )
                if has_allowed_spaces:
                    space_sha = sha256_jcs_hex(dict(space))
                    if space_sha not in allowed_spaces:
                        add(
                            "feature_policy.allowed_embedding_spaces_sha256",
                            f"Embedding space {space_sha} is not in allowed_embedding_spaces_sha256",
                        )
            recon = effective_reconstructability(fref)
            if forbid_recon and recon in ("reconstructable_spectral", "invertible_codec_tokens", "unknown"):
                add(
                    "feature_policy.forbid_reconstructable_features",
                    f"Feature {fkind!r} has reconstructability={recon!r}, forbidden by policy",
                )
            if allow_low_res is False and recon == "low_res_spectral":
                add(
                    "feature_policy.allow_low_res_spectral",
                    f"Feature {fkind!r} uses low_res_spectral disallowed by policy",
                )
            if "spectral_detail" in forbid_ext and (
                fref.get("representation_class") == "spectral_tensor" or "spectral" in fref
            ):
                add("forbidden_extractions.spectral_detail", f"Spectral feature {fkind!r} violates forbidden spectral_detail")
            for ext_key in ("speech_transcript", "speaker_identity", "speaker_biometrics", "affect", "song_identity"):
                if ext_key in forbid_ext and _matches_keywords(fkind, _EXTRACTION_KEYWORDS[ext_key]):
                    add(f"forbidden_extractions.{ext_key}", f"Feature kind {fkind!r} violates forbidden extraction {ext_key}")

    elif kind == "annotation":
        if layer.get("note"):
            if "untyped_prose" in forbid_ext:
                add("forbidden_extractions.untyped_prose", "Annotation note violates untyped_prose prohibition")
            if forbid_prose:
                add("redaction_policy.forbid_public_prose", "Public annotation note forbidden by redaction_policy")

    return violations


def _ancestors_set(layers: Mapping[str, Mapping[str, Any]], start_id: str) -> set[str]:
    seen: set[str] = set()
    stack = list(layers[start_id].get("parent_ids", []))
    while stack:
        p = stack.pop()
        if p not in seen and p in layers:
            seen.add(p)
            stack.extend(layers[p].get("parent_ids", []))
    return seen


def evaluate_policy_conformance(
    manifest: Mapping[str, Any],
    layers: Mapping[str, Mapping[str, Any]],
    disclosures: Mapping[str, Mapping[str, Any]],
    signatures: Iterable[Mapping[str, Any]] = (),
    *,
    policies: Sequence[Any] = (),
    verified_targets: Iterable[str] = (),
    current_snapshot: bool = False,
) -> dict[str, Any]:
    """Evaluate dual-mode policy conformance (Mode A external policies + Mode B policy_constraints disclosures).

    Returns:
      {
        status: "conformant" | "partial" | "non_conformant" | "unverified_external_policy" | "none",
        policy_count: int,
        checked_policies: [...],
        violations: [...],
        unverified_external_policies: [...],
      }
    """
    verified_set = set(verified_targets)
    sig_list = list(signatures)
    violations: list[dict[str, Any]] = []
    unverified_external: list[dict[str, Any]] = []

    ext_policies: list[tuple[dict[str, Any], str]] = [_coerce_policy(item) for item in policies]
    matched_ext_indices: set[int] = set()

    # Validate all policy_constraints disclosures upfront
    disc_policies: dict[str, tuple[dict[str, Any], str]] = {}
    for did, disc in sorted(disclosures.items()):
        if disc.get("category") == "policy_constraints":
            pol = validate_policy(disc["payload"])
            disc_policies[did] = (pol, sha256_jcs_hex(pol))
    bound_disc_ids: set[str] = set()

    # Match each policy_ref layer P strictly against bound Mode B disclosures or external policies
    # Key: (prof_sha, mode) -> (pol, prof_sha, mode, set_of_governing_policy_ref_lids)
    matched_policies: dict[str, tuple[dict[str, Any], str, str, set[str]]] = {}
    policy_ref_layers = [
        (lid, layer)
        for lid, layer in sorted(layers.items())
        if layer.get("kind") == "governance" and layer.get("subtype") == "policy_ref"
    ]

    for lid, pl in policy_ref_layers:
        p_id = pl["policy_id"]
        p_sha = pl["policy_sha256"]
        p_prof = pl.get("policy_profile_sha256")
        matched_this = False

        # 1. Check Mode B policy_constraints disclosures explicitly referenced by P.disclosures[]
        for did in pl.get("disclosures", []):
            if did not in disc_policies:
                continue
            pol, prof_sha = disc_policies[did]
            bound_disc_ids.add(did)
            ok_bind = True
            if p_prof is None or prof_sha != p_prof:
                ok_bind = False
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": p_id,
                        "layer_id": lid,
                        "rule": "policy_ref.disclosure_binding",
                        "message": "Bound policy_constraints disclosure digest does not match policy_ref.policy_profile_sha256",
                    }
                )
            if pol["source_document_sha256"] != p_sha:
                ok_bind = False
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": p_id,
                        "layer_id": lid,
                        "rule": "policy_ref.disclosure_binding",
                        "message": "Bound policy_constraints disclosure source_document_sha256 does not match policy_ref.policy_sha256",
                    }
                )
            if pol["policy_id"] != p_id:
                ok_bind = False
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": p_id,
                        "layer_id": lid,
                        "rule": "policy_ref.disclosure_binding",
                        "message": "Bound policy_constraints disclosure policy_id does not match policy_ref.policy_id",
                    }
                )
            if "commitment_count" in pl and pl["commitment_count"] != len(pol.get("commitment_spans", [])):
                ok_bind = False
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": p_id,
                        "layer_id": lid,
                        "rule": "policy_ref.commitment_count",
                        "message": "policy_ref.commitment_count does not match compiled commitment_spans length",
                    }
                )
            if ok_bind:
                matched_this = True
                if prof_sha in matched_policies:
                    matched_policies[prof_sha][3].add(lid)
                else:
                    matched_policies[prof_sha] = (pol, prof_sha, "disclosure", {lid})

        # 2. Check caller-supplied external policies[] (exact policy_id + source_document_sha256 + optional policy_profile_sha256)
        for idx, (pol, prof_sha) in enumerate(ext_policies):
            if pol["policy_id"] == p_id and pol["source_document_sha256"] == p_sha:
                if p_prof is not None and p_prof != prof_sha:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": p_id,
                            "layer_id": lid,
                            "rule": "policy_ref.policy_profile_sha256",
                            "message": "policy_ref.policy_profile_sha256 does not match supplied external policy JCS hash",
                        }
                    )
                    continue
                if "commitment_count" in pl and pl["commitment_count"] != len(pol.get("commitment_spans", [])):
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": p_id,
                            "layer_id": lid,
                            "rule": "policy_ref.commitment_count",
                            "message": "policy_ref.commitment_count does not match supplied external policy commitment_spans length",
                        }
                    )
                matched_ext_indices.add(idx)
                matched_this = True
                if prof_sha in matched_policies:
                    matched_policies[prof_sha][3].add(lid)
                else:
                    matched_policies[prof_sha] = (pol, prof_sha, "external", {lid})

        if not matched_this:
            unverified_external.append(
                {
                    "layer_id": lid,
                    "policy_id": p_id,
                    "policy_sha256": p_sha,
                }
            )

    # Reject any policy_constraints disclosure not bound to any policy_ref layer
    for did in sorted(set(disc_policies.keys()) - bound_disc_ids):
        pol, _ = disc_policies[did]
        violations.append(
            {
                "code": E.AUDITUM_E_POLICY_VIOLATION,
                "policy_id": pol["policy_id"],
                "rule": "policy_ref.unbound_disclosure",
                "message": f"policy_constraints disclosure {did} is not referenced by any policy_ref layer",
            }
        )

    # Reject any caller-supplied external policy that matched NO policy_ref layer in the archive
    eval_queue: list[tuple[dict[str, Any], str, str, set[str], bool]] = [
        (pol, prof_sha, mode, gov_lids, True)
        for prof_sha, (pol, _, mode, gov_lids) in sorted(matched_policies.items())
    ]
    for idx, (pol, prof_sha) in enumerate(ext_policies):
        if idx not in matched_ext_indices:
            violations.append(
                {
                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                    "policy_id": pol["policy_id"],
                    "rule": "policy_ref.unmatched_supplied_policy",
                    "message": f"Supplied external policy {pol['policy_id']!r} matches no policy_ref layer in archive",
                }
            )
            eval_queue.append((pol, prof_sha, "external", set(), False))

    # Precompute archive facts
    bound_media_ids: set[str] = set()
    has_refusal_or_route = False
    has_projection_receipt = False
    has_forgetting = False
    for lid, layer in sorted(layers.items()):
        for b in layer.get("media_bindings", []):
            if isinstance(b, Mapping) and "media_id" in b:
                bound_media_ids.add(b["media_id"])
        if layer.get("kind") == "governance":
            sub = layer.get("subtype")
            if sub == "refusal":
                has_refusal_or_route = True
            elif sub == "route_decision" and layer.get("outcome") in _REFUSAL_ROUTE_OUTCOMES:
                has_refusal_or_route = True
            elif sub == "projection_receipt":
                has_projection_receipt = True
        elif layer.get("kind") == "forgetting":
            has_forgetting = True

    checked_policies: list[dict[str, Any]] = []
    encounters = [l for l in layers.values() if l.get("kind") == "encounter"]
    media_entries = manifest.get("media", [])
    entries = manifest.get("entries", {})
    captured_media_ids = {m["id"] for m in media_entries if m.get("status") in ("embedded", "external")}
    observation_layers = [(lid, l) for lid, l in sorted(layers.items()) if l.get("kind") == "observation"]

    for pol, prof_sha, mode, gov_lids, is_checked in eval_queue:
        pid = pol["policy_id"]
        constraints = pol.get("constraints", {})
        if is_checked:
            checked_policies.append(
                {
                    "policy_id": pid,
                    "source_document_sha256": pol["source_document_sha256"],
                    "policy_profile_sha256": prof_sha,
                    "mode": mode,
                }
            )

        # Linked governing policy_ref layers (matched + any linked descendant policy_ref sharing source hash)
        linked_gov_lids = set(gov_lids)
        for plid, player in policy_ref_layers:
            if plid in linked_gov_lids:
                continue
            if player.get("policy_sha256") == pol["source_document_sha256"] and (
                player.get("supersedes_policy_layer_id") in gov_lids
                or bool(_ancestors_set(layers, plid) & gov_lids)
            ):
                linked_gov_lids.add(plid)

        # Layer-level constraint checks
        for lid, layer in sorted(layers.items()):
            violations.extend(
                _check_layer_against_policy(
                    layer,
                    pol,
                    layer_id=lid,
                    media_entries=media_entries,
                    encounters=encounters,
                )
            )
            if layer.get("kind") == "observation" and "orientation_sha256" in layer:
                for plid in layer.get("policy_layer_ids", []):
                    pl = layers.get(plid)
                    if pl and pl.get("policy_sha256") == pol["source_document_sha256"]:
                        if layer["orientation_sha256"] != pol["source_document_sha256"]:
                            violations.append(
                                {
                                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                                    "policy_id": pid,
                                    "layer_id": lid,
                                    "rule": "orientation_sha256",
                                    "message": "observation.orientation_sha256 does not match bound policy source_document_sha256",
                                }
                            )

        # Forbidden extractions: inline_audio, song_identity soft bindings, location disclosures
        forbid_ext = set(constraints.get("forbidden_extractions", []))
        rp = constraints.get("redaction_policy", {})
        coarsen_km = rp.get("location_coarsening_km")

        if "inline_audio" in forbid_ext:
            for med in media_entries:
                if med.get("status") == "embedded":
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "forbidden_extractions.inline_audio",
                            "message": f"Embedded media {med.get('id')!r} violates forbidden_extractions.inline_audio",
                        }
                    )
        if "song_identity" in forbid_ext:
            for med in media_entries:
                for sb in med.get("soft_bindings", []):
                    if _matches_keywords(str(sb.get("algorithm", "")), _EXTRACTION_KEYWORDS["song_identity"]):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "rule": "forbidden_extractions.song_identity",
                                "message": f"Media soft_binding {sb.get('algorithm')!r} violates song_identity prohibition",
                            }
                        )

        # media_policy checks (explicit [] allowlist denies ALL!)
        mp = constraints.get("media_policy", {})
        if "allowed_statuses" in mp and mp["allowed_statuses"] is not None:
            allowed_statuses = set(mp["allowed_statuses"])
            for med in media_entries:
                if med.get("status") not in allowed_statuses:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.allowed_statuses",
                            "message": f"Media {med.get('id')!r} status {med.get('status')!r} not in allowed_statuses",
                        }
                    )
        if "max_window_ms" in mp:
            for med in media_entries:
                dur = med.get("duration_ms")
                if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur > mp["max_window_ms"]:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.max_window_ms",
                            "message": f"Media {med.get('id')!r} duration {dur}ms exceeds max_window_ms {mp['max_window_ms']}ms",
                        }
                    )
        if mp.get("quiet_hours_utc"):
            if captured_media_ids:
                for enc in encounters:
                    ts = enc.get("occurred_at") or enc.get("created_at")
                    if ts and _in_quiet_hours(ts, mp["quiet_hours_utc"]):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "rule": "media_policy.quiet_hours_utc",
                                "message": f"Captured media timestamp {ts} falls within quiet_hours_utc",
                            }
                        )
        # Scoped speech screening (#5)
        if mp.get("require_speech_free") is True:
            qualifying_outcomes = [
                ro
                for glid in linked_gov_lids
                for ro in layers[glid].get("rule_outcomes", [])
                if ro.get("outcome") == "screened_negative"
                and ro.get("gate") == "input"
                and _is_speech_screening_rule(str(ro.get("rule_id", "")))
            ]
            if captured_media_ids:
                covered_ids = {
                    mid
                    for ro in qualifying_outcomes
                    for mid in (ro.get("target_media_ids") or ())
                }
                missing_ids = sorted(captured_media_ids - covered_ids)
                if missing_ids:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.require_speech_free",
                            "message": (
                                "require_speech_free requires a governing policy_ref rule_outcome with "
                                f"outcome='screened_negative', gate='input', speech rule_id, and target_media_ids covering {missing_ids}"
                            ),
                        }
                    )
            elif observation_layers:
                obs_media_refs = {l["media_ref"] for _, l in observation_layers if "media_ref" in l}
                if not qualifying_outcomes:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.require_speech_free",
                            "message": "require_speech_free requires a governing policy_ref screened_negative input rule_outcome",
                        }
                    )
                elif obs_media_refs:
                    covered_ids = {
                        mid
                        for ro in qualifying_outcomes
                        for mid in (ro.get("target_media_ids") or ())
                    }
                    missing_refs = sorted(obs_media_refs - covered_ids)
                    if missing_refs:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "rule": "media_policy.require_speech_free",
                                "message": f"require_speech_free target_media_ids missing observed media_refs {missing_refs}",
                            }
                        )

        if mp.get("require_media_binding") is True:
            for med in media_entries:
                if med.get("status") in ("embedded", "external") and med["id"] not in bound_media_ids:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.require_media_binding",
                            "message": f"Media {med['id']!r} lacks required media_bindings claim",
                        }
                    )
        if mp.get("forbid_audio_previews") is True:
            for p, meta in entries.items():
                if meta.get("role") == "preview" and str(meta.get("media_type", "")).lower().startswith("audio/"):
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "rule": "media_policy.forbid_audio_previews",
                            "message": f"Audio preview {p!r} forbidden by media_policy.forbid_audio_previews",
                        }
                    )

        # redaction_policy checks (explicit [] allowlists deny ALL!)
        if "allowed_projections" in rp and rp["allowed_projections"] is not None:
            if manifest.get("projection") not in set(rp["allowed_projections"]):
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "redaction_policy.allowed_projections",
                        "message": f"Projection {manifest.get('projection')!r} not in allowed_projections",
                    }
                )
        has_allowed_aud = "allowed_audiences" in rp and rp["allowed_audiences"] is not None
        allowed_aud = set(rp.get("allowed_audiences") or [])
        denied_aud = set(rp.get("denied_audiences") or [])

        for did, disc in sorted(disclosures.items()):
            aud = disc.get("audience")
            if aud in denied_aud:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "redaction_policy.denied_audiences",
                        "message": f"Disclosure {did} targets denied audience {aud!r}",
                    }
                )
            if has_allowed_aud and aud not in allowed_aud:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "redaction_policy.allowed_audiences",
                        "message": f"Disclosure {did} targets audience {aud!r} outside allowed_audiences",
                    }
                )
            if disc.get("category") == "biometric" and "speaker_biometrics" in forbid_ext:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "forbidden_extractions.speaker_biometrics",
                        "message": f"Disclosure {did} stores forbidden biometric category",
                    }
                )
            if disc.get("category") == "transcript" and "speech_transcript" in forbid_ext:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "forbidden_extractions.speech_transcript",
                        "message": f"Disclosure {did} stores forbidden transcript category",
                    }
                )
            if disc.get("category") == "location":
                if "exact_location" in forbid_ext:
                    if _has_precise_location(
                        disc.get("payload"),
                        allow_coarsened=True,
                        min_coarsening_km=float(coarsen_km) if coarsen_km is not None else 0.001,
                        is_coord_root=True,
                    ):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "rule": "forbidden_extractions.exact_location",
                                "message": f"Location disclosure {did} carries un-coarsened precise coordinates",
                            }
                        )
                elif coarsen_km is not None and coarsen_km > 0:
                    if _has_precise_location(
                        disc.get("payload"),
                        allow_coarsened=True,
                        min_coarsening_km=float(coarsen_km),
                        is_coord_root=True,
                    ):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "rule": "redaction_policy.location_coarsening_km",
                                "message": f"Location disclosure {did} exceeds location_coarsening_km={coarsen_km} precision",
                            }
                        )

        for lid, layer in sorted(layers.items()):
            if layer.get("kind") == "governance" and layer.get("subtype") == "media_release":
                for rel in layer.get("media_releases", []):
                    if rel.get("revoked"):
                        continue
                    aud = rel.get("audience")
                    if aud in denied_aud:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "layer_id": lid,
                                "rule": "redaction_policy.denied_audiences",
                                "message": f"media_release grants denied audience {aud!r}",
                            }
                        )
                    if has_allowed_aud and aud not in allowed_aud:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "layer_id": lid,
                                "rule": "redaction_policy.allowed_audiences",
                                "message": f"media_release grants audience {aud!r} outside allowed_audiences",
                            }
                        )

        # opacity_and_silence checks (#7)
        os_cfg = constraints.get("opacity_and_silence", {})
        if os_cfg.get("require_attributed_refusal") is True:
            needs_refusal = (
                any(
                    m.get("status") in ("withheld", "absent") and m.get("absence_kind") != "non_audio"
                    for m in media_entries
                )
                or any(
                    isinstance(enc.get("media_absence"), Mapping)
                    and enc["media_absence"].get("absence_kind") == "refused"
                    for enc in encounters
                )
                or any(
                    ev.get("value_status") == "withheld"
                    for _, obs in observation_layers
                    for tier in obs.get("tiers", [])
                    for ev in tier.get("events", [])
                )
            )
            if needs_refusal and not has_refusal_or_route:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "opacity_and_silence.require_attributed_refusal",
                        "message": "Withheld/absent media or withheld event requires an attributed governance refusal or route_decision layer",
                    }
                )

        if os_cfg.get("forbid_silent_omission") is True:
            for lid, obs in observation_layers:
                for tier in obs.get("tiers", []):
                    for ev in tier.get("events", []):
                        vs = ev.get("value_status")
                        if vs is not None and vs != "known" and not ev.get("absence_reason"):
                            violations.append(
                                {
                                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                                    "policy_id": pid,
                                    "layer_id": lid,
                                    "rule": "opacity_and_silence.forbid_silent_omission",
                                    "message": f"Event {ev.get('label')!r} with value_status={vs!r} lacks absence_reason",
                                }
                            )
            has_unaccounted_omission = (
                manifest.get("projection") in ("redacted", "thin", "absent")
                and any(
                    m.get("status") == "withheld" or m.get("absence_kind") == "unavailable"
                    for m in media_entries
                )
                and not (has_projection_receipt or has_forgetting or has_refusal_or_route)
            )
            if has_unaccounted_omission:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "opacity_and_silence.forbid_silent_omission",
                        "message": "Projected archive omits media/artifacts without a projection_receipt, forgetting, or refusal layer",
                    }
                )

        if os_cfg.get("require_policy_layer_binding") is True:
            for lid, layer in sorted(layers.items()):
                if layer.get("kind") in ("observation", "derivation", "annotation"):
                    plids = set(layer.get("policy_layer_ids") or ())
                    if not (plids & linked_gov_lids):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "layer_id": lid,
                                "rule": "opacity_and_silence.require_policy_layer_binding",
                                "message": f"{layer['kind']} layer {lid} must declare policy_layer_ids referencing governing policy_ref",
                            }
                        )

        # custody_policy checks
        cu = constraints.get("custody_policy", {})
        if cu.get("require_signed_governance") is True:
            for lid, layer in sorted(layers.items()):
                if layer.get("kind") == "governance" and lid not in verified_set:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "layer_id": lid,
                            "rule": "custody_policy.require_signed_governance",
                            "message": f"Governance layer {lid} lacks verified signature",
                        }
                    )
        if cu.get("require_signed_observations") is True:
            for lid, layer in sorted(layers.items()):
                if layer.get("kind") == "observation" and lid not in verified_set:
                    violations.append(
                        {
                            "code": E.AUDITUM_E_POLICY_VIOLATION,
                            "policy_id": pid,
                            "layer_id": lid,
                            "rule": "custody_policy.require_signed_observations",
                            "message": f"Observation layer {lid} lacks verified signature",
                        }
                    )
        if cu.get("require_snapshot_attestation") is True and not current_snapshot:
            violations.append(
                {
                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                    "policy_id": pid,
                    "rule": "custody_policy.require_snapshot_attestation",
                    "message": "Policy requires a signed current snapshot_attestation head",
                }
            )
        if cu.get("require_timestamps") is True:
            if not sig_list or any(not sig.get("timestamps") for sig in sig_list):
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "custody_policy.require_timestamps",
                        "message": "Policy requires timestamp tokens on signatures",
                    }
                )

    if violations:
        status = "non_conformant"
    elif checked_policies and not unverified_external:
        status = "conformant"
    elif checked_policies and unverified_external:
        status = "partial"
    elif not checked_policies and unverified_external:
        status = "unverified_external_policy"
    else:
        status = "none"

    return {
        "status": status,
        "policy_count": len(checked_policies),
        "checked_policies": checked_policies,
        "violations": violations,
        "unverified_external_policies": unverified_external,
    }
