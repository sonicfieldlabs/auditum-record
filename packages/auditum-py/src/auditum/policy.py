"""Deterministic listening-policy compiler (auditum.policy/1) and conformance enforcer."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import errors as E
from .errors import AuditumError
from .jcs import parse_json_strict, sha256_jcs_hex
from .markdown import RULES as PROSE_SUPPRESSION_RULES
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
_FENCE_OPEN_RE = re.compile(r"^```(auditum-policy-v1|listening-controls-v1)[ \t]*\r?$")
_FENCE_CLOSE_RE = re.compile(r"^```[ \t]*\r?$")
_COORD_RE = re.compile(r"(?:^|[^0-9.-])-?(?:[0-8]?[0-9]\.[0-9]{3,}|90\.0+)\s*,\s*-?(?:1?[0-7]?[0-9]\.[0-9]{3,}|180\.0+)")
_ABSENT_VALUE_STATUSES = frozenset(("unknown", "withheld", "unavailable", "not_applicable"))

_EXTRACTION_KEYWORDS: dict[str, tuple[str, ...]] = {
    "speech_transcript": ("transcript", "speech_transcript", "verbatim_speech", "utterance", "asr_text"),
    "speaker_identity": ("speaker_id", "speaker_identity", "speaker_name", "voiceprint_id"),
    "speaker_biometrics": ("speaker_embedding", "biometric", "voiceprint", "xvector", "ecapa", "dvector"),
    "affect": ("affect", "emotion", "sentiment", "mood"),
    "song_identity": ("song_id", "song_identity", "track_identity", "acoustid", "chromaprint", "music_fingerprint"),
    "exact_location": ("exact_location", "gps", "latitude", "longitude", "coordinates"),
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


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "":
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if s.startswith('"'):
            return parse_json_strict(s.encode("utf-8"))
        return s[1:-1].replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        try:
            return parse_json_strict(s.encode("utf-8"))
        except AuditumError:
            return [_parse_scalar(part) for part in _split_inline_csv(inner)]
    if s.startswith("{") and s.endswith("}"):
        try:
            return parse_json_strict(s.encode("utf-8"))
        except AuditumError:
            inner = s[1:-1].strip()
            out: dict[str, Any] = {}
            if inner:
                for part in _split_inline_csv(inner):
                    if ":" not in part:
                        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Invalid inline mapping item: {part!r}")
                    k, v = part.split(":", 1)
                    out[str(_parse_scalar(k))] = _parse_scalar(v)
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
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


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
                raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Unexpected list indentation near {text!r}")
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
                    item_obj[key] = _parse_scalar(vraw)
                elif idx < len(lines) and lines[idx][0] > indent + 2:
                    item_obj[key], idx = _parse_yaml_block(lines, idx, lines[idx][0])
                else:
                    item_obj[key] = None
                if idx < len(lines) and lines[idx][0] > indent:
                    more, idx = _parse_yaml_block(lines, idx, lines[idx][0])
                    if not isinstance(more, dict):
                        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Expected mapping continuation in list item")
                    item_obj.update(more)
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
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Unexpected mapping indentation near {text!r}")
        if ":" not in text:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Expected key: value line, got {text!r}")
        key, _, vraw = text.partition(":")
        key = key.strip()
        if not key:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Empty key in policy control block")
        if key in mapping:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, f"Duplicate key {key!r} in policy control block")
        vraw = vraw.strip()
        idx += 1
        if vraw:
            mapping[key] = _parse_scalar(vraw)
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
        parsed = parse_json_strict(stripped.encode("utf-8"))
        if not isinstance(parsed, dict):
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Policy control JSON block must be an object")
        return parsed
    tokenized: list[tuple[int, str]] = []
    for raw_line in block_text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Tabs are not permitted for indentation in policy blocks")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokenized.append((indent, cleaned.strip()))
    if not tokenized:
        return {}
    result, next_idx = _parse_yaml_block(tokenized, 0, tokenized[0][0])
    if next_idx != len(tokenized) or not isinstance(result, dict):
        raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, "Policy control block must parse to a top-level object")
    return result


def _normalize_constraints(raw_cfg: Mapping[str, Any], grammar: str) -> tuple[str | None, str | None, dict[str, Any]]:
    pid = raw_cfg.get("policy_id") or raw_cfg.get("id") or raw_cfg.get("profile_id")
    pver = raw_cfg.get("policy_version") or raw_cfg.get("version")
    src = raw_cfg.get("constraints") if isinstance(raw_cfg.get("constraints"), Mapping) else raw_cfg
    constraints: dict[str, Any] = {}

    # 1. listening_modes
    lm: dict[str, Any] = {}
    raw_lm = src.get("listening_modes") if "listening_modes" in src else src.get("modes")
    if isinstance(raw_lm, Mapping):
        if "allow" in raw_lm:
            lm["allow"] = list(raw_lm["allow"])
        if "deny" in raw_lm:
            lm["deny"] = list(raw_lm["deny"])
    elif isinstance(raw_lm, list):
        lm["allow"] = list(raw_lm)
    for ak in ("allow_modes", "allowed_modes"):
        if ak in src and isinstance(src[ak], list):
            lm["allow"] = list(src[ak])
    for dk in ("deny_modes", "denied_modes"):
        if dk in src and isinstance(src[dk], list):
            lm["deny"] = list(src[dk])
    if lm:
        constraints["listening_modes"] = lm

    # 2. claim_permissions
    raw_cp = src.get("claim_permissions") if "claim_permissions" in src else src.get("claims")
    if isinstance(raw_cp, Mapping):
        constraints["claim_permissions"] = dict(raw_cp)

    # 3. forbidden_extractions
    for fk in ("forbidden_extractions", "forbid", "forbidden", "never_extract"):
        if fk in src and isinstance(src[fk], list):
            constraints["forbidden_extractions"] = list(src[fk])
            break

    # 4. denied_tier_names
    for tk in ("denied_tier_names", "denied_tiers"):
        if tk in src and isinstance(src[tk], list):
            constraints["denied_tier_names"] = list(src[tk])
            break

    # 5. media_policy
    raw_mp = src.get("media_policy") if "media_policy" in src else src.get("media")
    if isinstance(raw_mp, Mapping):
        mp: dict[str, Any] = {}
        for k in (
            "allowed_statuses",
            "max_window_ms",
            "quiet_hours_utc",
            "require_speech_free",
            "require_media_binding",
            "forbid_audio_previews",
        ):
            if k in raw_mp:
                mp[k] = raw_mp[k]
        if raw_mp.get("retain_audio") is False and "allowed_statuses" not in mp:
            mp["allowed_statuses"] = ["ephemeral_local", "withheld", "absent"]
        if "speech_free" in raw_mp and "require_speech_free" not in mp:
            mp["require_speech_free"] = bool(raw_mp["speech_free"])
        if mp:
            constraints["media_policy"] = mp

    # 6. feature_policy
    raw_fp = src.get("feature_policy") if "feature_policy" in src else src.get("features")
    if isinstance(raw_fp, Mapping):
        fp: dict[str, Any] = {}
        for k in (
            "max_reidentification_risk",
            "denied_feature_kinds",
            "max_embedding_dimensions",
            "allowed_embedding_spaces_sha256",
            "forbid_reconstructable_features",
            "allow_low_res_spectral",
        ):
            if k in raw_fp:
                fp[k] = raw_fp[k]
        if fp:
            constraints["feature_policy"] = fp

    # 7. redaction_policy
    raw_rp = src.get("redaction_policy") if "redaction_policy" in src else src.get("redaction")
    if isinstance(raw_rp, Mapping):
        rp: dict[str, Any] = {}
        for k in (
            "forbid_public_prose",
            "isolate_categories",
            "location_coarsening_km",
            "allowed_projections",
            "allowed_audiences",
            "denied_audiences",
        ):
            if k in raw_rp:
                rp[k] = raw_rp[k]
        if raw_rp.get("no_untyped_prose") is True and "forbid_public_prose" not in rp:
            rp["forbid_public_prose"] = True
        if rp:
            constraints["redaction_policy"] = rp

    # 8. opacity_and_silence
    raw_os = src.get("opacity_and_silence") if "opacity_and_silence" in src else src.get("opacity")
    if isinstance(raw_os, Mapping):
        os_obj: dict[str, Any] = {}
        for k in (
            "forbid_policy_prose_in_public_layers",
            "coded_silence_default_outcome",
            "require_attributed_refusal",
            "require_coded_silence_on_violation",
        ):
            if k in raw_os:
                os_obj[k] = raw_os[k]
        if os_obj:
            constraints["opacity_and_silence"] = os_obj

    # 9. custody_policy
    raw_cu = src.get("custody_policy") if "custody_policy" in src else src.get("custody")
    if isinstance(raw_cu, Mapping):
        cu: dict[str, Any] = {}
        for k in (
            "require_signed_governance",
            "require_signed_observations",
            "require_snapshot_attestation",
            "require_timestamps",
        ):
            if k in raw_cu:
                cu[k] = raw_cu[k]
        if cu:
            constraints["custody_policy"] = cu

    if grammar == "auditum-policy-v1" and isinstance(raw_cfg.get("constraints"), Mapping):
        # Preserve unknown keys inside constraints so schema validation catches typos fail-closed.
        for k, v in raw_cfg["constraints"].items():
            if k not in constraints:
                constraints[k] = v

    return (str(pid) if pid is not None else None), (str(pver) if pver is not None else None), constraints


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

    Extracts exactly one top-level ```auditum-policy-v1 or ```listening-controls-v1 fence,
    hashes the raw document bytes into source_document_sha256, hashes surrounding prose into
    commitment_spans[] without ever copying personal prose into the compiled policy, and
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

    # Track exact UTF-8 byte offsets of each line.
    lines = text.splitlines(keepends=True)
    matches: list[tuple[str, int, int, str]] = []
    pos = 0
    in_other_fence = False
    active_fence: tuple[str, int, list[str]] | None = None

    for line in lines:
        line_bytes = line.encode("utf-8")
        line_start = pos
        line_end = pos + len(line_bytes)
        pos = line_end
        stripped_nl = line.rstrip("\r\n")

        if active_fence is not None:
            if _FENCE_CLOSE_RE.fullmatch(stripped_nl):
                grammar, open_start, body_lines = active_fence
                matches.append((grammar, open_start, line_end, "".join(body_lines)))
                active_fence = None
            else:
                active_fence[2].append(line)
            continue

        if in_other_fence:
            if _FENCE_CLOSE_RE.fullmatch(stripped_nl):
                in_other_fence = False
            continue

        m = _FENCE_OPEN_RE.fullmatch(stripped_nl)
        if m:
            active_fence = (m.group(1), line_start, [])
        elif stripped_nl.startswith("```"):
            in_other_fence = True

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
    parsed_pid, parsed_ver, constraints = _normalize_constraints(parsed_cfg, grammar)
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
            return pol, sha256_jcs_hex(pol)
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
            # Overnight wrap (e.g. 22:00 .. 06:00)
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
        """Gate 1 pre-capture check (quiet_hours_utc, max_window_ms, require_speech_free)."""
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
            if mp.get("require_speech_free") is True and speech_detected is True:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "media_policy.require_speech_free",
                        "message": "Speech detected under require_speech_free policy",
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
        prose_suppressed: bool = False,
    ) -> list[dict[str, Any]]:
        """Check a single layer against all loaded policies."""
        violations: list[dict[str, Any]] = []
        for pol, _ in self._entries:
            violations.extend(
                _check_layer_against_policy(
                    layer,
                    pol,
                    layer_id=layer_id,
                    prose_suppressed=prose_suppressed,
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
    prose_suppressed: bool = False,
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

    if kind == "observation":
        # listening_modes allow/deny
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
            allow_list = set(lm.get("allow", []))
            for mode_val in candidates:
                if mode_val in deny_list:
                    add("listening_modes.deny", f"Listening mode {mode_val!r} is denied by policy {pid}")
            if allow_list:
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

        # forbidden_extractions & isolate_categories
        forbid_ext = set(constraints.get("forbidden_extractions", []))
        isolate_cats = set(constraints.get("redaction_policy", {}).get("isolate_categories", []))

        if "untyped_prose" in forbid_ext and layer.get("summary") and not prose_suppressed:
            add("forbidden_extractions.untyped_prose", "Observation summary violates forbidden untyped_prose")
        if constraints.get("redaction_policy", {}).get("forbid_public_prose") is True and layer.get("summary"):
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
                if "location" in isolate_cats and (
                    _matches_keywords(elabel, _EXTRACTION_KEYWORDS["exact_location"])
                    or (isinstance(ev.get("value"), str) and _COORD_RE.search(ev["value"]))
                ):
                    add("redaction_policy.isolate_categories.location", f"Event {elabel!r} leaks exact location into public tier")
                if "untyped_prose" in forbid_ext and ev.get("notes") and not prose_suppressed:
                    add("forbidden_extractions.untyped_prose", f"Event {elabel!r} notes violate untyped_prose prohibition")

        # media_policy.max_window_ms on input_rendition
        mp = constraints.get("media_policy", {})
        rend = layer.get("input_rendition")
        if isinstance(rend, Mapping) and "max_window_ms" in mp:
            if "start_ms" in rend and "end_ms" in rend:
                span = float(rend["end_ms"]) - float(rend["start_ms"])
                if span > mp["max_window_ms"]:
                    add(
                        "media_policy.max_window_ms",
                        f"input_rendition window {span}ms exceeds max_window_ms {mp['max_window_ms']}ms",
                    )

        # feature_policy + feature-level forbidden_extractions
        fp = constraints.get("feature_policy", {})
        max_reid = fp.get("max_reidentification_risk")
        denied_kinds = set(fp.get("denied_feature_kinds", []))
        max_dims = fp.get("max_embedding_dimensions")
        allowed_spaces = set(fp.get("allowed_embedding_spaces_sha256", []))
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
                if allowed_spaces:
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
        forbid_ext = set(constraints.get("forbidden_extractions", []))
        if "untyped_prose" in forbid_ext and layer.get("note") and not prose_suppressed:
            add("forbidden_extractions.untyped_prose", "Annotation note violates untyped_prose prohibition")
        if constraints.get("redaction_policy", {}).get("forbid_public_prose") is True and layer.get("note"):
            add("redaction_policy.forbid_public_prose", "Public annotation note forbidden by redaction_policy")

    elif kind == "encounter":
        forbid_ext = set(constraints.get("forbidden_extractions", []))
        env = layer.get("environment") if isinstance(layer.get("environment"), Mapping) else {}
        if "exact_location" in forbid_ext or "location" in set(
            constraints.get("redaction_policy", {}).get("isolate_categories", [])
        ):
            for field_val in env.values():
                if isinstance(field_val, str) and _COORD_RE.search(field_val):
                    add(
                        "forbidden_extractions.exact_location",
                        "Public encounter.environment contains exact coordinate pair",
                    )

    return violations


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

    Returns a structured dict:
      {status, policy_count, checked_policies, violations, unverified_external_policies}.
    """
    verified_set = set(verified_targets)
    sig_list = list(signatures)

    # Index Mode A external policies and Mode B self-contained policy_constraints disclosures.
    by_source_sha: dict[str, tuple[dict[str, Any], str, str]] = {}
    by_profile_sha: dict[str, tuple[dict[str, Any], str, str]] = {}
    active_policies: dict[str, tuple[dict[str, Any], str, str]] = {}

    for item in policies:
        pol, prof_sha = _coerce_policy(item)
        entry = (pol, prof_sha, "external")
        by_source_sha[pol["source_document_sha256"]] = entry
        by_profile_sha[prof_sha] = entry
        active_policies[prof_sha] = entry

    for did, disc in sorted(disclosures.items()):
        if disc.get("category") == "policy_constraints":
            pol = validate_policy(disc["payload"])
            prof_sha = sha256_jcs_hex(pol)
            entry = (pol, prof_sha, "disclosure")
            by_source_sha.setdefault(pol["source_document_sha256"], entry)
            by_profile_sha.setdefault(prof_sha, entry)
            active_policies[prof_sha] = entry

    violations: list[dict[str, Any]] = []
    unverified_external: list[dict[str, Any]] = []

    # Check whether prose suppression rule is active in the archive.
    prose_suppressed = False
    has_screened_negative = False
    has_refusal_or_route = False
    bound_media_ids: set[str] = set()
    for lid, layer in sorted(layers.items()):
        for b in layer.get("media_bindings", []):
            if isinstance(b, Mapping) and "media_id" in b:
                bound_media_ids.add(b["media_id"])
        if layer.get("kind") == "governance":
            sub = layer.get("subtype")
            if sub in ("refusal", "route_decision"):
                has_refusal_or_route = True
            for rule in layer.get("rules_applied", []):
                if rule.strip(" \t\n\v\f\r").lower().replace("_", "-") in PROSE_SUPPRESSION_RULES:
                    prose_suppressed = True
            if sub == "policy_ref":
                for ro in layer.get("rule_outcomes", []):
                    if ro.get("outcome") == "screened_negative":
                        has_screened_negative = True
                psha = layer["policy_sha256"]
                pprof = layer.get("policy_profile_sha256")
                matched = by_profile_sha.get(pprof) if pprof else None
                if matched is None:
                    matched = by_source_sha.get(psha)
                if matched is None:
                    unverified_external.append(
                        {
                            "layer_id": lid,
                            "policy_id": layer["policy_id"],
                            "policy_sha256": psha,
                        }
                    )
                else:
                    pol, prof_sha, _mode = matched
                    if psha != pol["source_document_sha256"]:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pol["policy_id"],
                                "layer_id": lid,
                                "rule": "policy_ref.policy_sha256",
                                "message": "policy_ref.policy_sha256 does not match compiled source_document_sha256",
                            }
                        )
                    if pprof is not None and pprof != prof_sha:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pol["policy_id"],
                                "layer_id": lid,
                                "rule": "policy_ref.policy_profile_sha256",
                                "message": "policy_ref.policy_profile_sha256 does not match compiled policy JCS hash",
                            }
                        )
                    if "commitment_count" in layer and layer["commitment_count"] != len(
                        pol.get("commitment_spans", [])
                    ):
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pol["policy_id"],
                                "layer_id": lid,
                                "rule": "policy_ref.commitment_count",
                                "message": "policy_ref.commitment_count does not match compiled commitment_spans length",
                            }
                        )

    checked_policies: list[dict[str, Any]] = []
    encounters = [l for l in layers.values() if l.get("kind") == "encounter"]
    media_entries = manifest.get("media", [])
    entries = manifest.get("entries", {})

    for prof_sha in sorted(active_policies):
        pol, _, mode = active_policies[prof_sha]
        pid = pol["policy_id"]
        constraints = pol.get("constraints", {})
        checked_policies.append(
            {
                "policy_id": pid,
                "source_document_sha256": pol["source_document_sha256"],
                "policy_profile_sha256": prof_sha,
                "mode": mode,
            }
        )

        # Check every layer
        for lid, layer in sorted(layers.items()):
            violations.extend(
                _check_layer_against_policy(
                    layer,
                    pol,
                    layer_id=lid,
                    prose_suppressed=prose_suppressed,
                )
            )
            # Check orientation_sha256 alignment if observation references a policy_ref matching this policy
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

        # Forbidden extractions: inline_audio & song_identity soft bindings
        forbid_ext = set(constraints.get("forbidden_extractions", []))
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

        # media_policy checks
        mp = constraints.get("media_policy", {})
        allowed_statuses = set(mp.get("allowed_statuses", []))
        if allowed_statuses:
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
            has_captured_media = any(m.get("status") in ("embedded", "external") for m in media_entries)
            if has_captured_media:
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
        if mp.get("require_speech_free") is True:
            has_audio_or_obs = any(m.get("status") in ("embedded", "external") for m in media_entries) or any(
                l.get("kind") == "observation" for l in layers.values()
            )
            if has_audio_or_obs and not has_screened_negative and not has_refusal_or_route:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "media_policy.require_speech_free",
                        "message": "require_speech_free requires a policy_ref rule_outcome 'screened_negative' or refusal/route_decision",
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

        # redaction_policy checks
        rp = constraints.get("redaction_policy", {})
        allowed_proj = set(rp.get("allowed_projections", []))
        if allowed_proj and manifest.get("projection") not in allowed_proj:
            violations.append(
                {
                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                    "policy_id": pid,
                    "rule": "redaction_policy.allowed_projections",
                    "message": f"Projection {manifest.get('projection')!r} not in allowed_projections",
                }
            )
        allowed_aud = set(rp.get("allowed_audiences", []))
        denied_aud = set(rp.get("denied_audiences", []))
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
            if allowed_aud and aud not in allowed_aud:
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
                    if allowed_aud and aud not in allowed_aud:
                        violations.append(
                            {
                                "code": E.AUDITUM_E_POLICY_VIOLATION,
                                "policy_id": pid,
                                "layer_id": lid,
                                "rule": "redaction_policy.allowed_audiences",
                                "message": f"media_release grants audience {aud!r} outside allowed_audiences",
                            }
                        )

        # opacity_and_silence checks
        os_cfg = constraints.get("opacity_and_silence", {})
        if os_cfg.get("require_attributed_refusal") is True:
            if any(m.get("absence_kind") == "refused" for m in media_entries) and not has_refusal_or_route:
                violations.append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": pid,
                        "rule": "opacity_and_silence.require_attributed_refusal",
                        "message": "Refused media requires a governance refusal or route_decision layer",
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
        status = "violated"
    elif checked_policies:
        status = "conformant"
    else:
        status = "unverified"

    return {
        "status": status,
        "policy_count": len(checked_policies),
        "checked_policies": checked_policies,
        "violations": violations,
        "unverified_external_policies": unverified_external,
    }
