"""Tier 2 composable collections (auditum.collection/1): constellations, session weaves, and listening scores."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

from . import errors as E
from .errors import AuditumError
from .jcs import canonicalize_bytes
from .manifest import require, safe_resolver
from .schema import validate
from .sign import sign_canonical_bytes, validate_signature_structure, verify_signature_object

ABSENT_MEMBER_STATUSES = frozenset({"forgotten", "withheld", "unavailable"})


def sign_collection(
    doc: Mapping[str, Any],
    raw_private_key: bytes,
    *,
    signed_at: str | None = None,
    signer_label: str | None = None,
    signer_uri: str | None = None,
    purpose: str | None = None,
    timestamps: list[dict[str, Any]] | None = None,
    ext: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a copy of an auditum.collection/1 document with an Ed25519 signature over its unsigned JCS bytes."""
    unsigned = {k: v for k, v in doc.items() if k != "signature"}
    validate_collection(unsigned, verify_signatures=False)
    sig_obj, _ = sign_canonical_bytes(
        canonicalize_bytes(unsigned),
        raw_private_key,
        signed_at=signed_at,
        signer_label=signer_label,
        signer_uri=signer_uri,
        purpose=purpose,
        timestamps=timestamps,
        ext=ext,
    )
    signed = dict(unsigned)
    signed["signature"] = sig_obj
    return signed


def validate_collection(doc: Mapping[str, Any], *, verify_signatures: bool = True) -> dict[str, Any]:
    """Validate an auditum.collection/1 object against schema, semantic, and signature-binding rules."""
    if not isinstance(doc, Mapping):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Collection must be an object")
    obj = dict(doc)
    validate(obj, "collection", E.AUDITUM_E_INVALID_MANIFEST)

    policy = obj.get("missing_member_policy", "surface_absence")
    seen_children: set[str] = set()
    for child in obj.get("child_collections", []):
        cid = child["collection_id"]
        require(cid not in seen_children, E.AUDITUM_E_INVALID_MANIFEST, "Duplicate child collection_id")
        seen_children.add(cid)
        if "resolver_uri" in child:
            require(
                safe_resolver(child["resolver_uri"], child.get("sha256")),
                E.AUDITUM_E_INVALID_MANIFEST,
                "Unsafe child collection resolver_uri",
            )
    if "signature" in obj:
        sig = obj["signature"]
        validate_signature_structure(sig)
        unsigned_bytes = canonicalize_bytes({k: v for k, v in obj.items() if k != "signature"})
        expected_target = f"sha256:{hashlib.sha256(unsigned_bytes).hexdigest()}"
        require(
            sig["target_layer_id"] == expected_target,
            E.AUDITUM_E_INVALID_SIGNATURE,
            f"Collection signature target_layer_id {sig['target_layer_id']} does not match collection digest {expected_target}",
        )
        if verify_signatures:
            verify_signature_object(sig, unsigned_bytes)
    member_ids: set[str] = set()
    member_meta: dict[str, tuple[str, str | None]] = {}
    for member in obj["members"]:
        gid = member["genesis_id"]
        status = member.get("status", "present")
        reason = member.get("absence_reason")
        if gid in member_meta:
            prev_status, prev_reason = member_meta[gid]
            require(
                prev_status == status,
                E.AUDITUM_E_INVALID_MANIFEST,
                f"Member {gid} declares conflicting statuses",
            )
            require(
                prev_reason == reason,
                E.AUDITUM_E_INVALID_MANIFEST,
                f"Member {gid} declares conflicting absence reasons",
            )
        member_meta[gid] = (status, reason)
        member_ids.add(gid)
        if policy == "fail_closed":
            require(
                status == "present",
                E.AUDITUM_E_INVALID_MANIFEST,
                f"Member {gid} is {status} under fail_closed policy",
            )

    for tie in obj.get("ties", []):
        require(
            tie["from_genesis_id"] in member_ids and tie["to_genesis_id"] in member_ids,
            E.AUDITUM_E_INVALID_MANIFEST,
            "Collection tie references undeclared member",
        )
        for key in ("from_time_range_ms", "to_time_range_ms"):
            pair = tie.get(key)
            require(not pair or pair[0] <= pair[1], E.AUDITUM_E_INVALID_MANIFEST, "Reversed tie range")

    for move in obj.get("moves", []):
        gid = move.get("genesis_id")
        if gid is not None:
            require(
                gid in member_ids,
                E.AUDITUM_E_INVALID_MANIFEST,
                "Collection move references undeclared member",
            )

    seen_tracks: set[str] = set()
    for track in obj.get("score_tracks", []):
        tid = track["track_id"]
        require(tid not in seen_tracks, E.AUDITUM_E_INVALID_MANIFEST, "Duplicate score track_id")
        seen_tracks.add(tid)
        seen_cues: set[str] = set()
        for cue in track["cues"]:
            cid = cue["cue_id"]
            require(cid not in seen_cues, E.AUDITUM_E_INVALID_MANIFEST, "Duplicate cue_id in track")
            seen_cues.add(cid)
            require(cue["start_ms"] <= cue["end_ms"], E.AUDITUM_E_INVALID_MANIFEST, "Reversed cue interval")
            if "source_start_ms" in cue and "source_end_ms" in cue:
                require(
                    cue["source_start_ms"] <= cue["source_end_ms"],
                    E.AUDITUM_E_INVALID_MANIFEST,
                    "Reversed cue source interval",
                )
            mgid = cue.get("member_genesis_id")
            if mgid is not None:
                require(
                    mgid in member_ids,
                    E.AUDITUM_E_INVALID_MANIFEST,
                    "Score cue references undeclared member",
                )
    return obj


def score_duration_ms(collection: Mapping[str, Any]) -> float:
    """Compute exact recorded score duration across tracks/members without inventing length."""
    maximum = 0.0
    for track in collection.get("score_tracks", []):
        for cue in track.get("cues", []):
            end = float(cue.get("end_ms", 0.0))
            if end > maximum:
                maximum = end
    for member in collection.get("members", []):
        offset = float(member.get("offset_ms", 0.0))
        dur = member.get("duration_ms")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool):
            end = offset + float(dur)
            if end > maximum:
                maximum = end
    return maximum


def evaluate_score_at_time(collection: Mapping[str, Any], time_ms: float) -> dict[str, Any]:
    """Evaluate active sound, listening, text, and coded-silence cues at time_ms.

    Coded-silence intervals with ``overrides_sound`` (default ``True``) suppress
    overlapping sound cues without skipping continuous playhead time.
    Sound cues referencing forgotten, withheld, or unavailable members are never
    returned as audible and are surfaced separately in ``absent_sound_cues``.
    """
    validate_collection(collection)
    members_by_gid: dict[str, Mapping[str, Any]] = {
        m["genesis_id"]: m for m in collection.get("members", [])
    }
    tracks = collection.get("score_tracks", [])
    has_solo_sound = any(t.get("kind") == "sound" and t.get("solo") for t in tracks)

    active_coded_silence: list[dict[str, Any]] = []
    active_sound_present: list[dict[str, Any]] = []
    active_sound_absent: list[dict[str, Any]] = []
    active_listening: list[dict[str, Any]] = []
    active_text: list[dict[str, Any]] = []

    for track in tracks:
        kind = track["kind"]
        tid = track["track_id"]
        muted = bool(track.get("mute"))
        solo = bool(track.get("solo"))
        for cue in track["cues"]:
            if not (cue["start_ms"] <= time_ms < cue["end_ms"]):
                continue
            item = {"track_id": tid, **cue}
            if kind == "coded_silence":
                if not muted:
                    active_coded_silence.append(item)
            elif kind == "sound":
                if muted or (has_solo_sound and not solo):
                    continue
                mgid = cue.get("member_genesis_id")
                member = members_by_gid.get(mgid) if mgid is not None else None
                status = member.get("status", "present") if member is not None else "present"
                if status in ABSENT_MEMBER_STATUSES:
                    absent_item = {
                        **item,
                        "member_status": status,
                        "absence_reason": cue.get("absence_reason") or member.get("absence_reason"),
                    }
                    active_sound_absent.append(absent_item)
                else:
                    active_sound_present.append(item)
            elif kind == "listening":
                if not muted:
                    active_listening.append(item)
            elif kind == "text":
                if not muted:
                    active_text.append(item)

    sound_overridden = any(c.get("overrides_sound", True) for c in active_coded_silence)
    audible_sound = [] if sound_overridden else active_sound_present
    return {
        "time_ms": time_ms,
        "coded_silence_active": bool(active_coded_silence),
        "sound_overridden_by_coded_silence": sound_overridden,
        "audible_sound_cues": audible_sound,
        "suppressed_sound_cues": active_sound_present if sound_overridden else [],
        "absent_sound_cues": active_sound_absent,
        "listening_cues": active_listening,
        "text_cues": active_text,
        "coded_silence_cues": active_coded_silence,
    }
