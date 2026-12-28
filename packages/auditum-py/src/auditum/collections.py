"""Tier 2 composable collections (auditum.collection/1): constellations, session weaves, and listening scores."""

from __future__ import annotations

from typing import Any, Mapping

from . import errors as E
from .errors import AuditumError
from .manifest import require
from .schema import validate

ABSENT_MEMBER_STATUSES = frozenset({"forgotten", "withheld", "unavailable"})


def validate_collection(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an auditum.collection/1 object against schema and semantic rules."""
    if not isinstance(doc, Mapping):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Collection must be an object")
    obj = dict(doc)
    validate(obj, "collection", E.AUDITUM_E_INVALID_MANIFEST)

    policy = obj.get("missing_member_policy", "surface_absence")
    member_ids: set[str] = set()
    for member in obj["members"]:
        gid = member["genesis_id"]
        member_ids.add(gid)
        status = member.get("status", "present")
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
    """
    validate_collection(collection)
    tracks = collection.get("score_tracks", [])
    has_solo_sound = any(t.get("kind") == "sound" and t.get("solo") for t in tracks)

    active_coded_silence: list[dict[str, Any]] = []
    active_sound_all: list[dict[str, Any]] = []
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
                active_sound_all.append(item)
            elif kind == "listening":
                if not muted:
                    active_listening.append(item)
            elif kind == "text":
                if not muted:
                    active_text.append(item)

    sound_overridden = any(c.get("overrides_sound", True) for c in active_coded_silence)
    audible_sound = [] if sound_overridden else active_sound_all
    return {
        "time_ms": time_ms,
        "coded_silence_active": bool(active_coded_silence),
        "sound_overridden_by_coded_silence": sound_overridden,
        "audible_sound_cues": audible_sound,
        "suppressed_sound_cues": active_sound_all if sound_overridden else [],
        "listening_cues": active_listening,
        "text_cues": active_text,
        "coded_silence_cues": active_coded_silence,
    }
