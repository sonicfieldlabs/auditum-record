"""Lightweight tamper-evident sidecars, stdlib RIFF/RF64/BWF/FLAC probing, and 2-phase live capture."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import tempfile
import wave
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import errors as E
from .container import load_container
from .dag import _extract_layers, append_layer, init_bundle, pack, unpack, verify
from .errors import AuditumError
from .graph import GOV, ancestors
from .jcs import canonicalize, canonicalize_bytes, parse_json_strict
from .markdown import render_auditum_md
from .policy import PolicyEnforcer, _coerce_policy
from .sign import sign_layer_bytes

_MIME_BY_EXT = {
    ".wav": "audio/wav",
    ".rf64": "audio/wav",
    ".bwf": "audio/wav",
    ".flac": "audio/flac",
    ".opus": "audio/ogg",
    ".ogg": "audio/ogg",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aif": "audio/aiff",
    ".aiff": "audio/aiff",
    ".webm": "audio/webm",
}
_MAX_META_CHUNK = 1024 * 1024
_IXML_FIELDS = (
    "PROJECT",
    "SCENE",
    "TAKE",
    "TAPE",
    "NOTE",
    "UBITS",
    "BWF_ORIGINATOR",
    "TIMECODE_RATE",
    "TIMECODE_FLAG",
    "FILE_UID",
)


def sibling_sidecar_path(audio_path: Path | str) -> Path:
    """Return the canonical §9.3 sibling sidecar path: <audio_path>.auditum."""
    p = Path(audio_path)
    return p.with_name(p.name + ".auditum")


def _clean_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _probe_wav_riff_rf64(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "wav", "mime": "audio/wav"}
    file_size = path.stat().st_size
    ds64_data_size: int | None = None
    ds64_sample_count: int | None = None
    data_bytes: int | None = None
    block_align: int | None = None
    cues_by_id: dict[int, dict[str, Any]] = {}
    cue_order: list[int] = []
    cue_labels: dict[int, str] = {}
    info_comments: dict[str, str] = {}

    with path.open("rb") as f:
        hdr = f.read(12)
        if len(hdr) < 12 or hdr[:4] not in (b"RIFF", b"RF64") or hdr[8:12] != b"WAVE":
            return {}
        is_rf64 = hdr[:4] == b"RF64"
        if is_rf64:
            out["format"] = "rf64"

        while f.tell() + 8 <= file_size:
            chdr = f.read(8)
            if len(chdr) < 8:
                break
            cid = chdr[:4]
            csize = struct.unpack("<I", chdr[4:8])[0]
            payload_start = f.tell()

            if cid == b"ds64" and csize >= 24 and csize <= _MAX_META_CHUNK:
                body = f.read(csize)
                if len(body) >= 24:
                    _riff64, ds64_data_size, ds64_sample_count = struct.unpack("<QQQ", body[:24])
            elif cid == b"fmt " and csize >= 16 and csize <= _MAX_META_CHUNK:
                body = f.read(csize)
                if len(body) >= 16:
                    wfmt, ch, sr, _avg, blk, bits = struct.unpack("<HHIIHH", body[:16])
                    if sr > 0:
                        out["sample_rate_hz"] = sr
                    if ch > 0:
                        out["channels"] = ch
                    if bits > 0:
                        out["bit_depth"] = bits
                    if blk > 0:
                        block_align = blk
                    if wfmt == 1:
                        out["sample_format"] = "pcm_int"
                    elif wfmt == 3:
                        out["sample_format"] = "ieee_float"
                    elif wfmt == 0xFFFE and len(body) >= 40:
                        subfmt = struct.unpack("<H", body[24:26])[0]
                        if subfmt == 1:
                            out["sample_format"] = "pcm_int"
                        elif subfmt == 3:
                            out["sample_format"] = "ieee_float"
                        else:
                            out["sample_format"] = "other"
                    else:
                        out["sample_format"] = "compressed"
            elif cid == b"data":
                actual_size = ds64_data_size if (is_rf64 and csize == 0xFFFFFFFF and ds64_data_size is not None) else csize
                data_bytes = actual_size
                seek_size = actual_size + (actual_size & 1)
                f.seek(min(file_size, payload_start + seek_size))
                continue
            elif cid == b"bext" and csize >= 348 and csize <= _MAX_META_CHUNK:
                body = f.read(csize)
                if len(body) >= 348:
                    time_ref = struct.unpack("<Q", body[338:346])[0]
                    bext_ver = struct.unpack("<H", body[346:348])[0]
                    bwf: dict[str, Any] = {
                        "version": bext_ver,
                        "time_reference_samples": time_ref,
                    }
                    desc = _clean_cstr(body[0:256])
                    orig = _clean_cstr(body[256:288])
                    orig_ref = _clean_cstr(body[288:320])
                    orig_date = _clean_cstr(body[320:330])
                    orig_time = _clean_cstr(body[330:338])
                    if desc:
                        bwf["description"] = desc
                    if orig:
                        bwf["originator"] = orig
                    if orig_ref:
                        bwf["originator_reference"] = orig_ref
                    if orig_date:
                        bwf["origination_date"] = orig_date
                    if orig_time:
                        bwf["origination_time"] = orig_time
                    if len(body) > 602:
                        chist = _clean_cstr(body[602:])
                        if chist:
                            bwf["coding_history"] = chist
                    out["bwf"] = bwf
                    out["time_reference_samples"] = time_ref
            elif cid.lower() == b"ixml" and 0 < csize <= _MAX_META_CHUNK:
                raw_xml = f.read(csize).rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                upper_xml = raw_xml.upper()
                if raw_xml and "<!DOCTYPE" not in upper_xml and "<!ENTITY" not in upper_xml:
                    try:
                        root = ET.fromstring(raw_xml)
                        ixml_data: dict[str, str] = {}
                        for elem in root.iter():
                            tag = elem.tag.rsplit("}", 1)[-1].upper()
                            if tag in _IXML_FIELDS and elem.text and elem.text.strip():
                                ixml_data[tag.lower()] = elem.text.strip()
                        if ixml_data:
                            out["ixml"] = ixml_data
                    except ET.ParseError:
                        pass
            elif cid == b"cue " and csize >= 4 and csize <= _MAX_META_CHUNK:
                body = f.read(csize)
                if len(body) >= 4:
                    ncues = struct.unpack("<I", body[:4])[0]
                    for idx in range(ncues):
                        off = 4 + idx * 24
                        if off + 24 > len(body):
                            break
                        cue_id, _pos, _fcc, _cstart, _bstart, smp_off = struct.unpack(
                            "<II4sIII", body[off : off + 24]
                        )
                        cues_by_id[cue_id] = {"cue_id": cue_id, "sample_offset": smp_off}
                        cue_order.append(cue_id)
            elif cid == b"LIST" and csize >= 4 and csize <= _MAX_META_CHUNK:
                body = f.read(csize)
                if len(body) >= 4:
                    ltype = body[:4]
                    pos = 4
                    while pos + 8 <= len(body):
                        sub_id = body[pos : pos + 4]
                        sub_sz = struct.unpack("<I", body[pos + 4 : pos + 8])[0]
                        pos += 8
                        sub_data = body[pos : pos + sub_sz]
                        pos += sub_sz + (sub_sz & 1)
                        if ltype == b"adtl" and sub_id == b"labl" and len(sub_data) >= 4:
                            cid_val = struct.unpack("<I", sub_data[:4])[0]
                            lbl = _clean_cstr(sub_data[4:])
                            if lbl:
                                cue_labels[cid_val] = lbl
                        elif ltype == b"INFO":
                            key = sub_id.decode("ascii", errors="replace").strip()
                            val = _clean_cstr(sub_data)
                            if key and val:
                                info_comments[key] = val

            next_pos = payload_start + csize + (csize & 1)
            if next_pos <= payload_start:
                break
            f.seek(min(file_size, next_pos))

    if cue_order:
        cues: list[dict[str, Any]] = []
        for cid_val in cue_order:
            item = dict(cues_by_id[cid_val])
            if cid_val in cue_labels:
                item["label"] = cue_labels[cid_val]
            cues.append(item)
        out["cues"] = cues
    if info_comments:
        out["info_comments"] = info_comments

    total_samples: int | None = None
    if is_rf64 and ds64_sample_count is not None and ds64_sample_count > 0:
        total_samples = ds64_sample_count
    elif data_bytes is not None and block_align and block_align > 0:
        total_samples = data_bytes // block_align
    if total_samples is not None:
        out["total_samples"] = total_samples
        sr = out.get("sample_rate_hz")
        if sr and sr > 0:
            out["duration_ms"] = round((total_samples / float(sr)) * 1000.0, 3)

    return out


def _probe_flac(path: Path) -> dict[str, Any]:
    out: dict[str, Any] = {"format": "flac", "mime": "audio/flac", "seektable_present": False}
    file_size = path.stat().st_size
    with path.open("rb") as f:
        if f.read(4) != b"fLaC":
            return {}
        while f.tell() + 4 <= file_size:
            hdr = f.read(4)
            if len(hdr) < 4:
                break
            is_last = bool(hdr[0] & 0x80)
            btype = hdr[0] & 0x7F
            blen = int.from_bytes(hdr[1:4], "big")
            payload_start = f.tell()

            if btype == 0 and blen >= 34:
                data = f.read(34)
                if len(data) == 34:
                    bits = int.from_bytes(data[10:18], "big")
                    sr = (bits >> 44) & 0xFFFFF
                    ch = ((bits >> 41) & 0x7) + 1
                    bps = ((bits >> 36) & 0x1F) + 1
                    total_samples = bits & 0xFFFFFFFFF
                    if sr > 0:
                        out["sample_rate_hz"] = sr
                    out["channels"] = ch
                    out["bit_depth"] = bps
                    out["sample_format"] = "pcm_int"
                    if total_samples > 0:
                        out["total_samples"] = total_samples
                        if sr > 0:
                            out["duration_ms"] = round((total_samples / float(sr)) * 1000.0, 3)
                    out["audio_md5"] = data[18:34].hex()
            elif btype == 3:
                out["seektable_present"] = True
            elif btype == 4 and blen <= _MAX_META_CHUNK:
                body = f.read(blen)
                if len(body) >= 4:
                    vlen = struct.unpack("<I", body[:4])[0]
                    pos = 4 + vlen
                    comments: dict[str, str] = {}
                    if pos + 4 <= len(body):
                        count = struct.unpack("<I", body[pos : pos + 4])[0]
                        pos += 4
                        for _ in range(count):
                            if pos + 4 > len(body):
                                break
                            clen = struct.unpack("<I", body[pos : pos + 4])[0]
                            pos += 4
                            entry = body[pos : pos + clen].decode("utf-8", errors="replace")
                            pos += clen
                            if "=" in entry:
                                k, v = entry.split("=", 1)
                                comments[k.strip().upper()] = v.strip()
                    if comments:
                        out["vorbis_comments"] = comments

            f.seek(min(file_size, payload_start + blen))
            if is_last:
                break
    return out


def probe_audio_headers(audio_path: Path | str) -> dict[str, Any]:
    """Pure-stdlib RIFF/RF64/BWF (fmt, bext, iXML, cue, labl, ICMT) and FLAC (STREAMINFO) header prober."""
    src = Path(audio_path)
    if not src.is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"Audio file not found: {src}")
    with src.open("rb") as f:
        magic = f.read(12)
    if len(magic) >= 12 and magic[:4] in (b"RIFF", b"RF64") and magic[8:12] == b"WAVE":
        parsed = _probe_wav_riff_rf64(src)
        if parsed:
            return parsed
    if magic[:4] == b"fLaC":
        parsed = _probe_flac(src)
        if parsed:
            return parsed
    # Fallback to Python wave module if non-standard WAV header
    resolved_mime = _MIME_BY_EXT.get(src.suffix.lower(), "application/octet-stream")
    out: dict[str, Any] = {"format": src.suffix.lstrip(".").lower() or "unknown", "mime": resolved_mime}
    if resolved_mime == "audio/wav":
        try:
            with wave.open(str(src), "rb") as w:
                sr = w.getframerate()
                ch = w.getnchannels()
                nf = w.getnframes()
                sw = w.getsampwidth()
                if sr > 0:
                    out["sample_rate_hz"] = sr
                    out["duration_ms"] = round((nf / sr) * 1000.0, 3)
                if ch > 0:
                    out["channels"] = ch
                if sw > 0:
                    out["bit_depth"] = sw * 8
                    out["sample_format"] = "pcm_int"
        except (wave.Error, OSError, EOFError):
            pass
    return out


def _probe_audio_meta(audio_path: Path, mime: str) -> dict[str, Any]:
    try:
        probed = probe_audio_headers(audio_path)
    except AuditumError:
        return {}
    meta: dict[str, Any] = {}
    for key in ("sample_rate_hz", "channels", "duration_ms", "time_reference_samples", "seektable_present"):
        if key in probed:
            meta[key] = probed[key]
    return meta


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def create_sidecar(
    audio_path: Path | str,
    output_path: Path | str,
    *,
    subject: str,
    media_id: str = "m0",
    mime: str | None = None,
    role: str | None = None,
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    profiles: Sequence[str] = (),
    logical_ids: Sequence[str] = (),
    capture_apparatus: dict[str, Any] | None = None,
    include_media_bindings: bool = False,
    include_markdown: bool = True,
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any], str]:
    """Create a lightweight external-binding .auditum sidecar with zero audio duplication.

    Uses a content-addressed ``cas:sha256:<hex>`` resolver so no local filesystem
    paths leak into public archive metadata.
    """
    src = Path(audio_path)
    if not src.is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"Audio file not found: {src}")
    out = Path(output_path)
    if out.exists() and not overwrite:
        raise AuditumError(E.AUDITUM_E_TARGET_EXISTS, f"Output already exists: {out}")

    digest, size = _sha256_file(src)
    resolved_mime = mime or _MIME_BY_EXT.get(src.suffix.lower(), "application/octet-stream")
    probed = _probe_audio_meta(src, resolved_mime)
    media_entry: dict[str, Any] = {
        "id": media_id,
        "status": "external",
        "sha256": digest,
        "bytes": size,
        "mime": resolved_mime,
        "resolvers": [f"cas:sha256:{digest}"],
        **probed,
    }
    if role is not None:
        media_entry["role"] = role

    bindings = (
        [{"media_id": media_id, "sha256": digest, "byte_length": size, "mime_type": resolved_mime}]
        if include_media_bindings
        else None
    )

    with tempfile.TemporaryDirectory(prefix="auditum-sidecar-") as tmp:
        bundle_dir = Path(tmp) / "sidecar.auditum.d"
        bundle_dir, manifest, genesis_id = init_bundle(
            bundle_dir,
            subject=subject,
            created_at=created_at,
            occurred_at=occurred_at,
            time_zone=time_zone,
            projection="thin",
            profiles=list(profiles),
            logical_ids=list(logical_ids),
            media_entries=[media_entry],
            media_bindings=bindings,
            capture_apparatus=capture_apparatus,
            include_markdown=include_markdown,
            overwrite=True,
        )
        pack(bundle_dir, out, overwrite=overwrite)
    return out, manifest, genesis_id


def create_sidecar_from_manifest(
    media_items: Sequence[Mapping[str, Any]],
    output_path: Path | str,
    *,
    subject: str,
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    profiles: Sequence[str] = (),
    logical_ids: Sequence[str] = (),
    capture_apparatus: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    include_media_bindings: bool = True,
    policy_ref: Mapping[str, Any] | None = None,
    policy_authority: str = "archive-policy",
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any], str]:
    """Create a multi-media institutional .auditum sidecar from pre-computed fixity digests (zero disk re-hash)."""
    if not media_items:
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, "media_items must be non-empty")
    out = Path(output_path)
    if out.exists() and not overwrite:
        raise AuditumError(E.AUDITUM_E_TARGET_EXISTS, f"Output already exists: {out}")

    media_entries: list[dict[str, Any]] = []
    media_bindings: list[dict[str, Any]] = []
    for idx, item in enumerate(media_items):
        if not isinstance(item, Mapping):
            raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, "Each media_item must be a mapping")
        for req_key in ("sha256", "bytes", "mime"):
            if req_key not in item:
                raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"media_item missing required {req_key!r}")
        mid = str(item.get("id", f"m{idx}"))
        sha = str(item["sha256"])
        entry: dict[str, Any] = {
            "id": mid,
            "status": "external",
            "sha256": sha,
            "bytes": item["bytes"],
            "mime": item["mime"],
            "resolvers": list(item["resolvers"]) if item.get("resolvers") else [f"cas:sha256:{sha}"],
        }
        for opt_key in (
            "role",
            "duration_ms",
            "sample_rate_hz",
            "channels",
            "time_reference_samples",
            "seektable_present",
            "soft_bindings",
            "note",
            "ext",
        ):
            if opt_key in item and item[opt_key] is not None:
                entry[opt_key] = item[opt_key]
        media_entries.append(entry)
        media_bindings.append(
            {
                "media_id": mid,
                "sha256": sha,
                "byte_length": item["bytes"],
                "mime_type": item["mime"],
            }
        )

    prof_list = list(profiles)
    if policy_ref is not None or signing_private_key is not None:
        if GOV not in prof_list:
            prof_list.append(GOV)

    with tempfile.TemporaryDirectory(prefix="auditum-sidecar-mf-") as tmp:
        bundle_dir = Path(tmp) / "sidecar.auditum.d"
        bundle_dir, manifest, genesis_id = init_bundle(
            bundle_dir,
            subject=subject,
            created_at=created_at,
            occurred_at=occurred_at,
            time_zone=time_zone,
            projection="thin",
            profiles=prof_list,
            logical_ids=list(logical_ids),
            media_entries=media_entries,
            media_bindings=media_bindings if include_media_bindings else None,
            capture_apparatus=capture_apparatus,
            environment=environment,
            include_markdown=include_markdown,
            overwrite=True,
        )
        if signing_private_key is not None:
            enc_path = bundle_dir / "layers" / "sha256" / f"{genesis_id[7:]}.json"
            sig_rel, _sobj, sig_bytes = sign_layer_bytes(
                enc_path.read_bytes(),
                signing_private_key,
                signed_at=created_at,
                signer_label=signer_label,
                purpose="custody",
            )
            spath = bundle_dir / sig_rel
            spath.parent.mkdir(parents=True, exist_ok=True)
            spath.write_bytes(sig_bytes)
            os.chmod(spath, 0o644)
            from .dag import _sync_bundle_metadata

            manifest = _sync_bundle_metadata(bundle_dir, manifest, include_markdown=include_markdown)

        if policy_ref is not None:
            pol_layer: dict[str, Any] = {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": str(policy_ref.get("authority", policy_authority)),
                "policy_id": policy_ref["policy_id"],
                "policy_sha256": policy_ref["policy_sha256"],
                "content_included": False,
            }
            for opt_key in (
                "policy_profile_sha256",
                "policy_grammar",
                "commitment_count",
                "rules_applied",
                "rule_outcomes",
                "withheld",
                "note",
            ):
                if opt_key in policy_ref and policy_ref[opt_key] is not None:
                    pol_layer[opt_key] = policy_ref[opt_key]
            _plid, manifest = append_layer(
                bundle_dir,
                pol_layer,
                parent_ids=[genesis_id],
                created_at=created_at,
                signing_private_key=signing_private_key,
                signer_label=signer_label,
                signature_purpose="governance",
                include_markdown=include_markdown,
            )

        pack(bundle_dir, out, overwrite=overwrite)
    return out, manifest, genesis_id


def begin_live_capture(
    capture_dir: Path | str,
    *,
    subject: str,
    media_id: str = "m0",
    capture_apparatus: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    profiles: Sequence[str] = (),
    logical_ids: Sequence[str] = (),
    overwrite: bool = False,
) -> dict[str, Any]:
    """Phase 1 of 2-phase crash-safe live capture: stage genesis metadata and fsynced NDJSON marker log."""
    dst = Path(capture_dir)
    if dst.exists():
        if not overwrite:
            raise AuditumError(E.AUDITUM_E_TARGET_EXISTS, f"Capture staging dir already exists: {dst}")
        shutil.rmtree(dst)
    dst.mkdir(parents=True, exist_ok=True)

    ts = created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    occ = occurred_at or ts
    staging_bundle = dst / "record.auditum.d"
    _, _manifest, genesis_id = init_bundle(
        staging_bundle,
        subject=subject,
        created_at=ts,
        occurred_at=occ,
        time_zone=time_zone,
        projection="absent",
        profiles=list(profiles),
        logical_ids=list(logical_ids),
        media_entries=[
            {
                "id": media_id,
                "status": "ephemeral_local",
                "absence_kind": "not_retained",
                "attributed_to": "live-capture-in-progress",
            }
        ],
        capture_apparatus=capture_apparatus,
        environment=environment,
        include_markdown=False,
        overwrite=True,
    )

    state = {
        "subject": subject,
        "media_id": media_id,
        "created_at": ts,
        "occurred_at": occ,
        "time_zone": time_zone,
        "profiles": list(profiles),
        "logical_ids": list(logical_ids),
        "capture_apparatus": capture_apparatus or {},
        "environment": environment,
        "staging_genesis_id": genesis_id,
    }
    state_path = dst / "state.json"
    state_path.write_bytes(canonicalize_bytes(state))
    markers_path = dst / "markers.ndjson"
    markers_path.touch()
    return {
        "capture_dir": str(dst),
        "staging_genesis_id": genesis_id,
        "media_id": media_id,
        "markers_path": str(markers_path),
    }


def append_live_marker(
    capture_dir: Path | str,
    *,
    label: str,
    offset_ms: float | None = None,
    sample_offset: int | None = None,
    utc_iso: str | None = None,
    category: str | None = None,
    basis: str = "observed",
    notes: str | None = None,
    actor_id: str = "recorder:operator",
    listener_type: str = "human",
) -> dict[str, Any]:
    """Append a single fsynced cue marker line during live capture with zero audio/hash blocking."""
    dst = Path(capture_dir)
    markers_path = dst / "markers.ndjson"
    if not (dst / "state.json").is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Not an initialized live capture dir: {dst}")
    marker: dict[str, Any] = {
        "label": label,
        "basis": basis,
        "actor_id": actor_id,
        "listener_type": listener_type,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if offset_ms is not None:
        marker["offset_ms"] = offset_ms
    if sample_offset is not None:
        marker["sample_offset"] = sample_offset
    if utc_iso is not None:
        marker["utc_iso"] = utc_iso
    if category is not None:
        marker["category"] = category
    if notes is not None:
        marker["notes"] = notes

    line = (canonicalize(marker) + "\n").encode("utf-8")
    with markers_path.open("ab") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
    return marker


def seal_live_capture(
    capture_dir: Path | str,
    audio_path: Path | str,
    output_path: Path | str,
    *,
    mode: str = "sidecar",
    media_id: str | None = None,
    role: str | None = None,
    include_media_bindings: bool = True,
    policy: Any | None = None,
    policy_authority: str = "recorder-policy",
    speech_detected: bool | None = None,
    listening_mode: str | None = None,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any], str]:
    """Phase 2 of 2-phase crash-safe live capture: probe, hash, gate on policy, and seal atomically."""
    if mode not in ("sidecar", "embedded"):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid live capture seal mode: {mode!r}")
    dst = Path(capture_dir)
    state_path = dst / "state.json"
    if not state_path.is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Missing live capture state.json in {dst}")
    state = parse_json_strict(state_path.read_bytes(), path=str(state_path))
    out = Path(output_path)
    if out.exists() and not overwrite:
        raise AuditumError(E.AUDITUM_E_TARGET_EXISTS, f"Output already exists: {out}")

    src = Path(audio_path)
    if not src.is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"Audio file not found: {src}")

    mid = media_id or state.get("media_id", "m0")
    probed = probe_audio_headers(src)
    digest, size = _sha256_file(src)
    resolved_mime = probed.get("mime") or _MIME_BY_EXT.get(src.suffix.lower(), "application/octet-stream")

    apparatus = dict(state.get("capture_apparatus") or {})
    for k in ("sample_rate_hz", "channels", "bit_depth", "sample_format"):
        if k in probed and k not in apparatus:
            apparatus[k] = probed[k]

    seal_ts = created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prof_set = set(state.get("profiles") or [])

    compiled_policy: dict[str, Any] | None = None
    compiled_profile_sha: str | None = None
    gate_result: dict[str, Any] = {"allowed": True, "violations": [], "recommended_outcome": "proceed"}
    target_proj = "thin" if mode == "sidecar" else "full"
    target_status = "external" if mode == "sidecar" else "embedded"
    if policy is not None:
        compiled_policy, compiled_profile_sha = _coerce_policy(policy)
        prof_set.add(GOV)
        gate_result = PolicyEnforcer([compiled_policy]).check_input_window(
            occurred_at=state.get("occurred_at") or state.get("created_at"),
            duration_ms=probed.get("duration_ms"),
            speech_detected=speech_detected,
        )
        constraints = compiled_policy.get("constraints", {})
        mp_cfg = constraints.get("media_policy", {})
        rp_cfg = constraints.get("redaction_policy", {})
        forbid_ext = set(constraints.get("forbidden_extractions", []))
        if "allowed_statuses" in mp_cfg and mp_cfg["allowed_statuses"] is not None:
            if target_status not in set(mp_cfg["allowed_statuses"]):
                gate_result["allowed"] = False
                gate_result["violations"].append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": compiled_policy["policy_id"],
                        "rule": "media_policy.allowed_statuses",
                        "message": f"Seal mode {mode!r} produces media status {target_status!r} disallowed by policy",
                    }
                )
        if "allowed_projections" in rp_cfg and rp_cfg["allowed_projections"] is not None:
            if target_proj not in set(rp_cfg["allowed_projections"]):
                gate_result["allowed"] = False
                gate_result["violations"].append(
                    {
                        "code": E.AUDITUM_E_POLICY_VIOLATION,
                        "policy_id": compiled_policy["policy_id"],
                        "rule": "redaction_policy.allowed_projections",
                        "message": f"Seal mode {mode!r} produces projection {target_proj!r} disallowed by policy",
                    }
                )
        if mode == "embedded" and "inline_audio" in forbid_ext:
            gate_result["allowed"] = False
            gate_result["violations"].append(
                {
                    "code": E.AUDITUM_E_POLICY_VIOLATION,
                    "policy_id": compiled_policy["policy_id"],
                    "rule": "forbidden_extractions.inline_audio",
                    "message": "Embedded seal mode violates forbidden_extractions.inline_audio",
                }
            )

    if signing_private_key is not None:
        prof_set.add(GOV)

    # Read any live NDJSON markers
    markers: list[dict[str, Any]] = []
    markers_path = dst / "markers.ndjson"
    if markers_path.is_file():
        for raw_line in markers_path.read_bytes().splitlines():
            if raw_line.strip():
                markers.append(parse_json_strict(raw_line, path=str(markers_path)))

    with tempfile.TemporaryDirectory(prefix="auditum-seal-") as tmp:
        work = Path(tmp) / "sealed.auditum.d"
        if not gate_result["allowed"] and compiled_policy is not None:
            rp_cfg = compiled_policy.get("constraints", {}).get("redaction_policy", {})
            if "allowed_projections" in rp_cfg and rp_cfg["allowed_projections"] is not None:
                if "absent" not in set(rp_cfg["allowed_projections"]):
                    raise AuditumError(
                        E.AUDITUM_E_POLICY_VIOLATION,
                        (
                            f"Policy {compiled_policy['policy_id']!r} forbids refusal emission "
                            "with projection='absent' (not in redaction_policy.allowed_projections)"
                        ),
                    )
            # Emit Decision-Only Refusal .auditum without attaching audio!
            work, manifest, genesis_id = init_bundle(
                work,
                subject=state["subject"],
                created_at=state.get("created_at"),
                occurred_at=state.get("occurred_at"),
                time_zone=state.get("time_zone"),
                projection="absent",
                profiles=sorted(prof_set),
                logical_ids=list(state.get("logical_ids") or []),
                media_entries=[],
                media_absence={"absence_kind": "refused", "attributed_to": policy_authority},
                capture_apparatus=apparatus or None,
                environment=state.get("environment"),
                include_markdown=include_markdown,
                overwrite=True,
            )
            pol_layer: dict[str, Any] = {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": policy_authority,
                "policy_id": compiled_policy["policy_id"],
                "policy_sha256": compiled_policy["source_document_sha256"],
                "policy_profile_sha256": compiled_profile_sha,
                "content_included": False,
                "rule_outcomes": [
                    {
                        "rule_id": v["rule"],
                        "outcome": "refused",
                        "gate": "input_window",
                    }
                    for v in gate_result["violations"]
                ],
            }
            plid, manifest = append_layer(
                work,
                pol_layer,
                parent_ids=[genesis_id],
                created_at=seal_ts,
                signing_private_key=signing_private_key,
                signer_label=signer_label,
                signature_purpose="governance",
                include_markdown=include_markdown,
            )
            refusal_layer: dict[str, Any] = {
                "kind": "governance",
                "subtype": "refusal",
                "authority": policy_authority,
                "absence_kind": "refused",
                "attributed_to": policy_authority,
                "reason": "; ".join(v["message"] for v in gate_result["violations"]),
                "policy_sha256": compiled_policy["source_document_sha256"],
                "policy_layer_id": plid,
                "gate": "input_window",
                "control_ids": sorted({v["rule"] for v in gate_result["violations"]}),
                "content_included": False,
            }
            _rlid, manifest = append_layer(
                work,
                refusal_layer,
                parent_ids=[plid],
                created_at=seal_ts,
                signing_private_key=signing_private_key,
                signer_label=signer_label,
                signature_purpose="governance",
                include_markdown=include_markdown,
            )
            pack(work, out, overwrite=overwrite)
            return out, manifest, genesis_id

        media_entries = None
        media_files = None
        if mode == "sidecar":
            mentry: dict[str, Any] = {
                "id": mid,
                "status": "external",
                "sha256": digest,
                "bytes": size,
                "mime": resolved_mime,
                "resolvers": [f"cas:sha256:{digest}"],
            }
            for k in ("duration_ms", "sample_rate_hz", "channels", "time_reference_samples", "seektable_present"):
                if k in probed:
                    mentry[k] = probed[k]
            if role is not None:
                mentry["role"] = role
            media_entries = [mentry]
            proj = "thin"
        else:
            ext = src.suffix.lstrip(".").lower() or "bin"
            media_files = [(mid, src, ext, resolved_mime)]
            proj = "full"

        bindings = (
            [{"media_id": mid, "sha256": digest, "byte_length": size, "mime_type": resolved_mime}]
            if include_media_bindings
            else None
        )

        work, manifest, genesis_id = init_bundle(
            work,
            subject=state["subject"],
            created_at=state.get("created_at"),
            occurred_at=state.get("occurred_at"),
            time_zone=state.get("time_zone"),
            projection=proj,
            profiles=sorted(prof_set),
            logical_ids=list(state.get("logical_ids") or []),
            media_entries=media_entries,
            media_files=media_files,
            media_bindings=bindings,
            capture_apparatus=apparatus or None,
            environment=state.get("environment"),
            include_markdown=include_markdown,
            overwrite=True,
        )

        # For embedded mode, attach probed audio metadata onto the manifest media descriptor cleanly
        if mode == "embedded":
            changed = False
            for mdesc in manifest["media"]:
                if mdesc["id"] == mid:
                    for k in ("duration_ms", "sample_rate_hz", "channels", "time_reference_samples", "seektable_present"):
                        if k in probed and k not in mdesc:
                            mdesc[k] = probed[k]
                            changed = True
                    if role is not None:
                        mdesc["role"] = role
                        changed = True
            if changed:
                from .dag import _sync_bundle_metadata

                manifest = _sync_bundle_metadata(work, manifest, include_markdown=include_markdown)

        parent_tip = genesis_id
        policy_layer_id: str | None = None
        if compiled_policy is not None:
            mp_cfg = compiled_policy.get("constraints", {}).get("media_policy", {})
            outcomes = []
            if mp_cfg.get("require_speech_free") is True and speech_detected is False:
                outcomes.append(
                    {
                        "rule_id": "media_policy.require_speech_free",
                        "outcome": "screened_negative",
                        "gate": "input",
                        "target_media_ids": [mid],
                    }
                )
            pol_layer = {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": policy_authority,
                "policy_id": compiled_policy["policy_id"],
                "policy_sha256": compiled_policy["source_document_sha256"],
                "policy_profile_sha256": compiled_profile_sha,
                "content_included": False,
            }
            if outcomes:
                pol_layer["rule_outcomes"] = outcomes
            policy_layer_id, manifest = append_layer(
                work,
                pol_layer,
                parent_ids=[parent_tip],
                created_at=seal_ts,
                signing_private_key=signing_private_key,
                signer_label=signer_label,
                signature_purpose="governance",
                include_markdown=include_markdown,
            )
            parent_tip = policy_layer_id

        if markers:
            # Group live markers accurately by (listener_id, listener_type, time_basis)
            grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
            for mk in markers:
                if "sample_offset" in mk:
                    tb = "media_sample"
                elif "offset_ms" in mk:
                    tb = "media_offset_ms"
                elif "utc_iso" in mk:
                    tb = "utc_iso"
                else:
                    tb = "unanchored"
                key = (
                    str(mk.get("actor_id", "recorder:operator")),
                    str(mk.get("listener_type", "human")),
                    tb,
                )
                grouped.setdefault(key, []).append(mk)

            for (actor_id, ltype, tbasis), group_markers in grouped.items():
                events: list[dict[str, Any]] = []
                for mk in group_markers:
                    ev: dict[str, Any] = {"label": mk["label"], "basis": mk.get("basis", "observed")}
                    if tbasis == "media_sample":
                        ev["start_sample"] = int(mk["sample_offset"])
                    elif tbasis == "media_offset_ms":
                        ev["start_ms"] = mk["offset_ms"]
                    elif tbasis == "utc_iso":
                        ev["start_utc"] = mk["utc_iso"]
                    if mk.get("notes"):
                        ev["notes"] = mk["notes"]
                    events.append(ev)

                obs_layer: dict[str, Any] = {
                    "kind": "observation",
                    "listener": {"type": ltype, "id": actor_id},
                    "time_basis": tbasis,
                    "tiers": [{"name": "live_markers", "events": events}],
                }
                if tbasis in ("media_offset_ms", "media_sample"):
                    obs_layer["media_ref"] = mid
                if listening_mode is not None:
                    obs_layer["listening_mode"] = listening_mode
                if policy_layer_id is not None and compiled_policy is not None:
                    obs_layer["policy_layer_ids"] = [policy_layer_id]
                    obs_layer["orientation_sha256"] = compiled_policy["source_document_sha256"]
                parent_tip, manifest = append_layer(
                    work,
                    obs_layer,
                    parent_ids=[parent_tip],
                    created_at=seal_ts,
                    signing_private_key=signing_private_key,
                    signer_label=signer_label,
                    signature_purpose="authorship",
                    include_markdown=include_markdown,
                )

        if compiled_policy is not None:
            rep_check = verify(work, verify_signatures=signing_private_key is not None, policies=[compiled_policy])
            rep_check.raise_if_invalid()

        pack(work, out, overwrite=overwrite)
    return out, manifest, genesis_id


def verify_sidecar_media(
    auditum_path: Path | str,
    audio_path: Path | str,
    *,
    media_id: str = "m0",
    verify_signatures: bool = True,
) -> dict[str, Any]:
    """Verify both the .auditum archive and its sibling audio file digest/size."""
    report = verify(auditum_path, verify_signatures=verify_signatures)
    if not report.ok or not report.manifest:
        if report.errors:
            first = report.errors[0]
            raise AuditumError(first.code, first.message, path=first.path)
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Sidecar archive failed verification")
    target = next((m for m in report.manifest["media"] if m["id"] == media_id), None)
    if target is None:
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"Unknown media_id: {media_id}")
    if target["status"] != "external":
        raise AuditumError(
            E.AUDITUM_E_INVALID_MEDIA_ENTRY,
            f"Media {media_id} has status {target['status']}, expected external",
        )
    src = Path(audio_path)
    if not src.is_file():
        raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, f"Audio file not found: {src}")
    digest, size = _sha256_file(src)
    if digest != target["sha256"] or size != target["bytes"]:
        raise AuditumError(
            E.AUDITUM_E_DIGEST_MISMATCH,
            f"Sibling audio mismatch: expected {target['sha256']} ({target['bytes']} B), "
            f"got {digest} ({size} B)",
        )
    return {
        "ok": True,
        "genesis_id": report.manifest["genesis_id"],
        "media_id": media_id,
        "sha256": digest,
        "bytes": size,
        "mime": target["mime"],
    }


def materialize_sidecar(
    auditum_path: Path | str,
    audio_path: Path | str | Mapping[str, Path | str],
    output_path: Path | str,
    *,
    media_id: str = "m0",
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """Upgrade a verified, initially authored external sidecar .auditum into a packed archive.

    Supports either a single ``audio_path`` (for ``media_id``) or a mapping
    ``{media_id: audio_path}`` to materialize multiple external media streams in one pass.
    Embeds verified audio payloads STORED + 64B-aligned while preserving every existing
    immutable layer byte-for-byte and keeping ``spec_revision`` intact.
    """
    if isinstance(audio_path, Mapping):
        if not audio_path:
            raise AuditumError(E.AUDITUM_E_INVALID_MEDIA_ENTRY, "audio_path mapping must be non-empty")
        targets = {str(mid): Path(ap) for mid, ap in audio_path.items()}
    else:
        targets = {media_id: Path(audio_path)}

    verified_map = {
        mid: verify_sidecar_media(auditum_path, ap, media_id=mid) for mid, ap in targets.items()
    }
    out = Path(output_path)
    if out.exists() and not overwrite:
        raise AuditumError(E.AUDITUM_E_TARGET_EXISTS, f"Output already exists: {out}")

    container = load_container(auditum_path)
    layers = _extract_layers(container)
    head_ids = container.manifest.get("head_ids", [])
    if len(head_ids) == 1:
        sole_head = layers.get(head_ids[0], {})
        if sole_head.get("kind") == "governance" and sole_head.get("subtype") == "snapshot_attestation":
            raise AuditumError(
                E.AUDITUM_E_DIGEST_MISMATCH,
                "Cannot materialize sidecar whose sole head is a snapshot_attestation",
            )
    target_shas = {v["sha256"] for v in verified_map.values()}
    receipts: dict[str, dict[str, Any]] = {}
    for lid, layer in layers.items():
        if layer.get("kind") == "forgetting":
            pruned = set(layer.get("pruned_media_sha256", []))
            if pruned & target_shas:
                raise AuditumError(
                    E.AUDITUM_E_FORGETTING_INVALID,
                    f"Cannot materialize media pruned by forgetting receipt {lid}",
                )
        if layer.get("kind") == "governance" and layer.get("subtype") == "projection_receipt":
            stripped = set(layer.get("stripped_media_sha256", []))
            if stripped & target_shas:
                raise AuditumError(
                    E.AUDITUM_E_DISCLOSURE_INVALID,
                    f"Cannot materialize media stripped by projection receipt {lid}",
                )
            receipts[lid] = layer
    if receipts:
        maximal = set(receipts)
        for lid in receipts:
            maximal.difference_update(ancestors(layers, lid))
        if any(receipts[k].get("target_projection") != "full" for k in maximal):
            raise AuditumError(
                E.AUDITUM_E_DISCLOSURE_INVALID,
                "Cannot materialize sidecar carrying a non-full maximal projection_receipt",
            )

    with tempfile.TemporaryDirectory(prefix="auditum-materialize-") as tmp:
        work = Path(tmp) / "work.auditum.d"
        unpack(auditum_path, work, overwrite=True)

        mf_path = work / "manifest.json"
        manifest = json.loads(mf_path.read_text(encoding="utf-8"))
        manifest["projection"] = "full"

        for mid, src in targets.items():
            ver = verified_map[mid]
            ext = src.suffix.lstrip(".").lower() or "bin"
            rel_media = f"media/sha256/{ver['sha256']}.{ext}"
            dest_media = work / rel_media
            dest_media.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest_media)
            for m in manifest["media"]:
                if m["id"] == mid:
                    m["status"] = "embedded"
                    m["path"] = rel_media
                    m.pop("resolvers", None)
            manifest["entries"][rel_media] = {
                "bytes": ver["bytes"],
                "sha256": ver["sha256"],
                "role": "media",
                "media_type": ver["mime"],
                "compression": "stored",
                "aligned_64": True,
            }

        if "AUDITUM.md" in manifest["entries"]:
            layers = {
                f"sha256:{Path(p).stem}": json.loads((work / p).read_text(encoding="utf-8"))
                for p, meta in manifest["entries"].items()
                if meta["role"] == "layer"
            }
            present_discs = {
                f"sha256:{Path(p).stem}"
                for p, meta in manifest["entries"].items()
                if meta["role"] == "disclosure"
            }
            sig_count = sum(
                1 for meta in manifest["entries"].values() if meta["role"] == "signature"
            )
            md_bytes = render_auditum_md(
                manifest,
                layers,
                present_disclosure_ids=present_discs,
                signature_count=sig_count,
            ).encode("utf-8")
            (work / "AUDITUM.md").write_bytes(md_bytes)
            manifest["entries"]["AUDITUM.md"] = {
                "bytes": len(md_bytes),
                "sha256": hashlib.sha256(md_bytes).hexdigest(),
                "role": "summary",
                "media_type": "text/markdown",
                "compression": "deflate",
            }
        mf_path.write_bytes(canonicalize_bytes(manifest))
        pack(work, out, overwrite=overwrite)
    report = verify(out)
    if not report.ok or not report.manifest:
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Materialized archive failed verification")
    return out, report.manifest


export_sidecar = create_sidecar
