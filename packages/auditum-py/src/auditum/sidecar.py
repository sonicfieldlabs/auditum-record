"""Lightweight tamper-evident sidecar (.auditum) creation, verification, and materialization."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
import wave
from pathlib import Path
from typing import Any, Sequence

from . import errors as E
from .container import load_container
from .dag import _extract_layers, init_bundle, pack, unpack, verify
from .errors import AuditumError
from .graph import ancestors
from .jcs import canonicalize_bytes
from .markdown import render_auditum_md

_MIME_BY_EXT = {
    ".wav": "audio/wav",
    ".flac": "audio/flac",
    ".opus": "audio/ogg",
    ".ogg": "audio/ogg",
    ".mp3": "audio/mpeg",
    ".m4a": "audio/mp4",
    ".aif": "audio/aiff",
    ".aiff": "audio/aiff",
    ".webm": "audio/webm",
}


def _probe_audio_meta(audio_path: Path, mime: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if mime == "audio/wav" or audio_path.suffix.lower() == ".wav":
        try:
            with wave.open(str(audio_path), "rb") as w:
                sr = w.getframerate()
                ch = w.getnchannels()
                nf = w.getnframes()
                if sr > 0:
                    meta["sample_rate_hz"] = sr
                    meta["duration_ms"] = round((nf / sr) * 1000.0, 3)
                if ch > 0:
                    meta["channels"] = ch
        except (wave.Error, OSError, EOFError):
            pass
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
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    profiles: Sequence[str] = (),
    logical_ids: Sequence[str] = (),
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
    media_entry: dict[str, Any] = {
        "id": media_id,
        "status": "external",
        "sha256": digest,
        "bytes": size,
        "mime": resolved_mime,
        "resolvers": [f"cas:sha256:{digest}"],
        **_probe_audio_meta(src, resolved_mime),
    }

    with tempfile.TemporaryDirectory(prefix="auditum-sidecar-") as tmp:
        bundle_dir = Path(tmp) / "sidecar.auditum.d"
        bundle_dir, manifest, genesis_id = init_bundle(
            bundle_dir,
            subject=subject,
            created_at=created_at,
            occurred_at=occurred_at,
            time_zone=time_zone,
            projection="thin",
            profiles=profiles,
            logical_ids=logical_ids,
            media_entries=[media_entry],
            include_markdown=include_markdown,
            overwrite=True,
        )
        pack(bundle_dir, out, overwrite=overwrite)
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
    audio_path: Path | str,
    output_path: Path | str,
    *,
    media_id: str = "m0",
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any]]:
    """Upgrade a verified, initially authored external sidecar .auditum into a packed archive.

    Embeds the verified audio payload STORED + 64B-aligned while preserving every
    existing immutable layer byte-for-byte and keeping ``spec_revision`` intact.
    Refuses archives whose media was pruned by a ``forgetting`` receipt or stripped
    by a ``projection_receipt``, or whose maximal ``projection_receipt`` pins a
    non-``full`` target projection.
    """
    verified = verify_sidecar_media(auditum_path, audio_path, media_id=media_id)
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
    receipts: dict[str, dict[str, Any]] = {}
    for lid, layer in layers.items():
        if layer.get("kind") == "forgetting" and verified["sha256"] in layer.get("pruned_media_sha256", []):
            raise AuditumError(
                E.AUDITUM_E_FORGETTING_INVALID,
                f"Cannot materialize media {verified['sha256']} pruned by forgetting receipt {lid}",
            )
        if layer.get("kind") == "governance" and layer.get("subtype") == "projection_receipt":
            if verified["sha256"] in layer.get("stripped_media_sha256", []):
                raise AuditumError(
                    E.AUDITUM_E_DISCLOSURE_INVALID,
                    f"Cannot materialize media {verified['sha256']} stripped by projection receipt {lid}",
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

    src = Path(audio_path)
    ext = src.suffix.lstrip(".").lower() or "bin"
    rel_media = f"media/sha256/{verified['sha256']}.{ext}"

    with tempfile.TemporaryDirectory(prefix="auditum-materialize-") as tmp:
        work = Path(tmp) / "work.auditum.d"
        unpack(auditum_path, work, overwrite=True)
        dest_media = work / rel_media
        dest_media.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest_media)

        mf_path = work / "manifest.json"
        import json

        manifest = json.loads(mf_path.read_text(encoding="utf-8"))
        manifest["projection"] = "full"
        for m in manifest["media"]:
            if m["id"] == media_id:
                m["status"] = "embedded"
                m["path"] = rel_media
                m.pop("resolvers", None)
        manifest["entries"][rel_media] = {
            "bytes": verified["bytes"],
            "sha256": verified["sha256"],
            "role": "media",
            "media_type": verified["mime"],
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
