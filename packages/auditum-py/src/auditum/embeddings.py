"""Standardized dense float32 embedding artifacts in features/sha256/*.f32."""

from __future__ import annotations

import copy
import hashlib
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from . import errors as E
from .container import ContainerData, load_container
from .errors import AuditumError
from .jcs import sha256_jcs_hex
from .schema import validate

EMBEDDING_MIME = "application/octet-stream"


def _freeze_value(val: Any) -> Any:
    if isinstance(val, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in val.items()})
    if isinstance(val, list):
        return tuple(_freeze_value(v) for v in val)
    return val


@dataclass(frozen=True)
class ExtractedEmbedding:
    layer_id: str
    feature_ref: Mapping[str, Any]
    space: Mapping[str, Any]
    space_id: str
    vector: tuple[float, ...]
    path: str


def validate_embedding_space(space: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(space, Mapping):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding space must be an object")
    obj = dict(space)
    validate(obj, "layer", E.AUDITUM_E_INVALID_LAYER, definition="embeddingSpace")
    return obj


def embedding_space_id(space: Mapping[str, Any]) -> str:
    """Canonical SHA-256 hex identity of an embedding space (RFC 8785 JCS)."""
    return sha256_jcs_hex(validate_embedding_space(space))


def encode_embedding_f32(vector: Sequence[float]) -> bytes:
    """Encode a finite numeric vector as little-endian IEEE-754 float32 bytes."""
    if not isinstance(vector, Sequence) or isinstance(vector, (str, bytes, bytearray)):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding vector must be a sequence")
    if len(vector) < 2:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding vector must have >= 2 dimensions")
    floats: list[float] = []
    for item in vector:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding vector must contain finite numbers")
        try:
            f = float(item)
            if not math.isfinite(f):
                raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding vector must contain finite numbers")
            packed = struct.pack("<f", f)
        except OverflowError as exc:
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding value overflows float32") from exc
        unpacked = struct.unpack("<f", packed)[0]
        if not math.isfinite(unpacked):
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding value overflows float32")
        floats.append(unpacked)
    return struct.pack(f"<{len(floats)}f", *floats)


def decode_embedding_f32(raw: bytes, dimensions: int) -> list[float]:
    """Decode and validate little-endian float32 embedding bytes."""
    if isinstance(dimensions, bool) or not isinstance(dimensions, int) or dimensions < 2:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Invalid embedding dimensions")
    expected = dimensions * 4
    if len(raw) != expected:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"Embedding float32 length mismatch: expected {expected} bytes, got {len(raw)}",
        )
    values = list(struct.unpack(f"<{dimensions}f", raw))
    if any(not math.isfinite(v) for v in values):
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Embedding float32 contains non-finite value")
    return values


def build_embedding_feature(
    vector: Sequence[float],
    space: Mapping[str, Any],
    *,
    window_ms: tuple[float, float] | list[float] | None = None,
    reidentification_risk: str = "unknown",
    kind: str = "embedding",
) -> tuple[dict[str, Any], str, bytes]:
    """Build a verified (feature_ref, archive_path, raw_f32_bytes) triple."""
    clean_space = validate_embedding_space(space)
    if len(vector) != clean_space["dimensions"]:
        raise AuditumError(
            E.AUDITUM_E_INVALID_LAYER,
            f"Vector length {len(vector)} does not match space dimensions {clean_space['dimensions']}",
        )
    raw = encode_embedding_f32(vector)
    digest = hashlib.sha256(raw).hexdigest()
    rel_path = f"features/sha256/{digest}.f32"
    ref: dict[str, Any] = {
        "sha256": digest,
        "mime": EMBEDDING_MIME,
        "kind": kind,
        "path": rel_path,
        "dtype": "float32",
        "embedding_space": clean_space,
        "reidentification_risk": reidentification_risk,
    }
    if window_ms is not None:
        if len(window_ms) != 2 or window_ms[0] < 0 or window_ms[1] < window_ms[0]:
            raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Invalid embedding window_ms")
        ref["window_ms"] = [window_ms[0], window_ms[1]]
    validate(ref, "layer", E.AUDITUM_E_INVALID_LAYER, definition="featureRef")
    return ref, rel_path, raw


def extract_embeddings(
    source: Path | str | bytes | bytearray | memoryview | ContainerData,
) -> list[ExtractedEmbedding]:
    """Verify an archive and return all decoded float32 embeddings with space IDs."""
    from .dag import _extract_layers, verify_container

    container = source if isinstance(source, ContainerData) else load_container(source)
    report = verify_container(container)
    if not report.ok or not report.manifest:
        raise AuditumError(E.AUDITUM_E_INVALID_LAYER, "Cannot extract embeddings from invalid archive")
    layers = _extract_layers(container)
    entries = report.manifest["entries"]
    out: list[ExtractedEmbedding] = []
    entries_by_sha: dict[str, list[str]] = {}
    for p, meta in entries.items():
        if meta.get("role") == "feature":
            entries_by_sha.setdefault(meta["sha256"], []).append(p)
    for lid in sorted(layers):
        layer = layers[lid]
        if layer.get("kind") != "observation":
            continue
        for ref in layer.get("feature_refs", []):
            space = ref.get("embedding_space")
            if not isinstance(space, dict):
                continue
            candidates = entries_by_sha.get(ref["sha256"], [])
            matched = [
                p
                for p in candidates
                if p == ref.get("path", p) and entries[p]["media_type"] == ref["mime"]
            ]
            if len(matched) != 1:
                continue
            fpath = matched[0]
            dtype = ref.get("dtype")
            effective_dtype = dtype if dtype is not None else ("float32" if fpath.endswith(".f32") else None)
            if effective_dtype != "float32" or ref.get("mime") != EMBEDDING_MIME:
                continue
            raw = container.payloads[fpath]
            vec = decode_embedding_f32(raw, space["dimensions"])
            clean_space = copy.deepcopy(space)
            out.append(
                ExtractedEmbedding(
                    layer_id=lid,
                    feature_ref=_freeze_value(copy.deepcopy(ref)),
                    space=_freeze_value(clean_space),
                    space_id=embedding_space_id(clean_space),
                    vector=tuple(vec),
                    path=fpath,
                )
            )
    return out


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float | None:
    """Compute bounded cosine similarity over two equal-length finite vectors."""
    if len(vec_a) != len(vec_b) or len(vec_a) < 2:
        return None
    if any(
        isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x)
        for x in (*vec_a, *vec_b)
    ):
        return None
    na = math.hypot(*vec_a)
    nb = math.hypot(*vec_b)
    if not math.isfinite(na) or not math.isfinite(nb) or na <= 1e-12 or nb <= 1e-12:
        return None
    dot = sum((float(a) / na) * (float(b) / nb) for a, b in zip(vec_a, vec_b))
    return max(-1.0, min(1.0, dot))


def compare_embeddings(a: ExtractedEmbedding, b: ExtractedEmbedding) -> float | None:
    """Return cosine similarity only when both embeddings share the exact verified space."""
    try:
        id_a = embedding_space_id(a.space)
        id_b = embedding_space_id(b.space)
    except AuditumError:
        return None
    if a.space_id != id_a or b.space_id != id_b or id_a != id_b or a.space.get("metric") != "cosine":
        return None
    dims = a.space["dimensions"]
    if len(a.vector) != dims or len(b.vector) != dims:
        return None
    return cosine_similarity(a.vector, b.vector)
