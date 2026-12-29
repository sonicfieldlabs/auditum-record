"""Normative persistent citation URN formatter and parser (urn:auditum:sha256:...)."""

from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation
from typing import Any, Sequence

from . import errors as E
from .errors import AuditumError

_SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_MEDIA_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_NUM_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")


def _to_decimal_ms(val: int | float | Decimal) -> Decimal:
    if isinstance(val, bool):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation millisecond value: {val!r}")
    if isinstance(val, int):
        d = Decimal(val)
    elif isinstance(val, Decimal):
        d = val
    elif isinstance(val, float):
        if not math.isfinite(val):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation millisecond value: {val!r}")
        d = Decimal(str(val))
    else:
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation millisecond value: {val!r}")
    if not d.is_finite() or d < 0:
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation millisecond value: {val!r}")
    return d


def _fmt_ms(val: int | float | Decimal) -> tuple[Decimal, str]:
    d = _to_decimal_ms(val)
    if d == 0:
        return Decimal(0), "0"
    fixed = format(d, "f")
    if "." in fixed:
        fixed = fixed.rstrip("0").rstrip(".")
    return d, fixed


def format_auditum_citation(
    genesis_id: str,
    *,
    layer_id: str | None = None,
    media_id: str | None = None,
    time_range_ms: Sequence[int | float | Decimal] | None = None,
    sample_range: Sequence[int] | None = None,
) -> str:
    """Format a canonical persistent Auditum citation URN.

    Grammar:
      urn:auditum:sha256:<64-hex>[;layer=sha256:<64-hex>][;media=<id>][;t=<s_ms>-<e_ms>][;s=<s_smp>-<e_smp>]
    """
    if not isinstance(genesis_id, str) or not _SHA256_REF_RE.fullmatch(genesis_id):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid genesis_id for citation: {genesis_id!r}")
    parts = [f"urn:auditum:{genesis_id}"]

    if layer_id is not None:
        if not isinstance(layer_id, str) or not _SHA256_REF_RE.fullmatch(layer_id):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid layer_id for citation: {layer_id!r}")
        parts.append(f"layer={layer_id}")

    if media_id is not None:
        if not isinstance(media_id, str) or not _MEDIA_ID_RE.fullmatch(media_id):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid media_id for citation: {media_id!r}")
        parts.append(f"media={media_id}")

    if time_range_ms is not None:
        if (
            not isinstance(time_range_ms, Sequence)
            or isinstance(time_range_ms, (str, bytes, bytearray))
            or len(time_range_ms) != 2
        ):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "time_range_ms must be a 2-element sequence")
        s_dec, s_str = _fmt_ms(time_range_ms[0])
        e_dec, e_str = _fmt_ms(time_range_ms[1])
        if s_dec > e_dec:
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Reversed citation time_range_ms")
        parts.append(f"t={s_str}-{e_str}")

    if sample_range is not None:
        if (
            not isinstance(sample_range, Sequence)
            or isinstance(sample_range, (str, bytes, bytearray))
            or len(sample_range) != 2
        ):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "sample_range must be a 2-element sequence")
        s_smp, e_smp = sample_range[0], sample_range[1]
        if (
            isinstance(s_smp, bool)
            or isinstance(e_smp, bool)
            or not isinstance(s_smp, int)
            or not isinstance(e_smp, int)
            or s_smp < 0
            or e_smp < 0
            or s_smp > e_smp
        ):
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Invalid citation sample_range")
        parts.append(f"s={s_smp}-{e_smp}")

    return ";".join(parts)


def parse_auditum_citation(urn: str) -> dict[str, Any]:
    """Strictly parse a normative urn:auditum:sha256:... citation into structured components."""
    if not isinstance(urn, str) or not urn.startswith("urn:auditum:"):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid Auditum citation URN: {urn!r}")
    if urn != urn.strip() or any(ch.isspace() for ch in urn):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, "Auditum citation URN must not contain whitespace")

    segments = urn.split(";")
    genesis_id = segments[0][len("urn:auditum:") :]
    if not _SHA256_REF_RE.fullmatch(genesis_id):
        raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Malformed citation genesis_id: {genesis_id!r}")

    parsed: dict[str, Any] = {
        "urn": urn,
        "genesis_id": genesis_id,
        "layer_id": None,
        "media_id": None,
        "time_range_ms": None,
        "sample_range": None,
    }
    seen: set[str] = set()
    for seg in segments[1:]:
        if "=" not in seg:
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Malformed citation parameter: {seg!r}")
        key, val = seg.split("=", 1)
        if key in seen:
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Duplicate citation parameter: {key!r}")
        seen.add(key)

        if key == "layer":
            if not _SHA256_REF_RE.fullmatch(val):
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation layer parameter: {val!r}")
            parsed["layer_id"] = val
        elif key == "media":
            if not _MEDIA_ID_RE.fullmatch(val):
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation media parameter: {val!r}")
            parsed["media_id"] = val
        elif key == "t":
            if "-" not in val:
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation time range: {val!r}")
            s_raw, e_raw = val.split("-", 1)
            if not _NUM_RE.fullmatch(s_raw) or not _NUM_RE.fullmatch(e_raw):
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation time endpoints: {val!r}")
            try:
                s_dec, e_dec = Decimal(s_raw), Decimal(e_raw)
            except InvalidOperation as exc:
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation decimal: {val!r}") from exc
            if s_dec > e_dec:
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Reversed citation time range: {val!r}")
            s_val: int | float = int(s_raw) if "." not in s_raw else float(s_raw)
            e_val: int | float = int(e_raw) if "." not in e_raw else float(e_raw)
            if not (math.isfinite(float(s_val)) and math.isfinite(float(e_val))):
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Non-finite citation time range: {val!r}")
            parsed["time_range_ms"] = (s_val, e_val)
        elif key == "s":
            if "-" not in val:
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation sample range: {val!r}")
            s_raw, e_raw = val.split("-", 1)
            if not _INT_RE.fullmatch(s_raw) or not _INT_RE.fullmatch(e_raw):
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Invalid citation sample endpoints: {val!r}")
            s_int, e_int = int(s_raw), int(e_raw)
            if s_int > e_int:
                raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Reversed citation sample range: {val!r}")
            parsed["sample_range"] = (s_int, e_int)
        else:
            raise AuditumError(E.AUDITUM_E_INVALID_MANIFEST, f"Unknown citation parameter: {key!r}")

    return parsed
