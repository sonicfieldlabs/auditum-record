"""Zero-dependency RFC 8785 JSON Canonicalization Scheme (JCS) implementation.

Implements:
- ECMAScript Number::toString IEEE-754 double serialization (RFC 8785 Section 3.2.2.3)
- UTF-16 code-unit object key sorting (RFC 8785 Section 3.2.3)
- Exact RFC 8785 Section 3.2.2.2 string escaping (no escaped forward slashes, literal UTF-8)
- Strict UTF-8 JSON parsing with BOM rejection, duplicate-key rejection, and depth limits
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from .errors import (
    AUDITUM_E_INVALID_JSON,
    AUDITUM_E_LIMIT_EXCEEDED,
    AuditumError,
)

MAX_JSON_DEPTH = 128
_MAX_SAFE_INT = (1 << 53) - 1  # 9007199254740991

_CONTROL_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _serialize_number(value: int | float) -> str:
    """Serialize a finite JSON number per ECMA-262 Number::toString / RFC 8785 §3.2.2.3."""
    if isinstance(value, bool):
        raise AuditumError(AUDITUM_E_INVALID_JSON, "Boolean cannot be serialized as a number")

    if isinstance(value, int):
        if -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            return str(value)
        try:
            fval = float(value)
        except OverflowError as exc:
            raise AuditumError(
                AUDITUM_E_INVALID_JSON,
                f"Integer outside IEEE-754 double range: {value}",
            ) from exc
    else:
        fval = value

    if not math.isfinite(fval):
        raise AuditumError(
            AUDITUM_E_INVALID_JSON,
            f"Non-finite number not permitted in RFC 8785 JCS: {fval!r}",
        )

    if fval == 0.0:
        return "0"

    sign = "-" if fval < 0.0 else ""
    mag = -fval if fval < 0.0 else fval

    # CPython's repr(float) uses David Gay's shortest round-trip IEEE-754 decimal
    # representation with round-half-to-even, matching ECMA-262 Number::toString.
    rep = repr(mag)
    if "e" in rep or "E" in rep:
        mantissa_str, exp_str = rep.lower().split("e", 1)
        exp_val = int(exp_str)
    else:
        mantissa_str = rep
        exp_val = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        raw_digits = int_part + frac_part
        # Position of decimal point relative to start of raw_digits
        dec_pos = len(int_part) + exp_val
    else:
        raw_digits = mantissa_str
        dec_pos = len(mantissa_str) + exp_val

    # Strip leading zeros and adjust decimal position n so value = 0.<digits> * 10^n
    stripped_leading = raw_digits.lstrip("0")
    leading_zeros = len(raw_digits) - len(stripped_leading)
    n = dec_pos - leading_zeros
    digits = stripped_leading.rstrip("0")
    if not digits:
        return "0"

    k = len(digits)

    # ECMA-262 Number::toString formatting cases
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits

    # Exponential notation (n <= -6 or n > 21)
    if k == 1:
        mantissa = digits
    else:
        mantissa = digits[0] + "." + digits[1:]
    exp_out = n - 1
    exp_sign = "+" if exp_out > 0 else "-"
    return f"{sign}{mantissa}e{exp_sign}{abs(exp_out)}"


def _serialize_string(value: str) -> str:
    """Serialize a string per RFC 8785 §3.2.2.2."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise AuditumError(
                AUDITUM_E_INVALID_JSON,
                f"Lone surrogate U+{code:04X} is not valid UTF-8 for RFC 8785 JCS",
            )
        esc = _CONTROL_ESCAPES.get(code)
        if esc is not None:
            out.append(esc)
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    """Return UTF-16BE bytes whose lexicographic order matches UTF-16 code-unit order."""
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise AuditumError(
            AUDITUM_E_INVALID_JSON,
            f"Invalid Unicode surrogate in object key: {exc}",
        ) from exc


def _canonicalize_value(value: Any, depth: int, max_depth: int) -> str:
    if depth > max_depth:
        raise AuditumError(
            AUDITUM_E_LIMIT_EXCEEDED,
            f"JSON nesting depth exceeds maximum limit ({max_depth})",
        )

    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _serialize_number(value)
    if isinstance(value, str):
        return _serialize_string(value)
    if isinstance(value, (list, tuple)):
        if not value:
            return "[]"
        inner = ",".join(_canonicalize_value(item, depth + 1, max_depth) for item in value)
        return "[" + inner + "]"
    if isinstance(value, dict):
        if not value:
            return "{}"
        for k in value:
            if not isinstance(k, str):
                raise AuditumError(
                    AUDITUM_E_INVALID_JSON,
                    f"JSON object keys must be strings, got {type(k).__name__}",
                )
        sorted_keys = sorted(value.keys(), key=_utf16_sort_key)
        parts = [
            f"{_serialize_string(k)}:{_canonicalize_value(value[k], depth + 1, max_depth)}"
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"

    raise AuditumError(
        AUDITUM_E_INVALID_JSON,
        f"Unsupported type for RFC 8785 JCS serialization: {type(value).__name__}",
    )


def canonicalize(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> str:
    """Canonicalize a JSON-compatible Python value to an RFC 8785 JCS string."""
    return _canonicalize_value(value, 0, max_depth)


def canonicalize_bytes(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> bytes:
    """Canonicalize a JSON-compatible Python value to RFC 8785 JCS UTF-8 bytes."""
    return canonicalize(value, max_depth=max_depth).encode("utf-8")


def sha256_jcs_hex(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> str:
    """Return lowercase 64-char SHA-256 hex digest of the RFC 8785 JCS bytes."""
    return hashlib.sha256(canonicalize_bytes(value, max_depth=max_depth)).hexdigest()


def sha256_jcs(value: Any, *, max_depth: int = MAX_JSON_DEPTH) -> str:
    """Return 'sha256:<64-hex>' content address of the RFC 8785 JCS bytes."""
    return f"sha256:{sha256_jcs_hex(value, max_depth=max_depth)}"


def _check_depth(value: Any, max_depth: int) -> None:
    """Iterative depth check avoiding Python recursion limits on malicious JSON."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise AuditumError(
                AUDITUM_E_LIMIT_EXCEEDED,
                f"JSON nesting depth exceeds maximum limit ({max_depth})",
            )
        if isinstance(current, dict):
            next_depth = depth + 1
            for item in current.values():
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))
        elif isinstance(current, list):
            next_depth = depth + 1
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, next_depth))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise AuditumError(
                AUDITUM_E_INVALID_JSON,
                f"Duplicate JSON object key {k!r} is not allowed",
            )
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise AuditumError(
        AUDITUM_E_INVALID_JSON,
        f"Invalid JSON numeric constant {token!r}",
    )


def parse_json_strict(
    raw_bytes: bytes,
    *,
    path: str | None = None,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Parse raw UTF-8 JSON bytes strictly (rejecting BOM, NaN/Infinity, duplicate keys, deep nesting)."""
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AuditumError(
            AUDITUM_E_INVALID_JSON,
            "UTF-8 BOM is not permitted in Auditum JSON files",
            path=path,
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuditumError(
            AUDITUM_E_INVALID_JSON,
            f"Invalid UTF-8 in JSON payload: {exc}",
            path=path,
        ) from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except AuditumError as exc:
        raise AuditumError(exc.code, exc.message, path=path) from exc
    except RecursionError as exc:
        raise AuditumError(
            AUDITUM_E_LIMIT_EXCEEDED,
            f"JSON nesting depth exceeds maximum limit ({max_depth})",
            path=path,
        ) from exc
    except json.JSONDecodeError as exc:
        raise AuditumError(
            AUDITUM_E_INVALID_JSON,
            f"Malformed JSON: {exc}",
            path=path,
        ) from exc

    try:
        _check_depth(parsed, max_depth)
    except AuditumError as exc:
        raise AuditumError(exc.code, exc.message, path=path) from exc

    return parsed


def verify_canonical_jcs(
    raw_bytes: bytes,
    *,
    path: str | None = None,
    max_depth: int = MAX_JSON_DEPTH,
) -> tuple[bool, Any]:
    """Parse strict JSON and return (is_exact_jcs, parsed_value)."""
    parsed = parse_json_strict(raw_bytes, path=path, max_depth=max_depth)
    canonical = canonicalize_bytes(parsed, max_depth=max_depth)
    return (raw_bytes == canonical), parsed
