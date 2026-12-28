"""Offline evaluator for the fixed keyword subset in the bundled v1 schemas."""

import ipaddress
import re
from datetime import date
from functools import lru_cache

from ._schemas import SCHEMAS
from .errors import AuditumError
from .jcs import canonicalize

# ECMAScript whitespace differs from Python's on e.g. U+0085 and U+FEFF.
SPACE = (
    "\t\n\v\f\r \xa0\u1680"
    + "".join(map(chr, range(8192, 8203)))
    + "\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def instant(s):
    if not isinstance(s, str) or not re.fullmatch(
        SCHEMAS["layer"]["$defs"]["rfc3339"]["pattern"], s
    ):
        return None
    try:
        date.fromisoformat(s[:10])
    except ValueError:
        return None
    return s[:19] + s[20:-1].ljust(9, "0")


def audience(s):
    return isinstance(s, str) and 1 <= len(s) <= 256 and s != "*" and s.strip(SPACE) == s


def _uri(value):
    """RFC 3986 components, without fetching, decoding or normalizing the URI."""
    scheme, _, rest = value.partition(":")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", scheme) or not rest:
        return False
    if re.search(r"[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]|%(?![0-9A-Fa-f]{2})", rest):
        return False
    if rest.count("#") > 1:
        return False
    if rest.startswith("//"):
        authority = re.split(r"[/?#]", rest[2:], maxsplit=1)[0]
        rest = rest[2 + len(authority) :]
        user, _, host = authority.rpartition("@")
        if "@" in user or "[" in user or "]" in user:
            return False
        if host.startswith("["):
            address, close, port = host[1:].partition("]")
            if not close or not re.fullmatch(r"(?::[0-9]*)?", port):
                return False
            if not re.fullmatch(r"[vV][0-9a-fA-F]+\.[A-Za-z0-9._~:!$&'()*+,;=-]+", address):
                if "%" in address:
                    return False
                try:
                    ipaddress.IPv6Address(address)
                except ValueError:
                    return False
        elif not re.fullmatch(r"[^:\[\]]*(?::[0-9]*)?", host):
            return False
    return "[" not in rest and "]" not in rest


@lru_cache(maxsize=64)
def pattern(expr):
    return re.compile(expr.replace(r"\s", SPACE) if r"\S" not in expr else expr)


def matches(v, s, defs):
    if isinstance(s, bool):
        return s
    if "$ref" in s and not matches(v, defs[s["$ref"].split("/")[-1]], defs):
        return False
    if "const" in s and (type(s["const"]) is not type(v) or s["const"] != v):
        return False
    if "enum" in s and v not in s["enum"]:
        return False
    t = s.get("type")
    if t and not isinstance(
        v,
        {
            "string": str,
            "object": dict,
            "array": list,
            "number": (int, float),
            "integer": int,
            "boolean": bool,
        }[t],
    ):
        return False
    if isinstance(v, str):
        if not s.get("minLength", 0) <= len(v) <= s.get("maxLength", len(v)):
            return False
        expr = s.get("pattern")
        if expr and not (
            audience(v) if expr.startswith(r"^(?!\*$)") else pattern(expr).fullmatch(v)
        ):
            return False
        if s.get("format") == "date-time" and instant(v) is None:
            return False
        if s.get("format") == "uri" and not _uri(v):
            return False
    if isinstance(v, (int, float)):
        if t in ("integer", "number") and type(v) is bool:
            return False
        if (
            v < s.get("minimum", v)
            or v > s.get("maximum", v)
            or ("exclusiveMinimum" in s and v <= s["exclusiveMinimum"])
        ):
            return False
    if isinstance(v, list):
        if not s.get("minItems", 0) <= len(v) <= s.get("maxItems", len(v)):
            return False
        if "items" in s and not all(matches(x, s["items"], defs) for x in v):
            return False
        if s.get("uniqueItems") and len({canonicalize(x) for x in v}) != len(v):
            return False
    if isinstance(v, dict):
        if len(v) < s.get("minProperties", 0) or not all(k in v for k in s.get("required", ())):
            return False
        for k, keys in s.get("dependentRequired", {}).items():
            if k in v and not all(x in v for x in keys):
                return False
        props = s.get("properties", {})
        for k, child in v.items():
            if "propertyNames" in s and not matches(k, s["propertyNames"], defs):
                return False
            if not matches(child, props.get(k, s.get("additionalProperties", True)), defs):
                return False
    if "if" in s and not matches(
        v, s.get("then" if matches(v, s["if"], defs) else "else", True), defs
    ):
        return False
    return all(matches(v, sub, defs) for sub in s.get("allOf", [])) and any(
        matches(v, sub, defs) for sub in s.get("anyOf", [True])
    )


def validate(v, name, code, path=None, definition=None):
    root = SCHEMAS[name]
    defs = root.get("$defs", {})
    if not matches(v, defs[definition] if definition else root, defs):
        raise AuditumError(code, f"Invalid {definition or name} schema", path=path)
