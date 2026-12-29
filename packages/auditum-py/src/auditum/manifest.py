"""Manifest and URI checks shared by verification and local playback."""

import ipaddress
import re
from urllib.parse import urlsplit

from . import errors as E
from .container import (
    DEFAULT_LIMITS,
    default_compression_for_path,
    media_type_for_path,
    role_for_path,
    section_order_key,
    validate_archive_path,
)
from .schema import validate

SUPPORTED_PROFILES = frozenset(("auditum.core/1", "auditum.governance/1", "auditum.acoulogy/1"))
_DENY = tuple(
    map(
        ipaddress.ip_network,
        """
0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15
198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 2001::/23 2001:db8::/32 2002::/16 3fff::/20
""".split(),
    )
)


def require(ok, code, message, path=None):
    if not ok:
        raise E.AuditumError(code, message, path=path)


def safe_resolver(uri, digest=None):
    if digest and uri == "cas:sha256:" + digest:
        return True
    if not re.fullmatch(
        r"https://(?:\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]+)?(?:[/?](?:[a-zA-Z0-9._~:/?@!$&'()*+,;=-]|%[a-fA-F0-9]{2})*)?",
        uri,
    ):
        return False
    try:
        url = urlsplit(uri)
        if url.port == 0:
            return False
        host = url.hostname
    except ValueError:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return (
            "." in host
            and not re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", host.split(".")[-1])
            and not re.search(
                r"(?:^|\.)(?:localhost|local|localdomain|internal|lan|home\.arpa)$", host
            )
            and all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in host.split(".")
            )
        )
    return (addr.version == 4 or addr in ipaddress.ip_network("2000::/3")) and not any(
        addr in net for net in _DENY
    )


def strings(obj):
    stack = [obj]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.keys())
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, str):
            yield v


# Explicit ASCII identifier boundaries make punctuation, Unicode spaces and BOM
# delimiters in both runtimes. Only standalone whitespace-delimited validated
# safe resolvers are scrubbed before local-path scanning so URL segments like
# "/-/" or "O'Brien" are allowed without masking glued local paths or embedded
# schemes.
_WS = r"\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_TOKEN = re.compile(rf"[^{_WS}]+")
_FILE_REF = re.compile(r"(?:^|[^a-z0-9_])file:", re.I | re.ASCII)
_RESTRICTED_SCHEME = re.compile(
    rf"(?:^|[^a-z0-9_+.-])(?!(?:urn|doi|did):)[a-z][a-z0-9+.-]*:[^{_WS}]",
    re.I | re.ASCII,
)
_LOCAL = re.compile(
    rf"\\|(?:^|[^a-z0-9_/])(?:~[^{_WS}\"'<>()\[\]{{}}/:]*/|\.\.?/|file:)"
    rf"|(?:^|[^a-z0-9_/+.-])[a-z]:[^{_WS}\"'<>:]"
    rf"|(?:^|[^a-z0-9_:/])/|:/(?!/)",
    re.I | re.ASCII,
)
_URI = re.compile(
    rf"(?<![a-z0-9_])(?:[a-z][a-z0-9+.-]*://|cas:)[^{_WS}\"'<>]+",
    re.I | re.ASCII,
)


def _decode_ascii_pct(s):
    return re.sub(
        r"%([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) < 128 else m.group(0),
        s,
    )


def _safe_standalone_uri(uri):
    if not (safe_resolver(uri) or re.fullmatch(r"cas:sha256:[0-9a-f]{64}", uri)):
        return False
    decoded = _decode_ascii_pct(uri)
    if (
        _FILE_REF.search(uri)
        or _FILE_REF.search(decoded)
        or "\\" in uri
        or "\\" in decoded
        or "://" in uri[8:]
        or "://" in decoded[8:]
    ):
        return False
    return True


def unsafe_text(s, restricted=False):
    if restricted and _RESTRICTED_SCHEME.search(s):
        return True
    bad_uri = False

    def _scrub_token(match):
        nonlocal bad_uri
        tok = match.group(0)
        if not restricted and (safe_resolver(tok) or re.fullmatch(r"cas:sha256:[0-9a-f]{64}", tok)):
            if not _safe_standalone_uri(tok):
                bad_uri = True
                return tok
            return "URI"
        return tok

    paths = _TOKEN.sub(_scrub_token, s)
    if bad_uri or _LOCAL.search(paths):
        return True
    for uri in _URI.findall(paths):
        if restricted or not _safe_standalone_uri(uri):
            return True
    return restricted and s.lower() in ("path", "resolvers", "resolver_uri", "url", "uri")


def check_isolation(d, digest, accessible):
    if d["status"] not in ("external", "embedded"):
        require(
            digest not in accessible,
            E.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
            if d["status"] == "ephemeral_local"
            else E.AUDITUM_E_INVALID_MEDIA_ENTRY,
            "Restricted payload accessible",
        )


def validate_manifest(
    m, records=None, *, limits=DEFAULT_LIMITS, supported_profiles=SUPPORTED_PROFILES
):
    bad = E.AUDITUM_E_INVALID_MANIFEST
    med = E.AUDITUM_E_INVALID_MEDIA_ENTRY
    require(isinstance(m, dict) and isinstance(m.get("media"), list), bad, "Expected media array")
    for d in m["media"]:
        if isinstance(d, dict) and d.get("status") in ("withheld", "absent", "ephemeral_local"):
            require(
                not (
                    "path" in d or "resolvers" in d or any(unsafe_text(s, True) for s in strings(d))
                ),
                E.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT if d["status"] == "ephemeral_local" else med,
                "Restricted descriptor carries a locator",
            )
        validate(d, "manifest", med, definition="mediaEntry")
    validate(m, "manifest", bad)
    profiles = set(m["profiles"])
    require(set(m["required_profiles"]) <= profiles, bad, "Undeclared required profile")
    require(
        set(m["required_profiles"]) <= SUPPORTED_PROFILES.union(supported_profiles),
        E.AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE,
        "Unsupported required profile",
    )
    entries = m["entries"]
    if records:
        actual = set(records) - {"mimetype", "manifest.json"}
        require(actual <= entries.keys(), E.AUDITUM_E_UNDECLARED_ENTRY, "Undeclared entry")
        require(actual == entries.keys(), E.AUDITUM_E_MISSING_DECLARED_ENTRY, "Missing entry")
        require(
            list(records) == sorted(records, key=section_order_key),
            E.AUDITUM_E_INVALID_ZIP,
            "Section order",
        )
    for p, e in entries.items():
        validate_archive_path(p, limits=limits)
        role = role_for_path(p)
        require(e["role"] == role, bad, "Role mismatch", p)
        if role == "extension":
            require(
                p.startswith("extensions/")
                and len(p.split("/")) >= 4
                and "/".join(p.split("/")[1:3]) in profiles,
                bad,
                "Undeclared section",
                p,
            )
        elif role == "preview":
            require(p.count("/") == 1, bad, "Invalid preview name", p)
        elif role == "signature":
            require(
                re.fullmatch(r"signatures/[0-9a-f]{64}\.[0-9a-f]{16}\.sig\.json", p),
                bad,
                "Signature name",
                p,
            )
        elif role != "summary":
            suffix = "json" if role in ("layer", "disclosure") else "[a-z0-9]{1,16}"
            require(
                re.fullmatch(role + r"s?/sha256/[0-9a-f]{64}\." + suffix, p)
                and p.split("/")[0] == ("media" if role == "media" else role + "s"),
                bad,
                "Address syntax",
                p,
            )
            require(
                p.split("/")[2][:64] == e["sha256"],
                E.AUDITUM_E_DIGEST_MISMATCH,
                "Filename digest mismatch",
                p,
            )
        if role in ("layer", "signature", "disclosure", "summary"):
            require(e["media_type"] == media_type_for_path(p), bad, "MIME mismatch", p)
        if "compression" in e:
            method = 8 if e["compression"] == "deflate" else 0
            require(
                method == default_compression_for_path(p, e["compression"])
                and (not records or records[p].method == method),
                E.AUDITUM_E_UNSUPPORTED_COMPRESSION,
                "Compression claim",
                p,
            )
        if records:
            require(
                e["bytes"] == records[p].uncomp_size,
                E.AUDITUM_E_ENTRY_SIZE_MISMATCH,
                "Incorrect length",
                p,
            )
            require(
                e.get("aligned_64", records[p].aligned_64) == records[p].aligned_64,
                bad,
                "Alignment claim",
                p,
            )
    require(any(e["role"] == "layer" for e in entries.values()), bad, "Missing layers")
    ids = set()
    embedded = set()
    accessible = {e["sha256"] for e in entries.values()}
    for d in m["media"]:
        require(d["id"] not in ids, med, "Duplicate media ID")
        ids.add(d["id"])
        require(d.get("ext", {}).keys() <= profiles, bad, "Undeclared media profile")
        for uri in d.get("resolvers", []) + [
            b["resolver_uri"] for b in d.get("soft_bindings", []) if "resolver_uri" in b
        ]:
            require(safe_resolver(uri, d.get("sha256")), med, "Unsafe resolver")
        if d["status"] == "embedded":
            e = entries.get(d["path"])
            require(
                e
                and (e["role"], e["sha256"], e["bytes"], e["media_type"])
                == ("media", d["sha256"], d["bytes"], d["mime"]),
                med,
                "Descriptor mismatch",
            )
            embedded.add(d["path"])
        if d["status"] == "external":
            accessible.add(d["sha256"])
    for d in m["media"]:
        check_isolation(d, d.get("sha256"), accessible)
    require(embedded == {p for p in entries if p.startswith("media/")}, med, "Unclaimed media")
    external = any(d["status"] == "external" for d in m["media"])
    if m["projection"] == "thin":
        require(external and not embedded, med, "Invalid thin projection")
    if m["projection"] == "absent":
        require(
            not (embedded or external)
            and not any(
                e["role"] in ("disclosure", "preview")
                or e["media_type"].lower().startswith("audio/")
                for e in entries.values()
            ),
            med,
            "Forbidden absent artifact",
        )
