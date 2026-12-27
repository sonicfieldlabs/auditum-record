"""Strict zero-dependency OCF-ZIP64 dual-form container codec (.auditum <-> .auditum.d/).

Enforces all Auditum Record 1.0 draft container and security profile rules:
- Fixed-offset mimetype (Entry #1, STORED, extra_len=0, flag=0x0000, offset 30/38)
- 64-byte aligned STORED media/sha256/* payloads via 0x4155 ("AU") LFH extra field
- Deterministic canonical section order, lexical UTF-8 order, 0644 permissions,
  and fixed DOS timestamp (1980-01-01 00:00:00)
- Strict path safety (UTF-8 NFC relative POSIX paths; rejects .., ., leading /,
  backslashes, drive prefixes, control chars, duplicates, symlinks, special files)
- Only Method 0 (STORED) and Method 8 (DEFLATE) permitted; rejects encryption and Method 93
- Preflighted Central Directory and streaming bounded inflation (zip-bomb defense)
- Tail-adjacent AUDITUM.md and final manifest.json (<= 1 MiB hard cap, <= 32 KiB recommended)
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import struct
import tempfile
import unicodedata
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from .errors import (
    AUDITUM_E_DIGEST_MISMATCH,
    AUDITUM_E_DUPLICATE_ENTRY,
    AUDITUM_E_ENCRYPTED_ENTRY,
    AUDITUM_E_ENTRY_SIZE_MISMATCH,
    AUDITUM_E_INVALID_ZIP,
    AUDITUM_E_LIMIT_EXCEEDED,
    AUDITUM_E_MANIFEST_MISSING,
    AUDITUM_E_MANIFEST_NOT_LAST,
    AUDITUM_E_MEDIA_COMPRESSED,
    AUDITUM_E_MIMETYPE_COMPRESSED,
    AUDITUM_E_MIMETYPE_EXTRA_FIELD,
    AUDITUM_E_MIMETYPE_INVALID,
    AUDITUM_E_MIMETYPE_MISSING,
    AUDITUM_E_MISSING_DECLARED_ENTRY,
    AUDITUM_E_NON_CANONICAL_JCS,
    AUDITUM_E_PROHIBITED_ENTRY_TYPE,
    AUDITUM_E_TAIL_TOO_LARGE,
    AUDITUM_E_TARGET_EXISTS,
    AUDITUM_E_UNDECLARED_ENTRY,
    AUDITUM_E_UNSAFE_PATH,
    AUDITUM_E_UNSUPPORTED_COMPRESSION,
    AuditumError,
    VerificationIssue,
)
from .jcs import MAX_JSON_DEPTH, verify_canonical_jcs

MIMETYPE_NAME = "mimetype"
MIMETYPE_VALUE = b"application/vnd.auditum+zip"
MANIFEST_NAME = "manifest.json"
MARKDOWN_NAME = "AUDITUM.md"

METHOD_STORED = 0
METHOD_DEFLATE = 8
ALLOWED_METHODS = frozenset({METHOD_STORED, METHOD_DEFLATE})

# Fixed DOS timestamp: 1980-01-01 00:00:00 -> dos_time=0x0000, dos_date=0x0021
FIXED_DOS_TIME = 0x0000
FIXED_DOS_DATE = 0x0021

# Local File Header alignment extra field ID ("AU") and boundary
ALIGNMENT_EXTRA_ID = 0x4155
ANDROID_ALIGNMENT_EXTRA_ID = 0xD935
MEDIA_ALIGNMENT = 64

# Normalized UNIX regular file permissions (0644) shifted into ZIP external attributes
UNIX_REG_0644_ATTR = (stat.S_IFREG | 0o644) << 16
ZIP_SYSTEM_UNIX = 3

# ZIP signatures
_SIG_LFH = b"PK\x03\x04"
_SIG_CDH = b"PK\x01\x02"
_SIG_EOCD = b"PK\x05\x06"
_SIG_ZIP64_EOCD = b"PK\x06\x06"
_SIG_ZIP64_LOC = b"PK\x06\x07"
_ZIP64_EXTRA_ID = 0x0001
_ZIP64_LIMIT_32 = 0xFFFFFFFF
_ZIP64_LIMIT_16 = 0xFFFF

_STREAM_CHUNK = 65536


@dataclass(frozen=True)
class ContainerLimits:
    """Default resource limits from SECURITY.md."""

    max_entries: int = 10_000
    max_metadata_bytes: int = 256 * 1024 * 1024  # 256 MiB
    max_single_json_bytes: int = 16 * 1024 * 1024  # 16 MiB
    max_tail_compressed_bytes: int = 1 * 1024 * 1024  # 1 MiB
    recommended_tail_compressed_bytes: int = 32 * 1024  # 32 KiB
    max_deflate_ratio: float = 100.0
    max_path_bytes: int = 1024
    max_json_depth: int = MAX_JSON_DEPTH


DEFAULT_LIMITS = ContainerLimits()


@dataclass(frozen=True)
class ZipEntryMeta:
    """Parsed metadata for a single entry in a packed .auditum ZIP64 archive."""

    name: str
    method: int
    flags: int
    crc32: int
    comp_size: int
    uncomp_size: int
    lfh_offset: int
    data_offset: int
    lfh_extra_len: int
    version_made_by: int
    external_attr: int
    dos_time: int
    dos_date: int

    @property
    def aligned_64(self) -> bool:
        return (self.data_offset % MEDIA_ALIGNMENT) == 0


@dataclass(frozen=True)
class MediaSlice:
    """Zero-copy byte range of a STORED media payload inside a packed .auditum archive."""

    path: str
    data_start: int
    data_end: int
    bytes: int
    aligned_64: bool


@dataclass
class ContainerData:
    """Verified structural snapshot of a .auditum archive or .auditum.d/ bundle."""

    source_path: Path | None
    is_packed: bool
    manifest: dict[str, Any]
    manifest_raw: bytes
    # Non-media payloads loaded into memory (layers, disclosures, signatures, AUDITUM.md, features, previews)
    payloads: dict[str, bytes]
    # Exact verified (bytes, sha256_hex) for every entry in manifest.entries (including streamed media)
    entry_digests: dict[str, tuple[int, str]]
    # ZIP entry metadata when is_packed=True
    zip_entries: dict[str, ZipEntryMeta] = field(default_factory=dict)
    warnings: list[VerificationIssue] = field(default_factory=list)


def validate_archive_path(
    raw_name: bytes | str,
    *,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> str:
    """Validate an archive entry path against MASA 0.2.0 / auditum/1 §3.4 path safety rules."""
    if isinstance(raw_name, bytes):
        raw_bytes = raw_name
        if len(raw_bytes) == 0:
            raise AuditumError(AUDITUM_E_UNSAFE_PATH, "Archive path must not be empty")
        if len(raw_bytes) > limits.max_path_bytes:
            raise AuditumError(
                AUDITUM_E_LIMIT_EXCEEDED,
                f"Archive path length {len(raw_bytes)} exceeds limit {limits.max_path_bytes}",
            )
        try:
            name = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AuditumError(
                AUDITUM_E_UNSAFE_PATH,
                f"Archive path is not valid UTF-8: {exc}",
            ) from exc
    else:
        name = raw_name
        raw_bytes = name.encode("utf-8")
        if len(raw_bytes) == 0:
            raise AuditumError(AUDITUM_E_UNSAFE_PATH, "Archive path must not be empty")
        if len(raw_bytes) > limits.max_path_bytes:
            raise AuditumError(
                AUDITUM_E_LIMIT_EXCEEDED,
                f"Archive path length {len(raw_bytes)} exceeds limit {limits.max_path_bytes}",
                path=name,
            )

    if any(ord(ch) < 0x20 for ch in name):
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path contains NUL or control character: {name!r}",
            path=name,
        )
    if "\\" in name:
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path contains backslash: {name!r}",
            path=name,
        )
    if name.startswith("/"):
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path must be relative (leading '/' rejected): {name!r}",
            path=name,
        )
    if len(name) >= 2 and name[0].isalpha() and name[1] == ":":
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path contains Windows drive prefix: {name!r}",
            path=name,
        )

    # Check traversal segments before trailing-slash directory check so "../dir/" -> UNSAFE_PATH
    segments = name.split("/")
    for seg in segments:
        if seg in (".", ".."):
            raise AuditumError(
                AUDITUM_E_UNSAFE_PATH,
                f"Archive path contains traversal segment {seg!r}: {name!r}",
                path=name,
            )
    if name.endswith("/"):
        raise AuditumError(
            AUDITUM_E_PROHIBITED_ENTRY_TYPE,
            f"Directory entry not permitted in manifest-covered archive: {name!r}",
            path=name,
        )
    if any(seg == "" for seg in segments):
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path contains empty segment '//': {name!r}",
            path=name,
        )
    if unicodedata.normalize("NFC", name) != name:
        raise AuditumError(
            AUDITUM_E_UNSAFE_PATH,
            f"Archive path is not Unicode NFC-normalized: {name!r}",
            path=name,
        )
    return name


def section_order_key(path: str) -> tuple[int, bytes]:
    """Return canonical Auditum §3.1 section sort key (section index, UTF-8 byte order)."""
    if path == MIMETYPE_NAME:
        sec = 0
    elif path.startswith("media/"):
        sec = 1
    elif path.startswith("features/"):
        sec = 2
    elif path.startswith("previews/"):
        sec = 3
    elif path.startswith("disclosures/"):
        sec = 4
    elif path.startswith("layers/"):
        sec = 5
    elif path.startswith("signatures/"):
        sec = 6
    elif path == MARKDOWN_NAME:
        sec = 8
    elif path == MANIFEST_NAME:
        sec = 9
    else:
        sec = 7
    return (sec, path.encode("utf-8"))


def default_compression_for_path(path: str, declared: str | None = None) -> int:
    """Choose normative ZIP compression method for an entry path."""
    if path == MIMETYPE_NAME:
        return METHOD_STORED
    if path.startswith("media/"):
        return METHOD_STORED
    if path.startswith("previews/"):
        return METHOD_STORED
    if path.startswith("features/") and declared == "stored":
        return METHOD_STORED
    if declared == "stored" and not (
        path.startswith("layers/")
        or path.startswith("disclosures/")
        or path.startswith("signatures/")
        or path in (MARKDOWN_NAME, MANIFEST_NAME)
    ):
        return METHOD_STORED
    return METHOD_DEFLATE


def role_for_path(path: str) -> str:
    """Infer manifest.entries[path].role from archive path."""
    if path.startswith("media/"):
        return "media"
    if path.startswith("features/"):
        return "feature"
    if path.startswith("previews/"):
        return "preview"
    if path.startswith("disclosures/"):
        return "disclosure"
    if path.startswith("layers/"):
        return "layer"
    if path.startswith("signatures/"):
        return "signature"
    if path == MARKDOWN_NAME:
        return "summary"
    return "extension"


def media_type_for_path(path: str, explicit: str | None = None) -> str:
    """Infer manifest.entries[path].media_type from path extension if not explicit."""
    if explicit:
        return explicit
    if path.startswith("layers/"):
        return "application/vnd.auditum.layer+json"
    if path.startswith("disclosures/"):
        return "application/json"
    if path.startswith("signatures/"):
        return "application/json"
    if path == MARKDOWN_NAME:
        return "text/markdown"
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    mapping = {
        "wav": "audio/wav",
        "flac": "audio/flac",
        "opus": "audio/ogg",
        "ogg": "audio/ogg",
        "mp3": "audio/mpeg",
        "m4a": "audio/mp4",
        "svg": "image/svg+xml",
        "png": "image/png",
        "json": "application/json",
        "bin": "application/octet-stream",
        "npy": "application/octet-stream",
        "csv": "text/csv",
        "txt": "text/plain",
    }
    return mapping.get(ext, "application/octet-stream")


def _deflate_deterministic(data: bytes) -> bytes:
    """Raw deterministic DEFLATE (wbits=-15, level=9)."""
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    return comp.compress(data) + comp.flush()


def _build_zip64_extra(
    uncomp_size: int | None = None,
    comp_size: int | None = None,
    lfh_offset: int | None = None,
) -> bytes:
    payload = bytearray()
    if uncomp_size is not None:
        payload.extend(struct.pack("<Q", uncomp_size))
    if comp_size is not None:
        payload.extend(struct.pack("<Q", comp_size))
    if lfh_offset is not None:
        payload.extend(struct.pack("<Q", lfh_offset))
    if not payload:
        return b""
    return struct.pack("<HH", _ZIP64_EXTRA_ID, len(payload)) + bytes(payload)


def _compute_alignment_extra(base_data_offset: int, alignment: int = MEDIA_ALIGNMENT) -> bytes:
    """Build a 0x4155 ('AU') LFH extra field padding payload start to an alignment boundary."""
    rem = base_data_offset % alignment
    if rem == 0:
        return b""
    pad_total = alignment - rem
    # A valid ZIP extra field header requires 4 bytes (id + length).
    if pad_total < 4:
        pad_total += alignment
    pad_data_len = pad_total - 4
    return struct.pack("<HH", ALIGNMENT_EXTRA_ID, pad_data_len) + (b"\x00" * pad_data_len)


def write_auditum_zip(
    entries: dict[str, bytes | Path],
    output_path: Path | str,
    *,
    compression_overrides: dict[str, int] | None = None,
    overwrite: bool = False,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Deterministically pack an exact entry map into an OCF-ZIP64 .auditum archive.

    `entries` MUST include `manifest.json` (and may omit `mimetype`, which is always
    written first with exact spec bytes). Values may be `bytes` or `Path` (streamed for media).
    Writes to a temporary sibling file and atomically promotes to `output_path`.
    """
    out_path = Path(output_path)
    if out_path.exists() and not overwrite:
        raise AuditumError(
            AUDITUM_E_TARGET_EXISTS,
            f"Refusing to overwrite existing archive without overwrite=True: {out_path}",
            path=str(out_path),
        )

    if MANIFEST_NAME not in entries:
        raise AuditumError(AUDITUM_E_MANIFEST_MISSING, "Cannot pack archive without manifest.json")

    # Validate all paths and check duplicates
    validated_names: list[str] = []
    seen: set[str] = set()
    for raw_name in entries:
        if raw_name == MIMETYPE_NAME:
            continue
        name = validate_archive_path(raw_name, limits=limits)
        if name in seen:
            raise AuditumError(AUDITUM_E_DUPLICATE_ENTRY, f"Duplicate entry path: {name}", path=name)
        seen.add(name)
        validated_names.append(name)

    if len(validated_names) + 1 > limits.max_entries:
        raise AuditumError(
            AUDITUM_E_LIMIT_EXCEEDED,
            f"Entry count {len(validated_names) + 1} exceeds limit {limits.max_entries}",
        )

    ordered_names = [MIMETYPE_NAME] + sorted(validated_names, key=section_order_key)
    overrides = compression_overrides or {}

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".auditum-pack-", suffix=".tmp", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)

    try:
        with os.fdopen(fd, "wb") as fp:
            cd_records: list[bytes] = []
            used_zip64 = False

            for name in ordered_names:
                name_bytes = name.encode("utf-8")
                if name == MIMETYPE_NAME:
                    method = METHOD_STORED
                    flags = 0x0000
                    payload_source: bytes | Path = MIMETYPE_VALUE
                else:
                    method = overrides.get(name, default_compression_for_path(name))
                    if method not in ALLOWED_METHODS:
                        raise AuditumError(
                            AUDITUM_E_UNSUPPORTED_COMPRESSION,
                            f"Unsupported compression method {method} for {name}",
                            path=name,
                        )
                    if name.startswith("media/") and method != METHOD_STORED:
                        raise AuditumError(
                            AUDITUM_E_MEDIA_COMPRESSED,
                            f"Media entry must use Method 0 (STORED): {name}",
                            path=name,
                        )
                    flags = 0x0000 if name.isascii() else 0x0800
                    payload_source = entries[name]

                lfh_offset = fp.tell()

                # Compute CRC, sizes, and compressed bytes (streamed for Path + STORED)
                if isinstance(payload_source, Path) and method == METHOD_STORED:
                    uncomp_size = payload_source.stat().st_size
                    crc_acc = 0
                    with payload_source.open("rb") as src:
                        while True:
                            chunk = src.read(_STREAM_CHUNK)
                            if not chunk:
                                break
                            crc_acc = zlib.crc32(chunk, crc_acc)
                    crc_val = crc_acc & 0xFFFFFFFF
                    comp_size = uncomp_size
                    comp_bytes: bytes | None = None
                else:
                    raw_data = payload_source.read_bytes() if isinstance(payload_source, Path) else payload_source
                    uncomp_size = len(raw_data)
                    crc_val = zlib.crc32(raw_data) & 0xFFFFFFFF
                    if method == METHOD_STORED:
                        comp_bytes = raw_data
                    else:
                        comp_bytes = _deflate_deterministic(raw_data)
                    comp_size = len(comp_bytes)

                need_z64_sizes = uncomp_size >= _ZIP64_LIMIT_32 or comp_size >= _ZIP64_LIMIT_32
                need_z64_offset = lfh_offset >= _ZIP64_LIMIT_32
                if need_z64_sizes or need_z64_offset:
                    used_zip64 = True

                lfh_z64_extra = (
                    _build_zip64_extra(uncomp_size=uncomp_size, comp_size=comp_size)
                    if need_z64_sizes
                    else b""
                )

                align_extra = b""
                if name.startswith("media/"):
                    base_data_offset = lfh_offset + 30 + len(name_bytes) + len(lfh_z64_extra)
                    align_extra = _compute_alignment_extra(base_data_offset, MEDIA_ALIGNMENT)

                lfh_extra = lfh_z64_extra + align_extra
                if name == MIMETYPE_NAME:
                    lfh_extra = b""

                version_needed = 45 if need_z64_sizes else 20
                lfh_comp = _ZIP64_LIMIT_32 if need_z64_sizes else comp_size
                lfh_uncomp = _ZIP64_LIMIT_32 if need_z64_sizes else uncomp_size

                lfh = struct.pack(
                    "<4sHHHHHIIIHH",
                    _SIG_LFH,
                    version_needed,
                    flags,
                    method,
                    FIXED_DOS_TIME,
                    FIXED_DOS_DATE,
                    crc_val,
                    lfh_comp,
                    lfh_uncomp,
                    len(name_bytes),
                    len(lfh_extra),
                )
                fp.write(lfh)
                fp.write(name_bytes)
                fp.write(lfh_extra)

                if comp_bytes is not None:
                    fp.write(comp_bytes)
                else:
                    assert isinstance(payload_source, Path)
                    with payload_source.open("rb") as src:
                        while True:
                            chunk = src.read(_STREAM_CHUNK)
                            if not chunk:
                                break
                            fp.write(chunk)

                # Build Central Directory record (no alignment padding in CD to keep tail tiny)
                cd_z64_extra = _build_zip64_extra(
                    uncomp_size=uncomp_size if uncomp_size >= _ZIP64_LIMIT_32 else None,
                    comp_size=comp_size if comp_size >= _ZIP64_LIMIT_32 else None,
                    lfh_offset=lfh_offset if lfh_offset >= _ZIP64_LIMIT_32 else None,
                )
                cd_ver_needed = 45 if (need_z64_sizes or need_z64_offset) else 20
                cd_ver_made = (ZIP_SYSTEM_UNIX << 8) | cd_ver_needed
                cd_comp = _ZIP64_LIMIT_32 if comp_size >= _ZIP64_LIMIT_32 else comp_size
                cd_uncomp = _ZIP64_LIMIT_32 if uncomp_size >= _ZIP64_LIMIT_32 else uncomp_size
                cd_off = _ZIP64_LIMIT_32 if lfh_offset >= _ZIP64_LIMIT_32 else lfh_offset

                cdh = struct.pack(
                    "<4sHHHHHHIIIHHHHHII",
                    _SIG_CDH,
                    cd_ver_made,
                    cd_ver_needed,
                    flags,
                    method,
                    FIXED_DOS_TIME,
                    FIXED_DOS_DATE,
                    crc_val,
                    cd_comp,
                    cd_uncomp,
                    len(name_bytes),
                    len(cd_z64_extra),
                    0,  # comment length
                    0,  # disk number start
                    0,  # internal file attrs
                    UNIX_REG_0644_ATTR,
                    cd_off,
                )
                cd_records.append(cdh + name_bytes + cd_z64_extra)

            cd_offset = fp.tell()
            for rec in cd_records:
                fp.write(rec)
            cd_end = fp.tell()
            cd_size = cd_end - cd_offset
            entry_count = len(cd_records)

            need_z64_eocd = (
                used_zip64
                or entry_count >= _ZIP64_LIMIT_16
                or cd_size >= _ZIP64_LIMIT_32
                or cd_offset >= _ZIP64_LIMIT_32
            )

            if need_z64_eocd:
                z64_eocd_offset = fp.tell()
                z64_eocd = struct.pack(
                    "<4sQHHIIQQQQ",
                    _SIG_ZIP64_EOCD,
                    44,  # size of remaining ZIP64 EOCD record
                    (ZIP_SYSTEM_UNIX << 8) | 45,
                    45,
                    0,
                    0,
                    entry_count,
                    entry_count,
                    cd_size,
                    cd_offset,
                )
                fp.write(z64_eocd)
                z64_loc = struct.pack(
                    "<4sIQI",
                    _SIG_ZIP64_LOC,
                    0,
                    z64_eocd_offset,
                    1,
                )
                fp.write(z64_loc)

            eocd_entries = _ZIP64_LIMIT_16 if entry_count >= _ZIP64_LIMIT_16 else entry_count
            eocd_cd_size = _ZIP64_LIMIT_32 if cd_size >= _ZIP64_LIMIT_32 else cd_size
            eocd_cd_offset = _ZIP64_LIMIT_32 if cd_offset >= _ZIP64_LIMIT_32 else cd_offset

            eocd = struct.pack(
                "<4sHHHHIIH",
                _SIG_EOCD,
                0,
                0,
                eocd_entries,
                eocd_entries,
                eocd_cd_size,
                eocd_cd_offset,
                0,
            )
            fp.write(eocd)
            fp.flush()

        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_path)
        return out_path
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _parse_zip64_extra(
    extra: bytes,
    need_uncomp: bool,
    need_comp: bool,
    need_offset: bool,
) -> tuple[int | None, int | None, int | None]:
    pos = 0
    while pos + 4 <= len(extra):
        header_id, data_size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + data_size > len(extra):
            raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated ZIP extra field")
        if header_id == _ZIP64_EXTRA_ID:
            sub = extra[pos : pos + data_size]
            sp = 0
            u_val = c_val = o_val = None
            if need_uncomp:
                if sp + 8 > len(sub):
                    raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated ZIP64 uncompressed size")
                (u_val,) = struct.unpack_from("<Q", sub, sp)
                sp += 8
            if need_comp:
                if sp + 8 > len(sub):
                    raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated ZIP64 compressed size")
                (c_val,) = struct.unpack_from("<Q", sub, sp)
                sp += 8
            if need_offset:
                if sp + 8 > len(sub):
                    raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated ZIP64 header offset")
                (o_val,) = struct.unpack_from("<Q", sub, sp)
                sp += 8
            return u_val, c_val, o_val
        pos += data_size
    raise AuditumError(AUDITUM_E_INVALID_ZIP, "Missing ZIP64 extra field for 0xFFFFFFFF sentinel")


def _locate_eocd(fp: BinaryIO, file_size: int) -> tuple[int, int, int]:
    """Find EOCD (and optional ZIP64 EOCD) and return (entry_count, cd_size, cd_offset)."""
    if file_size < 22:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "File too small to be a valid ZIP archive")

    search_len = min(file_size, 65535 + 22)
    search_start = file_size - search_len
    fp.seek(search_start)
    tail = fp.read(search_len)

    eocd_rel = -1
    cursor = len(tail) - 22
    while cursor >= 0:
        idx = tail.rfind(_SIG_EOCD, 0, cursor + 4)
        if idx < 0:
            break
        if idx + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            if idx + 22 + comment_len == len(tail):
                eocd_rel = idx
                break
        cursor = idx - 1

    if eocd_rel < 0:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "ZIP End of Central Directory (EOCD) not found")

    eocd_offset = search_start + eocd_rel
    (
        _sig,
        disk_num,
        cd_disk,
        entries_disk,
        entries_total,
        cd_size,
        cd_offset,
        _comment_len,
    ) = struct.unpack_from("<4sHHHHIIH", tail, eocd_rel)

    if disk_num != 0 or cd_disk != 0 or entries_disk != entries_total:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "Multi-disk ZIP archives are not supported")

    # Check for ZIP64 EOCD Locator immediately preceding EOCD
    has_zip64_loc = False
    if eocd_offset >= 20:
        fp.seek(eocd_offset - 20)
        loc_buf = fp.read(20)
        if len(loc_buf) == 20 and loc_buf[:4] == _SIG_ZIP64_LOC:
            has_zip64_loc = True
            _loc_sig, loc_disk, z64_eocd_off, total_disks = struct.unpack("<4sIQI", loc_buf)
            if loc_disk != 0 or total_disks != 1:
                raise AuditumError(AUDITUM_E_INVALID_ZIP, "Multi-disk ZIP64 archives are not supported")
            if z64_eocd_off + 56 > eocd_offset - 20:
                raise AuditumError(AUDITUM_E_INVALID_ZIP, "ZIP64 EOCD offset out of bounds")
            fp.seek(z64_eocd_off)
            z64_buf = fp.read(56)
            if len(z64_buf) != 56 or z64_buf[:4] != _SIG_ZIP64_EOCD:
                raise AuditumError(AUDITUM_E_INVALID_ZIP, "Invalid ZIP64 EOCD record signature")
            (
                _zsig,
                _zsize,
                _vmade,
                _vneed,
                zdisk,
                zcd_disk,
                zentries_disk,
                zentries_total,
                zcd_size,
                zcd_offset,
            ) = struct.unpack("<4sQHHIIQQQQ", z64_buf)
            if zdisk != 0 or zcd_disk != 0 or zentries_disk != zentries_total:
                raise AuditumError(AUDITUM_E_INVALID_ZIP, "Multi-disk ZIP64 EOCD not supported")
            entries_total = zentries_total
            cd_size = zcd_size
            cd_offset = zcd_offset

    if not has_zip64_loc and (
        entries_total == _ZIP64_LIMIT_16
        or cd_size == _ZIP64_LIMIT_32
        or cd_offset == _ZIP64_LIMIT_32
    ):
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "ZIP64 sentinel present without ZIP64 EOCD locator")

    if cd_offset + cd_size > eocd_offset:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "Central Directory extends beyond EOCD")

    return entries_total, cd_size, cd_offset


def _read_and_preflight_zip_index(
    fp: BinaryIO,
    file_size: int,
    limits: ContainerLimits,
) -> list[ZipEntryMeta]:
    """Parse Central Directory + verify magic bytes, path safety, types, methods, and bounds."""
    # Check offset 0 magic signature early
    fp.seek(0)
    magic4 = fp.read(4)
    if magic4 != _SIG_LFH:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "Archive does not begin with ZIP LFH magic PK\\x03\\x04")

    entry_count, cd_size, cd_offset = _locate_eocd(fp, file_size)
    if entry_count > limits.max_entries:
        raise AuditumError(
            AUDITUM_E_LIMIT_EXCEEDED,
            f"Archive entry count {entry_count} exceeds limit {limits.max_entries}",
        )
    if entry_count == 0:
        raise AuditumError(AUDITUM_E_MIMETYPE_MISSING, "Archive contains no entries")

    fp.seek(cd_offset)
    cd_buf = fp.read(cd_size)
    if len(cd_buf) != cd_size:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated Central Directory")

    pos = 0
    seen_names: set[str] = set()
    entries: list[ZipEntryMeta] = []
    total_metadata_uncomp = 0

    for idx in range(entry_count):
        if pos + 46 > cd_size:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, "Truncated Central Directory entry header")
        (
            sig,
            ver_made,
            _ver_need,
            flags,
            method,
            dos_time,
            dos_date,
            crc_val,
            comp_size,
            uncomp_size,
            fname_len,
            extra_len,
            comment_len,
            _disk_start,
            _int_attr,
            ext_attr,
            lfh_offset,
        ) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", cd_buf, pos)
        pos += 46
        if sig != _SIG_CDH:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Invalid Central Directory signature at entry #{idx}")
        if pos + fname_len + extra_len + comment_len > cd_size:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Truncated Central Directory entry #{idx}")

        raw_name = cd_buf[pos : pos + fname_len]
        pos += fname_len
        cd_extra = cd_buf[pos : pos + extra_len]
        pos += extra_len + comment_len

        # 1. Path safety (runs BEFORE everything else so zip-slip always reports AUDITUM_E_UNSAFE_PATH)
        name = validate_archive_path(raw_name, limits=limits)
        if name in seen_names:
            raise AuditumError(AUDITUM_E_DUPLICATE_ENTRY, f"Duplicate normalized path: {name}", path=name)
        seen_names.add(name)

        # 2. Check UNIX file mode (reject symlinks, FIFOs, sockets, device nodes, directories)
        if (ver_made >> 8) == ZIP_SYSTEM_UNIX:
            unix_mode = (ext_attr >> 16) & 0o170000
            if unix_mode != 0 and unix_mode != stat.S_IFREG:
                raise AuditumError(
                    AUDITUM_E_PROHIBITED_ENTRY_TYPE,
                    f"Prohibited UNIX entry type (mode 0o{unix_mode:o}) for {name}",
                    path=name,
                )

        # 3. Check encryption flags
        if flags & (0x0001 | 0x0040):
            raise AuditumError(
                AUDITUM_E_ENCRYPTED_ENTRY,
                f"Encrypted ZIP entry is prohibited: {name}",
                path=name,
            )

        # 4. Resolve ZIP64 sentinels
        need_u = uncomp_size == _ZIP64_LIMIT_32
        need_c = comp_size == _ZIP64_LIMIT_32
        need_o = lfh_offset == _ZIP64_LIMIT_32
        if need_u or need_c or need_o:
            zu, zc, zo = _parse_zip64_extra(cd_extra, need_u, need_c, need_o)
            if zu is not None:
                uncomp_size = zu
            if zc is not None:
                comp_size = zc
            if zo is not None:
                lfh_offset = zo

        # 5. Compression method check
        if name == MIMETYPE_NAME and method != METHOD_STORED:
            raise AuditumError(
                AUDITUM_E_MIMETYPE_COMPRESSED,
                f"mimetype entry MUST use Method 0 (STORED), got Method {method}",
                path=MIMETYPE_NAME,
            )
        if method not in ALLOWED_METHODS:
            raise AuditumError(
                AUDITUM_E_UNSUPPORTED_COMPRESSION,
                f"Unsupported ZIP compression method {method} (only 0 STORED and 8 DEFLATE allowed)",
                path=name,
            )
        if name.startswith("media/") and method != METHOD_STORED:
            raise AuditumError(
                AUDITUM_E_MEDIA_COMPRESSED,
                f"Media entry MUST be Method 0 (STORED), got Method {method}",
                path=name,
            )

        # 6. Bounds & zip-bomb preflight
        if not name.startswith("media/"):
            total_metadata_uncomp += uncomp_size
            if total_metadata_uncomp > limits.max_metadata_bytes:
                raise AuditumError(
                    AUDITUM_E_LIMIT_EXCEEDED,
                    f"Total uncompressed metadata bytes ({total_metadata_uncomp}) exceeds limit ({limits.max_metadata_bytes})",
                    path=name,
                )
        if (
            name == MANIFEST_NAME
            or name.startswith("layers/")
            or name.startswith("disclosures/")
            or name.startswith("signatures/")
        ) and uncomp_size > limits.max_single_json_bytes:
            raise AuditumError(
                AUDITUM_E_LIMIT_EXCEEDED,
                f"JSON entry {name} size {uncomp_size} exceeds single-JSON limit {limits.max_single_json_bytes}",
                path=name,
            )

        if method == METHOD_DEFLATE and uncomp_size > 0:
            if comp_size == 0 or (uncomp_size / comp_size) > limits.max_deflate_ratio:
                raise AuditumError(
                    AUDITUM_E_LIMIT_EXCEEDED,
                    f"DEFLATE expansion ratio for {name} exceeds limit ({limits.max_deflate_ratio}:1)",
                    path=name,
                )

        # 7. Inspect Local File Header for exact payload offset and consistency
        if lfh_offset + 30 > cd_offset:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, f"LFH offset out of bounds for {name}", path=name)
        fp.seek(lfh_offset)
        lfh_buf = fp.read(30)
        if len(lfh_buf) != 30 or lfh_buf[:4] != _SIG_LFH:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Invalid LFH signature for {name}", path=name)
        (
            _lsig,
            _lver,
            lflags,
            lmethod,
            _ltime,
            _ldate,
            lcrc,
            lcomp,
            luncomp,
            lfname_len,
            lextra_len,
        ) = struct.unpack("<4sHHHHHIIIHH", lfh_buf)

        if lflags & (0x0001 | 0x0040):
            raise AuditumError(AUDITUM_E_ENCRYPTED_ENTRY, f"Encrypted LFH for {name}", path=name)

        if name == MIMETYPE_NAME:
            if lmethod != METHOD_STORED:
                raise AuditumError(
                    AUDITUM_E_MIMETYPE_COMPRESSED,
                    f"mimetype LFH MUST use Method 0 (STORED), got Method {lmethod}",
                    path=MIMETYPE_NAME,
                )
            if lextra_len != 0:
                raise AuditumError(
                    AUDITUM_E_MIMETYPE_EXTRA_FIELD,
                    f"mimetype LFH MUST have extra_field_length == 0, got {lextra_len}",
                    path=MIMETYPE_NAME,
                )
            if lflags != 0x0000:
                raise AuditumError(
                    AUDITUM_E_MIMETYPE_INVALID,
                    f"mimetype LFH MUST have flags == 0x0000, got 0x{lflags:04x}",
                    path=MIMETYPE_NAME,
                )

        if lmethod != method:
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                f"LFH/CD compression method mismatch for {name}",
                path=name,
            )

        lfname_bytes = fp.read(lfname_len)
        if lfname_bytes != raw_name:
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                f"LFH/CD filename mismatch for {name}",
                path=name,
            )

        data_offset = lfh_offset + 30 + lfname_len + lextra_len
        if data_offset + comp_size > cd_offset:
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                f"Entry payload extends beyond Central Directory for {name}",
                path=name,
            )

        # Check non-data-descriptor LFH sizes match CD (unless ZIP64 sentinel)
        if not (lflags & 0x0008):
            if lcomp != _ZIP64_LIMIT_32 and lcomp != comp_size:
                raise AuditumError(
                    AUDITUM_E_INVALID_ZIP,
                    f"LFH/CD compressed size mismatch for {name}",
                    path=name,
                )
            if luncomp != _ZIP64_LIMIT_32 and luncomp != uncomp_size:
                raise AuditumError(
                    AUDITUM_E_INVALID_ZIP,
                    f"LFH/CD uncompressed size mismatch for {name}",
                    path=name,
                )
            if lcrc != crc_val:
                raise AuditumError(
                    AUDITUM_E_INVALID_ZIP,
                    f"LFH/CD CRC-32 mismatch for {name}",
                    path=name,
                )

        entries.append(
            ZipEntryMeta(
                name=name,
                method=method,
                flags=flags,
                crc32=crc_val,
                comp_size=comp_size,
                uncomp_size=uncomp_size,
                lfh_offset=lfh_offset,
                data_offset=data_offset,
                lfh_extra_len=lextra_len,
                version_made_by=ver_made,
                external_attr=ext_attr,
                dos_time=dos_time,
                dos_date=dos_date,
            )
        )

    if pos != cd_size:
        raise AuditumError(AUDITUM_E_INVALID_ZIP, "Trailing bytes inside Central Directory")

    # Verify Entry #1 is mimetype at exact offset 0 (filename at 30, payload at 38)
    first = entries[0]
    if first.name != MIMETYPE_NAME or first.lfh_offset != 0:
        raise AuditumError(
            AUDITUM_E_MIMETYPE_MISSING,
            "First archive entry MUST be 'mimetype' at byte offset 0",
            path=first.name,
        )
    if first.data_offset != 38:
        raise AuditumError(
            AUDITUM_E_MIMETYPE_EXTRA_FIELD,
            f"mimetype payload MUST start at fixed byte offset 38, got {first.data_offset}",
            path=MIMETYPE_NAME,
        )
    if first.comp_size != len(MIMETYPE_VALUE) or first.uncomp_size != len(MIMETYPE_VALUE):
        raise AuditumError(
            AUDITUM_E_MIMETYPE_INVALID,
            f"mimetype payload must be exactly {len(MIMETYPE_VALUE)} bytes",
            path=MIMETYPE_NAME,
        )
    fp.seek(38)
    mt_payload = fp.read(len(MIMETYPE_VALUE))
    if mt_payload != MIMETYPE_VALUE:
        raise AuditumError(
            AUDITUM_E_MIMETYPE_INVALID,
            f"Invalid mimetype payload {mt_payload!r}; expected {MIMETYPE_VALUE!r}",
            path=MIMETYPE_NAME,
        )
    if (zlib.crc32(mt_payload) & 0xFFFFFFFF) != first.crc32:
        raise AuditumError(AUDITUM_E_MIMETYPE_INVALID, "mimetype CRC-32 mismatch", path=MIMETYPE_NAME)

    # Verify manifest.json exists and is the FINAL entry before Central Directory
    if MANIFEST_NAME not in seen_names:
        raise AuditumError(AUDITUM_E_MANIFEST_MISSING, "Archive is missing required manifest.json")
    if entries[-1].name != MANIFEST_NAME:
        raise AuditumError(
            AUDITUM_E_MANIFEST_NOT_LAST,
            f"manifest.json MUST be the final archive entry before Central Directory (last entry was {entries[-1].name!r})",
            path=MANIFEST_NAME,
        )

    return entries


def _read_entry_bytes_bounded(
    fp: BinaryIO,
    entry: ZipEntryMeta,
    limits: ContainerLimits,
) -> bytes:
    """Read and inflate a non-media entry with strict streaming byte/ratio bounds and CRC-32 check."""
    fp.seek(entry.data_offset)
    if entry.method == METHOD_STORED:
        data = fp.read(entry.comp_size)
        if len(data) != entry.uncomp_size:
            raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Truncated STORED payload for {entry.name}", path=entry.name)
    else:
        decomp = zlib.decompressobj(wbits=-15)
        out = bytearray()
        remaining_comp = entry.comp_size
        max_out = entry.uncomp_size
        while remaining_comp > 0:
            chunk = fp.read(min(_STREAM_CHUNK, remaining_comp))
            if not chunk:
                raise AuditumError(
                    AUDITUM_E_INVALID_ZIP,
                    f"Unexpected EOF inflating {entry.name}",
                    path=entry.name,
                )
            remaining_comp -= len(chunk)
            try:
                piece = decomp.decompress(chunk, max_out - len(out) + 1)
            except zlib.error as exc:
                raise AuditumError(
                    AUDITUM_E_INVALID_ZIP,
                    f"Corrupt DEFLATE stream in {entry.name}: {exc}",
                    path=entry.name,
                ) from exc
            out.extend(piece)
            if len(out) > max_out or decomp.unconsumed_tail:
                raise AuditumError(
                    AUDITUM_E_LIMIT_EXCEEDED,
                    f"Actual inflated size exceeds declared uncompressed size for {entry.name}",
                    path=entry.name,
                )
        try:
            tail = decomp.flush(max_out - len(out) + 1)
        except zlib.error as exc:
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                f"Corrupt DEFLATE trailer in {entry.name}: {exc}",
                path=entry.name,
            ) from exc
        out.extend(tail)
        if len(out) != entry.uncomp_size:
            raise AuditumError(
                AUDITUM_E_ENTRY_SIZE_MISMATCH,
                f"Inflated byte count ({len(out)}) != declared uncompressed size ({entry.uncomp_size}) for {entry.name}",
                path=entry.name,
            )
        data = bytes(out)

    actual_crc = zlib.crc32(data) & 0xFFFFFFFF
    if actual_crc != entry.crc32:
        raise AuditumError(
            AUDITUM_E_INVALID_ZIP,
            f"ZIP CRC-32 mismatch for {entry.name}",
            path=entry.name,
        )
    return data


def _stream_stored_entry_digest(fp: BinaryIO, entry: ZipEntryMeta) -> tuple[int, str]:
    """Stream a STORED media entry directly from disk to verify CRC-32 and compute SHA-256."""
    fp.seek(entry.data_offset)
    remaining = entry.comp_size
    hasher = hashlib.sha256()
    crc_acc = 0
    total = 0
    while remaining > 0:
        chunk = fp.read(min(_STREAM_CHUNK, remaining))
        if not chunk:
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                f"Unexpected EOF reading media entry {entry.name}",
                path=entry.name,
            )
        remaining -= len(chunk)
        total += len(chunk)
        hasher.update(chunk)
        crc_acc = zlib.crc32(chunk, crc_acc)
    if total != entry.uncomp_size:
        raise AuditumError(
            AUDITUM_E_ENTRY_SIZE_MISMATCH,
            f"Media byte count ({total}) != declared uncompressed size ({entry.uncomp_size})",
            path=entry.name,
        )
    if (crc_acc & 0xFFFFFFFF) != entry.crc32:
        raise AuditumError(
            AUDITUM_E_INVALID_ZIP,
            f"ZIP CRC-32 mismatch for media entry {entry.name}",
            path=entry.name,
        )
    return total, hasher.hexdigest()


def read_auditum_zip(
    archive_path: Path | str,
    *,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> ContainerData:
    """Open, preflight, and structurally verify a packed .auditum OCF-ZIP64 archive."""
    path = Path(archive_path)
    if not path.is_file():
        raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Archive file not found: {path}", path=str(path))

    file_size = path.stat().st_size
    warnings: list[VerificationIssue] = []

    with path.open("rb") as fp:
        entries = _read_and_preflight_zip_index(fp, file_size, limits)
        entry_map = {e.name: e for e in entries}

        # Check tail cap (manifest.json + optional AUDITUM.md)
        tail_comp = entry_map[MANIFEST_NAME].comp_size
        if MARKDOWN_NAME in entry_map:
            tail_comp += entry_map[MARKDOWN_NAME].comp_size
        if tail_comp > limits.max_tail_compressed_bytes:
            raise AuditumError(
                AUDITUM_E_TAIL_TOO_LARGE,
                f"Combined compressed tail size ({tail_comp} B) exceeds 1 MiB limit",
                path=MANIFEST_NAME,
            )
        if tail_comp > limits.recommended_tail_compressed_bytes:
            warnings.append(
                VerificationIssue(
                    code=AUDITUM_E_TAIL_TOO_LARGE,
                    severity="warning",
                    path=MANIFEST_NAME,
                    message=f"Combined compressed tail size ({tail_comp} B) exceeds 32 KiB 1-RTT recommendation",
                )
            )

        # Read and verify canonical manifest.json
        manifest_raw = _read_entry_bytes_bounded(fp, entry_map[MANIFEST_NAME], limits)
        is_jcs, manifest = verify_canonical_jcs(
            manifest_raw,
            path=MANIFEST_NAME,
            max_depth=limits.max_json_depth,
        )
        if not is_jcs:
            raise AuditumError(
                AUDITUM_E_NON_CANONICAL_JCS,
                "manifest.json is not canonical RFC 8785 JCS",
                path=MANIFEST_NAME,
            )
        if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), dict):
            raise AuditumError(
                AUDITUM_E_INVALID_ZIP,
                "manifest.json must be a JSON object with an 'entries' object",
                path=MANIFEST_NAME,
            )

        # Verify exact manifest coverage (reject undeclared files such as .DS_Store / __MACOSX)
        actual_paths = set(entry_map.keys()) - {MIMETYPE_NAME, MANIFEST_NAME}
        declared_paths = set(manifest["entries"].keys())
        undeclared = sorted(actual_paths - declared_paths)
        if undeclared:
            raise AuditumError(
                AUDITUM_E_UNDECLARED_ENTRY,
                f"Undeclared archive entry not in manifest.entries: {undeclared[0]}",
                path=undeclared[0],
            )
        missing = sorted(declared_paths - actual_paths)
        if missing:
            raise AuditumError(
                AUDITUM_E_MISSING_DECLARED_ENTRY,
                f"Entry declared in manifest.entries is missing from archive: {missing[0]}",
                path=missing[0],
            )

        payloads: dict[str, bytes] = {}
        entry_digests: dict[str, tuple[int, str]] = {}

        for entry in entries:
            if entry.name in (MIMETYPE_NAME, MANIFEST_NAME):
                continue
            declared_meta = manifest["entries"][entry.name]
            if entry.name.startswith("media/"):
                if not entry.aligned_64:
                    warnings.append(
                        VerificationIssue(
                            code="AUDITUM_W_MEDIA_UNALIGNED",
                            severity="warning",
                            path=entry.name,
                            message=f"Media entry payload at offset {entry.data_offset} is not 64-byte aligned",
                        )
                    )
                byte_len, digest_hex = _stream_stored_entry_digest(fp, entry)
            else:
                raw_payload = _read_entry_bytes_bounded(fp, entry, limits)
                byte_len = len(raw_payload)
                digest_hex = hashlib.sha256(raw_payload).hexdigest()
                payloads[entry.name] = raw_payload

            entry_digests[entry.name] = (byte_len, digest_hex)

            if isinstance(declared_meta, dict):
                if declared_meta.get("sha256") != digest_hex:
                    raise AuditumError(
                        AUDITUM_E_DIGEST_MISMATCH,
                        f"Entry SHA-256 {digest_hex} != manifest.entries sha256 {declared_meta.get('sha256')}",
                        path=entry.name,
                    )
                if declared_meta.get("bytes") != byte_len:
                    raise AuditumError(
                        AUDITUM_E_ENTRY_SIZE_MISMATCH,
                        f"Entry byte size {byte_len} != manifest.entries bytes {declared_meta.get('bytes')}",
                        path=entry.name,
                    )

        return ContainerData(
            source_path=path,
            is_packed=True,
            manifest=manifest,
            manifest_raw=manifest_raw,
            payloads=payloads,
            entry_digests=entry_digests,
            zip_entries=entry_map,
            warnings=warnings,
        )


def read_auditum_dir(
    dir_path: Path | str,
    *,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> ContainerData:
    """Walk and structurally verify an unpacked .auditum.d/ directory bundle."""
    root = Path(dir_path)
    if not root.is_dir():
        raise AuditumError(AUDITUM_E_INVALID_ZIP, f"Directory bundle not found: {root}", path=str(root))
    if root.is_symlink():
        raise AuditumError(
            AUDITUM_E_PROHIBITED_ENTRY_TYPE,
            f"Unpacked bundle root must not be a symlink: {root}",
            path=str(root),
        )

    files: dict[str, Path] = {}
    total_metadata_bytes = 0

    for current_root, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_path = Path(current_root)

        # Reject symlinked subdirectories immediately
        for dname in dirnames:
            dpath = cur_path / dname
            st = dpath.lstat()
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                rel = dpath.relative_to(root).as_posix()
                raise AuditumError(
                    AUDITUM_E_PROHIBITED_ENTRY_TYPE,
                    f"Prohibited non-directory / symlink inside bundle: {rel}",
                    path=rel,
                )

        for fname in filenames:
            fpath = cur_path / fname
            rel_posix = fpath.relative_to(root).as_posix()
            st = fpath.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise AuditumError(
                    AUDITUM_E_PROHIBITED_ENTRY_TYPE,
                    f"Prohibited non-regular file (symlink/FIFO/socket/device): {rel_posix}",
                    path=rel_posix,
                )
            rel_valid = validate_archive_path(rel_posix, limits=limits)
            if rel_valid in files:
                raise AuditumError(
                    AUDITUM_E_DUPLICATE_ENTRY,
                    f"Duplicate normalized path in bundle: {rel_valid}",
                    path=rel_valid,
                )
            files[rel_valid] = fpath
            if len(files) > limits.max_entries:
                raise AuditumError(
                    AUDITUM_E_LIMIT_EXCEEDED,
                    f"Bundle entry count exceeds limit {limits.max_entries}",
                    path=rel_valid,
                )
            if not rel_valid.startswith("media/"):
                total_metadata_bytes += st.st_size
                if total_metadata_bytes > limits.max_metadata_bytes:
                    raise AuditumError(
                        AUDITUM_E_LIMIT_EXCEEDED,
                        f"Bundle metadata bytes exceed limit {limits.max_metadata_bytes}",
                        path=rel_valid,
                    )

    if MIMETYPE_NAME in files:
        mt_bytes = files[MIMETYPE_NAME].read_bytes()
        if mt_bytes != MIMETYPE_VALUE:
            raise AuditumError(
                AUDITUM_E_MIMETYPE_INVALID,
                f"Invalid mimetype file content {mt_bytes!r}",
                path=MIMETYPE_NAME,
            )

    if MANIFEST_NAME not in files:
        raise AuditumError(AUDITUM_E_MANIFEST_MISSING, "Bundle is missing manifest.json")

    manifest_path = files[MANIFEST_NAME]
    if manifest_path.stat().st_size > limits.max_single_json_bytes:
        raise AuditumError(
            AUDITUM_E_LIMIT_EXCEEDED,
            f"manifest.json exceeds single JSON size limit ({limits.max_single_json_bytes})",
            path=MANIFEST_NAME,
        )
    manifest_raw = manifest_path.read_bytes()
    is_jcs, manifest = verify_canonical_jcs(
        manifest_raw,
        path=MANIFEST_NAME,
        max_depth=limits.max_json_depth,
    )
    if not is_jcs:
        raise AuditumError(
            AUDITUM_E_NON_CANONICAL_JCS,
            "manifest.json is not canonical RFC 8785 JCS",
            path=MANIFEST_NAME,
        )
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), dict):
        raise AuditumError(
            AUDITUM_E_INVALID_ZIP,
            "manifest.json must be an object with an 'entries' mapping",
            path=MANIFEST_NAME,
        )

    actual_paths = set(files.keys()) - {MIMETYPE_NAME, MANIFEST_NAME}
    declared_paths = set(manifest["entries"].keys())
    undeclared = sorted(actual_paths - declared_paths)
    if undeclared:
        raise AuditumError(
            AUDITUM_E_UNDECLARED_ENTRY,
            f"Undeclared file in directory bundle not in manifest.entries: {undeclared[0]}",
            path=undeclared[0],
        )
    missing = sorted(declared_paths - actual_paths)
    if missing:
        raise AuditumError(
            AUDITUM_E_MISSING_DECLARED_ENTRY,
            f"Declared file missing from directory bundle: {missing[0]}",
            path=missing[0],
        )

    payloads: dict[str, bytes] = {}
    entry_digests: dict[str, tuple[int, str]] = {}

    for rel_path in sorted(actual_paths):
        fpath = files[rel_path]
        declared_meta = manifest["entries"][rel_path]
        if rel_path.startswith("media/"):
            hasher = hashlib.sha256()
            byte_len = 0
            with fpath.open("rb") as src:
                while True:
                    chunk = src.read(_STREAM_CHUNK)
                    if not chunk:
                        break
                    byte_len += len(chunk)
                    hasher.update(chunk)
            digest_hex = hasher.hexdigest()
        else:
            if (
                rel_path.startswith("layers/")
                or rel_path.startswith("disclosures/")
                or rel_path.startswith("signatures/")
            ) and fpath.stat().st_size > limits.max_single_json_bytes:
                raise AuditumError(
                    AUDITUM_E_LIMIT_EXCEEDED,
                    f"JSON entry {rel_path} exceeds single JSON size limit",
                    path=rel_path,
                )
            raw = fpath.read_bytes()
            byte_len = len(raw)
            digest_hex = hashlib.sha256(raw).hexdigest()
            payloads[rel_path] = raw

        entry_digests[rel_path] = (byte_len, digest_hex)
        if isinstance(declared_meta, dict):
            if declared_meta.get("sha256") != digest_hex:
                raise AuditumError(
                    AUDITUM_E_DIGEST_MISMATCH,
                    f"Entry SHA-256 {digest_hex} != manifest.entries sha256 {declared_meta.get('sha256')}",
                    path=rel_path,
                )
            if declared_meta.get("bytes") != byte_len:
                raise AuditumError(
                    AUDITUM_E_ENTRY_SIZE_MISMATCH,
                    f"Entry byte size {byte_len} != manifest.entries bytes {declared_meta.get('bytes')}",
                    path=rel_path,
                )

    return ContainerData(
        source_path=root,
        is_packed=False,
        manifest=manifest,
        manifest_raw=manifest_raw,
        payloads=payloads,
        entry_digests=entry_digests,
    )


def load_container(path: Path | str, *, limits: ContainerLimits = DEFAULT_LIMITS) -> ContainerData:
    """Load either a packed .auditum archive or an unpacked .auditum.d/ bundle."""
    p = Path(path)
    if p.is_dir():
        return read_auditum_dir(p, limits=limits)
    return read_auditum_zip(p, limits=limits)


def locate_media_slice(
    archive_path: Path | str,
    media_sha256: str,
    *,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> MediaSlice | None:
    """Locate zero-copy byte range [data_start, data_end) for a STORED media entry."""
    p = Path(archive_path)
    file_size = p.stat().st_size
    prefix = f"media/sha256/{media_sha256}."
    with p.open("rb") as fp:
        entries = _read_and_preflight_zip_index(fp, file_size, limits)
        for entry in entries:
            if entry.name.startswith(prefix):
                return MediaSlice(
                    path=entry.name,
                    data_start=entry.data_offset,
                    data_end=entry.data_offset + entry.uncomp_size,
                    bytes=entry.uncomp_size,
                    aligned_64=entry.aligned_64,
                )
    return None


def unpack_archive_raw(
    archive_path: Path | str,
    output_dir: Path | str,
    *,
    overwrite: bool = False,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Losslessly unpack a verified .auditum archive into a .auditum.d/ directory atomically."""
    src = Path(archive_path)
    dst = Path(output_dir)
    if dst.exists():
        if not overwrite:
            raise AuditumError(
                AUDITUM_E_TARGET_EXISTS,
                f"Refusing to overwrite existing directory without overwrite=True: {dst}",
                path=str(dst),
            )

    container = read_auditum_zip(src, limits=limits)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=".auditum-unpack-", dir=str(dst.parent)))

    try:
        # Write mimetype
        mt_file = tmp_dir / MIMETYPE_NAME
        mt_file.write_bytes(MIMETYPE_VALUE)
        os.chmod(mt_file, 0o644)

        # Write non-media entries verbatim
        for rel_path, raw_bytes in sorted(container.payloads.items()):
            target = tmp_dir / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw_bytes)
            os.chmod(target, 0o644)

        # Stream media entries verbatim directly from packed archive
        with src.open("rb") as fp:
            for rel_path, meta in sorted(container.zip_entries.items()):
                if not rel_path.startswith("media/"):
                    continue
                target = tmp_dir / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                fp.seek(meta.data_offset)
                remaining = meta.uncomp_size
                with target.open("wb") as out_fp:
                    while remaining > 0:
                        chunk = fp.read(min(_STREAM_CHUNK, remaining))
                        if not chunk:
                            raise AuditumError(
                                AUDITUM_E_INVALID_ZIP,
                                f"Unexpected EOF unpacking media {rel_path}",
                                path=rel_path,
                            )
                        out_fp.write(chunk)
                        remaining -= len(chunk)
                os.chmod(target, 0o644)

        # Write manifest.json verbatim
        mf_file = tmp_dir / MANIFEST_NAME
        mf_file.write_bytes(container.manifest_raw)
        os.chmod(mf_file, 0o644)

        if dst.exists() and overwrite:
            shutil.rmtree(dst)
        os.replace(tmp_dir, dst)
        return dst
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


def pack_dir_raw(
    source_dir: Path | str,
    output_archive: Path | str,
    *,
    overwrite: bool = False,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Pack a structurally verified .auditum.d/ directory into a deterministic .auditum archive."""
    container = read_auditum_dir(source_dir, limits=limits)
    root = Path(source_dir)

    entries: dict[str, bytes | Path] = {MANIFEST_NAME: container.manifest_raw}
    comp_overrides: dict[str, int] = {}

    for rel_path, meta in container.manifest["entries"].items():
        if rel_path.startswith("media/"):
            entries[rel_path] = root / rel_path
        else:
            entries[rel_path] = container.payloads[rel_path]
        declared_comp = meta.get("compression") if isinstance(meta, dict) else None
        comp_overrides[rel_path] = default_compression_for_path(rel_path, declared=declared_comp)

    return write_auditum_zip(
        entries,
        output_archive,
        compression_overrides=comp_overrides,
        overwrite=overwrite,
        limits=limits,
    )
