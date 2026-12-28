"""Container security, ZIP safety profile, ZIP64, and dual-form tests."""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import zlib
from pathlib import Path

import pytest
from auditum.container import (
    FIXED_DOS_DATE,
    FIXED_DOS_TIME,
    MANIFEST_NAME,
    METHOD_DEFLATE,
    METHOD_STORED,
    MIMETYPE_NAME,
    MIMETYPE_VALUE,
    UNIX_REG_0644_ATTR,
    ZIP_SYSTEM_UNIX,
    ContainerLimits,
    load_container,
    validate_archive_path,
)
from auditum.dag import init_bundle, pack, verify
from auditum.errors import (
    AUDITUM_E_DUPLICATE_ENTRY,
    AUDITUM_E_ENCRYPTED_ENTRY,
    AUDITUM_E_LIMIT_EXCEEDED,
    AUDITUM_E_MANIFEST_NOT_LAST,
    AUDITUM_E_MEDIA_COMPRESSED,
    AUDITUM_E_PROHIBITED_ENTRY_TYPE,
    AUDITUM_E_TARGET_EXISTS,
    AUDITUM_E_UNDECLARED_ENTRY,
    AUDITUM_E_UNSAFE_PATH,
    AUDITUM_E_UNSUPPORTED_COMPRESSION,
    AuditumError,
)
from auditum.jcs import canonicalize_bytes


def _craft_zip(
    path: Path,
    entries: list[tuple[str, bytes, int, int, int]],
    *,
    force_zip64: bool = False,
) -> Path:
    """entries: list of (name, raw_bytes, method, flags, external_attr)."""
    with path.open("wb") as fp:
        cds: list[bytes] = []
        for name, raw, method, flags, ext_attr in entries:
            nb = name.encode("utf-8")
            crc = zlib.crc32(raw) & 0xFFFFFFFF
            if method == METHOD_STORED:
                comp = raw
            elif method == METHOD_DEFLATE:
                c = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
                comp = c.compress(raw) + c.flush()
            else:
                comp = raw
            lfh_off = fp.tell()
            z64_extra = b""
            lcomp, luncomp, ver_need = len(comp), len(raw), 20
            if force_zip64 and name != MIMETYPE_NAME:
                z64_extra = struct.pack("<HHQQ", 0x0001, 16, len(raw), len(comp))
                lcomp = luncomp = 0xFFFFFFFF
                ver_need = 45
            fp.write(
                struct.pack(
                    "<4sHHHHHIIIHH",
                    b"PK\x03\x04",
                    ver_need,
                    flags,
                    method,
                    FIXED_DOS_TIME,
                    FIXED_DOS_DATE,
                    crc,
                    lcomp,
                    luncomp,
                    len(nb),
                    len(z64_extra),
                )
                + nb
                + z64_extra
                + comp
            )
            cd_extra = b""
            ccomp, cuncomp, coff = len(comp), len(raw), lfh_off
            if force_zip64 and name != MIMETYPE_NAME:
                cd_extra = struct.pack("<HHQQQ", 0x0001, 24, len(raw), len(comp), lfh_off)
                ccomp = cuncomp = coff = 0xFFFFFFFF
            cds.append(
                struct.pack(
                    "<4sHHHHHHIIIHHHHHII",
                    b"PK\x01\x02",
                    (ZIP_SYSTEM_UNIX << 8) | ver_need,
                    ver_need,
                    flags,
                    method,
                    FIXED_DOS_TIME,
                    FIXED_DOS_DATE,
                    crc,
                    ccomp,
                    cuncomp,
                    len(nb),
                    len(cd_extra),
                    0,
                    0,
                    0,
                    ext_attr,
                    coff,
                )
                + nb
                + cd_extra
            )
        cd_off = fp.tell()
        for cd in cds:
            fp.write(cd)
        cd_size = fp.tell() - cd_off
        if force_zip64:
            z64_off = fp.tell()
            fp.write(
                struct.pack(
                    "<4sQHHIIQQQQ",
                    b"PK\x06\x06",
                    44,
                    (ZIP_SYSTEM_UNIX << 8) | 45,
                    45,
                    0,
                    0,
                    len(cds),
                    len(cds),
                    cd_size,
                    cd_off,
                )
            )
            fp.write(struct.pack("<4sIQI", b"PK\x06\x07", 0, z64_off, 1))
            fp.write(
                struct.pack(
                    "<4sHHHHIIH",
                    b"PK\x05\x06",
                    0,
                    0,
                    0xFFFF,
                    0xFFFF,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    0,
                )
            )
        else:
            fp.write(
                struct.pack(
                    "<4sHHHHIIH",
                    b"PK\x05\x06",
                    0,
                    0,
                    len(cds),
                    len(cds),
                    cd_size,
                    cd_off,
                    0,
                )
            )
    return path


def _minimal_layer_and_manifest() -> tuple[str, bytes, bytes]:
    layer = {
        "schema": "auditum.layer/1",
        "kind": "encounter",
        "parent_ids": [],
        "created_at": "2026-12-27T00:00:00Z",
        "subject": "Container test encounter",
    }
    lb = canonicalize_bytes(layer)
    lh = hashlib.sha256(lb).hexdigest()
    lp = f"layers/sha256/{lh}.json"
    mf = {
        "format": "auditum/1",
        "profiles": [],
        "required_profiles": [],
        "genesis_id": f"sha256:{lh}",
        "head_ids": [f"sha256:{lh}"],
        "logical_ids": [],
        "projection": "absent",
        "media": [],
        "entries": {
            lp: {
                "bytes": len(lb),
                "sha256": lh,
                "role": "layer",
                "media_type": "application/vnd.auditum.layer+json",
                "compression": "deflate",
            }
        },
    }
    return lp, lb, canonicalize_bytes(mf)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/etc/passwd",
        "../escape.txt",
        "a/../b.json",
        "./a.json",
        "a\\b.json",
        "C:file.txt",
        "a//b.json",
        "a\x00b.json",
        "Cafe\u0301.txt",  # NFD instead of NFC
    ],
)
def test_unsafe_paths_rejected(bad_path: str) -> None:
    with pytest.raises(AuditumError) as ei:
        validate_archive_path(bad_path)
    assert ei.value.code == AUDITUM_E_UNSAFE_PATH


def test_zip_safety_rejections(tmp_path: Path) -> None:
    lp, lb, mb = _minimal_layer_and_manifest()

    # Method 93 (ZSTD) rejected
    zstd_path = _craft_zip(
        tmp_path / "zstd.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (lp, lb, 93, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_UNSUPPORTED_COMPRESSION in verify(zstd_path).error_codes

    # Encrypted flag rejected
    enc_path = _craft_zip(
        tmp_path / "enc.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0x0001, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_ENCRYPTED_ENTRY in verify(enc_path).error_codes

    # Duplicate entry rejected
    dup_path = _craft_zip(
        tmp_path / "dup.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_DUPLICATE_ENTRY in verify(dup_path).error_codes

    # Symlink UNIX mode rejected
    sym_attr = (stat.S_IFLNK | 0o777) << 16
    sym_path = _craft_zip(
        tmp_path / "sym.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, sym_attr),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_PROHIBITED_ENTRY_TYPE in verify(sym_path).error_codes

    # manifest.json not final entry rejected
    not_last = _craft_zip(
        tmp_path / "not_last.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_MANIFEST_NOT_LAST in verify(not_last).error_codes

    # Compressed media entry rejected
    media_bytes = b"RIFF0000WAVE"
    mhex = hashlib.sha256(media_bytes).hexdigest()
    mpath = f"media/sha256/{mhex}.wav"
    comp_media = _craft_zip(
        tmp_path / "comp_media.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (mpath, media_bytes, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    assert AUDITUM_E_MEDIA_COMPRESSED in verify(comp_media).error_codes


def test_zip_bomb_ratio_rejected(tmp_path: Path) -> None:
    lp, lb, mb = _minimal_layer_and_manifest()
    # 500 KiB of zero bytes compresses > 500:1, exceeding 100:1 ratio limit
    bomb = b"\x00" * (512 * 1024)
    bomb_path = _craft_zip(
        tmp_path / "bomb.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            ("features/sha256/" + ("0" * 64) + ".bin", bomb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
    )
    rep = verify(bomb_path, limits=ContainerLimits(max_deflate_ratio=100.0))
    assert not rep.ok
    assert AUDITUM_E_LIMIT_EXCEEDED in rep.error_codes


def test_zip64_headers_parsed_and_verified(tmp_path: Path) -> None:
    lp, lb, mb = _minimal_layer_and_manifest()
    z64_path = _craft_zip(
        tmp_path / "zip64.auditum",
        [
            (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, 0, UNIX_REG_0644_ATTR),
            (lp, lb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
            (MANIFEST_NAME, mb, METHOD_DEFLATE, 0, UNIX_REG_0644_ATTR),
        ],
        force_zip64=True,
    )
    rep = verify(z64_path)
    assert rep.ok, f"ZIP64 archive failed verification: {rep.errors}"
    assert load_container(z64_path).is_packed is True


def test_unpacked_dir_rejects_symlinks_stray_files_and_silent_overwrite(tmp_path: Path) -> None:
    bdir = tmp_path / "sample.auditum.d"
    init_bundle(bdir, subject="Unpacked safety check", created_at="2026-12-27T00:00:00Z")
    out = tmp_path / "sample.auditum"
    pack(bdir, out)

    # Refuses silent overwrite
    with pytest.raises(AuditumError) as ei:
        pack(bdir, out, overwrite=False)
    assert ei.value.code == AUDITUM_E_TARGET_EXISTS

    # Stray .DS_Store rejected in directory bundle
    ds = bdir / ".DS_Store"
    ds.write_bytes(b"stray")
    assert AUDITUM_E_UNDECLARED_ENTRY in verify(bdir).error_codes
    ds.unlink()

    # Symlink rejected in directory bundle
    sym = bdir / "link.txt"
    os.symlink("/etc/hosts", sym)
    assert AUDITUM_E_PROHIBITED_ENTRY_TYPE in verify(bdir).error_codes
    sym.unlink()
    assert verify(bdir).ok
