"""Emit a bare auditum/1 encounter with Python's standard library.

Run python3 -I examples/minimal_emitter.py example.auditum
The fixed example uses only ASCII keys, strings and small integers.
For arbitrary JSON, use a full RFC 8785 serializer.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED, ZIP_STORED


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":"), sort_keys=True).encode("utf-8")


def emit(path):
    layer = encode({
        "schema": "auditum.layer/1",
        "kind": "encounter",
        "created_at": "2026-12-27T00:00:00Z",
        "occurred_at": "2026-12-27T00:00:00Z",
        "subject": "Minimal bare Tier 0 audio-absent listening encounter",
        "parent_ids": [],
        "media_absence": {
            "absence_kind": "not_retained",
            "attributed_to": "tier0-bare-emitter",
            "note": "Minimal 3-entry Tier 0 bare archive with zero audio and zero vendor extensions.",
        },
    })
    digest = sha256(layer).hexdigest()
    name = f"layers/sha256/{digest}.json"
    genesis = "sha256:" + digest
    manifest = encode({
        "format": "auditum/1",
        "spec_revision": "1.0.0-draft",
        "genesis_id": genesis,
        "head_ids": [genesis],
        "media": [],
        "projection": "absent",
        "profiles": [],
        "required_profiles": [],
        "logical_ids": [],
        "entries": {
            name: {
                "bytes": len(layer),
                "compression": "deflate",
                "sha256": digest,
                "role": "layer",
                "media_type": "application/vnd.auditum.layer+json",
            },
        },
    })
    files = {
        "mimetype": b"application/vnd.auditum+zip",
        name: layer,
        "manifest.json": manifest,
    }
    with TemporaryDirectory(dir=path.parent) as tmp:
        stage = Path(tmp) / "snapshot"
        with ZipFile(stage, "x") as archive:
            for entry, data in files.items():
                info = ZipInfo(entry, (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                method = ZIP_STORED if entry == "mimetype" else ZIP_DEFLATED
                archive.writestr(info, data, compress_type=method, compresslevel=9)
        with ZipFile(stage) as archive:
            if archive.namelist() != list(files) or any(
                archive.read(k) != v for k, v in files.items()
            ):
                raise ValueError("Archive verification failed")
        os.link(stage, path)  # Atomic publication, never replace an existing file.


if __name__ == "__main__":
    emit(Path(sys.argv[1]))
