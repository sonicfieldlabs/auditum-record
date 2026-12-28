"""Conformance matrix test suite verifying all materialized fixtures."""

from __future__ import annotations

import io
import json
import wave
from pathlib import Path

import pytest
from auditum.container import load_container, locate_media_slice
from auditum.dag import diff_records, pack, unpack, verify
from auditum.errors import AUDITUM_E_FORGETTING_INVALID
from auditum.sign import has_crypto
from conftest import CONFORMANCE_DIR, SCHEMAS_DIR, VECTORS_DIR


def _load_matrix() -> dict:
    return json.loads((CONFORMANCE_DIR / "matrix.json").read_text(encoding="utf-8"))


_MATRIX = _load_matrix()


@pytest.mark.parametrize("vec", _MATRIX["positive_vectors"], ids=lambda v: v["id"])
def test_positive_conformance_vector_valid_and_reproducible(vec: dict, tmp_path: Path) -> None:
    archive_path = VECTORS_DIR / f"{vec['id']}.auditum"
    assert archive_path.is_file(), f"Missing fixture {archive_path}"

    if vec["id"] == "pos-08-ed25519-signed-chain" and not has_crypto():
        pytest.skip("cryptography not installed")

    report = verify(archive_path)
    assert report.ok, f"{vec['id']} failed: {report.errors}"
    assert report.manifest is not None
    assert report.manifest["projection"] == vec["projection"]
    assert sorted(report.manifest["profiles"]) == sorted(vec["profiles"])

    # Lossless bit-reproducible unpack -> pack round-trip
    unpacked_dir = tmp_path / f"{vec['id']}.auditum.d"
    repacked_path = tmp_path / f"{vec['id']}.repacked.auditum"
    unpack(archive_path, unpacked_dir)
    assert verify(unpacked_dir).ok
    pack(unpacked_dir, repacked_path)
    from zipfile import ZipFile

    with ZipFile(repacked_path) as actual, ZipFile(archive_path) as expected:
        assert actual.namelist() == expected.namelist()
        assert all(actual.read(p) == expected.read(p) for p in actual.namelist())
    # Forced ZIP64 is a representation choice. Repacking uses the shortest header.
    if not vec["id"].startswith(("pos-15", "pos-17")):
        assert repacked_path.read_bytes() == archive_path.read_bytes()


@pytest.mark.parametrize("vec", _MATRIX["negative_vectors"], ids=lambda v: v["id"])
def test_negative_conformance_vector_exact_error_code(vec: dict) -> None:
    archive_path = VECTORS_DIR / f"{vec['id']}.auditum"
    assert archive_path.is_file(), f"Missing fixture {archive_path}"

    if vec["id"] == "neg-06-invalid-ed25519-signature" and not has_crypto():
        pytest.skip("cryptography not installed")

    report = verify(archive_path)
    assert not report.ok, f"{vec['id']} unexpectedly passed verification"
    assert vec["expected_error_code"] == report.error_codes[0], (
        f"{vec['id']} got {report.error_codes}, expected {vec['expected_error_code']}"
    )


def test_pos01_bare_size_and_magic_bytes() -> None:
    pos01 = VECTORS_DIR / "pos-01-minimal-tier0-bare.auditum"
    raw = pos01.read_bytes()
    assert 950 <= len(raw) <= 1400
    assert raw[0:4] == b"PK\x03\x04"
    assert raw[8:10] == b"\x00\x00"  # STORED
    assert raw[10:14] == b"\x00\x00\x21\x00"  # DOS 1980-01-01 00:00:00
    assert raw[28:30] == b"\x00\x00"  # extra_len == 0
    assert raw[30:38] == b"mimetype"
    assert raw[38:65] == b"application/vnd.auditum+zip"


def test_pos02_bioacoustics_redaction_preserves_hashes_and_aligned_wav() -> None:
    full_path = VECTORS_DIR / "pairs" / "pos-02-bioacoustics-audiomoth-birdnet-full.auditum"
    red_path = VECTORS_DIR / "pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum"
    assert verify(full_path).ok
    assert verify(red_path).ok

    d = diff_records(full_path, red_path)
    assert d["same_genesis"] is True
    assert d["layers_only_in_a"] == []
    assert len(d["shared_layers"]) == 5
    assert len(d["layers_only_in_b"]) == 1  # projection_receipt appended
    assert len(d["disclosures_removed_in_b"]) == 1

    red_cont = load_container(red_path)
    md = red_cont.payloads["AUDITUM.md"].decode("utf-8")
    assert "6.31415" not in md
    assert "protected-ridge-04" not in md
    assert "- Unavailable: 1" in md

    # Zero-copy 64-byte aligned WAV slicing directly from packed .auditum
    m0 = red_cont.manifest["media"][0]
    sl = locate_media_slice(red_path, m0["sha256"])
    assert sl is not None
    assert sl.aligned_64 is True
    raw_wav = red_path.read_bytes()[sl.data_start : sl.data_end]
    with wave.open(io.BytesIO(raw_wav), "rb") as wf:
        assert wf.getnchannels() == 1
        assert wf.getframerate() == 48000
        assert wf.getnframes() == 240


def test_pos03_whisper_isolates_transcript() -> None:
    pos03 = VECTORS_DIR / "pos-03-whisper-asr-redacted-speech.auditum"
    cont = load_container(pos03)
    md = cont.payloads["AUDITUM.md"].decode("utf-8")
    assert "FORBIDDEN UNTYPED FREE-TEXT TRANSCRIPT SUMMARY" not in md
    assert "- Not retained: 2" in md and "- Unavailable: 1" in md


def test_pos06_plural_fork_two_heads_and_branch_diff() -> None:
    pos06 = VECTORS_DIR / "pos-06-plural-disagreement-fork.auditum"
    cont = load_container(pos06)
    assert len(cont.manifest["head_ids"]) == 2
    branch_diff = diff_records(pos06)
    assert branch_diff["mode"] == "branches"
    assert len(branch_diff["disputes"]) == 2
    assert len(branch_diff["only_in_a"]) >= 1
    assert len(branch_diff["only_in_b"]) >= 1


def test_pos07_tombstone_blocks_resurrection() -> None:
    pos07 = VECTORS_DIR / "pos-07-pruned-ancestor-forgetting.auditum"
    cont = load_container(pos07)
    # Passing an existing layer ID as a host tombstone must reject resurrection
    rep = verify(
        pos07,
        registry={cont.manifest["genesis_id"]: {"pruned_layer_ids": [cont.manifest["genesis_id"]]}},
    )
    assert not rep.ok
    assert AUDITUM_E_FORGETTING_INVALID in rep.error_codes


def test_all_positive_vectors_validate_against_json_schemas() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    validators = {
        name: jsonschema.Draft202012Validator(
            json.loads((SCHEMAS_DIR / f"{name}.schema.json").read_text(encoding="utf-8")),
            format_checker=jsonschema.FormatChecker(),
        )
        for name in ("manifest", "layer", "signature", "disclosure")
    }

    targets = [VECTORS_DIR / f"{v['id']}.auditum" for v in _MATRIX["positive_vectors"]]
    targets.append(VECTORS_DIR / "pairs" / "pos-02-bioacoustics-audiomoth-birdnet-full.auditum")

    for archive_path in targets:
        cont = load_container(archive_path)
        validators["manifest"].validate(cont.manifest)
        for rel, raw in cont.payloads.items():
            if rel.startswith("layers/"):
                validators["layer"].validate(json.loads(raw))
            elif rel.startswith("disclosures/"):
                validators["disclosure"].validate(json.loads(raw))
            elif rel.startswith("signatures/"):
                validators["signature"].validate(json.loads(raw))
