#!/usr/bin/env python3
"""Deterministic conformance fixture generator for Auditum Record (auditum/1).

Generates all 8 positive golden archives (pos-01..pos-08) and 10 adversarial
negative archives (neg-01..neg-10) declared in `conformance/matrix.json`, plus:
- `pairs/pos-02-bioacoustics-audiomoth-birdnet-full.auditum` (pre-redaction full snapshot)
- `unpacked/pos-01-minimal-tier0-bare.auditum.d/` (unpacked dual-form directory)
- `vectors-index.json` (deterministic SHA-256 and size manifest of generated fixtures)

Run with optional cryptography support (for pos-08 / neg-06 Ed25519 fixtures):
    uv run --python 3.12 --with cryptography python conformance/vectors/generate_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import shutil
import struct
import sys
import tempfile
import wave
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
PY_SRC = REPO_ROOT / "packages" / "auditum-py" / "src"
if str(PY_SRC) not in sys.path:
    sys.path.insert(0, str(PY_SRC))

from auditum.container import (
    ALIGNMENT_EXTRA_ID,
    FIXED_DOS_DATE,
    FIXED_DOS_TIME,
    MANIFEST_NAME,
    MEDIA_ALIGNMENT,
    METHOD_DEFLATE,
    METHOD_STORED,
    MIMETYPE_NAME,
    MIMETYPE_VALUE,
    UNIX_REG_0644_ATTR,
    ZIP_SYSTEM_UNIX,
    load_container,
    locate_media_slice,
    write_auditum_zip,
)
from auditum.dag import (
    append_layer,
    forget_items,
    init_bundle,
    pack,
    project,
    unpack,
    verify,
)
from auditum.jcs import canonicalize_bytes
from auditum.sign import (
    encode_public_key_b64url,
    key_fingerprint,
    public_key_from_private,
    sign_layer_bytes,
)

VECTORS_DIR = Path(__file__).resolve().parent
PAIRS_DIR = VECTORS_DIR / "pairs"
UNPACKED_DIR = VECTORS_DIR / "unpacked"
MATRIX_PATH = REPO_ROOT / "conformance" / "matrix.json"

# RFC 8032 Section 7.1 TEST 1 public test seed (non-secret public conformance test vector)
TEST_ED25519_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)

SPEC_REV = "1.0.0-draft"


def make_pcm_wav(*, sample_rate: int = 8000, num_samples: int = 80, freq_hz: float = 440.0) -> bytes:
    """Synthesize a tiny valid 16-bit mono PCM WAV file using Python stdlib only."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        frames = bytearray()
        for i in range(num_samples):
            val = int(12000 * math.sin(2.0 * math.pi * freq_hz * i / sample_rate))
            frames.extend(struct.pack("<h", val))
        wf.writeframes(bytes(frames))
    return buf.getvalue()


def _deflate(data: bytes) -> bytes:
    comp = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    return comp.compress(data) + comp.flush()


def _write_raw_custom_zip(
    output_path: Path,
    specs: list[tuple[str, bytes, int, bytes]],
) -> Path:
    """Low-level ZIP builder for adversarial negative fixtures.

    Each tuple in `specs` is (name, raw_bytes, compression_method, lfh_extra_bytes).
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("wb") as fp:
        cd_records: list[bytes] = []
        for name, raw_data, method, lfh_extra in specs:
            name_bytes = name.encode("utf-8")
            crc = zlib.crc32(raw_data) & 0xFFFFFFFF
            uncomp_size = len(raw_data)
            comp_data = raw_data if method == METHOD_STORED else _deflate(raw_data)
            comp_size = len(comp_data)
            flags = 0x0000 if name.isascii() else 0x0800
            lfh_offset = fp.tell()

            lfh = struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                20,
                flags,
                method,
                FIXED_DOS_TIME,
                FIXED_DOS_DATE,
                crc,
                comp_size,
                uncomp_size,
                len(name_bytes),
                len(lfh_extra),
            )
            fp.write(lfh + name_bytes + lfh_extra + comp_data)

            cdh = struct.pack(
                "<4sHHHHHHIIIHHHHHII",
                b"PK\x01\x02",
                (ZIP_SYSTEM_UNIX << 8) | 20,
                20,
                flags,
                method,
                FIXED_DOS_TIME,
                FIXED_DOS_DATE,
                crc,
                comp_size,
                uncomp_size,
                len(name_bytes),
                0,
                0,
                0,
                0,
                UNIX_REG_0644_ATTR,
                lfh_offset,
            )
            cd_records.append(cdh + name_bytes)

        cd_offset = fp.tell()
        for rec in cd_records:
            fp.write(rec)
        cd_size = fp.tell() - cd_offset
        eocd = struct.pack(
            "<4sHHHHIIH",
            b"PK\x05\x06",
            0,
            0,
            len(cd_records),
            len(cd_records),
            cd_size,
            cd_offset,
            0,
        )
        fp.write(eocd)
    return output_path


def _align_extra_for(lfh_offset: int, name_bytes: bytes) -> bytes:
    base = lfh_offset + 30 + len(name_bytes)
    rem = base % MEDIA_ALIGNMENT
    if rem == 0:
        return b""
    pad = MEDIA_ALIGNMENT - rem
    if pad < 4:
        pad += MEDIA_ALIGNMENT
    return struct.pack("<HH", ALIGNMENT_EXTRA_ID, pad - 4) + (b"\x00" * (pad - 4))


def generate_all() -> dict[str, Any]:
    PAIRS_DIR.mkdir(parents=True, exist_ok=True)
    UNPACKED_DIR.mkdir(parents=True, exist_ok=True)

    wav_bird = make_pcm_wav(sample_rate=48000, num_samples=240, freq_hz=2400.0)
    wav_tone = make_pcm_wav(sample_rate=8000, num_samples=80, freq_hz=440.0)
    wav_bird_sha = hashlib.sha256(wav_bird).hexdigest()
    wav_tone_sha = hashlib.sha256(wav_tone).hexdigest()

    with tempfile.TemporaryDirectory(prefix="auditum-gen-") as tmp_str:
        tmp = Path(tmp_str)

        # =====================================================================
        # POSITIVE VECTORS (pos-01 .. pos-08)
        # =====================================================================

        # --- pos-01: Minimal bare Tier 0 audio-absent Auditum Record (~950-1350 B) ---
        pos01_dir = tmp / "pos-01.auditum.d"
        init_bundle(
            pos01_dir,
            subject="Minimal bare Tier 0 audio-absent listening encounter",
            created_at="2026-12-27T00:00:00Z",
            occurred_at="2026-12-27T00:00:00Z",
            projection="absent",
            profiles=[],
            spec_revision=SPEC_REV,
            media_absence={
                "absence_kind": "not_retained",
                "attributed_to": "tier0-bare-emitter",
                "note": "Minimal 3-entry Tier 0 bare archive with zero audio and zero vendor extensions.",
            },
            include_markdown=False,
            overwrite=True,
        )
        pos01_out = VECTORS_DIR / "pos-01-minimal-tier0-bare.auditum"
        pack(pos01_dir, pos01_out, overwrite=True)
        pos01_size = pos01_out.stat().st_size
        assert 950 <= pos01_size <= 1350, f"Unexpected bare pos-01 size: {pos01_size}"
        # Also export unpacked dual-form bundle
        unpack(pos01_out, UNPACKED_DIR / "pos-01-minimal-tier0-bare.auditum.d", overwrite=True)

        # --- pos-02: AudioMoth + BirdNET bioacoustics full & redacted pair ---
        pos02_full_dir = tmp / "pos-02-full.auditum.d"
        gps_disclosure = {
            "schema": "auditum.disclosure/1",
            "audience": "conservation_stewards",
            "category": "location",
            "created_at": "2026-12-27T04:15:00Z",
            "payload": {
                "latitude": 6.31415,
                "longitude": -76.12345,
                "elevation_m": 2650,
                "nest_site": "protected-ridge-04",
            },
            "retention_note": "Strip prior to public bioacoustics publication.",
            "redaction_hint": {
                "absence_kind": "refused",
                "subject": "exact_gps_coordinates",
                "attributed_to": "endangered-species-protection-policy",
            },
        }
        _, pos02_mf, pos02_gen = init_bundle(
            pos02_full_dir,
            subject="Dawn chorus passive acoustic recording at cloud-forest ridge",
            created_at="2026-12-27T04:15:00Z",
            occurred_at="2026-12-27T04:00:00Z",
            time_zone="America/Bogota",
            projection="full",
            profiles=["auditum.governance/1", "org.birdnet.bioacoustics/1"],
            spec_revision=SPEC_REV,
            media_files=[("m0", wav_bird, "wav", "audio/wav")],
            capture_apparatus={
                "device": "AudioMoth 1.2.0",
                "sample_rate_hz": 48000,
                "channels": 1,
                "notes": "Medium gain, weatherproof case",
            },
            environment={
                "coarse_region": "Antioquia, Colombia (coarsened 25 km)",
                "setting": "montane cloud forest",
            },
            disclosures=[gps_disclosure],
            ext={
                "org.birdnet.bioacoustics/1": {
                    "deployment_id": "ridge-north-04",
                    "firmware": "1.10.0",
                    "temperature_c": 14.5,
                }
            },
            include_markdown=True,
            overwrite=True,
        )
        # Enrich embedded media descriptor with sample rate / duration metadata
        pos02_birdnet_id, _ = append_layer(
            pos02_full_dir,
            {
                "kind": "observation",
                "listener": {
                    "type": "model",
                    "id": "birdnet-analyzer-2.4",
                    "label": "BirdNET Analyzer v2.4",
                },
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "apparatus": {
                    "name": "BirdNET-Analyzer",
                    "version": "2.4.0",
                    "weights_sha256": "a" * 64,
                    "input_sha256": wav_bird_sha,
                    "aperture_hz": [0, 15000],
                },
                "tiers": [
                    {
                        "name": "species_candidates",
                        "events": [
                            {
                                "label": "Grallaria urraoensis",
                                "start_ms": 0,
                                "end_ms": 5,
                                "confidence": 0.87,
                                "uncertainty": "top-1 softmax probability; unverified against juvenile call overlap",
                                "basis": "inferred",
                            }
                        ],
                    }
                ],
                "limits": [
                    "Model score is not a confirmed taxonomic identification",
                    "Band-limited to 0-15 kHz by model frontend",
                ],
                "ext": {
                    "org.birdnet.bioacoustics/1": {
                        "sensitivity": 1.0,
                        "min_confidence": 0.25,
                        "taxon_rank": "species",
                    }
                },
            },
            parent_ids=[pos02_gen],
            created_at="2026-12-27T04:22:10Z",
        )
        pos02_human_id, _ = append_layer(
            pos02_full_dir,
            {
                "kind": "observation",
                "listener": {
                    "type": "human",
                    "id": "orcid:0000-0002-0000-0000",
                    "label": "Field Ornithologist",
                },
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [
                    {
                        "name": "expert_review",
                        "events": [
                            {
                                "label": "Grallaria sp. (ambiguous juvenile vocalization)",
                                "start_ms": 0,
                                "end_ms": 5,
                                "basis": "interpreted",
                                "uncertainty": "Harmonics overlap juvenile calls of sympatric species",
                            }
                        ],
                    }
                ],
                "summary": "Ambiguous call requires follow-up visual or dawn survey.",
            },
            parent_ids=[pos02_gen],
            created_at="2026-12-27T06:00:00Z",
        )
        pos02_dispute_id, _ = append_layer(
            pos02_full_dir,
            {
                "kind": "dispute",
                "target_layer_ids": [pos02_birdnet_id, pos02_human_id],
                "status": "open",
                "actor": {
                    "type": "human",
                    "id": "orcid:0000-0002-0000-0000",
                    "label": "Field Ornithologist",
                },
                "subject": "Species-level identification confidence",
                "time_range_ms": [0, 5],
                "note": "Classifier score is high, but acoustic harmonics remain ambiguous with juvenile calls.",
            },
            parent_ids=[pos02_birdnet_id, pos02_human_id],
            created_at="2026-12-27T06:05:00Z",
        )
        # Add decoupled non-revoked media_release authorizing public bioacoustics audio export
        append_layer(
            pos02_full_dir,
            {
                "kind": "governance",
                "subtype": "media_release",
                "authority": "cloud-forest-stewardship-board",
                "media_releases": [
                    {
                        "media_sha256": wav_bird_sha,
                        "genesis_id": pos02_gen,
                        "audience": "public_bioacoustics",
                        "authorized_by": "cloud-forest-stewardship-board",
                        "basis": "open-bioacoustics-archive-consent",
                        "revoked": False,
                    }
                ],
            },
            parent_ids=[pos02_dispute_id],
            created_at="2026-12-27T06:10:00Z",
        )
        pos02_full_out = PAIRS_DIR / "pos-02-bioacoustics-audiomoth-birdnet-full.auditum"
        pack(pos02_full_dir, pos02_full_out, overwrite=True)

        pos02_redacted_out = VECTORS_DIR / "pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum"
        project(
            pos02_full_out,
            pos02_redacted_out,
            target_projection="redacted",
            authority="endangered-species-protection-policy",
            strip_audiences=["conservation_stewards"],
            created_at="2026-12-27T06:15:00Z",
            note="Stripped exact endangered-species nest GPS coordinates for public sharing.",
            overwrite=True,
        )

        # --- pos-03: Whisper/ASR pipeline with speech-privacy policy & withheld audio ---
        pos03_dir = tmp / "pos-03.auditum.d"
        _, _, pos03_gen = init_bundle(
            pos03_dir,
            subject="Public consultation speech-recognition pass (raw speech withheld)",
            created_at="2026-12-27T08:00:00Z",
            projection="redacted",
            profiles=["auditum.governance/1", "org.speech.asr/1"],
            spec_revision=SPEC_REV,
            media_entries=[
                {
                    "id": "m0",
                    "status": "withheld",
                    "absence_kind": "refused",
                    "attributed_to": "speech-privacy-non-retention-policy",
                    "duration_ms": 4200,
                    "sample_rate_hz": 16000,
                    "channels": 1,
                }
            ],
            include_markdown=True,
            overwrite=True,
        )
        pos03_obs, _ = append_layer(
            pos03_dir,
            {
                "kind": "observation",
                "listener": {
                    "type": "model",
                    "id": "whisper-large-v3",
                    "label": "Whisper Large v3",
                },
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "apparatus": {
                    "name": "whisper.cpp",
                    "version": "1.7.0",
                    "weights_sha256": "b" * 64,
                    "input_sha256": "c" * 64,
                    "aperture_hz": [0, 8000],
                },
                "tiers": [
                    {
                        "name": "speech_activity",
                        "events": [
                            {
                                "label": "utterance_segment",
                                "start_ms": 320,
                                "end_ms": 3890,
                                "confidence": 0.93,
                                "uncertainty": "16 kHz mono downmix; overlapping background voices possible",
                                "basis": "inferred",
                            }
                        ],
                    }
                ],
                "summary": "FORBIDDEN UNTYPED FREE-TEXT TRANSCRIPT SUMMARY",
                "limits": [
                    "Raw speech waveform not retained per speech-privacy policy",
                    "Input downmixed to 16 kHz mono before ASR inference",
                ],
                "ext": {
                    "org.speech.asr/1": {
                        "language": "es",
                        "beam_size": 5,
                        "temperature": 0.0,
                    }
                },
            },
            parent_ids=[pos03_gen],
            created_at="2026-12-27T08:00:05Z",
        )
        append_layer(
            pos03_dir,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "speech-privacy-non-retention-policy",
                "policy_id": "speech-privacy-non-retention-policy",
                "policy_sha256": "d" * 64,
                "content_included": False,
                "rules_applied": ["no-untyped-prose", "speech-non-retention"],
                "withheld": [
                    {
                        "absence_kind": "refused",
                        "subject": "raw_speech_audio",
                        "attributed_to": "speech-privacy-non-retention-policy",
                    }
                ],
            },
            parent_ids=[pos03_obs],
            created_at="2026-12-27T08:00:06Z",
        )
        pos03_out = VECTORS_DIR / "pos-03-whisper-asr-redacted-speech.auditum"
        pack(pos03_dir, pos03_out, overwrite=True)

        # --- pos-04: Decision-only pre-capture refusal record ---
        pos04_dir = tmp / "pos-04.auditum.d"
        _, _, pos04_gen = init_bundle(
            pos04_dir,
            subject="Pre-capture refusal at community rehearsal room",
            created_at="2026-12-27T09:30:00Z",
            projection="absent",
            profiles=["auditum.governance/1"],
            spec_revision=SPEC_REV,
            media_absence={
                "absence_kind": "refused",
                "attributed_to": "participant-prior-consent-gate",
                "note": "Participants declined recording before microphones were armed.",
            },
            include_markdown=True,
            overwrite=True,
        )
        append_layer(
            pos04_dir,
            {
                "kind": "governance",
                "subtype": "refusal",
                "authority": "participant-prior-consent-gate",
                "absence_kind": "refused",
                "attributed_to": "participant-prior-consent-gate",
                "reason": "Capture declined prior to audio acquisition under prior-consent rule.",
                "policy_sha256": "e" * 64,
                "content_included": False,
                "rules_applied": ["explicit-prior-consent"],
            },
            parent_ids=[pos04_gen],
            created_at="2026-12-27T09:30:01Z",
        )
        pos04_out = VECTORS_DIR / "pos-04-decision-only-refusal.auditum"
        pack(pos04_dir, pos04_out, overwrite=True)

        # --- pos-05: Non-audio inscription encounter (score / telemetry + feature blob) ---
        pos05_dir = tmp / "pos-05.auditum.d"
        telemetry_blob = struct.pack("<8f", 1013.2, 1013.1, 1012.9, 1012.8, 1012.6, 1012.7, 1012.9, 1013.0)
        telemetry_sha = hashlib.sha256(telemetry_blob).hexdigest()
        _, _, pos05_gen = init_bundle(
            pos05_dir,
            subject="Written listening score and barometric pressure inscription",
            created_at="2026-12-27T10:00:00Z",
            projection="absent",
            profiles=[],
            spec_revision=SPEC_REV,
            media_entries=[
                {
                    "id": "m0",
                    "status": "absent",
                    "absence_kind": "non_audio",
                    "attributed_to": "non-audio-inscription-encounter",
                }
            ],
            media_absence={
                "absence_kind": "non_audio",
                "attributed_to": "non-audio-inscription-encounter",
            },
            include_markdown=True,
            overwrite=True,
        )
        append_layer(
            pos05_dir,
            {
                "kind": "observation",
                "listener": {
                    "type": "human",
                    "id": "listener:field-notebook-01",
                    "label": "Field Listener",
                },
                "time_basis": "unanchored",
                "tiers": [
                    {
                        "name": "listening_inscription",
                        "events": [
                            {
                                "label": "pressure_drop_wind_shift",
                                "basis": "observed",
                                "notes": "Correlated barometric dip with sudden canopy rustle; no audio recorded.",
                            }
                        ],
                    }
                ],
                "feature_refs": [
                    {
                        "sha256": telemetry_sha,
                        "mime": "application/octet-stream",
                        "kind": "barometric_hpa_f32le",
                        "path": f"features/sha256/{telemetry_sha}.bin",
                    }
                ],
                "summary": "Non-audio field score paired with 8-sample barometric telemetry array.",
            },
            parent_ids=[pos05_gen],
            features=[(telemetry_blob, "bin", "application/octet-stream")],
            created_at="2026-12-27T10:05:00Z",
        )
        pos05_out = VECTORS_DIR / "pos-05-non-audio-inscription.auditum"
        pack(pos05_dir, pos05_out, overwrite=True)

        # --- pos-06: Multi-listener forked DAG with open & resolved disputes (thin projection) ---
        pos06_dir = tmp / "pos-06.auditum.d"
        _, _, pos06_gen = init_bundle(
            pos06_dir,
            subject="Urban nocturnal low-frequency hum encounter",
            created_at="2026-12-27T11:00:00Z",
            projection="thin",
            profiles=[],
            spec_revision=SPEC_REV,
            media_entries=[
                {
                    "id": "m0",
                    "status": "external",
                    "sha256": wav_tone_sha,
                    "bytes": len(wav_tone),
                    "mime": "audio/wav",
                    "duration_ms": 10,
                    "sample_rate_hz": 8000,
                    "channels": 1,
                    "resolvers": [
                        f"https://archive.example.org/auditum/media/sha256/{wav_tone_sha}.wav"
                    ],
                }
            ],
            include_markdown=True,
            overwrite=True,
        )
        pos06_m_obs, _ = append_layer(
            pos06_dir,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "acoustic-classifier-1.0"},
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [
                    {
                        "name": "source_hypotheses",
                        "events": [
                            {
                                "label": "hvac_compressor",
                                "start_ms": 0,
                                "end_ms": 10,
                                "confidence": 0.72,
                                "basis": "inferred",
                            }
                        ],
                    }
                ],
            },
            parent_ids=[pos06_gen],
            created_at="2026-12-27T11:05:00Z",
        )
        pos06_h_obs, _ = append_layer(
            pos06_dir,
            {
                "kind": "observation",
                "listener": {"type": "human", "id": "listener:urban-surveyor-2"},
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [
                    {
                        "name": "source_hypotheses",
                        "events": [
                            {
                                "label": "electrical_substation_transformer",
                                "start_ms": 0,
                                "end_ms": 10,
                                "basis": "observed",
                            }
                        ],
                    }
                ],
            },
            parent_ids=[pos06_gen],
            created_at="2026-12-27T11:06:00Z",
        )
        pos06_disp_open, _ = append_layer(
            pos06_dir,
            {
                "kind": "dispute",
                "target_layer_ids": [pos06_m_obs, pos06_h_obs],
                "status": "open",
                "actor": {"type": "human", "id": "listener:urban-surveyor-2"},
                "subject": "Low-frequency hum source attribution",
                "time_range_ms": [0, 10],
                "note": "Model predicted HVAC compressor while human listener traced hum toward substation.",
            },
            parent_ids=[pos06_m_obs, pos06_h_obs],
            created_at="2026-12-27T11:10:00Z",
        )
        # Parallel branch tip #1: follow-up re-listening pass off human branch
        append_layer(
            pos06_dir,
            {
                "kind": "observation",
                "listener": {"type": "human", "id": "listener:urban-surveyor-3"},
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [
                    {
                        "name": "relistening_notes",
                        "events": [
                            {
                                "label": "120hz_second_harmonic_present",
                                "start_ms": 0,
                                "end_ms": 10,
                                "basis": "observed",
                            }
                        ],
                    }
                ],
            },
            parent_ids=[pos06_h_obs],
            created_at="2026-12-27T11:15:00Z",
        )
        # Parallel branch tip #2: resolved dispute off open dispute (leaves 2 head_ids!)
        append_layer(
            pos06_dir,
            {
                "kind": "dispute",
                "target_layer_ids": [pos06_m_obs, pos06_h_obs],
                "status": "resolved",
                "actor": {"type": "human", "id": "listener:site-coordinator"},
                "subject": "Low-frequency hum source attribution",
                "time_range_ms": [0, 10],
                "note": "Site walk confirmed mains transformer hum; both prior accounts remain preserved.",
                "resolution_note": "On-site directional check confirmed substation transformer source.",
            },
            parent_ids=[pos06_disp_open],
            created_at="2026-12-27T11:20:00Z",
        )
        pos06_out = VECTORS_DIR / "pos-06-plural-disagreement-fork.auditum"
        pack(pos06_dir, pos06_out, overwrite=True)

        # --- pos-07: Pruned-ancestor DAG with content-free forgetting receipt ---
        pos07_dir = tmp / "pos-07.auditum.d"
        priv_disc = {
            "schema": "auditum.disclosure/1",
            "audience": "owner_local",
            "category": "identity",
            "payload": {"participant_name": "Temporary Participant"},
        }
        priv_disc_id = f"sha256:{hashlib.sha256(canonicalize_bytes(priv_disc)).hexdigest()}"
        _, _, pos07_gen = init_bundle(
            pos07_dir,
            subject="Consent-revoked acoustic session (pruned history)",
            created_at="2026-12-27T12:00:00Z",
            projection="redacted",
            profiles=["auditum.governance/1"],
            spec_revision=SPEC_REV,
            media_files=[("m0", wav_tone, "wav", "audio/wav")],
            disclosures=[priv_disc],
            include_markdown=True,
            overwrite=True,
        )
        pos07_pruned_obs, _ = append_layer(
            pos07_dir,
            {
                "kind": "observation",
                "listener": {"type": "human", "id": "listener:session-note-taker"},
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [{"name": "notes", "events": [{"label": "temporary_note", "basis": "observed"}]}],
            },
            parent_ids=[pos07_gen],
            created_at="2026-12-27T12:05:00Z",
        )
        append_layer(
            pos07_dir,
            {
                "kind": "annotation",
                "target_layer_ids": [pos07_pruned_obs],
                "annotation_type": "curatorial",
                "title": "Post-session index receipt",
                "note": "Retains encounter audit trail even if intermediate observation is forgotten.",
            },
            parent_ids=[pos07_pruned_obs],
            created_at="2026-12-27T12:10:00Z",
        )
        forget_items(
            pos07_dir,
            pruned_layer_ids=[pos07_pruned_obs],
            pruned_media_sha256=[wav_tone_sha],
            pruned_disclosure_ids=[priv_disc_id],
            authority="consent-withdrawal-steward",
            reason="Participant withdrew consent; pruned raw audio, identity disclosure, and intermediate observation.",
            created_at="2026-12-27T12:20:00Z",
        )
        pos07_out = VECTORS_DIR / "pos-07-pruned-ancestor-forgetting.auditum"
        pack(pos07_dir, pos07_out, overwrite=True)

        # --- pos-08: Ed25519 detached signatures over JCS layer chain ---
        pos08_dir = tmp / "pos-08.auditum.d"
        _, pos08_mf, pos08_gen = init_bundle(
            pos08_dir,
            subject="Signed reference chain with preserved unknown ext namespace",
            created_at="2026-12-27T13:00:00Z",
            projection="full",
            profiles=["auditum.governance/1", "org.example.custom/1"],
            spec_revision=SPEC_REV,
            media_files=[("m0", wav_tone, "wav", "audio/wav")],
            ext={"org.example.custom/1": {"calibration_db_spl": 94.0, "reference_tone_hz": 440}},
            include_markdown=True,
            overwrite=True,
        )
        # Sign genesis encounter layer
        gen_hex = pos08_gen.removeprefix("sha256:")
        gen_bytes = (pos08_dir / "layers" / "sha256" / f"{gen_hex}.json").read_bytes()
        sig_rel, _, sig_bytes = sign_layer_bytes(
            gen_bytes,
            TEST_ED25519_SEED,
            signed_at="2026-12-27T13:00:05Z",
            signer_label="Auditum Conformance Test Key (RFC 8032 TEST 1)",
            purpose="authorship",
        )
        sig_file = pos08_dir / sig_rel
        sig_file.parent.mkdir(parents=True, exist_ok=True)
        sig_file.write_bytes(sig_bytes)
        # Sync manifest before appending signed children
        pos08_mf["entries"][sig_rel] = {
            "bytes": len(sig_bytes),
            "sha256": hashlib.sha256(sig_bytes).hexdigest(),
            "role": "signature",
            "media_type": "application/json",
            "compression": "deflate",
        }
        (pos08_dir / MANIFEST_NAME).write_bytes(canonicalize_bytes(pos08_mf))

        pos08_obs, _ = append_layer(
            pos08_dir,
            {
                "kind": "observation",
                "listener": {"type": "sensor", "id": "calibrator-440hz"},
                "time_basis": "media_offset_ms",
                "media_ref": "m0",
                "tiers": [
                    {
                        "name": "calibration_tone",
                        "events": [
                            {
                                "label": "440hz_sine_reference",
                                "start_ms": 0,
                                "end_ms": 10,
                                "basis": "measured",
                                "value": 440.0,
                            }
                        ],
                    }
                ],
                "ext": {"org.example.custom/1": {"verified_peak_dbfs": -8.7}},
            },
            parent_ids=[pos08_gen],
            created_at="2026-12-27T13:01:00Z",
            signing_private_key=TEST_ED25519_SEED,
            signer_label="Auditum Conformance Test Key (RFC 8032 TEST 1)",
            signature_purpose="authorship",
        )
        append_layer(
            pos08_dir,
            {
                "kind": "annotation",
                "target_layer_ids": [pos08_obs],
                "annotation_type": "attestation",
                "title": "Signed calibration chain verification",
                "tags": ["calibration", "signed"],
            },
            parent_ids=[pos08_obs],
            created_at="2026-12-27T13:02:00Z",
            signing_private_key=TEST_ED25519_SEED,
            signer_label="Auditum Conformance Test Key (RFC 8032 TEST 1)",
            signature_purpose="attestation",
        )
        pos08_out = VECTORS_DIR / "pos-08-ed25519-signed-chain.auditum"
        pack(pos08_dir, pos08_out, overwrite=True)

        # =====================================================================
        # NEGATIVE ADVERSARIAL VECTORS (neg-01 .. neg-10)
        # =====================================================================

        # Base valid entries from pos-01 for structural negative mutations
        base_cont = load_container(pos01_out)
        base_layer_path = next(p for p in base_cont.payloads if p.startswith("layers/"))
        base_layer_bytes = base_cont.payloads[base_layer_path]
        base_manifest_bytes = base_cont.manifest_raw

        # --- neg-01: DEFLATE-compressed mimetype entry ---
        _write_raw_custom_zip(
            VECTORS_DIR / "neg-01-compressed-mimetype.auditum",
            [
                (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_DEFLATE, b""),
                (base_layer_path, base_layer_bytes, METHOD_DEFLATE, b""),
                (MANIFEST_NAME, base_manifest_bytes, METHOD_DEFLATE, b""),
            ],
        )

        # --- neg-02: Non-zero extra field length on mimetype entry ---
        _write_raw_custom_zip(
            VECTORS_DIR / "neg-02-nonzero-mimetype-extra.auditum",
            [
                (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, struct.pack("<HH", ALIGNMENT_EXTRA_ID, 0)),
                (base_layer_path, base_layer_bytes, METHOD_DEFLATE, b""),
                (MANIFEST_NAME, base_manifest_bytes, METHOD_DEFLATE, b""),
            ],
        )

        # --- neg-03: Non-canonical JSON in layer file (filename matches raw SHA-256) ---
        pretty_layer_obj = {
            "schema": "auditum.layer/1",
            "kind": "encounter",
            "parent_ids": [],
            "created_at": "2026-12-27T00:00:00Z",
            "subject": "Pretty-printed non-canonical layer",
        }
        pretty_bytes = (json.dumps(pretty_layer_obj, indent=2) + "\n").encode("utf-8")
        pretty_hex = hashlib.sha256(pretty_bytes).hexdigest()
        pretty_path = f"layers/sha256/{pretty_hex}.json"
        neg03_mf = {
            "format": "auditum/1",
            "profiles": [],
            "required_profiles": [],
            "genesis_id": f"sha256:{pretty_hex}",
            "head_ids": [f"sha256:{pretty_hex}"],
            "logical_ids": [],
            "projection": "absent",
            "media": [],
            "entries": {
                pretty_path: {
                    "bytes": len(pretty_bytes),
                    "sha256": pretty_hex,
                    "role": "layer",
                    "media_type": "application/vnd.auditum.layer+json",
                    "compression": "deflate",
                }
            },
        }
        write_auditum_zip(
            {pretty_path: pretty_bytes, MANIFEST_NAME: canonicalize_bytes(neg03_mf)},
            VECTORS_DIR / "neg-03-non-canonical-jcs.auditum",
            overwrite=True,
        )

        # --- neg-04: Tampered ancestor layer bytes breaking digest ---
        tampered_bytes = base_layer_bytes.replace(b"Minimal bare", b"Tampered bar")
        assert len(tampered_bytes) == len(base_layer_bytes) and tampered_bytes != base_layer_bytes
        write_auditum_zip(
            {base_layer_path: tampered_bytes, MANIFEST_NAME: base_manifest_bytes},
            VECTORS_DIR / "neg-04-tampered-ancestor-hash.auditum",
            overwrite=True,
        )

        # --- neg-05: Missing parent layer without covering forgetting receipt ---
        missing_parent_id = "sha256:" + ("f" * 64)
        orphan_obs = {
            "schema": "auditum.layer/1",
            "kind": "observation",
            "parent_ids": [base_cont.manifest["genesis_id"], missing_parent_id],
            "created_at": "2026-12-27T00:05:00Z",
            "listener": {"type": "human", "id": "listener:neg05"},
            "time_basis": "unanchored",
            "tiers": [],
        }
        orphan_bytes = canonicalize_bytes(orphan_obs)
        orphan_hex = hashlib.sha256(orphan_bytes).hexdigest()
        orphan_path = f"layers/sha256/{orphan_hex}.json"
        neg05_mf = {
            "format": "auditum/1",
            "profiles": [],
            "required_profiles": [],
            "genesis_id": base_cont.manifest["genesis_id"],
            "head_ids": [f"sha256:{orphan_hex}"],
            "logical_ids": [],
            "projection": "absent",
            "media": [],
            "entries": {
                base_layer_path: dict(base_cont.manifest["entries"][base_layer_path]),
                orphan_path: {
                    "bytes": len(orphan_bytes),
                    "sha256": orphan_hex,
                    "role": "layer",
                    "media_type": "application/vnd.auditum.layer+json",
                    "compression": "deflate",
                },
            },
        }
        write_auditum_zip(
            {
                base_layer_path: base_layer_bytes,
                orphan_path: orphan_bytes,
                MANIFEST_NAME: canonicalize_bytes(neg05_mf),
            },
            VECTORS_DIR / "neg-05-unexcused-missing-parent.auditum",
            overwrite=True,
        )

        # --- neg-06: Corrupted Ed25519 signature bytes ---
        neg06_dir = tmp / "neg-06.auditum.d"
        unpack(pos08_out, neg06_dir, overwrite=True)
        sig_files = sorted((neg06_dir / "signatures").glob("*.sig.json"))
        target_sig_file = sig_files[0]
        sig_obj = json.loads(target_sig_file.read_text(encoding="utf-8"))
        # Flip one bit in decoded 64-byte signature while keeping valid 86-char base64url
        sig_raw = bytearray(base64.urlsafe_b64decode(sig_obj["signature"] + "=="))
        sig_raw[0] ^= 0x01
        sig_obj["signature"] = base64.urlsafe_b64encode(bytes(sig_raw)).rstrip(b"=").decode("ascii")
        corrupt_sig_bytes = canonicalize_bytes(sig_obj)
        target_sig_file.write_bytes(corrupt_sig_bytes)
        sig_rel_path = target_sig_file.relative_to(neg06_dir).as_posix()
        neg06_mf = json.loads((neg06_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
        neg06_mf["entries"][sig_rel_path]["bytes"] = len(corrupt_sig_bytes)
        neg06_mf["entries"][sig_rel_path]["sha256"] = hashlib.sha256(corrupt_sig_bytes).hexdigest()
        neg06_entries: dict[str, bytes | Path] = {MANIFEST_NAME: canonicalize_bytes(neg06_mf)}
        for ep in neg06_mf["entries"]:
            neg06_entries[ep] = neg06_dir / ep
        write_auditum_zip(
            neg06_entries,
            VECTORS_DIR / "neg-06-invalid-ed25519-signature.auditum",
            overwrite=True,
        )

        # --- neg-07: ZIP path traversal entry (../escape.txt) ---
        _write_raw_custom_zip(
            VECTORS_DIR / "neg-07-zip-slip-traversal.auditum",
            [
                (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, b""),
                ("../escape.txt", b"zip-slip-payload", METHOD_STORED, b""),
                (base_layer_path, base_layer_bytes, METHOD_DEFLATE, b""),
                (MANIFEST_NAME, base_manifest_bytes, METHOD_DEFLATE, b""),
            ],
        )

        # --- neg-08: Undeclared stray archive file (.DS_Store) ---
        _write_raw_custom_zip(
            VECTORS_DIR / "neg-08-undeclared-ds-store.auditum",
            [
                (MIMETYPE_NAME, MIMETYPE_VALUE, METHOD_STORED, b""),
                (".DS_Store", b"\x00\x00\x00\x01Bud1", METHOD_STORED, b""),
                (base_layer_path, base_layer_bytes, METHOD_DEFLATE, b""),
                (MANIFEST_NAME, base_manifest_bytes, METHOD_DEFLATE, b""),
            ],
        )

        # --- neg-09: Embedded bytes/path on ephemeral_local media ---
        neg09_enc = {
            "schema": "auditum.layer/1",
            "kind": "encounter",
            "parent_ids": [],
            "created_at": "2026-12-27T14:00:00Z",
            "subject": "Illegal packing of ephemeral_local media",
            "media_refs": ["m0"],
        }
        neg09_enc_bytes = canonicalize_bytes(neg09_enc)
        neg09_enc_hex = hashlib.sha256(neg09_enc_bytes).hexdigest()
        neg09_layer_path = f"layers/sha256/{neg09_enc_hex}.json"
        neg09_media_path = f"media/sha256/{wav_tone_sha}.wav"
        neg09_mf = {
            "format": "auditum/1",
            "profiles": ["auditum.governance/1"],
            "required_profiles": [],
            "genesis_id": f"sha256:{neg09_enc_hex}",
            "head_ids": [f"sha256:{neg09_enc_hex}"],
            "logical_ids": [],
            "projection": "full",
            "media": [
                {
                    "id": "m0",
                    "status": "ephemeral_local",
                    "sha256": wav_tone_sha,
                    "bytes": len(wav_tone),
                    "mime": "audio/wav",
                    "path": neg09_media_path,
                    "absence_kind": "not_retained",
                    "attributed_to": "local-ephemeral-capture-buffer",
                }
            ],
            "entries": {
                neg09_media_path: {
                    "bytes": len(wav_tone),
                    "sha256": wav_tone_sha,
                    "role": "media",
                    "media_type": "audio/wav",
                    "compression": "stored",
                    "aligned_64": True,
                },
                neg09_layer_path: {
                    "bytes": len(neg09_enc_bytes),
                    "sha256": neg09_enc_hex,
                    "role": "layer",
                    "media_type": "application/vnd.auditum.layer+json",
                    "compression": "deflate",
                },
            },
        }
        write_auditum_zip(
            {
                neg09_media_path: wav_tone,
                neg09_layer_path: neg09_enc_bytes,
                MANIFEST_NAME: canonicalize_bytes(neg09_mf),
            },
            VECTORS_DIR / "neg-09-packed-ephemeral-local.auditum",
            overwrite=True,
        )

        # --- neg-10: Non-local embedded audio without valid media_release ---
        neg10_enc = {
            "schema": "auditum.layer/1",
            "kind": "encounter",
            "parent_ids": [],
            "created_at": "2026-12-27T15:00:00Z",
            "subject": "Redacted projection illegally embedding unreleased audio",
            "media_refs": ["m0"],
        }
        neg10_enc_bytes = canonicalize_bytes(neg10_enc)
        neg10_enc_hex = hashlib.sha256(neg10_enc_bytes).hexdigest()
        neg10_layer_path = f"layers/sha256/{neg10_enc_hex}.json"
        neg10_media_path = f"media/sha256/{wav_tone_sha}.wav"
        neg10_mf = {
            "format": "auditum/1",
            "profiles": ["auditum.governance/1"],
            "required_profiles": [],
            "genesis_id": f"sha256:{neg10_enc_hex}",
            "head_ids": [f"sha256:{neg10_enc_hex}"],
            "logical_ids": [],
            "projection": "redacted",
            "media": [
                {
                    "id": "m0",
                    "status": "embedded",
                    "sha256": wav_tone_sha,
                    "bytes": len(wav_tone),
                    "mime": "audio/wav",
                    "path": neg10_media_path,
                }
            ],
            "entries": {
                neg10_media_path: {
                    "bytes": len(wav_tone),
                    "sha256": wav_tone_sha,
                    "role": "media",
                    "media_type": "audio/wav",
                    "compression": "stored",
                    "aligned_64": True,
                },
                neg10_layer_path: {
                    "bytes": len(neg10_enc_bytes),
                    "sha256": neg10_enc_hex,
                    "role": "layer",
                    "media_type": "application/vnd.auditum.layer+json",
                    "compression": "deflate",
                },
            },
        }
        write_auditum_zip(
            {
                neg10_media_path: wav_tone,
                neg10_layer_path: neg10_enc_bytes,
                MANIFEST_NAME: canonicalize_bytes(neg10_mf),
            },
            VECTORS_DIR / "neg-10-unreleased-nonlocal-audio.auditum",
            overwrite=True,
        )

    # =====================================================================
    # Self-verify EVERY generated archive against conformance/matrix.json
    # =====================================================================
    matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    raw_pub = public_key_from_private(TEST_ED25519_SEED)
    index: dict[str, Any] = {
        "schema": "auditum.conformance.vectors-index/1",
        "spec_revision": SPEC_REV,
        "test_ed25519_public_key_b64url": encode_public_key_b64url(raw_pub),
        "test_ed25519_key_fingerprint": key_fingerprint(raw_pub),
        "test_ed25519_note": "RFC 8032 Section 7.1 TEST 1 public test keypair; never use in production.",
        "positive": [],
        "negative": [],
        "companions": [],
    }

    for vec in matrix["positive_vectors"]:
        fpath = VECTORS_DIR / f"{vec['id']}.auditum"
        assert fpath.is_file(), f"Missing generated positive fixture: {fpath}"
        rep = verify(fpath)
        assert rep.ok, f"Positive fixture {vec['id']} failed verification: {rep.errors}"
        raw = fpath.read_bytes()
        # Verify 64-byte alignment on any embedded media
        if rep.manifest:
            for m in rep.manifest["media"]:
                if m["status"] == "embedded":
                    sl = locate_media_slice(fpath, m["sha256"])
                    assert sl is not None and sl.aligned_64, f"Unaligned media in {vec['id']}"
        index["positive"].append(
            {
                "id": vec["id"],
                "file": fpath.name,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "layers": rep.layer_count,
                "signatures_verified": rep.signatures_verified,
            }
        )

    for vec in matrix["negative_vectors"]:
        fpath = VECTORS_DIR / f"{vec['id']}.auditum"
        assert fpath.is_file(), f"Missing generated negative fixture: {fpath}"
        rep = verify(fpath)
        assert not rep.ok, f"Negative fixture {vec['id']} unexpectedly passed!"
        expected_code = vec["expected_error_code"]
        assert expected_code in rep.error_codes, (
            f"Negative fixture {vec['id']} produced {rep.error_codes}, expected {expected_code}"
        )
        raw = fpath.read_bytes()
        index["negative"].append(
            {
                "id": vec["id"],
                "file": fpath.name,
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "expected_error_code": expected_code,
            }
        )

    # Verify companion pos-02 full snapshot
    pair_full = PAIRS_DIR / "pos-02-bioacoustics-audiomoth-birdnet-full.auditum"
    pair_rep = verify(pair_full)
    assert pair_rep.ok, f"Companion pos-02 full failed: {pair_rep.errors}"
    index["companions"].append(
        {
            "file": f"pairs/{pair_full.name}",
            "bytes": pair_full.stat().st_size,
            "sha256": hashlib.sha256(pair_full.read_bytes()).hexdigest(),
        }
    )

    index_path = VECTORS_DIR / "vectors-index.json"
    index_path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return index


if __name__ == "__main__":
    idx = generate_all()
    print(f"Generated {len(idx['positive'])} positive + {len(idx['negative'])} negative conformance vectors:")
    for item in idx["positive"]:
        print(f"  [PASS] {item['file']} ({item['bytes']} B, layers={item['layers']}, sigs={item['signatures_verified']})")
    for item in idx["negative"]:
        print(f"  [FAIL:{item['expected_error_code']}] {item['file']} ({item['bytes']} B)")
