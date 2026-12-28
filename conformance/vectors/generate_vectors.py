#!/usr/bin/env python3
"""Deterministic conformance fixture generator for Auditum Record (auditum/1).

Generates all 19 positive golden archives (pos-01..pos-19) and 40
negative archives (neg-01..neg-40) declared in `conformance/matrix.json`, plus:
- `pairs/pos-02-bioacoustics-audiomoth-birdnet-full.auditum` (pre-redaction full snapshot)
- `unpacked/pos-01-minimal-tier0-bare.auditum.d/` (unpacked dual-form directory)
- `vectors-index.json` (deterministic SHA-256 and size manifest of generated fixtures)

Run with optional cryptography support (for pos-08 / neg-06 Ed25519 fixtures):
    uv run --python 3.12 --with cryptography python conformance/vectors/generate_vectors.py
"""

from __future__ import annotations

import hashlib
import io
import json
import math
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
    MARKDOWN_NAME,
    MEDIA_ALIGNMENT,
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


def make_pcm_wav(
    *, sample_rate: int = 8000, num_samples: int = 80, freq_hz: float = 440.0
) -> bytes:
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
        release_id, _ = append_layer(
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
            context=dict(
                reviewed_profiles=["org.birdnet.bioacoustics/1"],
                destination_audience="public_bioacoustics",
                evaluation_time="2026-12-27T06:15:00Z",
                public_fields_reviewed=True,
                approved_receipts=[release_id],
            ),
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
            projection="full",
            profiles=["auditum.governance/1", "org.speech.asr/1"],
            spec_revision=SPEC_REV,
            media_entries=[
                {
                    "id": "m0",
                    "status": "withheld",
                    "absence_kind": "not_retained",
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
            disclosures=[
                dict(
                    schema="auditum.disclosure/1",
                    audience="private",
                    category="private_note",
                    payload=dict(text="PRIVATE_TRANSCRIPT_03"),
                )
            ],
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
                "rules_applied": ["speech-non-retention"],
                "withheld": [
                    {
                        "absence_kind": "not_retained",
                        "subject": "raw_speech_audio",
                        "attributed_to": "speech-privacy-non-retention-policy",
                    }
                ],
            },
            parent_ids=[pos03_obs],
            created_at="2026-12-27T08:00:06Z",
        )
        pos03_out = VECTORS_DIR / "pos-03-whisper-asr-redacted-speech.auditum"
        project(
            pos03_dir,
            pos03_out,
            target_projection="redacted",
            authority="speech-privacy-non-retention-policy",
            context=dict(
                reviewed_profiles=["org.speech.asr/1"],
                destination_audience="public",
                evaluation_time="2026-12-27T08:00:07Z",
                public_fields_reviewed=True,
            ),
            created_at="2026-12-27T08:00:07Z",
            overwrite=True,
        )
        full = load_container(pos03_dir)
        public = load_container(pos03_out)
        assert [p for p, b in full.payloads.items() if b"PRIVATE_TRANSCRIPT_03" in b] == [
            p for p in full.payloads if p.startswith("disclosures/")
        ]
        assert all(
            public.payloads[p] == raw for p, raw in full.payloads.items() if p.startswith("layers/")
        )
        assert all(
            b"PRIVATE_TRANSCRIPT_03" not in p.encode() + b for p, b in public.payloads.items()
        )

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
        telemetry_blob = struct.pack(
            "<8f", 1013.2, 1013.1, 1012.9, 1012.8, 1012.6, 1012.7, 1012.9, 1013.0
        )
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
            parent_ids=[pos06_h_obs],
            created_at="2026-12-27T11:10:00Z",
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
            projection="full",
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
                "tiers": [
                    {"name": "notes", "events": [{"label": "temporary_note", "basis": "observed"}]}
                ],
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
            media_bindings=[
                dict(
                    media_id="m0",
                    sha256=wav_tone_sha,
                    byte_length=len(wav_tone),
                    mime_type="audio/wav",
                )
            ],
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

        remaining_vectors(wav_tone)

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


from zipfile import ZipFile

from auditum.container import (
    default_compression_for_path,
    media_type_for_path,
    role_for_path,
    section_order_key,
)
from auditum.graph import GOV, snapshot_digest, tips
from auditum.jcs import sha256_jcs
from auditum.markdown import render_auditum_md

AT = "2026-12-27T09:00:00Z"
ZERO = "0" * 64
MISSING = "sha256:" + ZERO
CONTRACT = json.loads(MATRIX_PATH.read_bytes())


def filename(n):
    rows = CONTRACT["positive_vectors" if n > 0 else "negative_vectors"]
    return VECTORS_DIR / (rows[abs(n) - 1]["id"] + ".auditum")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def layer(kind, parents, **fields):
    return dict(schema="auditum.layer/1", kind=kind, parent_ids=parents, created_at=AT, **fields)


def observe(parents, **fields):
    return layer(
        "observation",
        parents,
        listener=dict(type="human", id="listener"),
        **{"time_basis": "unanchored", "tiers": [], **fields},
    )


class Record:
    """Build synthetic logical data and refresh all dependent fields after each change."""

    def __init__(self, n=None, *, profiles=(), projection="absent", subject="Example"):
        self.entries = {}
        self.layers = {}
        if n:
            with ZipFile(filename(n)) as z:
                self.entries = {p: z.read(p) for p in z.namelist()}
            self.m = json.loads(self.entries.pop(MANIFEST_NAME))
            for p in list(self.entries):
                if p.startswith("layers/"):
                    self.layers["sha256:" + Path(p).stem] = json.loads(self.entries.pop(p))
            self.g = self.m["genesis_id"]
        else:
            self.g = self.add(layer("encounter", [], subject=subject))
            self.m = dict(
                format="auditum/1",
                profiles=list(profiles),
                required_profiles=[],
                logical_ids=[],
                media=[],
                projection=projection,
                genesis_id=self.g,
                entries={},
            )
        self.md = bool(self.entries.pop(MARKDOWN_NAME, None)) if n else True
        self.entries[MIMETYPE_NAME] = MIMETYPE_VALUE

    def add(self, item, sign=False):
        lid = sha256_jcs(item)
        self.layers[lid] = item
        if sign:
            p, _, b = sign_layer_bytes(
                canonicalize_bytes(item), TEST_ED25519_SEED, signed_at=item["created_at"]
            )
            self.entries[p] = b
        return lid

    def audio(self, data):
        h = digest(data)
        p = f"media/sha256/{h}.wav"
        self.entries[p] = data
        mid = f"m{len(self.m['media'])}"
        self.m["media"].append(
            dict(id=mid, status="embedded", sha256=h, bytes=len(data), mime="audio/wav", path=p)
        )
        return h

    def grant(self, h, audiences, parents, clock="09:00", **fields):
        l = layer(
            "governance",
            parents,
            subtype="media_release",
            authority="steward",
            media_releases=[
                dict(
                    genesis_id=self.g,
                    media_sha256=h,
                    audience=a,
                    authorized_by="steward",
                    basis="consent",
                    **fields,
                )
                for a in audiences
            ],
        )
        l["created_at"] = f"2026-12-27T{clock}:00Z"
        return self.add(l)

    def receipt(self):
        l = layer(
            "governance",
            tips(self.layers),
            subtype="projection_receipt",
            authority="steward",
            target_projection="redacted",
            stripped_disclosure_ids=[],
            stripped_media_sha256=[],
            absences=[],
        )
        l["created_at"] = "2026-12-27T10:00:00Z"
        self.add(l)

    def finish(self):
        self.m["head_ids"] = tips(self.layers)
        for k, l in self.layers.items():
            self.entries[f"layers/sha256/{k[7:]}.json"] = canonicalize_bytes(l)
        if self.md:
            self.entries[MARKDOWN_NAME] = render_auditum_md(
                self.m,
                self.layers,
                present_disclosure_ids=[p for p in self.entries if p.startswith("disclosures/")],
            ).encode()
        self.m["entries"] = {
            p: dict(
                bytes=len(raw),
                sha256=digest(raw),
                media_type=self.m["entries"].get(p, {}).get("media_type", media_type_for_path(p)),
                role=role_for_path(p),
                compression="stored" if default_compression_for_path(p) == 0 else "deflate",
                **({"aligned_64": True} if p.startswith("media/") else {}),
            )
            for p, raw in self.entries.items()
            if p != MIMETYPE_NAME
        }
        self.entries[MANIFEST_NAME] = canonicalize_bytes(self.m)

    def save(self, n):
        self.finish()
        write_auditum_zip(self.entries, filename(n), overwrite=True, force_zip64=n in (15, 17))


def signed(wav, mismatch=False):
    r = Record(profiles=[GOV], projection="full")
    r.m["required_profiles"] = [GOV]
    h = r.audio(wav)
    g = r.layers.pop(r.g)
    g.update(
        media_refs=["m0"],
        media_bindings=[
            dict(
                media_id="m0", sha256=h, byte_length=len(wav) + int(mismatch), mime_type="audio/wav"
            )
        ],
    )
    r.g = r.m["genesis_id"] = r.add(g, True)
    if not mismatch:
        r.add(
            layer(
                "governance",
                [r.g],
                subtype="snapshot_attestation",
                authority="steward",
                snapshot_sha256=snapshot_digest(r.m, [r.g]),
            ),
            True,
        )
    return r


def remaining_vectors(wav):
    profile = "org.example.instrument/1"
    r = Record(profiles=[profile])
    r.add(
        layer(
            "org.example.instrument/calibration", [r.g], ext={profile: dict(result=[True, None, 2])}
        )
    )
    r.entries[f"extensions/{profile}/result.bin"] = b"\x00\xff\x01"
    r.save(9)
    r = Record()
    g = r.layers.pop(r.g)
    g["legacy_digests"] = [
        dict(alg="sha256", digest=digest(b"legacy-sample"), canonicalization="raw-utf8")
    ]
    r.m.update(genesis_id=r.add(g), logical_ids=["urn:example:recorder:17", "survey-42"])
    r.save(10)
    r = Record(projection="full")
    r.audio(wav)
    r.audio(make_pcm_wav(freq_hz=220))
    r.add(
        layer(
            "derivation",
            [r.g],
            operation="downmix",
            input_media_refs=["m0"],
            output_media_refs=["m1"],
            new_subject=True,
            reversibility="lossy",
        )
    )
    r.save(11)
    r = Record(profiles=[GOV], subject="PUBLIC_SUBJECT_12")
    a = r.add(observe([r.g], summary="PUBLIC_SUMMARY_12"))
    b = r.add(
        layer(
            "annotation",
            [a],
            target_layer_ids=[a],
            title="PUBLIC_TITLE_12",
            annotation_type="curatorial",
        )
    )
    r.add(
        layer(
            "governance",
            [b],
            authority="steward",
            subtype="policy_ref",
            policy_id="privacy",
            policy_sha256="d" * 64,
            content_included=False,
            rules_applied=["no-untyped-prose"],
        )
    )
    r.save(12)
    for n in (13, 14):
        r = Record(profiles=[GOV], projection="redacted")
        h = r.audio(wav)
        if n == 13:
            r.grant(h, ["research"], [r.g], expires_at="2026-12-27T10:00:00Z")
        else:
            a = r.grant(h, ["research", "public"], [r.g])
            r.grant(h, ["research"], [a], "09:30", revoked=True)
            r.grant(h, ["research"], [a], "09:45")
        r.receipt()
        r.save(n)
    r = Record(projection="full")
    r.audio(wav)
    r.save(15)
    for n, count in [(16, 385), (17, 510)]:
        r = Record()
        prev = r.g
        for i in range(count):
            prev = r.add(observe([prev]))
        r.save(n)
        c = load_container(filename(n))
        size = filename(n).stat().st_size
        cd = (
            size - c.zip_entries[MANIFEST_NAME].data_offset - c.zip_entries[MANIFEST_NAME].comp_size
        )
        assert (cd <= 65536) == (n == 16) and size - c.zip_entries[MARKDOWN_NAME].lfh_offset > 65536
        if n == 16:
            assert sum(c.zip_entries[k].comp_size for k in [MARKDOWN_NAME, MANIFEST_NAME]) <= 32768
    signed(wav).save(18)
    Record(subject=CONTRACT["markdown_contract"]["pos-19-subject"]).save(19)
    for n in range(1, 41):
        negative(n, wav)


def negative(n, wav):
    base = {6: 8, 9: 15, 18: 7, 26: 12, 27: 19, 28: 5, 31: 4, 34: 18, 39: 2, 40: 19}.get(n, 1)
    r = Record(base)
    m = r.m
    d = dict(id="m0", status="absent", absence_kind="non_audio", attributed_to="gate")
    if n == 5:
        r.add(observe([MISSING]))
    if n == 6:
        p = next(p for p in r.entries if p.startswith("signatures/"))
        sig = json.loads(r.entries[p])
        sig["signature"] = ("A" if sig["signature"][0] != "A" else "B") + sig["signature"][1:]
        r.entries[p] = canonicalize_bytes(sig)
    if n == 9:
        m["media"][0].update(
            status="ephemeral_local", absence_kind="not_retained", attributed_to="gate"
        )
    if n == 10:
        r = Record(profiles=[GOV], projection="redacted")
        r.audio(wav)
        r.receipt()
    if n == 12:
        m["profiles"] = m["required_profiles"] = ["org.example.unknown/1"]
    if n in (13, 14):
        m["profiles"] = [GOV]
        m["projection"] = "full"
        obj = dict(
            schema="auditum.disclosure/1",
            audience="private",
            category="other",
            payload={"value": 1},
        )
        if n == 13:
            r.add(observe([r.g], disclosures=[sha256_jcs(obj)]))
        else:
            r.entries["disclosures/sha256/" + sha256_jcs(obj)[7:] + ".json"] = canonicalize_bytes(
                obj
            )
    if n == 15:
        m["media"] = [
            dict(
                d,
                status="ephemeral_local",
                soft_bindings=[
                    dict(algorithm="test", value="v", resolver_uri="file:///example.wav")
                ],
            )
        ]
    if n == 16:
        m["media"] = [d, dict(d, attributed_to="other")]
    if n == 17:
        m["profiles"] = ["org.example.instrument/1"]
        r.add(layer("org.example.instrument/calibration", []))
    if n == 18:
        r.md = False
    if n == 28:
        p = next(p for p in r.entries if p.startswith("features/"))
        q = p.replace(Path(p).stem, ZERO)
        r.entries[q] = r.entries.pop(p)
        l = r.layers.pop(m["head_ids"][0])
        l["feature_refs"][0]["path"] = q
        r.add(l)
    if n == 29:
        r.add(observe([r.g], media_ref="m9"))
    if n == 30:
        m["required_profiles"] = ["auditum.core/1"]
    if n == 31:
        l = r.layers.pop(m["head_ids"][0])
        l["media_releases"] = [
            dict(
                genesis_id=r.g,
                media_sha256=digest(wav),
                audience="public",
                authorized_by=l["authority"],
                basis="consent",
            )
        ]
        r.add(l)
    if n == 32:
        r.add(layer("annotation", [r.g], target_layer_ids=[MISSING], annotation_type="other"))
    if n == 33:
        m.update(
            projection="thin",
            media=[
                dict(
                    id="m0",
                    status="external",
                    sha256=digest(wav),
                    bytes=len(wav),
                    mime="audio/wav",
                    resolvers=["https://127.0.0.1/example.wav"],
                )
            ],
        )
    if n == 34:
        m["required_profiles"] = []
    if n == 35:
        r = signed(wav, True)
    if n == 36:
        m["media"] = [d]
        r.add(
            observe(
                [r.g],
                time_basis="media_offset_ms",
                media_ref="m0",
                tiers=[dict(name="events", events=[dict(label="x", start_ms=5, end_ms=4)])],
            )
        )
    if n == 38:
        m["logical_ids"] = [hashlib.shake_256(str(i).encode()).hexdigest(250) for i in range(3800)]
    if n == 39:
        l = r.layers.pop(m["head_ids"][0])
        l["absences"] = []
        r.add(l)
    r.finish()
    m, entries = r.m, r.entries
    p = f"layers/sha256/{r.g[7:]}.json"
    if n in (3, 11):
        raw = entries.pop(p) + (b"\n" if n == 3 else b"")
        h = digest(raw) if n == 3 else ZERO
        q = f"layers/sha256/{h}.json"
        entries[q] = raw
        m["entries"][q] = dict(m["entries"].pop(p), sha256=digest(raw), bytes=len(raw))
        m.update(genesis_id="sha256:" + h, head_ids=["sha256:" + h])
    if n == 4:
        m["entries"][p]["sha256"] = ZERO
    if n in (7, 8):
        entries["../escape.txt" if n == 7 else ".DS_Store"] = b"stray"
    if n == 18:
        m["head_ids"].remove(r.g)
    if n == 20:
        del m["entries"][p]["compression"]
    if n in (26, 27, 40):
        raw = entries[MARKDOWN_NAME]
        if n == 26:
            raw += b"PUBLIC_SUMMARY_12\n"
        if n == 27:
            raw = raw.replace(b"media_status: []", b'media_status: "absent"')
        if n == 40:
            raw = raw[raw.index(b"# Auditum Record") :]
        entries[MARKDOWN_NAME] = raw
        m["entries"][MARKDOWN_NAME].update(bytes=len(raw), sha256=digest(raw))
    entries[MANIFEST_NAME] = canonicalize_bytes(m)
    names = sorted(entries, key=section_order_key)
    if n == 21:
        names[-1], names[-2] = names[-2], names[-1]
    specs = []
    offset = 0
    for name in names:
        raw = entries[name]
        method = default_compression_for_path(name)
        if (n == 19 and name == MANIFEST_NAME) or (n == 20 and name == p):
            method = 0
        if n == 1 and name == MIMETYPE_NAME:
            method = 8
        extra = _align_extra_for(offset, name.encode()) if name.startswith("media/") else b""
        if n == 2 and name == MIMETYPE_NAME:
            extra = struct.pack("<HH", ALIGNMENT_EXTRA_ID, 0)
        specs.append((name, raw, method, extra))
        offset += 30 + len(name.encode()) + len(extra) + len(_deflate(raw) if method else raw)
    path = _write_raw_custom_zip(filename(-n), specs)
    data = bytearray(path.read_bytes())
    e = len(data) - 22
    size, cd = struct.unpack_from("<II", data, e + 12)
    if n == 22:
        data[65 + 14] ^= 1
    if n == 23:
        struct.pack_into("<I", data, e + 12, size + 1)
        data[e:e] = b"\0"
    if n == 24:
        struct.pack_into("<I", data, e + 16, 0xFFFFFFFF)
    if n == 25:
        struct.pack_into("<H", data, e + 20, 1)
        data += b"x"
    if n == 37:
        for off in (65 + 18, cd + 54 + 20):
            struct.pack_into("<I", data, off, struct.unpack_from("<I", data, off)[0] + 1)
    path.write_bytes(data)


if __name__ == "__main__":
    idx = generate_all()
    print(
        len(idx["positive"]),
        "positive,",
        len(idx["negative"]),
        "negative,",
        len(idx["companions"]),
        "companion",
    )
