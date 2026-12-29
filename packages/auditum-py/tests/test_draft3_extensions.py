"""Comprehensive conformance tests for Auditum Record v1.0-draft3 (0.3.0) extensions."""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import struct
import wave
from pathlib import Path

import pytest

import auditum as a
from auditum.cli import main as cli_main
from auditum.schema import validate as schema_validate
from conftest import SCHEMAS_DIR


def _make_pcm_wav(path: Path, freq: float = 440.0, duration_s: float = 0.25, sr: int = 16000) -> Path:
    n = int(sr * duration_s)
    frames = bytearray()
    for i in range(n):
        sample = int(0.4 * math.sin(2.0 * math.pi * freq * (i / sr)) * 32767)
        frames += struct.pack("<h", sample)
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(sr)
        w.writeframes(bytes(frames))
    return path


def _chunk(cid: bytes, payload: bytes) -> bytes:
    pad = b"\x00" if (len(payload) & 1) else b""
    return cid + struct.pack("<I", len(payload)) + payload + pad


def _make_bwf_float32_wav(path: Path, sr: int = 48000, samples: int = 4800) -> Path:
    """Build a synthetic 32-bit IEEE float BWF WAV with bext, iXML, cue, labl, and INFO/ICMT."""
    fmt_body = struct.pack("<HHIIHH", 3, 2, sr, sr * 8, 8, 32)
    bext_body = bytearray(602)
    bext_body[0:15] = b"Ridge dawn take"
    bext_body[256:272] = b"FieldRecorder-X1"
    bext_body[320:330] = b"2026-12-28"
    bext_body[330:338] = b"05:30:00"
    struct.pack_into("<Q", bext_body, 338, 1440000)
    struct.pack_into("<H", bext_body, 346, 2)
    bext_body.extend(b"A=PCM,F=48000,W=32,M=stereo\x00")

    ixml_body = (
        b"<BWFXML><PROJECT>DawnSurvey</PROJECT><SCENE>Ridge04</SCENE>"
        b"<TAKE>003</TAKE><NOTE>Clean breeze</NOTE></BWFXML>"
    )
    cue_body = struct.pack("<I", 1) + struct.pack("<II4sIII", 1, 1200, b"data", 0, 0, 1200)
    labl_sub = _chunk(b"labl", struct.pack("<I", 1) + b"Bird onset\x00")
    adtl_list = _chunk(b"LIST", b"adtl" + labl_sub)
    info_list = _chunk(b"LIST", b"INFO" + _chunk(b"ICMT", b"Recorded at 48kHz 32f GPS_PPS\x00"))
    data_body = struct.pack(f"<{samples * 2}f", *([0.0] * (samples * 2)))

    chunks = (
        _chunk(b"fmt ", fmt_body)
        + _chunk(b"bext", bytes(bext_body))
        + _chunk(b"iXML", ixml_body)
        + _chunk(b"cue ", cue_body)
        + adtl_list
        + info_list
        + _chunk(b"data", data_body)
    )
    riff = b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WAVE" + chunks
    path.write_bytes(riff)
    return path


def _make_rf64_wav(path: Path, sr: int = 96000, samples: int = 9600) -> Path:
    fmt_body = struct.pack("<HHIIHH", 1, 1, sr, sr * 3, 3, 24)
    data_len = samples * 3
    ds64_body = struct.pack("<QQQI", 4 + 36 + 24 + 8 + data_len, data_len, samples, 0)
    data_chunk = b"data" + struct.pack("<I", 0xFFFFFFFF) + (b"\x00" * data_len)
    body = _chunk(b"ds64", ds64_body) + _chunk(b"fmt ", fmt_body) + data_chunk
    raw = b"RF64" + struct.pack("<I", 0xFFFFFFFF) + b"WAVE" + body
    path.write_bytes(raw)
    return path


def _make_minimal_flac(path: Path, sr: int = 44100, channels: int = 2, bps: int = 24, total_samples: int = 44100) -> Path:
    streaminfo = bytearray(34)
    struct.pack_into(">HH", streaminfo, 0, 4096, 4096)
    bits = ((sr & 0xFFFFF) << 44) | (((channels - 1) & 0x7) << 41) | (((bps - 1) & 0x1F) << 36) | (total_samples & 0xFFFFFFFFF)
    streaminfo[10:18] = bits.to_bytes(8, "big")
    streaminfo[18:34] = bytes.fromhex("0123456789abcdef0123456789abcdef")

    def _block(btype: int, payload: bytes, last: bool = False) -> bytes:
        hdr = ((0x80 if last else 0x00) | btype).to_bytes(1, "big") + len(payload).to_bytes(3, "big")
        return hdr + payload

    vendor = b"auditum-test-flac"
    comment = b"TITLE=River Study"
    vc_payload = (
        struct.pack("<I", len(vendor))
        + vendor
        + struct.pack("<I", 1)
        + struct.pack("<I", len(comment))
        + comment
    )
    seektable_payload = b"\x00" * 18
    raw = (
        b"fLaC"
        + _block(0, bytes(streaminfo), last=False)
        + _block(3, seektable_payload, last=False)
        + _block(4, vc_payload, last=True)
        + b"\xff\xf8\x00\x00"
    )
    path.write_bytes(raw)
    return path


_SPACE_4D = {
    "model": "test/audio-embedder",
    "revision": "rev-1",
    "preprocessing_sha256": "1" * 64,
    "dimensions": 4,
    "pooling": "mean",
    "metric": "cosine",
}

_LISTENING_MD = """# Domestic Night Listening Covenant

Personal narrative outside the control fence MUST never be copied into any public layer
or compiled auditum.policy/1 document. Only its UTF-8 byte range SHA-256 is committed.

```listening-controls-v1
policy_id: "covenant:quiet-night-v1"
policy_version: "1.0"
allow_modes:
  - signal-inspection
  - ecological-posthuman
claim_permissions:
  heard_allowed: false
  measured_allowed: true
  inferred_allowed: true
  speculative_allowed: false
  must_include_undetermined: true
forbidden_extractions:
  - speech_transcript
  - speaker_biometrics
  - affect
denied_tier_names:
  - raw_asr_words
media_policy:
  allowed_statuses: [external, withheld, absent]
  max_window_ms: 5000
  quiet_hours_utc:
    - start_hour: 22
      end_hour: 6
  require_speech_free: true
feature_policy:
  max_reidentification_risk: low
  forbid_reconstructable_features: true
redaction_policy:
  allowed_projections: [thin, redacted, absent]
  denied_audiences: [public_ad_network]
```

Trailing personal reflection kept strictly private by commitment span only.
"""


def test_all_seven_schemas_valid_and_synced() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    expected = ("manifest", "layer", "signature", "disclosure", "collection", "policy", "acoulogy")
    for name in expected:
        doc = json.loads((SCHEMAS_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(doc)


def test_policy_markdown_compiler_grammars_and_commitment_spans() -> None:
    # 1. listening-controls-v1 YAML fence
    compiled = a.compile_listening_markdown(_LISTENING_MD)
    pol = compiled["policy"]
    assert pol["schema"] == "auditum.policy/1"
    assert pol["policy_id"] == "covenant:quiet-night-v1"
    assert pol["source_grammar"] == "listening-controls-v1"
    raw_bytes = _LISTENING_MD.encode("utf-8")
    assert pol["source_document_sha256"] == hashlib.sha256(raw_bytes).hexdigest()
    assert compiled["policy_profile_sha256"] == a.policy_profile_sha256(pol)

    # Personal prose MUST NOT appear in compiled policy JSON
    pol_json = a.canonicalize(pol)
    assert "Personal narrative" not in pol_json
    assert "Trailing personal reflection" not in pol_json
    assert len(pol["commitment_spans"]) == 2
    for span in pol["commitment_spans"]:
        slice_bytes = raw_bytes[span["start_byte"] : span["end_byte"]]
        assert hashlib.sha256(slice_bytes).hexdigest() == span["sha256"]

    # 2. auditum-policy-v1 JSON fence
    json_md = (
        "# Brief\n\n"
        "```auditum-policy-v1\n"
        '{"policy_id":"inst:brief-2","constraints":{"forbidden_extractions":["inline_audio"]}}\n'
        "```\n"
    )
    comp2 = a.compile_listening_markdown(json_md)
    assert comp2["policy"]["source_grammar"] == "auditum-policy-v1"
    assert comp2["policy"]["constraints"]["forbidden_extractions"] == ["inline_audio"]
    assert len(comp2["policy"]["commitment_spans"]) == 1

    # 3. Missing or duplicate fences rejected
    with pytest.raises(a.AuditumError) as exc_none:
        a.compile_listening_markdown("# Just prose, no fence\n")
    assert exc_none.value.code == a.AUDITUM_E_POLICY_VIOLATION

    dup_md = "```auditum-policy-v1\n{}\n```\n```listening-controls-v1\n{}\n```\n"
    with pytest.raises(a.AuditumError) as exc_dup:
        a.compile_listening_markdown(dup_md)
    assert exc_dup.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # 4. Gate 1 input window checks (overnight quiet_hours_utc wrap 22..6, max_window_ms, speech)
    enforcer = a.PolicyEnforcer([compiled])
    assert enforcer.check_input_window(occurred_at="2026-12-28T12:00:00Z", duration_ms=1000, speech_detected=False)["allowed"] is True
    q_res = enforcer.check_input_window(occurred_at="2026-12-28T23:30:00Z", duration_ms=1000, speech_detected=False)
    assert q_res["allowed"] is False
    assert q_res["violations"][0]["rule"] == "media_policy.quiet_hours_utc"
    q_early = enforcer.check_input_window(occurred_at="2026-12-28T03:15:00Z", duration_ms=1000, speech_detected=False)
    assert q_early["allowed"] is False
    w_res = enforcer.check_input_window(occurred_at="2026-12-28T12:00:00Z", duration_ms=8000, speech_detected=False)
    assert w_res["allowed"] is False
    s_res = enforcer.check_input_window(occurred_at="2026-12-28T12:00:00Z", duration_ms=1000, speech_detected=True)
    assert s_res["allowed"] is False


def test_policy_dual_mode_verification_and_six_neg_cases(tmp_path: Path) -> None:
    compiled = a.compile_listening_markdown(_LISTENING_MD)
    pol = compiled["policy"]
    source_sha = compiled["source_document_sha256"]
    profile_sha = compiled["policy_profile_sha256"]

    # --- Conformant Mode A (external LISTENING.md) ---
    b_ok = tmp_path / "ok-mode-a.auditum.d"
    _, _, gid = a.init_bundle(
        b_ok,
        subject="Conformant encounter",
        occurred_at="2026-12-28T12:00:00Z",
        projection="absent",
        profiles=["auditum.governance/1"],
        media_entries=[
            {"id": "m0", "status": "absent", "absence_kind": "not_retained", "attributed_to": "policy"}
        ],
    )
    plid, _ = a.append_layer(
        b_ok,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward:local",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "policy_profile_sha256": profile_sha,
            "policy_grammar": "listening-controls-v1",
            "commitment_count": 2,
            "rule_outcomes": [
                {
                    "rule_id": "media_policy.require_speech_free",
                    "outcome": "screened_negative",
                    "gate": "input",
                    "target_media_ids": ["m0"],
                }
            ],
            "content_included": False,
        },
        parent_ids=[gid],
    )
    ref_emb, _, raw_emb = a.build_embedding_feature([0.5, 0.5, 0.5, 0.5], _SPACE_4D, reidentification_risk="low")
    a.append_layer(
        b_ok,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:dsp"},
            "time_basis": "unanchored",
            "listening_mode": "signal-inspection",
            "orientation_sha256": source_sha,
            "policy_layer_ids": [plid],
            "claim_permissions": {"heard_allowed": False, "measured_allowed": True, "must_include_undetermined": True},
            "feature_refs": [ref_emb],
            "tiers": [
                {
                    "name": "metrics",
                    "category": "signal_measurement",
                    "events": [
                        {"label": "rms_db", "value": -18.2, "unit": "dBFS", "basis": "measured"},
                        {"label": "source_ambiguity", "basis": "undetermined"},
                    ],
                }
            ],
        },
        parent_ids=[plid],
        features=[(raw_emb, "f32", ref_emb["mime"])],
    )
    rep_a = a.verify(b_ok, policies=[_LISTENING_MD])
    assert rep_a.ok, rep_a.errors
    assert rep_a.policy_conformance is not None
    assert rep_a.policy_conformance["status"] == "conformant"
    assert rep_a.policy_conformance["checked_policies"][0]["mode"] == "external"

    # --- Conformant Mode B (self-contained policy_constraints disclosure) ---
    b_mode_b = tmp_path / "ok-mode-b.auditum.d"
    ext_sha = "5" * 64
    _, _, gid_b = a.init_bundle(
        b_mode_b,
        subject="Self-contained Mode B capsule",
        occurred_at="2026-12-28T13:00:00Z",
        projection="thin",
        profiles=["auditum.governance/1"],
        media_entries=[
            {
                "id": "m0",
                "status": "external",
                "sha256": ext_sha,
                "bytes": 1024,
                "mime": "audio/wav",
                "duration_ms": 1000,
                "resolvers": [f"cas:sha256:{ext_sha}"],
            }
        ],
    )
    plid_b, _ = a.append_layer(
        b_mode_b,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward-local",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "policy_profile_sha256": profile_sha,
            "commitment_count": 2,
            "rule_outcomes": [
                {
                    "rule_id": "require_speech_free",
                    "outcome": "screened_negative",
                    "gate": "input",
                    "target_media_ids": ["m0"],
                }
            ],
            "content_included": False,
        },
        parent_ids=[gid_b],
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "auditor",
                "category": "policy_constraints",
                "payload": pol,
            }
        ],
    )
    # No external policies arg needed: Mode B auto-evaluates the disclosure!
    rep_b = a.verify(b_mode_b)
    assert rep_b.ok, rep_b.errors
    assert rep_b.policy_conformance is not None
    assert rep_b.policy_conformance["status"] == "conformant"
    assert rep_b.policy_conformance["checked_policies"][0]["mode"] == "disclosure"

    # Stripping the Mode B policy_constraints disclosure on stricter export preserves all public layer hashes!
    b_mode_b_redacted = tmp_path / "ok-mode-b-redacted.auditum"
    a.project(
        b_mode_b,
        b_mode_b_redacted,
        target_projection="redacted",
        authority="steward-local",
        context={
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T15:00:00Z",
            "public_fields_reviewed": True,
        },
        strip_audiences=["auditor"],
        strip_media=True,
    )
    assert a.verify(b_mode_b_redacted, policies=[_LISTENING_MD]).ok
    diff_b = a.diff_records(b_mode_b, b_mode_b_redacted)
    assert diff_b["same_genesis"] is True
    assert diff_b["layers_only_in_a"] == []
    assert len(diff_b["disclosures_removed_in_b"]) == 1

    # Custody policy enforcement (require_signed_governance + require_timestamps)
    custody_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"custody-strict","constraints":{"custody_policy":{"require_signed_governance":true,"require_timestamps":true}}}\n'
        "```\n"
    )
    rep_cu_fail = a.verify(b_mode_b, policies=[custody_pol])
    assert not rep_cu_fail.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in rep_cu_fail.error_codes

    # --- neg-41: Forbidden extraction (speech_transcript) -> AUDITUM_E_POLICY_VIOLATION ---
    b41 = tmp_path / "neg41.auditum.d"
    _, _, g41 = a.init_bundle(b41, subject="neg41", projection="absent", profiles=["auditum.governance/1"])
    p41, _ = a.append_layer(
        b41,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "rule_outcomes": [{"rule_id": "vad", "outcome": "screened_negative"}],
            "content_included": False,
        },
        parent_ids=[g41],
    )
    a.append_layer(
        b41,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m:asr"},
            "time_basis": "unanchored",
            "listening_mode": "signal-inspection",
            "policy_layer_ids": [p41],
            "tiers": [
                {
                    "name": "speech_transcript",
                    "category": "voice_speech",
                    "events": [
                        {"label": "utterance", "value": "hello world", "basis": "inferred"},
                        {"label": "limit", "basis": "undetermined"},
                    ],
                }
            ],
        },
        parent_ids=[p41],
    )
    r41 = a.verify(b41, policies=[compiled])
    assert not r41.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in r41.error_codes

    # --- neg-42: Feature re-ID risk ceiling exceeded -> AUDITUM_E_POLICY_VIOLATION ---
    b42 = tmp_path / "neg42.auditum.d"
    _, _, g42 = a.init_bundle(b42, subject="neg42", projection="absent", profiles=["auditum.governance/1"])
    p42, _ = a.append_layer(
        b42,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "rule_outcomes": [{"rule_id": "vad", "outcome": "screened_negative"}],
            "content_included": False,
        },
        parent_ids=[g42],
    )
    hi_ref, _, hi_bytes = a.build_embedding_feature([0.5, 0.5, 0.5, 0.5], _SPACE_4D, reidentification_risk="high")
    a.append_layer(
        b42,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m:emb"},
            "time_basis": "unanchored",
            "listening_mode": "signal-inspection",
            "policy_layer_ids": [p42],
            "feature_refs": [hi_ref],
            "tiers": [{"name": "t", "events": [{"label": "u", "basis": "undetermined"}]}],
        },
        parent_ids=[p42],
        features=[(hi_bytes, "f32", hi_ref["mime"])],
    )
    r42 = a.verify(b42, policies=[compiled])
    assert not r42.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in r42.error_codes

    # --- neg-43: Claim-basis ceiling violated (heard_allowed: false vs basis: observed) ---
    b43 = tmp_path / "neg43.auditum.d"
    _, _, g43 = a.init_bundle(b43, subject="neg43", projection="absent", profiles=["auditum.governance/1"])
    p43, _ = a.append_layer(
        b43,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "rule_outcomes": [{"rule_id": "vad", "outcome": "screened_negative"}],
            "content_included": False,
        },
        parent_ids=[g43],
    )
    a.append_layer(
        b43,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m:1"},
            "time_basis": "unanchored",
            "listening_mode": "signal-inspection",
            "policy_layer_ids": [p43],
            "tiers": [
                {
                    "name": "t",
                    "events": [
                        {"label": "rain", "basis": "observed"},
                        {"label": "u", "basis": "undetermined"},
                    ],
                }
            ],
        },
        parent_ids=[p43],
    )
    r43 = a.verify(b43, policies=[compiled])
    assert not r43.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in r43.error_codes

    # --- neg-44: Media retention violated (embedded media forbidden by allowed_statuses) ---
    wav = _make_pcm_wav(tmp_path / "clip.wav")
    b44 = tmp_path / "neg44.auditum.d"
    _, _, g44 = a.init_bundle(
        b44,
        subject="neg44",
        occurred_at="2026-12-28T12:00:00Z",
        media_files=[("m0", wav, "wav", "audio/wav")],
        profiles=["auditum.governance/1"],
    )
    a.append_layer(
        b44,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "rule_outcomes": [{"rule_id": "vad", "outcome": "screened_negative"}],
            "content_included": False,
        },
        parent_ids=[g44],
    )
    r44 = a.verify(b44, policies=[compiled])
    assert not r44.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in r44.error_codes

    # --- neg-45: Non-ancestor policy_layer_ids (sibling branch) -> AUDITUM_E_POLICY_VIOLATION ---
    b45 = tmp_path / "neg45.auditum.d"
    _, _, g45 = a.init_bundle(b45, subject="neg45", projection="absent", profiles=["auditum.governance/1"])
    p45, _ = a.append_layer(
        b45,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "content_included": False,
        },
        parent_ids=[g45],
    )
    with pytest.raises(a.AuditumError) as exc45:
        # Parent is g45 (sibling of p45, NOT descendant of p45!)
        a.append_layer(
            b45,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m:1"},
                "time_basis": "unanchored",
                "policy_layer_ids": [p45],
                "tiers": [],
            },
            parent_ids=[g45],
        )
    assert exc45.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # --- neg-46: orientation_sha256 != ancestor policy_ref.policy_sha256 -> AUDITUM_E_POLICY_VIOLATION ---
    b46 = tmp_path / "neg46.auditum.d"
    _, _, g46 = a.init_bundle(b46, subject="neg46", projection="absent", profiles=["auditum.governance/1"])
    p46, _ = a.append_layer(
        b46,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol["policy_id"],
            "policy_sha256": source_sha,
            "content_included": False,
        },
        parent_ids=[g46],
    )
    with pytest.raises(a.AuditumError) as exc46:
        a.append_layer(
            b46,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m:1"},
                "time_basis": "unanchored",
                "policy_layer_ids": [p46],
                "orientation_sha256": "f" * 64,
                "tiers": [],
            },
            parent_ids=[p46],
        )
    assert exc46.value.code == a.AUDITUM_E_POLICY_VIOLATION


def test_multimodal_tensors_binary_code_and_static_svg(tmp_path: Path) -> None:
    # 1. All numeric dtypes round-trip via encode_tensor / decode_tensor
    for dtype, shape, vals in [
        ("float16", [2, 2], [[0.5, -1.0], [2.0, 0.25]]),
        ("float32", [3], [0.125, -0.5, 1.5]),
        ("float64", [2], [1.234567890123, -9.87654321]),
        ("complex64", [2], [complex(1.0, -2.0), complex(0.5, 0.25)]),
        ("complex128", [1, 2], [[(1.0, 2.0), (-3.0, 4.0)]]),
        ("int8", [3], [-128, 0, 127]),
        ("uint8", [3], [0, 128, 255]),
        ("int16", [2], [-32768, 32767]),
        ("uint16", [2], [0, 65535]),
        ("int32", [2], [-100000, 100000]),
        ("uint32", [2], [0, 4000000000]),
    ]:
        raw = a.encode_tensor(vals, shape, dtype)
        assert len(raw) == a.expected_tensor_bytes(shape, dtype)
        decoded = a.decode_tensor(raw, shape, dtype)
        assert len(decoded) == shape[0]

    # Preflight overflow/limit guard & NaN/Inf rejection
    with pytest.raises(a.AuditumError) as exc_lim:
        a.expected_tensor_bytes([10000, 10000, 100], "float32", max_bytes=1024)
    assert exc_lim.value.code == a.AUDITUM_E_LIMIT_EXCEEDED

    nan_raw = struct.pack("<2f", 1.0, float("nan"))
    with pytest.raises(a.AuditumError) as exc_nan:
        a.decode_tensor(nan_raw, [2], "float32")
    assert exc_nan.value.code == a.AUDITUM_E_INVALID_LAYER

    # 2. All 8 multimodal representation_class modalities inside a verified archive
    wav = _make_pcm_wav(tmp_path / "mm.wav")
    wav_sha = hashlib.sha256(wav.read_bytes()).hexdigest()
    bdir = tmp_path / "mm.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="All 8 multimodal non-text representations",
        media_files=[("m0", wav, "wav", "audio/wav")],
    )

    emb3d = a.encode_tensor([0.5] * 8, [2, 2, 2], "float16")
    stft_c64 = a.encode_tensor([complex(0.1, 0.2)] * 4, [2, 2], "complex64")
    svg_ok = b'<svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"><rect width="100" height="40" fill="#111"/></svg>'
    codec_u16 = a.encode_tensor([10, 20, 30, 40], [2, 2], "uint16")
    bcode_bin = b"\x01\x02\x03\x04\x05\x06\x07\x08" * 2
    bcode_hex = b"0102030405060708"
    midi_bytes = b"MThd\x00\x00\x00\x06\x00\x00\x00\x01\x01\xe0"
    doa_f32 = a.encode_tensor([0.0, 0.5, 0.0, 1.0], [1, 1, 4], "float32")
    dsp_json = b'{"lufs":-16.4,"peak_dbfs":-1.2}'

    def _sha(b: bytes) -> str:
        return hashlib.sha256(b).hexdigest()

    a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:multimodal"},
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "feature_refs": [
                {
                    "sha256": _sha(emb3d),
                    "mime": "application/octet-stream",
                    "kind": "framed_embedding",
                    "dtype": "float16",
                    "representation_class": "embedding",
                    "reconstructability": "non_invertible_summary",
                    "tensor": {"shape": [2, 2, 2], "axes": ["time", "freq", "dim"], "layout": "c_contiguous_le"},
                },
                {
                    "sha256": _sha(stft_c64),
                    "mime": "application/octet-stream",
                    "kind": "complex_stft",
                    "dtype": "complex64",
                    "representation_class": "spectral_tensor",
                    "reconstructability": "reconstructable_spectral",
                    "source_media_ref": "m0",
                    "source_media_sha256": wav_sha,
                    "tensor": {"shape": [2, 2], "axes": ["time", "freq"], "layout": "c_contiguous_le"},
                    "spectral": {
                        "transform": "stft",
                        "sample_rate_hz": 16000,
                        "window_samples": 512,
                        "hop_samples": 256,
                        "phase_preserved": True,
                    },
                },
                {
                    "sha256": _sha(svg_ok),
                    "mime": "image/svg+xml",
                    "kind": "waveform_svg",
                    "representation_class": "visual_representation",
                    "reconstructability": "non_invertible_summary",
                    "visual": {"visual_kind": "waveform", "width_px": 100, "height_px": 40, "static_svg_verified": True},
                },
                {
                    "sha256": _sha(codec_u16),
                    "mime": "application/octet-stream",
                    "kind": "rvq_tokens",
                    "dtype": "uint16",
                    "representation_class": "codec_tokens",
                    "reconstructability": "invertible_codec_tokens",
                    "source_media_ref": "m0",
                    "source_media_sha256": wav_sha,
                    "tensor": {"shape": [2, 2], "axes": ["codebook", "frame"]},
                    "codec_space": {
                        "codec_id": "test/rvq-24khz",
                        "frame_rate_hz": 50.0,
                        "n_codebooks": 2,
                        "active_codebooks": [0, 1],
                        "latent_kind": "discrete_rvq",
                        "decoder_available_publicly": True,
                    },
                },
                {
                    "sha256": _sha(bcode_bin),
                    "mime": "application/octet-stream",
                    "kind": "listening_bitfield",
                    "dtype": "binary",
                    "representation_class": "binary_code",
                    "reconstructability": "non_invertible_summary",
                    "binary_code": {
                        "grammar_id": "state-code/1",
                        "encoding": "raw_binary",
                        "record_stride_bytes": 8,
                        "executable": False,
                        "bitfield_layout": [{"name": "vad_flag", "bit_offset": 0, "bit_width": 1}],
                    },
                },
                {
                    "sha256": _sha(bcode_hex),
                    "mime": "text/plain",
                    "kind": "listening_hex",
                    "dtype": "hex",
                    "representation_class": "binary_code",
                    "reconstructability": "non_invertible_summary",
                    "binary_code": {
                        "grammar_id": "state-code/1",
                        "encoding": "hex_utf8",
                        "record_stride_bytes": 8,
                        "executable": False,
                    },
                },
                {
                    "sha256": _sha(midi_bytes),
                    "mime": "audio/midi",
                    "kind": "midi_score",
                    "representation_class": "symbolic_stream",
                    "reconstructability": "non_invertible_summary",
                    "symbolic": {"notation": "midi", "time_unit": "ticks", "ppq": 480, "tempo_bpm": 120.0},
                },
                {
                    "sha256": _sha(doa_f32),
                    "mime": "application/octet-stream",
                    "kind": "doa_track",
                    "dtype": "float32",
                    "representation_class": "spatial_stream",
                    "reconstructability": "non_invertible_summary",
                    "tensor": {"shape": [1, 1, 4], "axes": ["object", "frame", "xyzw"]},
                    "spatial": {"format": "doa_trajectory", "coordinate_frame": "cartesian_xyz"},
                },
                {
                    "sha256": _sha(dsp_json),
                    "mime": "application/json",
                    "kind": "dsp_summary",
                    "dtype": "json",
                    "representation_class": "structured_json",
                },
            ],
            "tiers": [],
        },
        parent_ids=[gid],
        features=[
            (emb3d, "f16", "application/octet-stream"),
            (stft_c64, "c64", "application/octet-stream"),
            (svg_ok, "svg", "image/svg+xml"),
            (codec_u16, "u16", "application/octet-stream"),
            (bcode_bin, "bin", "application/octet-stream"),
            (bcode_hex, "hex", "text/plain"),
            (midi_bytes, "mid", "audio/midi"),
            (doa_f32, "f32", "application/octet-stream"),
            (dsp_json, "json", "application/json"),
        ],
    )
    assert a.verify(bdir).ok

    # 3. Malicious SVGs MUST be rejected
    for bad_svg in [
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"/>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div/></foreignObject></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"/></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/a.png"/></svg>',
        b'<!DOCTYPE svg [<!ENTITY xxe "boom">]><svg xmlns="http://www.w3.org/2000/svg"/>',
    ]:
        with pytest.raises(a.AuditumError) as exc_svg:
            a.validate_static_svg(bad_svg)
        assert exc_svg.value.code == a.AUDITUM_E_INVALID_LAYER

    # 4. Bad binary_code stride / uppercase hex rejected
    with pytest.raises(a.AuditumError):
        a.validate_binary_code_bytes(b"\x00" * 5, {"encoding": "raw_binary", "record_stride_bytes": 4, "executable": False})
    with pytest.raises(a.AuditumError):
        a.validate_binary_code_bytes(b"ABCD", {"encoding": "hex_utf8", "executable": False})


def test_reconstructability_gate_self_contradiction_projection_and_forgetting_cascade(tmp_path: Path) -> None:
    # 1. Self-contradiction rejections
    for bad_ref in [
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "stft",
            "dtype": "complex64",
            "reconstructability": "non_invertible_summary",
        },
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "stft",
            "dtype": "float32",
            "reconstructability": "low_res_spectral",
            "spectral": {"transform": "stft", "sample_rate_hz": 16000, "phase_preserved": True},
        },
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "codec",
            "dtype": "uint16",
            "representation_class": "codec_tokens",
            "reconstructability": "non_invertible_summary",
            "codec_space": {
                "codec_id": "public/dac",
                "frame_rate_hz": 50,
                "n_codebooks": 4,
                "decoder_available_publicly": True,
            },
        },
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "mel",
            "dtype": "float16",
            "representation_class": "spectral_tensor",
            "reconstructability": "non_invertible_summary",
            "spectral": {
                "transform": "log_mel",
                "sample_rate_hz": 16000,
                "hop_samples": 320,  # 20 ms <= 30 ms
                "n_bins": 64,        # >= 32 bins
                "phase_preserved": False,
            },
        },
    ]:
        with pytest.raises(a.AuditumError) as exc_sc:
            a.validate_feature_reconstructability(bad_ref)
        assert exc_sc.value.code == a.AUDITUM_E_INVALID_LAYER

    # 2. Export gate parity + strip_unreleased_media + Forgetting Cascade
    wav = _make_pcm_wav(tmp_path / "voice.wav")
    wav_sha = hashlib.sha256(wav.read_bytes()).hexdigest()
    bdir = tmp_path / "recon.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="Reconstructability gate test",
        media_files=[("m0", wav, "wav", "audio/wav")],
    )
    codec_raw = a.encode_tensor([1, 2, 3, 4], [2, 2], "uint16")
    codec_sha = hashlib.sha256(codec_raw).hexdigest()
    emb_ref, _, emb_raw = a.build_embedding_feature([0.5, 0.5, 0.5, 0.5], _SPACE_4D)
    emb_sha = emb_ref["sha256"]

    a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:enc"},
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "feature_refs": [
                emb_ref,
                {
                    "sha256": codec_sha,
                    "mime": "application/octet-stream",
                    "kind": "rvq_tokens",
                    "dtype": "uint16",
                    "representation_class": "codec_tokens",
                    "reconstructability": "invertible_codec_tokens",
                    "source_media_ref": "m0",
                    "source_media_sha256": wav_sha,
                    "tensor": {"shape": [2, 2]},
                    "codec_space": {
                        "codec_id": "test/rvq",
                        "frame_rate_hz": 50,
                        "n_codebooks": 2,
                        "decoder_available_publicly": True,
                    },
                },
            ],
            "tiers": [],
        },
        parent_ids=[gid],
        features=[
            (emb_raw, "f32", "application/octet-stream"),
            (codec_raw, "u16", "application/octet-stream"),
        ],
    )

    # Without media_release: authorize_export MUST refuse even if codec_sha is in approved_feature!
    ctx = {
        "destination_audience": "public",
        "evaluation_time": "2026-12-28T15:00:00Z",
        "public_fields_reviewed": True,
        "approved_feature": [emb_sha, codec_sha],
    }
    with pytest.raises(a.AuditumError) as exc_auth:
        a.authorize_export(bdir, ctx)
    assert exc_auth.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE

    # project(..., strip_unreleased_media=True) strips BOTH unreleased audio AND unreleased codec tokens,
    # keeping backward-compatible v1.0-draft2 1D embedding (non_invertible_summary)!
    proj_out = tmp_path / "projected.auditum"
    _, proj_mf, receipt_id = a.project(
        bdir,
        proj_out,
        target_projection="redacted",
        authority="recon-gate",
        context=ctx,
        strip_unreleased_media=True,
    )
    assert a.verify(proj_out).ok
    proj_layers = a.dag._extract_layers(a.load_container(proj_out))
    assert codec_sha in proj_layers[receipt_id]["stripped_feature_sha256"]
    assert emb_sha not in proj_layers[receipt_id].get("stripped_feature_sha256", [])
    assert f"features/sha256/{emb_sha}.f32" in proj_mf["entries"]
    assert f"features/sha256/{codec_sha}.u16" not in proj_mf["entries"]

    # Forgetting Cascade: pruning media auto-cascades bound reconstructable feature into pruned_feature_sha256
    fgt_dir = tmp_path / "forgetting-cascade.auditum.d"
    a.unpack(a.pack(bdir, tmp_path / "recon.auditum"), fgt_dir)
    flid, fmf = a.forget_items(
        fgt_dir,
        pruned_media_sha256=[wav_sha],
        authority="owner-withdraw",
        reason="withdrawn consent",
    )
    assert a.verify(fgt_dir).ok
    flayer = a.dag._extract_layers(a.load_container(fgt_dir))[flid]
    assert codec_sha in flayer["pruned_feature_sha256"]
    assert f"features/sha256/{codec_sha}.u16" not in fmf["entries"]
    # Non-invertible 1D embedding survives cleanly
    assert f"features/sha256/{emb_sha}.f32" in fmf["entries"]

    # Surviving reconstructable feature bound to forgotten media MUST fail verification!
    bad_fgt = tmp_path / "bad-cascade.auditum.d"
    a.unpack(tmp_path / "recon.auditum", bad_fgt)
    with pytest.raises(a.AuditumError) as exc_cas:
        a.forget_items(
            bad_fgt,
            pruned_media_sha256=[wav_sha],
            cascade_reconstructable_features=False,
            authority="owner-withdraw",
            reason="attempted incomplete forget",
        )
    assert exc_cas.value.code == a.AUDITUM_E_FORGETTING_INVALID

    # low_res_spectral requires explicit allow_low_res_spectral flag in authorize_export()
    lrs_dir = tmp_path / "lrs.auditum.d"
    _, _, lrs_gid = a.init_bundle(lrs_dir, subject="Low-res spectral gate", projection="absent")
    lrs_raw = a.encode_tensor([10, 20, 30, 40], [2, 2], "uint8")
    lrs_sha = hashlib.sha256(lrs_raw).hexdigest()
    a.append_layer(
        lrs_dir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:spec"},
            "time_basis": "unanchored",
            "feature_refs": [
                {
                    "sha256": lrs_sha,
                    "mime": "application/octet-stream",
                    "kind": "coarse_mel",
                    "dtype": "uint8",
                    "representation_class": "spectral_tensor",
                    "reconstructability": "low_res_spectral",
                    "tensor": {"shape": [2, 2], "axes": ["time", "mel"]},
                    "spectral": {"transform": "mel", "sample_rate_hz": 16000, "hop_samples": 1600, "n_bins": 2, "phase_preserved": False},
                }
            ],
            "tiers": [],
        },
        parent_ids=[lrs_gid],
        features=[(lrs_raw, "u8", "application/octet-stream")],
    )
    lrs_ctx = {
        "destination_audience": "public",
        "evaluation_time": "2026-12-28T15:00:00Z",
        "public_fields_reviewed": True,
        "approved_feature": [lrs_sha],
    }
    with pytest.raises(a.AuditumError) as exc_lrs:
        a.authorize_export(lrs_dir, lrs_ctx)
    assert exc_lrs.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
    assert a.authorize_export(lrs_dir, {**lrs_ctx, "allow_low_res_spectral": True}) is True


def test_acoulogical_modes_route_decision_and_ear_swarm(tmp_path: Path) -> None:
    bdir = tmp_path / "acoulogy.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="Acoulogical ensemble encounter",
        projection="absent",
        profiles=["auditum.governance/1", "auditum.acoulogy/1"],
    )
    dsp_raw = b'{"centroid_hz":1420}'
    dsp_sha = hashlib.sha256(dsp_raw).hexdigest()

    # Observation 1 with mode_frame, apparatus.substrate, 16 tier categories, feature_ref_sha256, must_include_undetermined
    obs1_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m:dsp", "role": "signal_inspector"},
            "time_basis": "unanchored",
            "mode_frame": {
                "family": "signal_material_machine",
                "mode_id": "signal-inspection",
                "submodes": ["spectral-envelope"],
                "role": "primary",
                "causal_situation": "acousmatic_unidentified",
                "tradition": "spectral-dsp",
            },
            "sonic_register": "machine_signal",
            "auditory_scales": ["micro", "event"],
            "clock_domain": "audio_buffer",
            "evidence_level": "instrument_measured",
            "apparatus": {
                "name": "stft-analyzer",
                "substrate": "dsp_deterministic",
                "known_blind_spots": ["below 20 Hz infrasound"],
            },
            "claim_permissions": {"heard_allowed": False, "measured_allowed": True, "must_include_undetermined": True},
            "feature_refs": [
                {"sha256": dsp_sha, "mime": "application/json", "kind": "dsp_stats", "dtype": "json"}
            ],
            "tiers": [
                {
                    "name": "centroid",
                    "category": "signal_measurement",
                    "submode": "spectral-envelope",
                    "auditory_scale": "micro",
                    "feature_ref_sha256": dsp_sha,
                    "events": [{"label": "centroid_hz", "value": 1420, "basis": "measured"}],
                },
                {
                    "name": "limits",
                    "category": "undetermined_limits",
                    "events": [{"label": "source_cause", "basis": "undetermined"}],
                },
            ],
        },
        parent_ids=[gid],
        features=[(dsp_raw, "json", "application/json")],
    )

    # 6th governance subtype: route_decision (coded silence)
    rd_id, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "route_decision",
            "authority": "router:acoulogy",
            "gate": "vocal_privacy_gate",
            "outcome": "abstain",
            "subject": "human_voice_identification",
            "reason": "Abstaining from identity inference under acousmatic boundary",
            "mode_chain": ["signal-inspection", "sovereign"],
            "claim_permissions": {"heard_allowed": False, "inferred_allowed": False},
            "content_included": False,
        },
        parent_ids=[obs1_id],
    )

    # Observation 2 carrying Tier 2 auditum.acoulogy/1 with valid ear_swarm causal DAG edge obs1 -> obs2
    obs2_id, _ = a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "ensemble", "id": "ens:listening-swarm"},
            "time_basis": "unanchored",
            "mode_frame": {
                "family": "perceptual_morphological",
                "mode_id": "acoulogical-object",
                "role": "comparative",
                "causal_situation": "acousmatic_contextual",
            },
            "tiers": [{"name": "morph", "category": "spectral_morphology", "events": [{"label": "grain", "basis": "interpreted"}]}],
            "ext": {
                "auditum.acoulogy/1": {
                    "schema": "auditum.acoulogy/1",
                    "clocks": [{"clock_id": "c0", "domain": "audio_buffer", "rate_hz": 48000}],
                    "apertures": [{"kind": "frequency_band", "range_hz": [20, 20000], "blind_spots": ["sub-20Hz"]}],
                    "mediations": {
                        "transduction": "condenser capsule",
                        "encoding_compression": "24-bit lossless PCM",
                        "segmentation_windowing": "2048-sample Hann window",
                        "representation_projection": "centroid summary",
                        "interface_playback": "studio monitors",
                        "institutional_governance": "acousmatic privacy rule",
                    },
                    "risks": {
                        "causal_overreach": {"level": "medium", "note": "acousmatic clip"},
                        "vococentrism": {"level": "low"},
                        "anthropocentrism": {"level": "low"},
                        "false_consensus": {"level": "low"},
                        "reidentification_privacy": {"level": "low"},
                        "machinic_hallucination": {"level": "medium"},
                    },
                    "morphology": {"mass": "complex", "dynamic_profile": "sustained", "grain": "fine"},
                    "figurative": {"present": False},
                    "ergo_auditory": {"feedback_loop": False},
                    "ensemble": {
                        "kind": "ear_swarm",
                        "participant_layer_ids": [obs1_id, rd_id],
                        "influence_edges": [
                            {"from_layer_id": obs1_id, "to_layer_id": rd_id, "relation": "routed_to"}
                        ],
                        "permissions_preserved": True,
                        "disagreements_preserved": True,
                        "dissolution_rule": "Dissolve after single encounter synthesis",
                    },
                    "cross_scale_relations": [
                        {"from_scale": "micro", "to_scale": "event", "relation": "aggregates_into"}
                    ],
                    "human_projections": [
                        {
                            "kind": "spectrogram_tile",
                            "source_feature_sha256": dsp_sha,
                            "transform_description": "Log-frequency magnitude rendering",
                            "not_direct_human_hearing": True,
                        }
                    ],
                }
            },
        },
        parent_ids=[rd_id],
    )
    assert a.verify(bdir).ok

    # Reject must_include_undetermined without undetermined event or tier
    with pytest.raises(a.AuditumError) as exc_u:
        a.append_layer(
            bdir,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m:strict"},
                "time_basis": "unanchored",
                "claim_permissions": {"must_include_undetermined": True},
                "tiers": [{"name": "t", "category": "signal_measurement", "events": [{"label": "x", "basis": "measured"}]}],
            },
            parent_ids=[obs2_id],
        )
    assert exc_u.value.code == a.AUDITUM_E_INVALID_LAYER

    # Reject unknown tier.feature_ref_sha256
    with pytest.raises(a.AuditumError) as exc_fr:
        a.append_layer(
            bdir,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m:badf"},
                "time_basis": "unanchored",
                "tiers": [{"name": "t", "feature_ref_sha256": "9" * 64, "events": []}],
            },
            parent_ids=[obs2_id],
        )
    assert exc_fr.value.code == a.AUDITUM_E_INVALID_LAYER

    # Reject ear_swarm influence_edge that violates causal DAG direction (rd_id -> obs1_id reversed!)
    with pytest.raises(a.AuditumError) as exc_sw:
        a.append_layer(
            bdir,
            {
                "kind": "observation",
                "listener": {"type": "ensemble", "id": "ens:bad-swarm"},
                "time_basis": "unanchored",
                "tiers": [],
                "ext": {
                    "auditum.acoulogy/1": {
                        "ensemble": {
                            "kind": "ear_swarm",
                            "participant_layer_ids": [obs1_id, rd_id],
                            "influence_edges": [
                                {"from_layer_id": rd_id, "to_layer_id": obs1_id, "relation": "informed_by"}
                            ],
                            "permissions_preserved": True,
                            "disagreements_preserved": True,
                        }
                    }
                },
            },
            parent_ids=[obs2_id],
        )
    assert exc_sw.value.code == a.AUDITUM_E_INVALID_LAYER


def test_legal_archival_recorder_workflows_and_citations(tmp_path: Path) -> None:
    # 1. Pure-stdlib audio probing: BWF float32, RF64 24-bit, FLAC STREAMINFO+SEEKTABLE+Vorbis
    bwf = _make_bwf_float32_wav(tmp_path / "T0042.WAV")
    p_bwf = a.probe_audio_headers(bwf)
    assert p_bwf["sample_rate_hz"] == 48000
    assert p_bwf["channels"] == 2
    assert p_bwf["bit_depth"] == 32
    assert p_bwf["sample_format"] == "ieee_float"
    assert p_bwf["time_reference_samples"] == 1440000
    assert p_bwf["bwf"]["originator"] == "FieldRecorder-X1"
    assert p_bwf["ixml"]["project"] == "DawnSurvey"
    assert p_bwf["cues"][0]["sample_offset"] == 1200
    assert p_bwf["cues"][0]["label"] == "Bird onset"
    assert "GPS_PPS" in p_bwf["info_comments"]["ICMT"]

    rf64 = _make_rf64_wav(tmp_path / "long.wav")
    p_rf64 = a.probe_audio_headers(rf64)
    assert p_rf64["format"] == "rf64"
    assert p_rf64["sample_rate_hz"] == 96000
    assert p_rf64["bit_depth"] == 24
    assert p_rf64["total_samples"] == 9600

    flac = _make_minimal_flac(tmp_path / "river.flac")
    p_flac = a.probe_audio_headers(flac)
    assert p_flac["format"] == "flac"
    assert p_flac["sample_rate_hz"] == 44100
    assert p_flac["channels"] == 2
    assert p_flac["bit_depth"] == 24
    assert p_flac["seektable_present"] is True
    assert p_flac["vorbis_comments"]["TITLE"] == "River Study"

    # 2. Courtroom/evidentiary: actor.role, media_sample start_sample/end_sample,
    # derivation preserves_timeline_of + redacted_ranges_ms, signature timestamps[]
    priv, pub = a.generate_ed25519_keypair()
    b_court = tmp_path / "hearing.auditum.d"
    _, _, g_court = a.init_bundle(
        b_court,
        subject="Public hearing audio exhibit",
        media_files=[("m0", bwf, "wav", "audio/wav"), ("m1", flac, "flac", "audio/flac")],
        capture_apparatus={
            "device": "CourtConsole-A",
            "sample_rate_hz": 48000,
            "channels": 2,
            "bit_depth": 32,
            "sample_format": "ieee_float",
            "clock_source": "gps_pps",
        },
        profiles=["auditum.governance/1"],
    )
    o_court, _ = a.append_layer(
        b_court,
        {
            "kind": "observation",
            "listener": {"type": "human", "id": "human:reporter-1", "role": "court_reporter"},
            "time_basis": "media_sample",
            "media_ref": "m0",
            "tiers": [
                {
                    "name": "verbatim_markers",
                    "events": [{"label": "sidebar_start", "start_sample": 480, "end_sample": 2400, "basis": "observed"}],
                }
            ],
        },
        parent_ids=[g_court],
        signing_private_key=priv,
        signature_timestamps=[
            {
                "standard": "rfc3161",
                "digest_alg": "sha256",
                "target": "layer",
                "token_b64": "MIIBFAKEBASE64TIMESTAMPTOKEN==",
                "tsa_uri": "https://tsa.example.org/rfc3161",
            }
        ],
    )
    a.append_layer(
        b_court,
        {
            "kind": "derivation",
            "operation": "mute_sidebar_exhibit",
            "reversibility": "irreversible",
            "new_subject": False,
            "input_media_refs": ["m0"],
            "output_media_refs": ["m1"],
            "preserves_timeline_of": "m0",
            "redacted_ranges_ms": [
                {
                    "start_ms": 10.0,
                    "end_ms": 50.0,
                    "absence_kind": "unavailable",
                    "attributed_to": "court:seal-order-12",
                    "reason": "Attorney-client sidebar muted in public exhibit",
                }
            ],
        },
        parent_ids=[o_court],
    )
    assert a.verify(b_court).ok

    # Reversed sample range & reversed redacted_ranges_ms rejected
    with pytest.raises(a.AuditumError):
        a.append_layer(
            b_court,
            {
                "kind": "observation",
                "listener": {"type": "human", "id": "h"},
                "time_basis": "media_sample",
                "media_ref": "m0",
                "tiers": [{"name": "t", "events": [{"label": "bad", "start_sample": 500, "end_sample": 100}]}],
            },
            parent_ids=[o_court],
        )
    with pytest.raises(a.AuditumError):
        a.append_layer(
            b_court,
            {
                "kind": "derivation",
                "operation": "bad_mute",
                "reversibility": "irreversible",
                "new_subject": False,
                "redacted_ranges_ms": [
                    {"start_ms": 100, "end_ms": 20, "absence_kind": "unavailable", "attributed_to": "court"}
                ],
            },
            parent_ids=[o_court],
        )

    # 3. Institutional multi-media sidecar from pre-computed fixity manifest + multi-media materialize
    bwf_sha = hashlib.sha256(bwf.read_bytes()).hexdigest()
    flac_sha = hashlib.sha256(flac.read_bytes()).hexdigest()
    inst_sc = tmp_path / "vault-item.auditum"
    _, inst_mf, inst_gid = a.create_sidecar_from_manifest(
        [
            {
                "id": "m0",
                "sha256": bwf_sha,
                "bytes": bwf.stat().st_size,
                "mime": "audio/wav",
                "role": "preservation_master",
                "time_reference_samples": 1440000,
                "sample_rate_hz": 48000,
                "channels": 2,
            },
            {
                "id": "m1",
                "sha256": flac_sha,
                "bytes": flac.stat().st_size,
                "mime": "audio/flac",
                "role": "access_proxy",
                "seektable_present": True,
            },
        ],
        inst_sc,
        subject="Institutional vault item with master + proxy",
        policy_ref={"policy_id": "vault:open-access", "policy_sha256": "2" * 64},
        signing_private_key=priv,
    )
    rep_inst = a.verify(inst_sc)
    assert rep_inst.ok and rep_inst.signatures_verified == 2
    assert [m["role"] for m in inst_mf["media"]] == ["preservation_master", "access_proxy"]

    mat_multi = tmp_path / "vault-full.auditum"
    _, mat_mf = a.materialize_sidecar(inst_sc, {"m0": bwf, "m1": flac}, mat_multi)
    assert a.verify(mat_multi).ok
    assert mat_mf["projection"] == "full"
    assert all(m["status"] == "embedded" for m in mat_mf["media"])

    # 4. Hierarchical auditum.collection/1 (child_collections with empty members[], policy_ref, bound detached signature)
    hier_col_unsigned = {
        "schema": "auditum.collection/1",
        "collection_id": "archive:root-2026",
        "collection_kind": "corpus",
        "title": "2026 Institutional Sound Archive",
        "created_at": "2026-12-28T00:00:00Z",
        "orientation_sha256": "3" * 64,
        "policy_ref": {"policy_id": "vault:policy", "policy_sha256": "3" * 64, "content_included": False},
        "child_collections": [
            {
                "collection_id": "archive:2026-q1",
                "sha256": "4" * 64,
                "member_count": 1250,
                "resolver_uri": "https://archive.example.org/collections/2026-q1.json",
                "relative_path": "shards/2026-q1.collection.json",
            }
        ],
        "members": [],
    }
    hier_col = a.sign_collection(hier_col_unsigned, priv)
    assert a.validate_collection(hier_col)["collection_id"] == "archive:root-2026"
    # Without child_collections, empty members[] MUST fail!
    bad_empty_col = {k: v for k, v in hier_col_unsigned.items() if k != "child_collections"}
    with pytest.raises(a.AuditumError):
        a.validate_collection(bad_empty_col)

    # 5. Normative persistent citation URN
    urn = a.format_auditum_citation(
        inst_gid,
        layer_id=o_court,
        media_id="m0",
        time_range_ms=(1250, 4500.5),
        sample_range=(480, 2400),
    )
    assert urn == f"urn:auditum:{inst_gid};layer={o_court};media=m0;t=1250-4500.5;s=480-2400"
    parsed = a.parse_auditum_citation(urn)
    assert parsed["genesis_id"] == inst_gid
    assert parsed["layer_id"] == o_court
    assert parsed["media_id"] == "m0"
    assert parsed["time_range_ms"] == (1250, 4500.5)
    assert parsed["sample_range"] == (480, 2400)
    with pytest.raises(a.AuditumError):
        a.parse_auditum_citation(f"urn:auditum:{inst_gid};t=500-100")

    # 6. 2-Phase Crash-Safe Live Capture (normal sidecar + speech-detected refusal)
    live_policy_md = """# Live Recorder Field Policy

```listening-controls-v1
policy_id: "recorder:field-v1"
policy_version: 1.0
allow_modes:
  - field-capture
media_policy:
  allowed_statuses: [external, withheld, absent]
  max_window_ms: 5000
  require_speech_free: true
redaction_policy:
  allowed_projections: [thin, redacted, absent]
```
"""
    assert a.sibling_sidecar_path(bwf) == tmp_path / "T0042.WAV.auditum"
    cap_dir = tmp_path / "live-stage"
    a.begin_live_capture(
        cap_dir,
        subject="Pi+Fates Dawn Capture",
        occurred_at="2026-12-28T12:00:00Z",
        capture_apparatus={"device": "Pi-Fates", "clock_source": "gps_pps"},
    )
    a.append_live_marker(cap_dir, label="key1_onset", sample_offset=1200)
    a.append_live_marker(cap_dir, label="key2_wind", sample_offset=2400)

    sealed_sc = a.sibling_sidecar_path(bwf)
    _, seal_mf, _ = a.seal_live_capture(
        cap_dir,
        bwf,
        sealed_sc,
        mode="sidecar",
        policy=live_policy_md,
        speech_detected=False,
        listening_mode="field-capture",
    )
    rep_seal = a.verify(sealed_sc, policies=[live_policy_md])
    assert rep_seal.ok, rep_seal.errors
    assert rep_seal.policy_conformance is not None
    assert rep_seal.policy_conformance["status"] == "conformant"
    assert seal_mf["projection"] == "thin"

    refused_out = tmp_path / "live-refused.auditum"
    _, ref_mf, _ = a.seal_live_capture(
        cap_dir,
        bwf,
        refused_out,
        mode="sidecar",
        policy=live_policy_md,
        speech_detected=True,
    )
    rep_ref = a.verify(refused_out, policies=[live_policy_md])
    assert rep_ref.ok and rep_ref.policy_conformance["status"] == "conformant"
    assert ref_mf["projection"] == "absent"
    assert ref_mf["media"] == []


def test_draft3_cli_subcommands(tmp_path: Path, capsys) -> None:
    # 1. --version
    with pytest.raises(SystemExit) as exc_v:
        cli_main(["--version"])
    assert exc_v.value.code == 0
    assert "0.3.0" in capsys.readouterr().out

    # 2. keygen (with 0600 file permissions)
    key_file = tmp_path / "ed25519.key"
    assert cli_main(["keygen", "--out", str(key_file), "--json"]) == 0
    kg = json.loads(capsys.readouterr().out)
    assert len(kg["key_fingerprint"]) == 16
    assert (stat.S_IMODE(key_file.stat().st_mode)) == 0o600

    # 3. probe-audio
    bwf = _make_bwf_float32_wav(tmp_path / "probe.wav")
    assert cli_main(["probe-audio", str(bwf), "--json"]) == 0
    pr = json.loads(capsys.readouterr().out)
    assert pr["bit_depth"] == 32 and pr["sample_format"] == "ieee_float"

    # 4. verify-sidecar
    sc = tmp_path / "probe.wav.auditum"
    assert cli_main(["sidecar", str(bwf), str(sc), "--subject", "CLI sidecar"]) == 0
    capsys.readouterr()
    assert cli_main(["verify-sidecar", str(sc), str(bwf), "--json"]) == 0
    vs = json.loads(capsys.readouterr().out)
    assert vs["ok"] is True

    # 5. cite (format from archive + --parse)
    assert cli_main(["cite", str(sc), "--media", "m0", "--time-ms", "10-50", "--json"]) == 0
    ct = json.loads(capsys.readouterr().out)
    assert ct["urn"].startswith("urn:auditum:sha256:")
    assert cli_main(["cite", "--parse", ct["urn"], "--json"]) == 0
    cp = json.loads(capsys.readouterr().out)
    assert cp["time_range_ms"] == [10, 50]

    # 6. embeddings + similarity + forget + verify --policy
    b1 = tmp_path / "e1.auditum.d"
    b2 = tmp_path / "e2.auditum.d"
    _, _, g1 = a.init_bundle(b1, subject="Emb1", projection="absent")
    _, _, g2 = a.init_bundle(b2, subject="Emb2", projection="absent")
    r1, _, d1 = a.build_embedding_feature([1.0, 0.0, 0.0, 0.0], _SPACE_4D, reidentification_risk="low")
    r2, _, d2 = a.build_embedding_feature([0.8, 0.6, 0.0, 0.0], _SPACE_4D, reidentification_risk="low")
    l1, _ = a.append_layer(
        b1,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m"},
            "time_basis": "unanchored",
            "feature_refs": [r1],
            "tiers": [{"name": "t", "events": [{"label": "u", "basis": "undetermined"}]}],
        },
        parent_ids=[g1],
        features=[(d1, "f32", r1["mime"])],
    )
    a.append_layer(
        b2,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m"},
            "time_basis": "unanchored",
            "feature_refs": [r2],
            "tiers": [],
        },
        parent_ids=[g2],
        features=[(d2, "f32", r2["mime"])],
    )
    assert cli_main(["embeddings", str(b1), "--json"]) == 0
    em = json.loads(capsys.readouterr().out)
    assert em["count"] == 1
    assert cli_main(["similarity", str(b1), str(b2), "--json"]) == 0
    sm = json.loads(capsys.readouterr().out)
    assert sm["comparable_pairs"] == 1
    assert pytest.approx(sm["matches"][0]["cosine_similarity"], rel=1e-4) == 0.8

    # verify --policy (fails on b1 because listening_mode isn't in allow_modes)
    pol_file = tmp_path / "LISTENING.md"
    pol_file.write_text(_LISTENING_MD, encoding="utf-8")
    assert cli_main(["verify", str(b1), "--policy", str(pol_file), "--json"]) == 1
    vf = json.loads(capsys.readouterr().out)
    assert vf["ok"] is False
    assert vf["errors"][0]["code"] == a.AUDITUM_E_POLICY_VIOLATION

    # forget subcommand
    assert (
        cli_main(
            [
                "forget",
                str(b1),
                "--prune-layer",
                l1,
                "--prune-feature",
                r1["sha256"],
                "--authority",
                "owner:cli",
                "--reason",
                "cli forget test",
                "--json",
            ]
        )
        == 0
    )
    fg = json.loads(capsys.readouterr().out)
    assert fg["forgetting_layer_id"].startswith("sha256:")
    assert a.verify(b1).ok

    # 7. eval-score subcommand
    score_col = {
        "schema": "auditum.collection/1",
        "collection_id": "cli-score",
        "collection_kind": "listening_score",
        "title": "CLI Score",
        "created_at": "2026-12-28T00:00:00Z",
        "members": [{"genesis_id": g1, "head_ids": [g1]}],
        "score_tracks": [
            {
                "track_id": "s1",
                "kind": "sound",
                "cues": [{"cue_id": "c1", "start_ms": 0, "end_ms": 2000, "member_genesis_id": g1}],
            },
            {
                "track_id": "cs1",
                "kind": "coded_silence",
                "cues": [{"cue_id": "cs", "start_ms": 500, "end_ms": 1500, "overrides_sound": True}],
            },
        ],
    }
    col_file = tmp_path / "score.json"
    col_file.write_text(json.dumps(score_col), encoding="utf-8")
    assert cli_main(["eval-score", str(col_file), "--at-ms", "1000", "--json"]) == 0
    es = json.loads(capsys.readouterr().out)
    assert es["coded_silence_active"] is True
    assert es["audible_sound_cues"] == []


# =============================================================================
# Targeted Regression Tests for Astra 6.3 Audit Fixes (#1-#15 + Low 1-3)
# =============================================================================


def test_audit_fix_01_policy_matching_disclosure_binding_and_verdicts(tmp_path: Path) -> None:
    pol_a = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:alpha","constraints":{"forbidden_extractions":["affect"]}}\n'
        "```\n"
    )
    pol_b = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:beta","constraints":{"forbidden_extractions":["song_identity"]}}\n'
        "```\n"
    )
    pol_c = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:unmatched","constraints":{}}\n'
        "```\n"
    )

    # 1. None verdict when archive has no policies and none supplied
    b_none = tmp_path / "none.auditum.d"
    a.init_bundle(b_none, subject="No policies", projection="absent")
    rep_none = a.verify(b_none, policies=[])
    assert rep_none.ok and rep_none.policy_conformance["status"] == "none"

    # 2. Unverified external policy verdict + partial verdict + conformant verdict + unmatched supplied policy
    b_two = tmp_path / "two-pols.auditum.d"
    _, _, g = a.init_bundle(b_two, subject="Two policy_refs", projection="absent", profiles=["auditum.governance/1"])
    pa_id, _ = a.append_layer(
        b_two,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol_a["policy_id"],
            "policy_sha256": pol_a["source_document_sha256"],
            "policy_profile_sha256": pol_a["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[g],
    )
    a.append_layer(
        b_two,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol_b["policy_id"],
            "policy_sha256": pol_b["source_document_sha256"],
            "policy_profile_sha256": pol_b["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[pa_id],
    )
    rep_unv = a.verify(b_two)
    assert rep_unv.ok
    assert rep_unv.policy_conformance["status"] == "unverified_external_policy"
    assert len(rep_unv.policy_conformance["unverified_external_policies"]) == 2

    rep_partial = a.verify(b_two, policies=[pol_a])
    assert rep_partial.ok
    assert rep_partial.policy_conformance["status"] == "partial"
    assert rep_partial.policy_conformance["policy_count"] == 1
    assert len(rep_partial.policy_conformance["unverified_external_policies"]) == 1

    rep_all = a.verify(b_two, policies=[pol_a, pol_b])
    assert rep_all.ok
    assert rep_all.policy_conformance["status"] == "conformant"

    # Unmatched external policy MUST trigger AUDITUM_E_POLICY_VIOLATION and non_conformant verdict
    rep_unm = a.verify(b_two, policies=[pol_a, pol_b, pol_c])
    assert not rep_unm.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in rep_unm.error_codes
    assert rep_unm.policy_conformance["status"] == "non_conformant"

    # 3. Unbound policy_constraints disclosure (attached to encounter, not policy_ref) MUST fail
    # 3a. init_bundle itself fails closed during staging verification
    b_unb_stage = tmp_path / "unbound-disc-staged.auditum.d"
    with pytest.raises(a.AuditumError) as exc_unb:
        a.init_bundle(
            b_unb_stage,
            subject="Unbound disclosure staged",
            projection="full",
            profiles=["auditum.governance/1"],
            disclosures=[
                {
                    "schema": "auditum.disclosure/1",
                    "audience": "auditor",
                    "category": "policy_constraints",
                    "payload": pol_a["policy"],
                }
            ],
        )
    assert exc_unb.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # 3b. Even when a matching policy_ref exists in the same archive, if policy_ref.disclosures[]
    # does NOT reference the policy_constraints disclosure, verify() MUST reject it AND NOT bind it
    b_unb = tmp_path / "unbound-disc.auditum.d"
    _, _, g_unb = a.init_bundle.__wrapped__(
        b_unb,
        subject="Unbound disclosure",
        projection="full",
        profiles=["auditum.governance/1"],
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "auditor",
                "category": "policy_constraints",
                "payload": pol_a["policy"],
            }
        ],
    )
    a.append_layer.__wrapped__(
        b_unb,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": pol_a["policy_id"],
            "policy_sha256": pol_a["source_document_sha256"],
            "policy_profile_sha256": pol_a["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[g_unb],
    )
    rep_unb = a.verify(b_unb)
    assert not rep_unb.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in rep_unb.error_codes
    assert rep_unb.policy_conformance["status"] == "non_conformant"
    assert rep_unb.policy_conformance["checked_policies"] == []
    assert len(rep_unb.policy_conformance["unverified_external_policies"]) == 1

    # 3c. External policy with wrong policy_profile_sha256 (either modified policy constraints
    # or tampered wrapper digest) MUST fail with AUDITUM_E_POLICY_VIOLATION
    altered_pol_doc = dict(pol_a["policy"])
    altered_pol_doc["constraints"] = {"forbidden_extractions": ["speaker_identity"]}
    rep_bad_ext = a.verify(b_two, policies=[altered_pol_doc, pol_b])
    assert not rep_bad_ext.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in rep_bad_ext.error_codes
    assert rep_bad_ext.policy_conformance["status"] == "non_conformant"

    bad_wrapper_pol = dict(pol_a)
    bad_wrapper_pol["policy_profile_sha256"] = "0" * 64
    rep_bad_wrap = a.verify(b_two, policies=[bad_wrapper_pol, pol_b])
    assert not rep_bad_wrap.ok
    assert a.AUDITUM_E_POLICY_VIOLATION in rep_bad_wrap.error_codes

    # 4. Bound disclosure with mismatched policy_profile_sha256 or policy_id MUST fail
    b_mis = tmp_path / "mismatched-disc.auditum.d"
    _, _, g_mis = a.init_bundle(b_mis, subject="Mismatched bound disc", projection="full", profiles=["auditum.governance/1"])
    with pytest.raises(a.AuditumError) as exc_mis:
        a.append_layer(
            b_mis,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": pol_a["policy_id"],
                "policy_sha256": pol_a["source_document_sha256"],
                "policy_profile_sha256": "0" * 64,
                "content_included": False,
            },
            parent_ids=[g_mis],
            disclosures=[
                {
                    "schema": "auditum.disclosure/1",
                    "audience": "auditor",
                    "category": "policy_constraints",
                    "payload": pol_a["policy"],
                }
            ],
        )
    assert exc_mis.value.code == a.AUDITUM_E_POLICY_VIOLATION

    with pytest.raises(a.AuditumError) as exc_mis_id:
        a.append_layer(
            b_mis,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": "pol:wrong-id",
                "policy_sha256": pol_a["source_document_sha256"],
                "policy_profile_sha256": pol_a["policy_profile_sha256"],
                "content_included": False,
            },
            parent_ids=[g_mis],
            disclosures=[
                {
                    "schema": "auditum.disclosure/1",
                    "audience": "auditor",
                    "category": "policy_constraints",
                    "payload": pol_a["policy"],
                }
            ],
        )
    assert exc_mis_id.value.code == a.AUDITUM_E_POLICY_VIOLATION


def test_audit_fix_02_export_and_projection_preserve_governing_constraints(tmp_path: Path) -> None:
    # Full-only + denied public audience policy in Mode B disclosure
    full_only_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:full-private","constraints":{"redaction_policy":{"allowed_projections":["full"],"denied_audiences":["public"]}}}\n'
        "```\n"
    )
    bdir = tmp_path / "full-only.auditum.d"
    _, _, gid = a.init_bundle(bdir, subject="Full-only private encounter", projection="full", profiles=["auditum.governance/1"])
    pol_disc = {
        "schema": "auditum.disclosure/1",
        "audience": "internal_review",
        "category": "policy_constraints",
        "payload": full_only_pol["policy"],
    }
    pol_disc_sha = a.sha256_jcs_hex(pol_disc)
    a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward-internal",
            "policy_id": full_only_pol["policy_id"],
            "policy_sha256": full_only_pol["source_document_sha256"],
            "policy_profile_sha256": full_only_pol["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[gid],
        disclosures=[pol_disc],
    )

    # authorize_export MUST deny destination_audience="public" via Mode B disclosure
    with pytest.raises(a.AuditumError) as exc_aud:
        a.authorize_export(
            bdir,
            {
                "destination_audience": "public",
                "evaluation_time": "2026-12-28T15:00:00Z",
                "public_fields_reviewed": True,
                "approved_disclosure": [pol_disc_sha],
            },
        )
    assert exc_aud.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # project() MUST refuse projecting full-only Mode B archive to redacted even when stripping the disclosure!
    with pytest.raises(a.AuditumError) as exc_proj:
        a.project(
            bdir,
            tmp_path / "illegal-redacted.auditum",
            target_projection="redacted",
            authority="steward-internal",
            context={
                "destination_audience": "internal_review",
                "evaluation_time": "2026-12-28T15:00:00Z",
                "public_fields_reviewed": True,
            },
            strip_audiences=["internal_review"],
        )
    assert exc_proj.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # authorize_export succeeds for allowed destination_audience="internal_review"
    assert a.authorize_export(
        bdir,
        {
            "destination_audience": "internal_review",
            "evaluation_time": "2026-12-28T15:00:00Z",
            "public_fields_reviewed": True,
            "approved_disclosure": [pol_disc_sha],
        },
    )


def test_audit_fix_03_04_14_contradictory_features_withheld_low_res_and_zero_stride(tmp_path: Path) -> None:
    # #3a: complex64/complex128 ALWAYS resolves >= reconstructable_spectral, NEVER non_invertible_summary
    assert a.effective_reconstructability(
        {"sha256": "a" * 64, "mime": "application/json", "kind": "x", "dtype": "complex64", "representation_class": "structured_json"}
    ) == "reconstructable_spectral"
    assert a.effective_reconstructability(
        {"sha256": "a" * 64, "mime": "application/octet-stream", "kind": "x", "dtype": "complex128", "embedding_space": _SPACE_4D}
    ) == "reconstructable_spectral"

    # #3b: structured_json with numeric/complex/binary dtype rejected
    for bad_ref in [
        {"sha256": "a" * 64, "mime": "application/octet-stream", "kind": "x", "dtype": "float32", "representation_class": "structured_json"},
        {"sha256": "a" * 64, "mime": "application/json", "kind": "x", "dtype": "complex64", "representation_class": "structured_json"},
        {"sha256": "a" * 64, "mime": "application/octet-stream", "kind": "x", "dtype": "complex64", "embedding_space": _SPACE_4D},
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "x",
            "dtype": "float32",
            "embedding_space": _SPACE_4D,
            "tensor": {"shape": [8], "axes": ["dim"]},
        },
        # #3c: spectral.n_bins / bands_hz contradicting tensor.shape frequency axis rejected
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "mel",
            "dtype": "uint8",
            "representation_class": "spectral_tensor",
            "tensor": {"shape": [10, 64], "axes": ["time", "frequency"]},
            "spectral": {"transform": "mel", "sample_rate_hz": 16000, "n_bins": 16},
        },
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "mel",
            "dtype": "uint8",
            "representation_class": "spectral_tensor",
            "tensor": {"shape": [10, 64], "axes": ["time", "frequency"]},
            "spectral": {"transform": "mel", "sample_rate_hz": 16000, "bands_hz": [100.0, 200.0]},
        },
        # High-res spectral using actual tensor.shape freq axis (>=32) even when n_bins omitted!
        {
            "sha256": "a" * 64,
            "mime": "application/octet-stream",
            "kind": "mel",
            "dtype": "uint8",
            "representation_class": "spectral_tensor",
            "reconstructability": "non_invertible_summary",
            "tensor": {"shape": [10, 64], "axes": ["time", "frequency"]},
            "spectral": {"transform": "mel", "sample_rate_hz": 16000, "hop_samples": 160, "phase_preserved": False},
        },
    ]:
        with pytest.raises(a.AuditumError) as exc:
            a.validate_feature_reconstructability(bad_ref)
        assert exc.value.code == a.AUDITUM_E_INVALID_LAYER

    # #4: low_res_spectral bound ONLY by source_media_sha256 matching withheld media digest
    withheld_sha = "7" * 64
    bdir = tmp_path / "withheld-lrs.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="Withheld media digest-only low_res_spectral",
        projection="absent",
        media_entries=[
            {
                "id": "m0",
                "status": "withheld",
                "absence_kind": "unavailable",
                "attributed_to": "policy-gate",
                "sha256": withheld_sha,
            }
        ],
    )
    lrs_raw = a.encode_tensor([1, 2, 3, 4], [2, 2], "uint8")
    lrs_sha = hashlib.sha256(lrs_raw).hexdigest()
    a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:spec"},
            "time_basis": "unanchored",
            "feature_refs": [
                {
                    "sha256": lrs_sha,
                    "mime": "application/octet-stream",
                    "kind": "coarse_mel",
                    "dtype": "uint8",
                    "representation_class": "spectral_tensor",
                    "reconstructability": "low_res_spectral",
                    "source_media_sha256": withheld_sha,
                    "tensor": {"shape": [2, 2], "axes": ["time", "frequency"]},
                    "spectral": {"transform": "mel", "sample_rate_hz": 16000, "hop_samples": 1600, "n_bins": 2, "phase_preserved": False},
                }
            ],
            "tiers": [],
        },
        parent_ids=[gid],
        features=[(lrs_raw, "u8", "application/octet-stream")],
    )
    ctx_lrs = {
        "destination_audience": "public",
        "evaluation_time": "2026-12-28T15:00:00Z",
        "public_fields_reviewed": True,
        "approved_absence_metadata": ["m0"],
        "approved_feature": [lrs_sha],
        "allow_low_res_spectral": True,
    }
    with pytest.raises(a.AuditumError) as exc_wlrs:
        a.authorize_export(bdir, ctx_lrs)
    assert exc_wlrs.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
    assert a.authorize_export(bdir, {**ctx_lrs, "waive_withheld_low_res_spectral": True}) is True

    # #14: Zero/negative/bool stride raises ValueError (NEVER ZeroDivisionError!)
    for bad_stride in (0, -4, True):
        with pytest.raises(ValueError):
            a.validate_binary_code_bytes(
                b"\x01\x02\x03\x04",
                {"encoding": "raw_binary", "record_stride_bytes": bad_stride, "executable": False},
            )


def test_audit_fix_05_06_09_10_speech_screening_strict_parser_bom_tilde_and_allowlists(tmp_path: Path) -> None:
    # #6: Strict parser rejects unterminated lists/mappings, duplicate keys, scalar arrays, unknown keys with ValueError
    for bad_md in [
        "```listening-controls-v1\nforbidden_extractions: [speech_transcript, affect\n```\n",
        "```listening-controls-v1\nmedia_policy: {require_speech_free: true\n```\n",
        '```auditum-policy-v1\n{"policy_id":"dup","policy_id":"dup2","constraints":{}}\n```\n',
        "```listening-controls-v1\npolicy_id: p1\npolicy_id: p2\n```\n",
        "```listening-controls-v1\nforbidden_extractions: speech_transcript\n```\n",
        "```listening-controls-v1\nlistening_modes:\n  deny: vocal\n```\n",
        "```listening-controls-v1\nforbiden_extractions: [affect]\n```\n",
        "```listening-controls-v1\nmedia_policy:\n  max_windw_ms: 5000\n```\n",
    ]:
        with pytest.raises(ValueError):
            a.compile_listening_markdown(bad_md)

    # #9: UTF-8 BOM preserved verbatim, unquoted policy_version: 1.10 kept as string "1.10", tilde-fenced example ignored
    bom_md = (
        "\ufeff# Policy Doc\n\n"
        "~~~markdown\n"
        "```auditum-policy-v1\n"
        '{"policy_id":"example-ignored","constraints":{}}\n'
        "```\n"
        "~~~\n\n"
        "```listening-controls-v1\n"
        "policy_id: bom-test\n"
        "policy_version: 1.10\n"
        "```\n"
        "Trailing note.\n"
    )
    bom_bytes = bom_md.encode("utf-8")
    assert bom_bytes.startswith(b"\xef\xbb\xbf")
    comp = a.compile_listening_markdown(bom_bytes)
    assert comp["policy"]["policy_id"] == "bom-test"
    assert comp["policy"]["policy_version"] == "1.10"
    assert comp["source_document_sha256"] == hashlib.sha256(bom_bytes).hexdigest()
    assert comp["policy"]["commitment_spans"][0]["start_byte"] == 0
    for span in comp["policy"]["commitment_spans"]:
        assert hashlib.sha256(bom_bytes[span["start_byte"] : span["end_byte"]]).hexdigest() == span["sha256"]

    # #5: Scoped speech screening — unrelated route_decision / wrong gate / partial target_media_ids MUST fail
    speech_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:speech-free","constraints":{"media_policy":{"require_speech_free":true}}}\n'
        "```\n"
    )
    wav = _make_pcm_wav(tmp_path / "s1.wav")
    b_sp = tmp_path / "speech-scope.auditum.d"
    _, _, g_sp = a.init_bundle(
        b_sp,
        subject="Two-stream speech check",
        media_files=[("m0", wav, "wav", "audio/wav"), ("m1", wav, "wav", "audio/wav")],
        profiles=["auditum.governance/1"],
    )
    # Only covers m0 (missing m1!) + unrelated route_decision -> MUST FAIL!
    p_sp, _ = a.append_layer(
        b_sp,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "gate",
            "policy_id": speech_pol["policy_id"],
            "policy_sha256": speech_pol["source_document_sha256"],
            "policy_profile_sha256": speech_pol["policy_profile_sha256"],
            "rule_outcomes": [
                {"rule_id": "require_speech_free", "outcome": "screened_negative", "gate": "input", "target_media_ids": ["m0"]},
                {"rule_id": "unrelated_rule", "outcome": "screened_negative", "gate": "input", "target_media_ids": ["m1"]},
            ],
            "content_included": False,
        },
        parent_ids=[g_sp],
    )
    a.append_layer(
        b_sp,
        {
            "kind": "governance",
            "subtype": "route_decision",
            "authority": "gate",
            "gate": "other_gate",
            "outcome": "proceed",
            "subject": "unrelated",
            "reason": "Unrelated routing decision",
            "content_included": False,
        },
        parent_ids=[p_sp],
    )
    rep_sp_fail = a.verify(b_sp, policies=[speech_pol])
    assert not rep_sp_fail.ok and a.AUDITUM_E_POLICY_VIOLATION in rep_sp_fail.error_codes

    # Linked descendant policy_ref covering m1 makes speech screening conformant!
    a.append_layer(
        b_sp,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "gate",
            "policy_id": speech_pol["policy_id"],
            "policy_sha256": speech_pol["source_document_sha256"],
            "policy_profile_sha256": speech_pol["policy_profile_sha256"],
            "supersedes_policy_layer_id": p_sp,
            "rule_outcomes": [
                {"rule_id": "speech-privacy", "outcome": "screened_negative", "gate": "input", "target_media_ids": ["m1"]}
            ],
            "content_included": False,
        },
        parent_ids=[p_sp],
    )
    rep_sp_ok = a.verify(b_sp, policies=[speech_pol])
    assert rep_sp_ok.ok and rep_sp_ok.policy_conformance["status"] == "conformant"

    # #5b: seal_live_capture refuses fail-closed when speech_detected is None under require_speech_free
    cap_none = tmp_path / "cap-none"
    a.begin_live_capture(cap_none, subject="Unscreened capture", occurred_at="2026-12-28T12:00:00Z")
    out_none = tmp_path / "unscreened.auditum"
    _, mf_none, _ = a.seal_live_capture(cap_none, wav, out_none, mode="sidecar", policy=speech_pol)
    assert mf_none["projection"] == "absent" and mf_none["media"] == []

    # #10a: Sample-based max_window_ms (exceeding limit + missing sample_rate_hz fail-closed)
    win_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:win","constraints":{"media_policy":{"max_window_ms":100}}}\n'
        "```\n"
    )
    b_win = tmp_path / "win-sample.auditum.d"
    _, _, g_win = a.init_bundle(b_win, subject="Sample window test", projection="absent", profiles=["auditum.governance/1"])
    p_win, _ = a.append_layer(
        b_win,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "gate",
            "policy_id": win_pol["policy_id"],
            "policy_sha256": win_pol["source_document_sha256"],
            "content_included": False,
        },
        parent_ids=[g_win],
    )
    # 3200 samples @ 16000 Hz = 200ms > 100ms -> violation!
    a.append_layer(
        b_win,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:dsp"},
            "time_basis": "unanchored",
            "input_rendition": {"sample_rate_hz": 16000, "start_sample": 0, "end_sample": 3200},
            "tiers": [],
        },
        parent_ids=[p_win],
    )
    assert not a.verify(b_win, policies=[win_pol]).ok

    # Missing sample_rate_hz with sample range -> fail closed!
    b_nosr = tmp_path / "win-nosr.auditum.d"
    _, _, g_nosr = a.init_bundle(b_nosr, subject="Missing SR test", projection="absent", profiles=["auditum.governance/1"])
    p_nosr, _ = a.append_layer(
        b_nosr,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "gate",
            "policy_id": win_pol["policy_id"],
            "policy_sha256": win_pol["source_document_sha256"],
            "content_included": False,
        },
        parent_ids=[g_nosr],
    )
    a.append_layer(
        b_nosr,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:dsp"},
            "time_basis": "unanchored",
            "input_rendition": {"start_sample": 0, "end_sample": 10},
            "tiers": [],
        },
        parent_ids=[p_nosr],
    )
    assert not a.verify(b_nosr, policies=[win_pol]).ok

    # #10b: Explicit empty allowlists ([]) deny ALL targets!
    empty_allow_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:deny-all","constraints":{"listening_modes":{"allow":[]},"media_policy":{"allowed_statuses":[]},"redaction_policy":{"allowed_projections":[]}}}\n'
        "```\n"
    )
    b_ea = tmp_path / "empty-allow.auditum.d"
    _, _, g_ea = a.init_bundle(b_ea, subject="Empty allowlist", projection="absent", profiles=["auditum.governance/1"])
    p_ea, _ = a.append_layer(
        b_ea,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "gate",
            "policy_id": empty_allow_pol["policy_id"],
            "policy_sha256": empty_allow_pol["source_document_sha256"],
            "content_included": False,
        },
        parent_ids=[g_ea],
    )
    a.append_layer(
        b_ea,
        {
            "kind": "observation",
            "listener": {"type": "human", "id": "human:1"},
            "time_basis": "unanchored",
            "listening_mode": "any-mode",
            "tiers": [],
        },
        parent_ids=[p_ea],
    )
    rep_ea = a.verify(b_ea, policies=[empty_allow_pol])
    assert not rep_ea.ok
    rules_hit = {v["rule"] for v in rep_ea.policy_conformance["violations"]}
    assert "listening_modes.allow" in rules_hit
    assert "redaction_policy.allowed_projections" in rules_hit


def test_audit_fix_07_privacy_and_opacity_constraints(tmp_path: Path) -> None:
    strict_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:strict-opacity","constraints":{'
        '"forbidden_extractions":["exact_location","untyped_prose"],'
        '"redaction_policy":{"forbid_public_prose":true,"location_coarsening_km":10},'
        '"opacity_and_silence":{"require_attributed_refusal":true,"forbid_silent_omission":true,"require_policy_layer_binding":true}'
        "}}\n"
        "```\n"
    )
    bdir = tmp_path / "strict-op.auditum.d"
    _, _, gid = a.init_bundle(
        bdir,
        subject="Opacity test",
        projection="full",
        profiles=["auditum.governance/1"],
        media_entries=[{"id": "m0", "status": "withheld", "absence_kind": "unavailable", "attributed_to": "policy"}],
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "internal",
                "category": "location",
                "payload": {"latitude_deg": 6.244201, "longitude_deg": -75.581214},
            }
        ],
    )
    plid, _ = a.append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": strict_pol["policy_id"],
            "policy_sha256": strict_pol["source_document_sha256"],
            "policy_profile_sha256": strict_pol["policy_profile_sha256"],
            "rules_applied": ["no-untyped-prose"],  # Must NOT excuse public prose fields!
            "content_included": False,
        },
        parent_ids=[gid],
    )
    # Observation missing policy_layer_ids, carrying public summary + event notes even with no-untyped-prose
    a.append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "human", "id": "human:1"},
            "time_basis": "unanchored",
            "summary": "Leaked summary prose",
            "tiers": [
                {
                    "name": "t",
                    "events": [{"label": "ev", "notes": "Leaked event notes", "value_status": "withheld", "absence_reason": "private"}],
                }
            ],
        },
        parent_ids=[plid],
    )
    rep = a.verify(bdir, policies=[strict_pol])
    assert not rep.ok
    rules = {v["rule"] for v in rep.policy_conformance["violations"]}
    assert "forbidden_extractions.exact_location" in rules
    assert "forbidden_extractions.untyped_prose" in rules
    assert "redaction_policy.forbid_public_prose" in rules
    assert "opacity_and_silence.require_attributed_refusal" in rules
    assert "opacity_and_silence.require_policy_layer_binding" in rules


def test_audit_fix_11_12_13_15_and_low_profiles(tmp_path: Path) -> None:
    # #11a: ear_swarm MUST reject influence_edge referencing a pruned layer
    b_sw = tmp_path / "pruned-swarm.auditum.d"
    _, _, g_sw = a.init_bundle(b_sw, subject="Pruned swarm", projection="absent", profiles=["auditum.governance/1", "auditum.acoulogy/1"])
    o1, _ = a.append_layer(b_sw, {"kind": "observation", "listener": {"type": "human", "id": "h1"}, "time_basis": "unanchored", "tiers": []}, parent_ids=[g_sw])
    o2, _ = a.append_layer(
        b_sw,
        {
            "kind": "observation",
            "listener": {"type": "ensemble", "id": "ens:1"},
            "time_basis": "unanchored",
            "tiers": [],
            "ext": {
                "auditum.acoulogy/1": {
                    "ensemble": {
                        "kind": "ear_swarm",
                        "participant_layer_ids": [o1, g_sw],
                        "influence_edges": [{"from_layer_id": g_sw, "to_layer_id": o1, "relation": "informed_by"}],
                        "permissions_preserved": True,
                        "disagreements_preserved": True,
                    }
                }
            },
        },
        parent_ids=[o1],
    )
    assert a.verify(b_sw).ok
    # Pruning o1 breaks ear_swarm causal verification -> forget_items staging verify rejects it!
    with pytest.raises(a.AuditumError) as exc_swp:
        a.forget_items(b_sw, pruned_layer_ids=[o1], authority="owner", reason="prune participant")
    assert exc_swp.value.code == a.AUDITUM_E_INVALID_LAYER

    # #11b: orientation_sha256 still verified against PRESENT cited policy_ref even when another cited policy_ref was pruned
    b_ori = tmp_path / "mixed-pol-prune.auditum.d"
    _, _, g_ori = a.init_bundle(b_ori, subject="Mixed policy prune", projection="absent", profiles=["auditum.governance/1"])
    p1, _ = a.append_layer(
        b_ori,
        {"kind": "governance", "subtype": "policy_ref", "authority": "gate", "policy_id": "p1", "policy_sha256": "1" * 64, "content_included": False},
        parent_ids=[g_ori],
    )
    p2, _ = a.append_layer(
        b_ori,
        {"kind": "governance", "subtype": "policy_ref", "authority": "gate", "policy_id": "p2", "policy_sha256": "2" * 64, "content_included": False},
        parent_ids=[p1],
    )
    # Prune p1, keep p2 present; observation citing [p1, p2] with wrong orientation_sha256 MUST fail!
    f_ori, _ = a.forget_items(b_ori, pruned_layer_ids=[p1], authority="gate", reason="retire p1")
    with pytest.raises(a.AuditumError) as exc_ori:
        a.append_layer(
            b_ori,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "model:1"},
                "time_basis": "unanchored",
                "policy_layer_ids": [p1, p2],
                "orientation_sha256": "9" * 64,
                "tiers": [],
            },
            parent_ids=[f_ori],
        )
    assert exc_ori.value.code == a.AUDITUM_E_POLICY_VIOLATION

    # #12: Live capture marker grouping by (actor_id, listener_type, time_basis) + policy refusal of thin/external
    bwf = _make_bwf_float32_wav(tmp_path / "grp.wav")
    cap_grp = tmp_path / "cap-grp"
    a.begin_live_capture(cap_grp, subject="Multi-operator live capture", occurred_at="2026-12-28T12:00:00Z")
    a.append_live_marker(cap_grp, label="op1_smp", sample_offset=480, actor_id="human:op1", listener_type="human")
    a.append_live_marker(cap_grp, label="op2_ms", offset_ms=25.0, actor_id="sensor:btn", listener_type="sensor")
    out_grp = tmp_path / "grp.auditum"
    _, _, _ = a.seal_live_capture(cap_grp, bwf, out_grp, mode="sidecar")
    grp_layers = a.dag._extract_layers(a.load_container(out_grp))
    obs_list = [l for l in grp_layers.values() if l["kind"] == "observation"]
    assert len(obs_list) == 2
    assert {(l["listener"]["id"], l["listener"]["type"], l["time_basis"]) for l in obs_list} == {
        ("human:op1", "human", "media_sample"),
        ("sensor:btn", "sensor", "media_offset_ms"),
    }

    no_thin_pol = a.compile_listening_markdown(
        "```auditum-policy-v1\n"
        '{"policy_id":"pol:no-thin","constraints":{"redaction_policy":{"allowed_projections":["absent"]}}}\n'
        "```\n"
    )
    out_nothin = tmp_path / "nothin.auditum"
    _, mf_nothin, _ = a.seal_live_capture(cap_grp, bwf, out_nothin, mode="sidecar", policy=no_thin_pol)
    assert mf_nothin["projection"] == "absent" and mf_nothin["media"] == []

    # #13: Lossless Decimal citation formatting (no scientific notation, no 6-digit rounding!)
    gid_hex = f"sha256:{'a' * 64}"
    for pair, expected_t in [
        ((123456.7, 123456.9), "123456.7-123456.9"),
        ((0.00001, 0.00002), "0.00001-0.00002"),
        ((1e-10, 2e-10), "0.0000000001-0.0000000002"),
    ]:
        urn = a.format_auditum_citation(gid_hex, time_range_ms=pair)
        assert f";t={expected_t}" in urn
        assert "e" not in urn.split(";t=")[1].lower()
        parsed = a.parse_auditum_citation(urn)
        assert parsed["time_range_ms"] == pair

    # #15: Collection signature rejects unrelated layer signature & tampered collection
    priv, _ = a.generate_ed25519_keypair()
    col_doc = {
        "schema": "auditum.collection/1",
        "collection_id": "sig-bind-test",
        "title": "Signed Collection",
        "created_at": "2026-12-28T00:00:00Z",
        "members": [{"genesis_id": gid_hex, "head_ids": [gid_hex]}],
    }
    signed_col = a.sign_collection(col_doc, priv)
    assert a.validate_collection(signed_col, verify_signatures=True)["collection_id"] == "sig-bind-test"

    # Tampering after signing MUST fail!
    tampered_col = {**signed_col, "title": "Tampered Title"}
    with pytest.raises(a.AuditumError) as exc_tc:
        a.validate_collection(tampered_col, verify_signatures=True)
    assert exc_tc.value.code == a.AUDITUM_E_INVALID_SIGNATURE

    # Unrelated layer signature attached to collection MUST fail even with verify_signatures=False!
    _, unrelated_sig, _ = a.sign_layer_bytes(
        a.canonicalize_bytes(
            {"schema": "auditum.layer/1", "kind": "encounter", "parent_ids": [], "created_at": "2026-12-28T00:00:00Z", "subject": "other"}
        ),
        priv,
    )
    with pytest.raises(a.AuditumError) as exc_us:
        a.validate_collection({**col_doc, "signature": unrelated_sig}, verify_signatures=False)
    assert exc_us.value.code == a.AUDITUM_E_INVALID_SIGNATURE

    # Low #1: auditum.acoulogy/1 is in SUPPORTED_PROFILES (accepted as required_profile)
    assert "auditum.acoulogy/1" in a.SUPPORTED_PROFILES
    b_req = tmp_path / "req-acoulogy.auditum.d"
    a.init_bundle(
        b_req,
        subject="Required acoulogy profile",
        projection="absent",
        profiles=["auditum.acoulogy/1"],
        required_profiles=["auditum.acoulogy/1"],
    )
    assert a.verify(b_req).ok


def test_audit_fix_08_all_five_showcase_demos_pass_public_authorize() -> None:
    from conftest import REPO_ROOT

    demos_dir = REPO_ROOT / "demos"
    archives = sorted(demos_dir.glob("demo-*.auditum"))
    assert len(archives) == 5
    for path in archives:
        rep = a.verify(path, verify_signatures=True)
        assert rep.ok, f"{path.name} failed verify: {rep.errors}"
        cont = a.load_container(path)
        layers = a.dag._extract_layers(cont)
        receipts = [
            lid
            for lid, layer in layers.items()
            if layer.get("kind") == "governance" and layer.get("subtype") == "media_release"
        ]
        features = [
            meta["sha256"]
            for meta in cont.manifest["entries"].values()
            if meta.get("role") == "feature"
        ]
        disclosures = [
            meta["sha256"]
            for meta in cont.manifest["entries"].values()
            if meta.get("role") == "disclosure"
        ]
        ctx: dict[str, object] = {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T23:59:59Z",
            "public_fields_reviewed": True,
            "approved_receipts": receipts,
            "approved_feature": features,
            "approved_disclosure": disclosures,
            "allow_low_res_spectral": True,
        }
        if path.name == "demo-05-playing-absence-refusal.auditum":
            ctx["policies"] = [demos_dir / "quiet-hours.listening.md"]
        assert a.authorize_export(path, ctx) is True, f"{path.name} failed public authorize_export"


def test_re_audit_02_05_06_07_10_12_regressions(tmp_path: Path) -> None:
    # #2 & #10: authorize_export forwards kwarg policies & fails closed on stripped Mode B policy_ref
    deny_pub_md = """```auditum-policy-v1
policy_id: "pol:no-public"
constraints:
  redaction_policy:
    denied_audiences: [public]
```
"""
    empty_allow_md = """```auditum-policy-v1
policy_id: "pol:empty-allow"
constraints:
  redaction_policy:
    allowed_audiences: []
```
"""
    deny_pub = a.compile_listening_markdown(deny_pub_md)
    empty_allow = a.compile_listening_markdown(empty_allow_md)

    for label, comp in (("denied", deny_pub), ("empty_allow", empty_allow)):
        bdir = tmp_path / f"auth-fwd-{label}.auditum.d"
        _, _, gid = a.init_bundle(
            bdir, subject=f"Auth forward {label}", projection="absent", profiles=["auditum.governance/1"], media_entries=[]
        )
        a.append_layer(
            bdir,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": comp["policy_id"],
                "policy_sha256": comp["source_document_sha256"],
                "policy_profile_sha256": comp["policy_profile_sha256"],
                "content_included": False,
            },
            parent_ids=[gid],
        )
        base_ctx = {
            "destination_audience": "public",
            "evaluation_time": "2026-12-28T15:00:00Z",
            "public_fields_reviewed": True,
        }
        # kwarg policies MUST be forwarded into authorize()
        with pytest.raises(a.AuditumError) as exc_kw:
            a.authorize_export(bdir, base_ctx, policies=[comp])
        assert exc_kw.value.code == a.AUDITUM_E_POLICY_VIOLATION
        # context["policies"] MUST also fail closed
        with pytest.raises(a.AuditumError) as exc_ctx:
            a.authorize_export(bdir, {**base_ctx, "policies": [comp]})
        assert exc_ctx.value.code == a.AUDITUM_E_POLICY_VIOLATION
        # Non-local export without matching policy (e.g. stripped Mode B disclosure) MUST fail closed
        with pytest.raises(a.AuditumError) as exc_unv:
            a.authorize_export(bdir, base_ctx)
        assert exc_unv.value.code == a.AUDITUM_E_POLICY_VIOLATION
        assert "Unverified policy_ref" in exc_unv.value.message
        # Local-only export succeeds without resolving external policy_ref
        assert a.authorize_export(bdir, {**base_ctx, "destination_audience": "local"}) is True
        assert a.authorize_export(bdir, {**base_ctx, "destination_audience": "local", "local_only": True}) is True
        # Contradictory local_only=True with non-local audience MUST fail closed
        for bad_aud in ("public", "partner"):
            with pytest.raises(a.AuditumError) as exc_loc:
                a.authorize_export(bdir, {**base_ctx, "destination_audience": bad_aud, "local_only": True})
            assert exc_loc.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
        # Explicit local_only=False on local destination still enforces unverified policy_ref
        with pytest.raises(a.AuditumError) as exc_loc_false:
            a.authorize_export(bdir, {**base_ctx, "destination_audience": "local", "local_only": False})
        assert exc_loc_false.value.code == a.AUDITUM_E_POLICY_VIOLATION
        # Non-boolean allow_unverified_external_policy MUST fail closed (never bool("false") -> True)
        for bad_flag in ("false", "true", 1, 0):
            with pytest.raises(a.AuditumError) as exc_bad_kw:
                a.authorize_export(bdir, base_ctx, allow_unverified_external_policy=bad_flag)
            assert exc_bad_kw.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
            with pytest.raises(a.AuditumError) as exc_bad_ctx:
                a.authorize_export(bdir, {**base_ctx, "allow_unverified_external_policy": bad_flag})
            assert exc_bad_ctx.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
        # Conflicting context vs kwarg allow_unverified_external_policy MUST fail closed
        with pytest.raises(a.AuditumError) as exc_conf:
            a.authorize_export(
                bdir,
                {**base_ctx, "allow_unverified_external_policy": True},
                allow_unverified_external_policy=False,
            )
        assert exc_conf.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
        # Explicit opt-in flag succeeds for non-local export
        assert a.authorize_export(bdir, {**base_ctx, "allow_unverified_external_policy": True}) is True
        assert a.authorize_export(bdir, base_ctx, allow_unverified_external_policy=True) is True

    # #10: Mode B disclosure stripped during projection leaves dangling policy_ref -> non-local export refused
    mb_dir = tmp_path / "mode-b-strip.auditum.d"
    mb_pol = a.compile_listening_markdown(
        '```auditum-policy-v1\n{"policy_id":"pol:mode-b-strip","constraints":{"redaction_policy":{"allowed_audiences":["owner"],"allowed_projections":["absent","full"]}}}\n```\n'
    )
    mb_disc = {
        "schema": "auditum.disclosure/1",
        "audience": "owner",
        "category": "policy_constraints",
        "payload": mb_pol["policy"],
    }
    _, _, mb_gid = a.init_bundle(
        mb_dir, subject="Mode B strip test", projection="full", profiles=["auditum.governance/1"], media_entries=[]
    )
    a.append_layer(
        mb_dir,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": mb_pol["policy_id"],
            "policy_sha256": mb_pol["source_document_sha256"],
            "policy_profile_sha256": mb_pol["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[mb_gid],
        disclosures=[mb_disc],
    )
    stripped = tmp_path / "mode-b-stripped.auditum"
    a.project(
        mb_dir,
        stripped,
        target_projection="absent",
        authority="steward",
        context={
            "destination_audience": "owner",
            "evaluation_time": "2026-12-28T15:00:00Z",
            "public_fields_reviewed": True,
        },
        strip_audiences=["owner"],
    )
    with pytest.raises(a.AuditumError) as exc_stripped:
        a.authorize_export(
            stripped,
            {
                "destination_audience": "public",
                "evaluation_time": "2026-12-28T15:00:00Z",
                "public_fields_reviewed": True,
            },
        )
    assert exc_stripped.value.code == a.AUDITUM_E_POLICY_VIOLATION
    # Supplying matching policy enforces allowed_audiences=["owner"]
    with pytest.raises(a.AuditumError) as exc_pol_pub:
        a.authorize_export(
            stripped,
            {
                "destination_audience": "public",
                "evaluation_time": "2026-12-28T15:00:00Z",
                "public_fields_reviewed": True,
            },
            policies=[mb_pol],
        )
    assert exc_pol_pub.value.code == a.AUDITUM_E_POLICY_VIOLATION
    assert (
        a.authorize_export(
            stripped,
            {
                "destination_audience": "owner",
                "evaluation_time": "2026-12-28T15:00:00Z",
                "public_fields_reviewed": True,
            },
            policies=[mb_pol],
        )
        is True
    )

    # #5: Exact allowlist for speech-screening rule_id (no substring matches!)
    sp_pol = a.compile_listening_markdown(
        '```auditum-policy-v1\n{"policy_id":"pol:speech-exact","constraints":{"media_policy":{"require_speech_free":true}}}\n```\n'
    )
    wav_sp = _make_pcm_wav(tmp_path / "sp-exact.wav", duration_s=0.05)

    def _build_speech_bundle(name: str, rule_id: str) -> Path:
        d = tmp_path / name
        _, _, g = a.init_bundle(
            d,
            subject="Speech exact test",
            profiles=["auditum.governance/1"],
            media_files=[("m0", wav_sp, "wav", "audio/wav")],
        )
        a.append_layer(
            d,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": sp_pol["policy_id"],
                "policy_sha256": sp_pol["source_document_sha256"],
                "policy_profile_sha256": sp_pol["policy_profile_sha256"],
                "rule_outcomes": [
                    {
                        "rule_id": rule_id,
                        "outcome": "screened_negative",
                        "gate": "input",
                        "target_media_ids": ["m0"],
                    }
                ],
                "content_included": False,
            },
            parent_ids=[g],
        )
        return d

    for bad_rule in ("speech_freedom", "speech_privacy_notice", "media_policy.speech_freedom", "foo.require_speech_free"):
        rep = a.verify(_build_speech_bundle(f"sp-bad-{bad_rule.replace('.', '_')}.auditum.d", bad_rule), policies=[sp_pol])
        assert not rep.ok, f"Expected {bad_rule!r} to be rejected"
    for good_rule in ("require_speech_free", "require-speech-free", "speech_free", "speech-free", "speech_privacy", "speech-privacy", "speech_screen", "speech-screen", "media_policy.require_speech_free"):
        rep = a.verify(_build_speech_bundle(f"sp-ok-{good_rule.replace('.', '_')}.auditum.d", good_rule), policies=[sp_pol])
        assert rep.ok, f"Expected {good_rule!r} to be accepted: {rep.errors}"

    # #6: Python sibling controls & conflicting aliases MUST fail closed
    for bad_md in (
        '```auditum-policy-v1\n{"policy_id":"p1","constraints":{},"forbidden_extractions":["affect"]}\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nid: p2\n```\n',
        '```listening-controls-v1\npolicy_id: p1\npolicy_version: "1"\nversion: "2"\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nforbid: [affect]\nforbidden_extractions: [song_identity]\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nmodes: [a]\nlistening_modes: {allow: [b]}\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nallow_modes: [a]\nallowed_modes: [b]\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nlistening_modes: {allow: [a]}\nallow_modes: [b]\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nmedia: {require_speech_free: true}\nmedia_policy: {require_speech_free: false}\n```\n',
        '```listening-controls-v1\npolicy_id: p1\nconstraints: {}\nmedia: {require_speech_free: true}\n```\n',
    ):
        with pytest.raises((ValueError, a.AuditumError)):
            a.compile_listening_markdown(bad_md)

    # #7a: outcome == "proceed" MUST NOT satisfy require_attributed_refusal or forbid_silent_omission
    op_pol = a.compile_listening_markdown(
        '```auditum-policy-v1\n{"policy_id":"pol:op-outcome","constraints":{"opacity_and_silence":{"require_attributed_refusal":true,"forbid_silent_omission":true}}}\n```\n'
    )

    def _build_route_bundle(name: str, outcome: str) -> Path:
        d = tmp_path / name
        _, _, g = a.init_bundle(
            d,
            subject="Outcome check",
            projection="absent",
            profiles=["auditum.governance/1"],
            media_entries=[{"id": "m0", "status": "absent", "absence_kind": "unavailable", "attributed_to": "steward"}],
        )
        plid, _ = a.append_layer(
            d,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": op_pol["policy_id"],
                "policy_sha256": op_pol["source_document_sha256"],
                "policy_profile_sha256": op_pol["policy_profile_sha256"],
                "content_included": False,
            },
            parent_ids=[g],
        )
        a.append_layer(
            d,
            {
                "kind": "governance",
                "subtype": "route_decision",
                "authority": "steward",
                "gate": "export",
                "outcome": outcome,
                "subject": "export_decision",
                "reason": "Test outcome",
                "content_included": False,
            },
            parent_ids=[plid],
        )
        return d

    rep_proceed = a.verify(_build_route_bundle("route-proceed.auditum.d", "proceed"), policies=[op_pol])
    assert not rep_proceed.ok
    proceed_msgs = " | ".join(e.message for e in rep_proceed.errors)
    assert "attributed governance refusal" in proceed_msgs
    assert "omits media/artifacts" in proceed_msgs
    for good_outcome in ("refuse", "withhold", "abstain", "defer", "forget", "do_not_act"):
        rep_ok = a.verify(_build_route_bundle(f"route-{good_outcome}.auditum.d", good_outcome), policies=[op_pol])
        assert rep_ok.ok, f"Expected outcome={good_outcome!r} to satisfy refusal/omission: {rep_ok.errors}"

    # #7b: location_coarsening_km enforced on numeric coordinate arrays (coordinates, bbox, point, nested GeoJSON, bare list)
    loc_pol = a.compile_listening_markdown(
        '```auditum-policy-v1\n{"policy_id":"pol:loc-arr","constraints":{"forbidden_extractions":["exact_location"],"redaction_policy":{"location_coarsening_km":10}}}\n```\n'
    )
    bad_payloads = [
        {"coordinates": [-75.5812, 6.2442], "coarsened": True, "coarsening_km": 15},
        {"coordinates": [-75.58, 6.24], "coarsened": True, "coarsening_km": 15},
        {"type": "Polygon", "coordinates": [[[-75.58, 6.24], [-75.5, 6.2], [-75.5, 6.3], [-75.58, 6.24]]], "coarsened": True, "coarsening_km": 15},
        {"bbox": [-75.58, 6.24, -75.5, 6.3], "coarsened": True, "coarsening_km": 15},
        {"point": [6.24, -75.58], "coarsened": True, "coarsening_km": 15},
        {"type": "Feature", "coarsened": True, "coarsening_km": 15, "geometry": {"type": "Point", "coordinates": [-75.58, 6.24]}},
        {"coordinates": [-75.6, 6.2]},  # missing coarsened/coarsening_km
    ]
    for idx, payload in enumerate(bad_payloads):
        d = tmp_path / f"loc-bad-{idx}.auditum.d"
        _, _, g = a.init_bundle(d, subject="Loc array bad", projection="full", profiles=["auditum.governance/1"], media_entries=[])
        a.append_layer(
            d,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "steward",
                "policy_id": loc_pol["policy_id"],
                "policy_sha256": loc_pol["source_document_sha256"],
                "policy_profile_sha256": loc_pol["policy_profile_sha256"],
                "content_included": False,
            },
            parent_ids=[g],
            disclosures=[{"schema": "auditum.disclosure/1", "audience": "research", "category": "location", "payload": payload}],
        )
        rep = a.verify(d, policies=[loc_pol])
        assert not rep.ok, f"Expected payload {idx} to be rejected: {payload}"

    # Properly coarsened 0.1-deg array passes
    d_good_loc = tmp_path / "loc-good-arr.auditum.d"
    _, _, g_loc = a.init_bundle(d_good_loc, subject="Loc array ok", projection="full", profiles=["auditum.governance/1"], media_entries=[])
    a.append_layer(
        d_good_loc,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": loc_pol["policy_id"],
            "policy_sha256": loc_pol["source_document_sha256"],
            "policy_profile_sha256": loc_pol["policy_profile_sha256"],
            "content_included": False,
        },
        parent_ids=[g_loc],
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "research",
                "category": "location",
                "payload": {
                    "type": "Feature",
                    "coarsened": True,
                    "coarsening_km": 15,
                    "bbox": [-75.6, 6.2, -75.5, 6.3],
                    "geometry": {"type": "Point", "coordinates": [-75.6, 6.2]},
                },
            }
        ],
    )
    rep_good_loc = a.verify(d_good_loc, policies=[loc_pol])
    assert rep_good_loc.ok, rep_good_loc.errors

    # Test bare coordinate list directly via policy helper
    from auditum.policy import _has_precise_location
    assert _has_precise_location([6.2442, -75.5812], allow_coarsened=True, min_coarsening_km=10.0, is_coord_root=True) is True
    # And public layer containing coordinates array fails exact_location even with coarsened=True
    d_pub_loc = tmp_path / "loc-pub-arr.auditum.d"
    _, _, g_pub = a.init_bundle(d_pub_loc, subject="Loc pub", projection="full", profiles=["auditum.governance/1"], media_entries=[])
    a.append_layer(
        d_pub_loc,
        {
            "kind": "governance",
            "subtype": "policy_ref",
            "authority": "steward",
            "policy_id": loc_pol["policy_id"],
            "policy_sha256": loc_pol["source_document_sha256"],
            "policy_profile_sha256": loc_pol["policy_profile_sha256"],
            "content_included": False,
            "ext": {"example.geo/1": {"coordinates": [-75.5812, 6.2442], "coarsened": True, "coarsening_km": 15}},
        },
        parent_ids=[g_pub],
    )
    assert not a.verify(d_pub_loc, policies=[loc_pol]).ok

    # #12: seal_live_capture refusal branch rejects emitting projection="absent" when policy allows only ["thin"]
    thin_only_pol = a.compile_listening_markdown(
        '```auditum-policy-v1\n{"policy_id":"pol:thin-only","constraints":{"media_policy":{"require_speech_free":true},"redaction_policy":{"allowed_projections":["thin"]}}}\n```\n'
    )
    sess_dir = tmp_path / "live-thin-only.auditum.live"
    wav_live = _make_pcm_wav(tmp_path / "live-speech.wav", duration_s=0.1)
    a.begin_live_capture(sess_dir, subject="Thin-only refusal test", occurred_at="2026-12-28T14:00:00Z")
    out_ref = tmp_path / "must-not-exist.auditum"
    with pytest.raises(a.AuditumError) as exc_seal:
        a.seal_live_capture(
            sess_dir,
            wav_live,
            out_ref,
            mode="sidecar",
            policy=thin_only_pol,
            speech_detected=True,
        )
    assert exc_seal.value.code == a.AUDITUM_E_POLICY_VIOLATION
    assert not out_ref.exists()


def test_nested_shorthand_alias_conflicts_rejected() -> None:
    nested_conflict_blocks = [
        # speech_free alongside require_speech_free (contradictory and redundant)
        '```listening-controls-v1\n{"policy_id":"pol:nested-1","media_policy":{"require_speech_free":true,"speech_free":false}}\n```\n',
        '```listening-controls-v1\n{"policy_id":"pol:nested-2","media":{"require_speech_free":false,"speech_free":true}}\n```\n',
        '```listening-controls-v1\n{"policy_id":"pol:nested-3","media_policy":{"require_speech_free":true,"speech_free":true}}\n```\n',
        # retain_audio alongside allowed_statuses
        '```listening-controls-v1\n{"policy_id":"pol:nested-4","media_policy":{"allowed_statuses":["embedded"],"retain_audio":false}}\n```\n',
        '```listening-controls-v1\n{"policy_id":"pol:nested-5","media":{"allowed_statuses":["absent"],"retain_audio":true}}\n```\n',
        # no_untyped_prose alongside forbid_public_prose
        '```listening-controls-v1\n{"policy_id":"pol:nested-6","redaction_policy":{"forbid_public_prose":false,"no_untyped_prose":true}}\n```\n',
        '```listening-controls-v1\n{"policy_id":"pol:nested-7","redaction":{"forbid_public_prose":true,"no_untyped_prose":false}}\n```\n',
        '```listening-controls-v1\n{"policy_id":"pol:nested-8","redaction_policy":{"forbid_public_prose":true,"no_untyped_prose":true}}\n```\n',
    ]
    for md in nested_conflict_blocks:
        with pytest.raises(ValueError, match="Conflicting alias keys"):
            a.compile_listening_markdown(md)

    # Standalone shorthand aliases still compile accurately
    c_sf = a.compile_listening_markdown(
        '```listening-controls-v1\n{"policy_id":"pol:ok-sf","media":{"speech_free":true,"retain_audio":false},"redaction":{"no_untyped_prose":false}}\n```\n'
    )
    assert c_sf["policy"]["constraints"]["media_policy"]["require_speech_free"] is True
    assert c_sf["policy"]["constraints"]["media_policy"]["allowed_statuses"] == ["ephemeral_local", "withheld", "absent"]
    assert c_sf["policy"]["constraints"]["redaction_policy"]["forbid_public_prose"] is False
