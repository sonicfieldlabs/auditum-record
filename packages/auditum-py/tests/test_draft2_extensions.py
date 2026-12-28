"""Tests for v1.0-draft2 model-native observation, dense embeddings, sidecars, and Tier 2 collections."""

from __future__ import annotations

import hashlib
import json
import math
import struct
import wave
from pathlib import Path

import pytest

import auditum as a


def _make_wav(path: Path, freq: float = 440.0, duration_s: float = 0.25, sr: int = 16000) -> Path:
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


_CLAP_SPACE = {
    "model": "laion/larger_clap_general",
    "revision": "ada0c23a36c4e8582805bb38fec3905903f18b41",
    "preprocessing_sha256": "45c177e763967b5846c3335cde454610919ebe36de26740800d7541502ca4058",
    "dimensions": 4,
    "pooling": "projected L2",
    "metric": "cosine",
}


def test_model_native_observation_and_semantic_guards(tmp_path: Path) -> None:
    wav = _make_wav(tmp_path / "clip.wav")
    bundle = tmp_path / "rec.auditum.d"
    _, _, gid = a.init_bundle(
        bundle,
        subject="Model-native listening encounter",
        media_files=[("m0", wav, "wav", "audio/wav")],
    )

    # First-order independent model pass with rendition binding, claim_permissions, known/unknown values, and f32 embedding
    emb_ref, emb_path, emb_bytes = a.build_embedding_feature(
        [0.5, 0.5, 0.5, 0.5],
        _CLAP_SPACE,
        window_ms=(0, 250),
        reidentification_risk="medium",
    )

    obs1_id, _ = a.append_layer(
        bundle,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:clap-local", "label": "CLAP General"},
            "time_basis": "media_offset_ms",
            "media_ref": "m0",
            "listening_mode": "signal-inspection",
            "reading_convention": {"id": "acoustic-basic", "revision": "1.0"},
            "orientation_sha256": "a" * 64,
            "target_kind": "media",
            "context_policy": "independent",
            "apparatus": {
                "name": "clap-local",
                "provider_id": "local",
                "model_id": "laion/larger_clap_general",
                "requested_model_id": "laion/larger_clap_general",
                "deployment_id": "clap-local",
                "revision": "ada0c23a36c4e8582805bb38fec3905903f18b41",
                "runtime_backend": "cpu",
                "prompt_sha256": "b" * 64,
            },
            "input_rendition": {
                "submitted_sha256": hashlib.sha256(wav.read_bytes()).hexdigest(),
                "representation_form": "waveform",
                "sample_rate_hz": 16000,
                "channels": 1,
                "start_sample": 0,
                "end_sample": 4000,
                "start_ms": 0,
                "end_ms": 250,
                "encoding": "mono-f32le",
                "transformations": ["mono_mixdown"],
                "binding_basis": "verified",
            },
            "claim_permissions": {
                "heard_allowed": False,
                "measured_allowed": True,
                "inferred_allowed": True,
                "interpreted_allowed": True,
                "speculative_allowed": False,
            },
            "telemetry": {"status": "complete", "latency_ms": 142.5, "cost_usd": 0.0},
            "feature_refs": [emb_ref],
            "tiers": [
                {
                    "name": "acoustic",
                    "events": [
                        {
                            "label": "fundamental",
                            "start_ms": 0,
                            "end_ms": 250,
                            "value": 440.0,
                            "value_status": "known",
                            "unit": "Hz",
                            "basis": "measured",
                            "confidence": 0.98,
                            "confidence_kind": "uncalibrated_score",
                        },
                        {
                            "label": "speaker_identity",
                            "value_status": "not_applicable",
                            "absence_reason": "No human voice present in harmonic tone",
                            "basis": "undetermined",
                        },
                    ],
                }
            ],
        },
        parent_ids=[gid],
        features=[(emb_bytes, "f32", emb_ref["mime"])],
    )

    # Informed second-order pass referencing obs1 + sub-clip relation
    obs2_id, _ = a.append_layer(
        bundle,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "model:reasoner", "label": "Second Report Agent"},
            "time_basis": "unanchored",
            "listening_mode": "memory-lineage",
            "target_kind": "layer",
            "report_of_layer_ids": [obs1_id],
            "context_policy": "informed",
            "context_layer_ids": [obs1_id],
            "claim_permissions": {"heard_allowed": False, "measured_allowed": False},
            "tiers": [{"name": "lineage", "events": [{"label": "harmonic_summary", "basis": "interpreted"}]}],
        },
        parent_ids=[obs1_id],
    )

    a.append_layer(
        bundle,
        {
            "kind": "annotation",
            "target_layer_ids": [obs1_id],
            "annotation_type": "relation",
            "relations": [
                {
                    "relation_type": "answers",
                    "target_genesis_id": f"sha256:{'c' * 64}",
                    "target_layer_id": f"sha256:{'d' * 64}",
                    "source_time_range_ms": [20, 180],
                    "target_time_range_ms": [0, 120],
                }
            ],
        },
        parent_ids=[obs2_id],
    )

    packed = tmp_path / "rec.auditum"
    a.pack(bundle, packed)
    report = a.verify(packed)
    assert report.ok, report.errors

    # Extract & compare float32 embeddings offline
    extracted = a.extract_embeddings(packed)
    assert len(extracted) == 1
    assert extracted[0].space_id == a.embedding_space_id(_CLAP_SPACE)
    assert pytest.approx(a.compare_embeddings(extracted[0], extracted[0]), rel=1e-5) == 1.0

    # Different space returns None (never compares across spaces!)
    other_space = {**_CLAP_SPACE, "model": "other/model"}
    other = a.ExtractedEmbedding(
        layer_id=obs1_id,
        feature_ref=emb_ref,
        space=other_space,
        space_id=a.embedding_space_id(other_space),
        vector=[0.5, 0.5, 0.5, 0.5],
        path=emb_path,
    )
    assert a.compare_embeddings(extracted[0], other) is None


def test_model_native_semantic_rejections(tmp_path: Path) -> None:
    bundle = tmp_path / "bad.auditum.d"
    _, _, gid = a.init_bundle(bundle, subject="Semantic guard check")

    # 1. Independent context_policy with non-empty context_layer_ids MUST fail
    with pytest.raises(a.AuditumError) as exc1:
        a.append_layer(
            bundle,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m1"},
                "time_basis": "unanchored",
                "context_policy": "independent",
                "context_layer_ids": [gid],
                "tiers": [],
            },
            parent_ids=[gid],
        )
    assert exc1.value.code == a.AUDITUM_E_INVALID_LAYER

    # 2. heard_allowed: False MUST reject basis: "observed"
    with pytest.raises(a.AuditumError) as exc2:
        a.append_layer(
            bundle,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m1"},
                "time_basis": "unanchored",
                "claim_permissions": {"heard_allowed": False},
                "tiers": [{"name": "t", "events": [{"label": "x", "basis": "observed"}]}],
            },
            parent_ids=[gid],
        )
    assert exc2.value.code == a.AUDITUM_E_INVALID_LAYER

    # 3. value_status: "unknown" with a present value or missing absence_reason MUST fail
    with pytest.raises(a.AuditumError) as exc3:
        a.append_layer(
            bundle,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m1"},
                "time_basis": "unanchored",
                "tiers": [
                    {
                        "name": "t",
                        "events": [
                            {"label": "pitch", "value_status": "unknown", "value": 440, "absence_reason": "noisy"}
                        ],
                    }
                ],
            },
            parent_ids=[gid],
        )
    assert exc3.value.code == a.AUDITUM_E_INVALID_LAYER


def test_sidecar_lifecycle_and_cli(tmp_path: Path) -> None:
    from auditum.cli import main as cli_main

    wav = _make_wav(tmp_path / "field.wav", freq=330.0, duration_s=0.5)
    sidecar = tmp_path / "field.wav.auditum"
    assert cli_main(["sidecar", str(wav), str(sidecar), "--subject", "Field recording sidecar"]) == 0
    assert sidecar.stat().st_size < 4096

    verified = a.verify_sidecar_media(sidecar, wav)
    assert verified["ok"] is True
    assert verified["mime"] == "audio/wav"

    # Tampered sibling audio fails verification
    tampered = _make_wav(tmp_path / "wrong.wav", freq=880.0, duration_s=0.5)
    with pytest.raises(a.AuditumError) as exc:
        a.verify_sidecar_media(sidecar, tampered)
    assert exc.value.code == a.AUDITUM_E_DIGEST_MISMATCH

    # Materialize upgrades sidecar to self-contained full archive preserving genesis_id
    full_out = tmp_path / "field-full.auditum"
    assert cli_main(["materialize", str(sidecar), str(wav), str(full_out)]) == 0
    rep = a.verify(full_out)
    assert rep.ok, rep.errors
    assert rep.manifest["genesis_id"] == verified["genesis_id"]
    assert rep.manifest["projection"] == "full"
    assert rep.manifest["media"][0]["status"] == "embedded"


def test_collection_constellation_and_coded_silence_score(tmp_path: Path) -> None:
    from auditum.cli import main as cli_main

    g1 = f"sha256:{'1' * 64}"
    g2 = f"sha256:{'2' * 64}"
    h1 = f"sha256:{'a' * 64}"

    score_collection = {
        "schema": "auditum.collection/1",
        "collection_id": "score-coded-silence-01",
        "collection_kind": "listening_score",
        "missing_member_policy": "surface_absence",
        "title": "River & Coded Silence Score",
        "created_at": "2026-12-28T14:00:00Z",
        "members": [
            {"genesis_id": g1, "head_ids": [h1], "status": "present", "duration_ms": 5000},
            {"genesis_id": g2, "status": "forgotten", "absence_reason": "Participant withdrew consent"},
        ],
        "ties": [
            {
                "from_genesis_id": g1,
                "to_genesis_id": g2,
                "relation_type": "follows",
                "from_time_range_ms": [1000, 2000],
            }
        ],
        "moves": [
            {"role": "listening", "timestamp": "2026-12-28T14:00:01Z", "genesis_id": g1, "summary": "First pass"},
            {"role": "decision", "timestamp": "2026-12-28T14:00:05Z", "decision_outcome": "continue"},
        ],
        "score_tracks": [
            {
                "track_id": "snd-1",
                "kind": "sound",
                "cues": [
                    {
                        "cue_id": "c-snd",
                        "start_ms": 0,
                        "end_ms": 4000,
                        "member_genesis_id": g1,
                        "media_id": "m0",
                    }
                ],
            },
            {
                "track_id": "sil-1",
                "kind": "coded_silence",
                "cues": [
                    {
                        "cue_id": "c-sil",
                        "start_ms": 1500,
                        "end_ms": 2500,
                        "overrides_sound": True,
                        "absence_reason": "Intentional coded silence",
                    }
                ],
            },
            {
                "track_id": "txt-1",
                "kind": "text",
                "cues": [{"cue_id": "c-txt", "start_ms": 1000, "end_ms": 3000, "text": "Notice the pause."}],
            },
        ],
    }

    assert a.validate_collection(score_collection)["collection_id"] == "score-coded-silence-01"
    assert a.score_duration_ms(score_collection) == 5000.0

    # At 500ms: sound is audible, coded silence inactive
    ev1 = a.evaluate_score_at_time(score_collection, 500)
    assert ev1["coded_silence_active"] is False
    assert len(ev1["audible_sound_cues"]) == 1

    # At 2000ms: coded silence overrides overlapping sound while text cue stays active
    ev2 = a.evaluate_score_at_time(score_collection, 2000)
    assert ev2["coded_silence_active"] is True
    assert ev2["sound_overridden_by_coded_silence"] is True
    assert ev2["audible_sound_cues"] == []
    assert len(ev2["suppressed_sound_cues"]) == 1
    assert len(ev2["text_cues"]) == 1

    # CLI validation passes
    col_file = tmp_path / "score.collection.json"
    col_file.write_text(json.dumps(score_collection))
    assert cli_main(["validate-collection", str(col_file)]) == 0

    # fail_closed rejects forgotten member
    strict_col = {**score_collection, "missing_member_policy": "fail_closed"}
    with pytest.raises(a.AuditumError):
        a.validate_collection(strict_col)


def test_draft2_conformance_regressions(tmp_path: Path) -> None:
    # A3: sound cue referencing forgotten/withheld/unavailable member is surfaced as absent, never audible
    g_forgotten = "sha256:" + ("3" * 64)
    g_withheld = "sha256:" + ("4" * 64)
    col = {
        "schema": "auditum.collection/1",
        "collection_id": "absent-cues-01",
        "collection_kind": "listening_score",
        "missing_member_policy": "surface_absence",
        "title": "All-absent score",
        "created_at": "2026-12-28T14:00:00Z",
        "members": [
            {"genesis_id": g_forgotten, "status": "forgotten", "absence_reason": "Deleted by owner"},
            {"genesis_id": g_withheld, "status": "withheld", "absence_reason": "Policy withheld"},
        ],
        "score_tracks": [
            {
                "track_id": "snd-1",
                "kind": "sound",
                "cues": [
                    {"cue_id": "c-f", "start_ms": 0, "end_ms": 1000, "member_genesis_id": g_forgotten},
                    {"cue_id": "c-w", "start_ms": 0, "end_ms": 1000, "member_genesis_id": g_withheld},
                ],
            }
        ],
    }
    ev = a.evaluate_score_at_time(col, 500)
    assert ev["audible_sound_cues"] == []
    assert ev["suppressed_sound_cues"] == []
    assert len(ev["absent_sound_cues"]) == 2
    assert {c["member_status"] for c in ev["absent_sound_cues"]} == {"forgotten", "withheld"}
    assert {c["absence_reason"] for c in ev["absent_sound_cues"]} == {"Deleted by owner", "Policy withheld"}

    # A7: float32 overflow normalizes to AuditumError
    with pytest.raises(a.AuditumError) as exc_ovf:
        a.encode_embedding_f32([1e39, 0.5])
    assert exc_ovf.value.code == a.AUDITUM_E_INVALID_LAYER

    # A4: .f32 path declaring dtype float16 or uint8 fails verification
    bad_dir, _, bad_gid = a.init_bundle(tmp_path / "bad-dtype.auditum.d", subject="Bad dtype", projection="absent")
    raw_f32 = a.encode_embedding_f32([1.0, 0.0, 0.0, 0.0])
    fsha = hashlib.sha256(raw_f32).hexdigest()
    frel = f"features/sha256/{fsha}.f32"
    with pytest.raises(a.AuditumError) as exc_bad_dtype:
        a.append_layer(
            bad_dir,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m"},
                "time_basis": "unanchored",
                "feature_refs": [
                    {
                        "sha256": fsha,
                        "mime": "application/octet-stream",
                        "kind": "embedding",
                        "path": frel,
                        "dtype": "float16",
                        "embedding_space": _CLAP_SPACE,
                    }
                ],
                "tiers": [],
            },
            parent_ids=[bad_gid],
            features=[(raw_f32, "f32", "application/octet-stream")],
        )
    assert exc_bad_dtype.value.code == a.AUDITUM_E_INVALID_LAYER

    # A5, A6, A7: extract_embeddings accepts bytes, matches MIME when two entries share SHA-256,
    # freezes space metadata, and compare_embeddings refuses mutated/mismatched space metadata
    dup_dir, _, dup_gid = a.init_bundle(tmp_path / "dup-mime.auditum.d", subject="Dup MIME", projection="absent")
    ref_ok, fpath_ok, fbytes_ok = a.build_embedding_feature([0.5, 0.5, 0.5, 0.5], _CLAP_SPACE)
    a.append_layer(
        dup_dir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m"},
            "time_basis": "unanchored",
            "feature_refs": [
                {k: v for k, v in ref_ok.items() if k != "path"},
                {"sha256": ref_ok["sha256"], "mime": "application/x-raw-mirror", "kind": "raw_mirror"},
            ],
            "tiers": [],
        },
        parent_ids=[dup_gid],
        features=[
            (fbytes_ok, "f32", "application/octet-stream"),
            (fbytes_ok, "bin", "application/x-raw-mirror"),
        ],
    )
    dup_arc = tmp_path / "dup-mime.auditum"
    a.pack(dup_dir, dup_arc)
    extracted = a.extract_embeddings(dup_arc.read_bytes())
    assert len(extracted) == 1
    assert extracted[0].path == fpath_ok
    with pytest.raises(TypeError):
        extracted[0].space["revision"] = "tampered"  # type: ignore[index]
    forged = a.ExtractedEmbedding(
        layer_id=extracted[0].layer_id,
        feature_ref=extracted[0].feature_ref,
        space={**_CLAP_SPACE, "revision": "tampered"},
        space_id=extracted[0].space_id,
        vector=extracted[0].vector,
        path=extracted[0].path,
    )
    assert a.compare_embeddings(extracted[0], forged) is None

    # A8 & A12: export_sidecar alias works; materialize_sidecar refuses thin archive with projection_receipt
    assert a.export_sidecar is a.create_sidecar
    wav_path = tmp_path / "sample.wav"
    wav_bytes = b"RIFF" + (44).to_bytes(4, "little") + b"WAVEfmt " + b"\x00" * 36
    wav_path.write_bytes(wav_bytes)
    sc_path = tmp_path / "sample.auditum"
    a.export_sidecar(
        wav_path,
        sc_path,
        subject="Sidecar receipt test",
        profiles=["auditum.governance/1"],
    )
    sc_dir = tmp_path / "sc-work.auditum.d"
    a.unpack(sc_path, sc_dir)
    mf_sc = json.loads((sc_dir / "manifest.json").read_text())
    a.append_layer(
        sc_dir,
        {
            "kind": "governance",
            "subtype": "projection_receipt",
            "authority": "host:test",
            "target_projection": "thin",
            "stripped_disclosure_ids": [],
            "stripped_media_sha256": [],
            "absences": [],
        },
        parent_ids=[mf_sc["genesis_id"]],
    )
    sc_with_rcpt = tmp_path / "sample-receipt.auditum"
    a.pack(sc_dir, sc_with_rcpt)
    with pytest.raises(a.AuditumError) as exc_mat:
        a.materialize_sidecar(sc_with_rcpt, wav_path, tmp_path / "should-fail.auditum")
    assert exc_mat.value.code == a.AUDITUM_E_DISCLOSURE_INVALID

    # Oversized Python int normalizes to AuditumError
    with pytest.raises(a.AuditumError) as exc_big:
        a.encode_embedding_f32([10**400, 0])
    assert exc_big.value.code == a.AUDITUM_E_INVALID_LAYER

    # Legacy 4-byte scalar .f32 with neither dtype nor embedding_space stays accepted
    sc4_dir, _, sc4_gid = a.init_bundle(tmp_path / "scalar4.auditum.d", subject="Scalar4", projection="absent")
    scalar4 = struct.pack("<f", 0.75)
    sc4_sha = hashlib.sha256(scalar4).hexdigest()
    a.append_layer(
        sc4_dir,
        {
            "kind": "observation",
            "listener": {"type": "sensor", "id": "s1"},
            "time_basis": "unanchored",
            "feature_refs": [{"sha256": sc4_sha, "mime": "application/octet-stream", "kind": "scalar"}],
            "tiers": [],
        },
        parent_ids=[sc4_gid],
        features=[(scalar4, "f32", "application/octet-stream")],
    )
    assert a.verify(sc4_dir).ok

    # Contradictory numeric dtype MIME (int16 + text/plain, float16 + application/json, uint8 + application/json) rejected
    for bad_dtype, bad_mime, bad_raw in [
        ("float16", "application/json", b"\x00" * 8),
        ("int16", "text/plain", b"\x00" * 8),
        ("uint8", "application/json", b"\x00" * 4),
    ]:
        bm_dir, _, bm_gid = a.init_bundle(tmp_path / f"bm-{bad_dtype}.auditum.d", subject="BadMime", projection="absent")
        with pytest.raises(a.AuditumError) as exc_bm:
            a.append_layer(
                bm_dir,
                {
                    "kind": "observation",
                    "listener": {"type": "model", "id": "m"},
                    "time_basis": "unanchored",
                    "feature_refs": [
                        {
                            "sha256": hashlib.sha256(bad_raw).hexdigest(),
                            "mime": bad_mime,
                            "kind": "embedding",
                            "dtype": bad_dtype,
                            "embedding_space": _CLAP_SPACE,
                        }
                    ],
                    "tiers": [],
                },
                parent_ids=[bm_gid],
                features=[(bad_raw, "bin", bad_mime)],
            )
        assert exc_bm.value.code == a.AUDITUM_E_INVALID_LAYER

    # compare_embeddings rejects vectors whose length mismatches declared dimensions
    short_a = a.ExtractedEmbedding(
        layer_id=extracted[0].layer_id,
        feature_ref=extracted[0].feature_ref,
        space=extracted[0].space,
        space_id=extracted[0].space_id,
        vector=(1.0, 0.0),
        path=extracted[0].path,
    )
    assert a.compare_embeddings(short_a, short_a) is None

    # Conflicting absence_reason for duplicate member rejected
    dup_reason_col = {
        **col,
        "members": [
            {"genesis_id": g_forgotten, "status": "forgotten", "absence_reason": "Reason A"},
            {"genesis_id": g_forgotten, "status": "forgotten", "absence_reason": "Reason B"},
        ],
        "score_tracks": [],
    }
    with pytest.raises(a.AuditumError):
        a.validate_collection(dup_reason_col)

    # Structured-suffix JSON MIME without media type separator ("bogus+json") rejected
    bj_dir, _, bj_gid = a.init_bundle(tmp_path / "bogus-json-mime.auditum.d", subject="BogusJsonMime", projection="absent")
    bj_raw = b"{}"
    with pytest.raises(a.AuditumError) as exc_bj:
        a.append_layer(
            bj_dir,
            {
                "kind": "observation",
                "listener": {"type": "model", "id": "m"},
                "time_basis": "unanchored",
                "feature_refs": [
                    {
                        "sha256": hashlib.sha256(bj_raw).hexdigest(),
                        "mime": "bogus+json",
                        "kind": "metadata",
                        "dtype": "json",
                    }
                ],
                "tiers": [],
            },
            parent_ids=[bj_gid],
            features=[(bj_raw, "json", "bogus+json")],
        )
    assert exc_bj.value.code == a.AUDITUM_E_INVALID_LAYER
