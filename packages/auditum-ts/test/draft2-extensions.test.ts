import assert from "node:assert/strict";
import test from "node:test";

import {
  AUDITUM_ERRORS,
  AuditumError,
  buildEmbeddingFeature,
  compareEmbeddings,
  computeLayerId,
  createSidecar,
  embeddingSpaceId,
  evaluateScoreAtTime,
  extractEmbeddings,
  materializeSidecar,
  packAuditum,
  scoreDurationMs,
  sha256Hex,
  validateCollection,
  verifyAuditumBytes,
  verifySidecarMedia,
  type AuditumCollection,
  type AuditumLayer,
  type EmbeddingSpace,
} from "../src/index.ts";

const CLAP_SPACE: EmbeddingSpace = {
  model: "laion/larger_clap_general",
  revision: "ada0c23a36c4e8582805bb38fec3905903f18b41",
  preprocessing_sha256: "45c177e763967b5846c3335cde454610919ebe36de26740800d7541502ca4058",
  dimensions: 4,
  pooling: "projected L2",
  metric: "cosine",
};

test("v1.0-draft2 model-native observation, float32 embeddings, and semantic guards", async () => {
  const wav = new Uint8Array(64);
  wav.set(new TextEncoder().encode("RIFF\x38\x00\x00\x00WAVEfmt "), 0);
  const wavSha = await sha256Hex(wav);

  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Model-native TS test",
    media_refs: ["m0"],
  };
  const gid = (await computeLayerId(enc)).id;
  const built = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], CLAP_SPACE, {
    windowMs: [0, 250],
    reidentificationRisk: "medium",
  });

  const obs1: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gid],
    created_at: "2026-12-28T14:00:01Z",
    listener: { type: "model", id: "model:clap", label: "CLAP" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    listening_mode: "signal-inspection",
    reading_convention: { id: "acoustic-basic", revision: "1.0" },
    orientation_sha256: "a".repeat(64),
    target_kind: "media",
    context_policy: "independent",
    apparatus: {
      provider_id: "local",
      model_id: "laion/larger_clap_general",
      requested_model_id: "laion/larger_clap_general",
      deployment_id: "clap-local",
      revision: CLAP_SPACE.revision,
      runtime_backend: "cpu",
      prompt_sha256: "b".repeat(64),
    },
    input_rendition: {
      submitted_sha256: wavSha,
      representation_form: "waveform",
      sample_rate_hz: 16000,
      channels: 1,
      start_sample: 0,
      end_sample: 4000,
      start_ms: 0,
      end_ms: 250,
      encoding: "mono-f32le",
      transformations: ["mono_mixdown"],
      binding_basis: "verified",
    },
    claim_permissions: {
      heard_allowed: false,
      measured_allowed: true,
      inferred_allowed: true,
      interpreted_allowed: true,
      speculative_allowed: false,
    },
    telemetry: { status: "complete", latency_ms: 88.2, cost_usd: 0 },
    feature_refs: [built.featureRef],
    tiers: [
      {
        name: "acoustic",
        events: [
          {
            label: "tone",
            start_ms: 0,
            end_ms: 250,
            value: 440,
            value_status: "known",
            unit: "Hz",
            basis: "measured",
            confidence: 0.99,
            confidence_kind: "uncalibrated_score",
          },
          {
            label: "speech",
            value_status: "not_applicable",
            absence_reason: "Non-speech synthetic clip",
            basis: "undetermined",
          },
        ],
      },
    ],
  };
  const obs1Id = (await computeLayerId(obs1)).id;

  const obs2: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [obs1Id],
    created_at: "2026-12-28T14:00:02Z",
    listener: { type: "model", id: "model:second-report" },
    time_basis: "unanchored",
    listening_mode: "memory-lineage",
    target_kind: "layer",
    report_of_layer_ids: [obs1Id],
    context_policy: "informed",
    context_layer_ids: [obs1Id],
    claim_permissions: { heard_allowed: false, measured_allowed: false },
    tiers: [{ name: "lineage", events: [{ label: "second_report", basis: "interpreted" }] }],
  };

  const archive = await packAuditum({
    projection: "full",
    layers: [enc, obs1, obs2],
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: wavSha,
        bytes: wav.byteLength,
        mime: "audio/wav",
        path: `media/sha256/${wavSha}.wav`,
        duration_ms: 250,
      },
    ],
    mediaFiles: { [`media/sha256/${wavSha}.wav`]: wav },
    artifacts: [
      {
        path: built.path,
        bytes: built.bytes,
        mediaType: built.featureRef.mime,
        role: "feature",
      },
    ],
  });

  const vr = await verifyAuditumBytes(archive);
  assert.equal(vr.valid, true, JSON.stringify(vr.errors));

  const extracted = await extractEmbeddings(archive);
  assert.equal(extracted.length, 1);
  assert.equal(extracted[0]!.spaceId, await embeddingSpaceId(CLAP_SPACE));
  const sim = compareEmbeddings(extracted[0]!, extracted[0]!);
  assert.ok(sim !== null && Math.abs(sim - 1.0) < 1e-5);

  // Semantic rejection: independent with context_layer_ids
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        layers: [
          { ...enc, media_refs: [] },
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gid],
            created_at: "2026-12-28T14:00:03Z",
            listener: { type: "model", id: "m" },
            time_basis: "unanchored",
            context_policy: "independent",
            context_layer_ids: [gid],
            tiers: [],
          },
        ],
        media: [],
      }),
    AuditumError,
  );
});

test("sidecar creation, sibling verification, and materialization", async () => {
  const wav = new Uint8Array(128);
  wav.set(new TextEncoder().encode("RIFF\x78\x00\x00\x00WAVEfmt "), 0);
  const { bytes: sidecarBytes, sha256 } = await createSidecar(wav, {
    subject: "Sidecar encounter",
    mime: "audio/wav",
    durationMs: 500,
    sampleRateHz: 16000,
    channels: 1,
  });
  assert.ok(sidecarBytes.byteLength < 4096);

  const verified = await verifySidecarMedia(sidecarBytes, wav);
  assert.equal(verified.ok, true);
  assert.equal(verified.sha256, sha256);

  const badWav = new Uint8Array(wav);
  badWav[127] = 99;
  await assert.rejects(
    () => verifySidecarMedia(sidecarBytes, badWav),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.DIGEST_MISMATCH,
  );

  const materialized = await materializeSidecar(sidecarBytes, wav);
  const vr = await verifyAuditumBytes(materialized);
  assert.equal(vr.valid, true, JSON.stringify(vr.errors));
  assert.equal(vr.manifest?.genesis_id, verified.genesisId);
  assert.equal(vr.manifest?.projection, "full");
  assert.equal(vr.manifest?.media[0]?.status, "embedded");
});

test("Tier 2 collection validation and coded-silence listening score evaluation", () => {
  const g1 = `sha256:${"1".repeat(64)}` as const;
  const g2 = `sha256:${"2".repeat(64)}` as const;
  const h1 = `sha256:${"a".repeat(64)}` as const;

  const col: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "cesta-score-01",
    collection_kind: "listening_score",
    missing_member_policy: "surface_absence",
    title: "Score with coded silence",
    created_at: "2026-12-28T14:00:00Z",
    members: [
      { genesis_id: g1, head_ids: [h1], status: "present", duration_ms: 4000 },
      { genesis_id: g2, status: "forgotten", absence_reason: "Withdrawn" },
    ],
    score_tracks: [
      {
        track_id: "snd",
        kind: "sound",
        cues: [{ cue_id: "s1", start_ms: 0, end_ms: 4000, member_genesis_id: g1, media_id: "m0" }],
      },
      {
        track_id: "sil",
        kind: "coded_silence",
        cues: [
          {
            cue_id: "k1",
            start_ms: 1000,
            end_ms: 2000,
            overrides_sound: true,
            absence_reason: "Coded silence interval",
          },
        ],
      },
    ],
  };

  validateCollection(col);
  assert.equal(scoreDurationMs(col), 4000);
  const before = evaluateScoreAtTime(col, 500);
  assert.equal(before.coded_silence_active, false);
  assert.equal(before.audible_sound_cues.length, 1);

  const during = evaluateScoreAtTime(col, 1500);
  assert.equal(during.coded_silence_active, true);
  assert.equal(during.sound_overridden_by_coded_silence, true);
  assert.equal(during.audible_sound_cues.length, 0);
  assert.equal(during.suppressed_sound_cues.length, 1);

  assert.throws(() => validateCollection({ ...col, missing_member_policy: "fail_closed" }), AuditumError);
});
