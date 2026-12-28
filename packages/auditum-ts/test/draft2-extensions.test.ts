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
  encodeEmbeddingF32,
  evaluateScoreAtTime,
  exportSidecar,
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
  type ExtractedEmbedding,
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

  // A10: Semantic rejection: independent with context_layer_ids (valid parent digest!)
  const badEnc: AuditumLayer = { ...enc, media_refs: [] };
  const badGid = (await computeLayerId(badEnc)).id;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        layers: [
          badEnc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [badGid],
            created_at: "2026-12-28T14:00:03Z",
            listener: { type: "model", id: "m" },
            time_basis: "unanchored",
            context_policy: "independent",
            context_layer_ids: [badGid],
            tiers: [],
          },
        ],
        media: [],
      }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_LAYER,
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

test("draft2 conformance regressions: absent cues, dtype consistency, immutable space, MIME matching, sidecar receipts", async () => {
  // A3: non-present sound cues are surfaced in absent_sound_cues, never audible
  const gF = `sha256:${"3".repeat(64)}` as const;
  const absentCol: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "absent-only",
    collection_kind: "listening_score",
    missing_member_policy: "surface_absence",
    title: "Absent cue score",
    created_at: "2026-12-28T14:00:00Z",
    members: [{ genesis_id: gF, status: "forgotten", absence_reason: "Forgotten by owner" }],
    score_tracks: [
      {
        track_id: "snd",
        kind: "sound",
        cues: [{ cue_id: "c1", start_ms: 0, end_ms: 1000, member_genesis_id: gF }],
      },
    ],
  };
  const evAbs = evaluateScoreAtTime(absentCol, 250);
  assert.equal(evAbs.audible_sound_cues.length, 0);
  assert.equal(evAbs.suppressed_sound_cues.length, 0);
  assert.equal(evAbs.absent_sound_cues.length, 1);
  assert.equal(evAbs.absent_sound_cues[0]?.member_status, "forgotten");
  assert.equal(evAbs.absent_sound_cues[0]?.absence_reason, "Forgotten by owner");

  // A4: .f32 path with dtype float16 rejected
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Bad dtype TS",
    media_refs: [],
  };
  const gid = (await computeLayerId(enc)).id;
  const f32 = encodeEmbeddingF32([1, 0, 0, 0]);
  const fsha = await sha256Hex(f32);
  const fpath = `features/sha256/${fsha}.f32`;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        layers: [
          enc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gid],
            created_at: "2026-12-28T14:00:01Z",
            listener: { type: "model", id: "m" },
            time_basis: "unanchored",
            feature_refs: [
              {
                sha256: fsha,
                mime: "application/octet-stream",
                kind: "embedding",
                path: fpath,
                dtype: "float16",
                embedding_space: CLAP_SPACE,
              },
            ],
            tiers: [],
          },
        ],
        media: [],
        artifacts: [{ path: fpath, bytes: f32, mediaType: "application/octet-stream", role: "feature" }],
      }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_LAYER,
  );

  // A5 & A6: duplicate SHA under two distinct MIMEs extracts cleanly & space is immutable + checked
  const built = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], CLAP_SPACE);
  const altPath = `features/sha256/${built.featureRef.sha256}.bin`;
  const refNoPath = { ...built.featureRef };
  delete refNoPath.path;
  const dupArc = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T14:00:02Z",
        listener: { type: "model", id: "m" },
        time_basis: "unanchored",
        feature_refs: [
          refNoPath,
          { sha256: built.featureRef.sha256, mime: "application/x-raw-mirror", kind: "raw_mirror" },
        ],
        tiers: [],
      },
    ],
    media: [],
    artifacts: [
      { path: built.path, bytes: built.bytes, mediaType: "application/octet-stream", role: "feature" },
      { path: altPath, bytes: built.bytes, mediaType: "application/x-raw-mirror", role: "feature" },
    ],
  });
  const ext = await extractEmbeddings(dupArc);
  assert.equal(ext.length, 1);
  assert.equal(ext[0]!.path, built.path);
  assert.equal(Object.isFrozen(ext[0]!.space), true);
  const forged: ExtractedEmbedding = {
    ...ext[0]!,
    space: { ...CLAP_SPACE, revision: "tampered" },
  };
  assert.equal(compareEmbeddings(ext[0]!, forged), null);

  // A8 & A12: exportSidecar alias + specRevision preserved + projection_receipt preflight refusal
  assert.equal(exportSidecar, createSidecar);
  const wav = new Uint8Array(64);
  wav.set(new TextEncoder().encode("RIFF\x38\x00\x00\x00WAVEfmt "), 0);
  const wsha = await sha256Hex(wav);
  const customEnc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Custom rev sidecar",
    media_refs: ["m0"],
  };
  const customThin = await packAuditum({
    specRevision: "1.0.0-draft2-custom",
    projection: "thin",
    layers: [customEnc],
    media: [
      {
        id: "m0",
        status: "external",
        sha256: wsha,
        bytes: wav.byteLength,
        mime: "audio/wav",
        resolvers: [`cas:sha256:${wsha}`],
      },
    ],
  });
  const mat = await materializeSidecar(customThin, wav);
  const vrMat = await verifyAuditumBytes(mat);
  assert.equal(vrMat.valid, true);
  assert.equal(vrMat.manifest?.spec_revision, "1.0.0-draft2-custom");

  const customGid = (await computeLayerId(customEnc)).id;
  const thinWithReceipt = await packAuditum({
    projection: "thin",
    profiles: ["auditum.governance/1"],
    layers: [
      customEnc,
      {
        schema: "auditum.layer/1",
        kind: "governance",
        parent_ids: [customGid],
        created_at: "2026-12-28T14:00:01Z",
        subtype: "projection_receipt",
        authority: "host:test",
        target_projection: "thin",
        stripped_disclosure_ids: [],
        stripped_media_sha256: [],
        absences: [],
      },
    ],
    media: [
      {
        id: "m0",
        status: "external",
        sha256: wsha,
        bytes: wav.byteLength,
        mime: "audio/wav",
        resolvers: [`cas:sha256:${wsha}`],
      },
    ],
  });
  await assert.rejects(
    () => materializeSidecar(thinWithReceipt, wav),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_DISCLOSURE,
  );

  // Legacy 4-byte scalar .f32 with neither dtype nor embedding_space stays accepted
  const scalar4 = new Uint8Array(4);
  new DataView(scalar4.buffer).setFloat32(0, 0.75, true);
  const scalar4Sha = await sha256Hex(scalar4);
  const scalar4Arc = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T14:00:03Z",
        listener: { type: "sensor", id: "s1" },
        time_basis: "unanchored",
        feature_refs: [{ sha256: scalar4Sha, mime: "application/octet-stream", kind: "scalar" }],
        tiers: [],
      },
    ],
    media: [],
    artifacts: [{ path: `features/sha256/${scalar4Sha}.f32`, bytes: scalar4, mediaType: "application/octet-stream", role: "feature" }],
  });
  assert.equal((await verifyAuditumBytes(scalar4Arc)).valid, true);

  // Contradictory numeric dtype + non-octet-stream MIME rejected
  for (const [badDtype, badMime, badLen] of [
    ["float16", "application/json", 8],
    ["int16", "text/plain", 8],
    ["uint8", "application/json", 4],
  ] as const) {
    const raw = new Uint8Array(badLen);
    const rsha = await sha256Hex(raw);
    await assert.rejects(
      () =>
        packAuditum({
          projection: "absent",
          layers: [
            enc,
            {
              schema: "auditum.layer/1",
              kind: "observation",
              parent_ids: [gid],
              created_at: "2026-12-28T14:00:04Z",
              listener: { type: "model", id: "m" },
              time_basis: "unanchored",
              feature_refs: [
                {
                  sha256: rsha,
                  mime: badMime,
                  kind: "embedding",
                  dtype: badDtype,
                  embedding_space: CLAP_SPACE,
                },
              ],
              tiers: [],
            },
          ],
          media: [],
          artifacts: [{ path: `features/sha256/${rsha}.bin`, bytes: raw, mediaType: badMime, role: "feature" }],
        }),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_LAYER,
    );
  }

  // compareEmbeddings rejects matching stale spaceIds, dimension mismatches, AND lone surrogates without throwing
  const staleA: ExtractedEmbedding = { ...ext[0]!, spaceId: "0".repeat(64) };
  assert.equal(compareEmbeddings(staleA, staleA), null);
  const shortA: ExtractedEmbedding = { ...ext[0]!, vector: [1, 0] };
  assert.equal(compareEmbeddings(shortA, shortA), null);
  const loneSurrogate: ExtractedEmbedding = {
    ...ext[0]!,
    space: { ...CLAP_SPACE, model: "bad\uD800model" },
  };
  assert.equal(compareEmbeddings(loneSurrogate, loneSurrogate), null);

  // Structured-suffix JSON MIME without separator ("bogus+json") rejected
  const bjBytes = new TextEncoder().encode("{}");
  const bjSha = await sha256Hex(bjBytes);
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        layers: [
          enc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gid],
            created_at: "2026-12-28T14:00:05Z",
            listener: { type: "model", id: "m" },
            time_basis: "unanchored",
            feature_refs: [{ sha256: bjSha, mime: "bogus+json", kind: "meta", dtype: "json" }],
            tiers: [],
          },
        ],
        media: [],
        artifacts: [{ path: `features/sha256/${bjSha}.json`, bytes: bjBytes, mediaType: "bogus+json", role: "feature" }],
      }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_LAYER,
  );

  // Conflicting absence_reason on duplicate member rejected
  assert.throws(
    () =>
      validateCollection({
        ...absentCol,
        members: [
          { genesis_id: gF, status: "forgotten", absence_reason: "Reason A" },
          { genesis_id: gF, status: "forgotten", absence_reason: "Reason B" },
        ],
        score_tracks: [],
      }),
    AuditumError,
  );
});
