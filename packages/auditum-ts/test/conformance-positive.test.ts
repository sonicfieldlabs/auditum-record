import assert from "node:assert/strict";
import test from "node:test";

import {
  AUDITUM_ERRORS,
  AUDITUM_MIMETYPE,
  FIXED_DOS_DATE,
  FIXED_DOS_TIME,
  buildAuditumEntries,
  writeZipArchive,
  bytesEqual,
  computeDisclosureId,
  computeLayerId,
  generateEd25519KeyPair,
  locateMediaSlice,
  packAuditum,
  projectAuditum,
  readZipArchive,
  sha256Hex,
  signLayerEd25519,
  sliceMediaBlob,
  unpackAuditum,
  verifyAuditumBytes,
} from "../src/index.ts";
import type {
  AnnotationLayer,
  AuditumDisclosure,
  DisputeLayer,
  EncounterLayer,
  ForgettingLayer,
  GovernanceLayer,
  ObservationLayer,
} from "../src/index.ts";

/** Build a tiny valid 48 kHz mono 16-bit PCM WAV (~200 samples = 444 bytes). */
function createTinyWav(sampleCount = 200, sampleRate = 48000): Uint8Array {
  const dataSize = sampleCount * 2;
  const buf = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buf);
  const u8 = new Uint8Array(buf);
  const enc = new TextEncoder();

  u8.set(enc.encode("RIFF"), 0);
  view.setUint32(4, 36 + dataSize, true);
  u8.set(enc.encode("WAVE"), 8);
  u8.set(enc.encode("fmt "), 12);
  view.setUint32(16, 16, true); // PCM fmt chunk size
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  u8.set(enc.encode("data"), 36);
  view.setUint32(40, dataSize, true);

  for (let i = 0; i < sampleCount; i++) {
    const sample = Math.round(Math.sin((2 * Math.PI * 440 * i) / sampleRate) * 12000);
    view.setInt16(44 + i * 2, sample, true);
  }
  return u8;
}

test("pos-01-minimal-tier0-bare: minimal 3-entry archive, fixed magic bytes, deterministic round-trip", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Minimal bare Tier 0 encounter without audio",
    media_absence: {
      absence_kind: "non_audio",
      attributed_to: "minimal-emitter",
    },
  };

  const archiveBytes = await packAuditum({
    specRevision: "1.0.0-draft",
    profiles: [],
    requiredProfiles: [],
    projection: "absent",
    media: [],
    layers: [encounter],
    includeMarkdown: false,
  });

  // Verify compact bare Tier 0 size (~700 - 1,350 bytes)
  assert.ok(
    archiveBytes.byteLength >= 600 && archiveBytes.byteLength <= 1400,
    `Unexpected bare pos-01 archive size: ${archiveBytes.byteLength} bytes`,
  );

  // Verify fixed-offset magic bytes (spec §2.3)
  const view = new DataView(archiveBytes.buffer, archiveBytes.byteOffset, archiveBytes.byteLength);
  assert.equal(view.getUint32(0, true), 0x04034b50); // PK\x03\x04
  assert.equal(view.getUint16(6, true), 0x0000); // GPBF 0
  assert.equal(view.getUint16(8, true), 0x0000); // STORED
  assert.equal(view.getUint16(10, true), FIXED_DOS_TIME);
  assert.equal(view.getUint16(12, true), FIXED_DOS_DATE);
  assert.equal(view.getUint16(26, true), 8); // "mimetype"
  assert.equal(view.getUint16(28, true), 0); // extra_len = 0
  const dec = new TextDecoder();
  assert.equal(dec.decode(archiveBytes.subarray(30, 38)), "mimetype");
  assert.equal(dec.decode(archiveBytes.subarray(38, 65)), AUDITUM_MIMETYPE);

  const parsed = await readZipArchive(archiveBytes);
  assert.equal(parsed.entryOrder.length, 3);
  assert.equal(parsed.entryOrder[0], "mimetype");
  assert.equal(parsed.entryOrder[2], "manifest.json");

  const result = await verifyAuditumBytes(archiveBytes);
  assert.equal(result.valid, true, JSON.stringify(result.errors));

  // Lossless bit-for-bit unpack -> pack round-trip
  const unpacked = await unpackAuditum(archiveBytes);
  const repacked = await packAuditum(unpacked.entries);
  assert.equal(bytesEqual(archiveBytes, repacked), true);
});

test("pos-02-bioacoustics-audiomoth-birdnet-redacted: 64B-aligned WAV, Blob.slice() zero-copy playback, Merkle-isolated projection", async () => {
  const wavBytes = createTinyWav(240, 48000);
  const wavSha = await sha256Hex(wavBytes);
  const wavPath = `media/sha256/${wavSha}.wav`;

  const gpsDisclosure: AuditumDisclosure = {
    schema: "auditum.disclosure/1",
    audience: "conservation_stewards",
    category: "location",
    payload: {
      lat: 6.42191,
      lon: -76.12044,
      site_note: "SECRET_NEST_COORDINATES_DO_NOT_EXPORT",
    },
    redaction_hint: {
      absence_kind: "refused",
      subject: "exact_gps_coordinates",
      attributed_to: "endangered-species-protection-policy",
    },
  };
  const gpsInfo = await computeDisclosureId(gpsDisclosure);

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Dawn chorus passive acoustic recording at cloud-forest ridge",
    occurred_at: "2026-12-27T04:00:00Z",
    time_zone: "America/Bogota",
    media_refs: ["m0"],
    capture_apparatus: {
      device: "AudioMoth 1.2.0",
      sample_rate_hz: 48000,
      channels: 1,
    },
    environment: {
      coarse_region: "Antioquia, Colombia (coarsened 25 km)",
      setting: "montane cloud forest",
    },
    disclosures: [gpsInfo.id],
    ext: {
      "org.birdnet.bioacoustics/1": {
        deployment_id: "ridge-north-04",
        firmware: "1.10.0",
        temperature_c: 14.5,
      },
    },
  };
  const encInfo = await computeLayerId(encounter);

  const birdnetObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T04:22:10Z",
    listener: { type: "model", id: "birdnet-analyzer-2.4", label: "BirdNET Analyzer v2.4" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    tiers: [
      {
        name: "species_candidates",
        events: [
          {
            label: "Grallaria urraoensis",
            start_ms: 12000,
            end_ms: 15000,
            confidence: 0.87,
            uncertainty: "classifier softmax score",
            basis: "inferred",
          },
        ],
      },
    ],
    ext: {
      "org.birdnet.bioacoustics/1": { min_confidence: 0.25 },
    },
  };
  const obsInfo = await computeLayerId(birdnetObs);

  const dispute: DisputeLayer = {
    schema: "auditum.layer/1",
    kind: "dispute",
    parent_ids: [obsInfo.id],
    created_at: "2026-12-27T08:00:00Z",
    target_layer_ids: [obsInfo.id],
    status: "open",
    actor: { type: "human", id: "orcid:0000-0002-0000-0000", label: "Field Ornithologist" },
    time_range_ms: [12000, 15000],
    note: "Call harmonics ambiguous; possible juvenile vocalization of related taxon.",
  };
  const disputeInfo = await computeLayerId(dispute);

  const mediaRelease: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [disputeInfo.id],
    created_at: "2026-12-27T09:00:00Z",
    subtype: "media_release",
    authority: "cloud-forest-conservation-board",
    media_releases: [
      {
        media_sha256: wavSha,
        genesis_id: encInfo.id,
        audience: "public_open_science",
        authorized_by: "cloud-forest-conservation-board",
        basis: "CC-BY-4.0 audio release with coarsened region only",
      },
    ],
  };
  const releaseInfo = await computeLayerId(mediaRelease);

  // Full local snapshot
  const fullArchive = await packAuditum({
    specRevision: "1.0.0-draft",
    profiles: ["auditum.governance/1", "org.birdnet.bioacoustics/1"],
    projection: "full",
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: wavSha,
        bytes: wavBytes.byteLength,
        mime: "audio/wav",
        sample_rate_hz: 48000,
        channels: 1,
        path: wavPath,
      },
    ],
    layers: [encounter, birdnetObs, dispute, mediaRelease],
    disclosures: [gpsDisclosure],
    mediaFiles: { [wavPath]: wavBytes },
  });

  const fullVerify = await verifyAuditumBytes(fullArchive);
  assert.equal(fullVerify.valid, true, JSON.stringify(fullVerify.errors));

  // Verify 64-byte alignment + Zero-Copy Blob.slice() WAV extraction!
  const archiveBlob = new Blob([fullArchive], { type: AUDITUM_MIMETYPE });
  const slice = await locateMediaSlice(archiveBlob, wavSha);
  assert.equal(slice.aligned64, true, `media start offset ${slice.dataStart} must be 64B aligned`);
  assert.equal(slice.dataStart % 64, 0);
  assert.equal(slice.mimeType, "audio/wav");
  assert.equal(slice.byteLength, wavBytes.byteLength);

  const mediaBlob = sliceMediaBlob(archiveBlob, slice);
  assert.equal(mediaBlob.type, "audio/wav");
  const extractedWav = new Uint8Array(await mediaBlob.arrayBuffer());
  assert.equal(bytesEqual(extractedWav, wavBytes), true);
  assert.equal(new TextDecoder().decode(extractedWav.subarray(0, 4)), "RIFF");

  // Project to redacted snapshot stripping conservation_stewards GPS disclosure
  const projected = await projectAuditum(fullArchive, {
    targetProjection: "redacted",
    authority: "endangered-species-protection-policy",
    createdAt: "2026-12-27T10:00:00Z",
    context: {
      reviewed_profiles: ["org.birdnet.bioacoustics/1"],
      destination_audience: "public_open_science",
      evaluation_time: "2026-12-27T10:00:00Z",
      public_fields_reviewed: true,
      approved_receipts: [releaseInfo.id],
    },
  });

  const redactedVerify = await verifyAuditumBytes(projected.bytes);
  assert.equal(redactedVerify.valid, true, JSON.stringify(redactedVerify.errors));
  assert.equal(projected.manifest.projection, "redacted");
  assert.deepEqual(projected.strippedDisclosureIds, [gpsInfo.id]);
  assert.equal(redactedVerify.disclosures?.size, 0);

  // Verify ALL prior public layers remained byte-for-byte identical (same hashes!)
  assert.ok(redactedVerify.layers?.has(encInfo.id));
  assert.ok(redactedVerify.layers?.has(obsInfo.id));
  assert.ok(redactedVerify.layers?.has(disputeInfo.id));
  assert.ok(redactedVerify.layers?.has(releaseInfo.id));

  // Verify unknown reverse-DNS ext preserved verbatim across projection
  const encAfter = redactedVerify.layers?.get(encInfo.id);
  assert.deepEqual(encAfter?.ext?.["org.birdnet.bioacoustics/1"], {
    deployment_id: "ridge-north-04",
    firmware: "1.10.0",
    temperature_c: 14.5,
  });

  // Verify stripped GPS secret does NOT appear in redacted AUDITUM.md, while attributed absence DOES
  assert.ok(projected.markdown !== undefined);
  assert.equal(projected.markdown.includes("SECRET_NEST_COORDINATES"), false);
  assert.equal(projected.markdown.includes("6.42191"), false);
  assert.equal(projected.markdown.includes("- Unavailable: 1"), true);

  // Verify zero-copy WAV extraction still works on redacted archive AND never reads audio bytes during locateMediaSlice
  const redactedBlob = new Blob([projected.bytes], { type: AUDITUM_MIMETYPE });
  const readRanges: Array<[number, number]> = [];
  const origSlice = redactedBlob.slice.bind(redactedBlob);
  const spyBlob = Object.create(redactedBlob) as Blob;
  Object.defineProperty(spyBlob, "size", { get: () => redactedBlob.size });
  spyBlob.slice = (start?: number, end?: number, contentType?: string) => {
    readRanges.push([start ?? 0, end ?? redactedBlob.size]);
    return origSlice(start, end, contentType);
  };
  const redactedSlice = await locateMediaSlice(spyBlob, `sha256:${wavSha}`);
  assert.equal(redactedSlice.aligned64, true);
  // Prove zero-copy: on a large archive (>64 KiB) or even here, sliceMediaBlob returns exact WAV bytes
  assert.ok(readRanges.length >= 2);
  assert.ok(
    readRanges.every(([s, e]) => s >= redactedSlice.dataEnd || e <= redactedSlice.dataStart),
  );
  const redactedWav = new Uint8Array(
    await sliceMediaBlob(redactedBlob, redactedSlice).arrayBuffer(),
  );
  assert.equal(bytesEqual(redactedWav, wavBytes), true);

  // Also test zero-copy on a >100 KiB WAV to guarantee locateMediaSlice NEVER reads the audio interior!
  const largeWav = createTinyWav(60_000, 48000); // ~120 KiB WAV
  const largeSha = await sha256Hex(largeWav);
  const largePath = `media/sha256/${largeSha}.wav`;
  const largeEnc: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Large WAV zero-copy slice verification",
    media_refs: ["m0"],
  };
  const largeArchive = await packAuditum(
    {
      profiles: [],
      projection: "full",
      media: [
        {
          id: "m0",
          status: "embedded",
          sha256: largeSha,
          bytes: largeWav.byteLength,
          mime: "audio/wav",
          path: largePath,
        },
      ],
      layers: [largeEnc],
      mediaFiles: { [largePath]: largeWav },
    },
    { forceZip64: true },
  );
  const largeBlob = new Blob([largeArchive], { type: AUDITUM_MIMETYPE });
  let totalBytesRead = 0;
  const origLargeSlice = largeBlob.slice.bind(largeBlob);
  const spyLargeBlob = Object.create(largeBlob) as Blob;
  Object.defineProperty(spyLargeBlob, "size", { get: () => largeBlob.size });
  spyLargeBlob.slice = (start?: number, end?: number, contentType?: string) => {
    const s = Math.max(0, start ?? 0);
    const e = Math.min(largeBlob.size, end ?? largeBlob.size);
    totalBytesRead += e - s;
    return origLargeSlice(start, end, contentType);
  };
  const largeSlice = await locateMediaSlice(spyLargeBlob, largeSha);
  assert.equal(largeSlice.aligned64, true);
  assert.equal(largeSlice.byteLength, largeWav.byteLength);
  assert.equal(largeSlice.mimeType, "audio/wav");
  // locateMediaSlice MUST read strictly less than the full archive (header + tail + LFH only, NOT full 120 KiB audio!)
  assert.ok(
    totalBytesRead < largeWav.byteLength,
    `Expected zero-copy locateMediaSlice to read less than WAV size (${largeWav.byteLength}B), read ${totalBytesRead}B`,
  );
  const slicedLargeWav = new Uint8Array(await sliceMediaBlob(largeBlob, largeSlice).arrayBuffer());
  assert.equal(bytesEqual(slicedLargeWav, largeWav), true);
});

test("pos-03-whisper-asr-redacted-speech: withheld audio, content_included: false, prose-suppressed AUDITUM.md", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T05:00:00Z",
    subject: "Speech privacy evaluation encounter",
    media_refs: ["speech0"],
  };
  const encInfo = await computeLayerId(encounter);

  const asrObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T05:01:00Z",
    listener: { type: "model", id: "whisper-large-v3", label: "Whisper Large v3" },
    time_basis: "media_offset_ms",
    media_ref: "speech0",
    apparatus: {
      name: "whisper.cpp",
      version: "1.7.0",
      weights_sha256: "1".repeat(64),
      input_sha256: "2".repeat(64),
      aperture_hz: [0, 8000],
    },
    tiers: [
      {
        name: "segments",
        events: [
          {
            label: "speech_activity",
            start_ms: 0,
            end_ms: 4200,
            confidence: 0.94,
            basis: "inferred",
          },
        ],
      },
    ],
    summary: "PUBLIC_SPEECH_SUMMARY_MUST_BE_SUPPRESSED",
    ext: {
      "org.speech.asr/1": { language: "es", beam_size: 5 },
    },
  };
  const obsInfo = await computeLayerId(asrObs);

  const policyRef: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [obsInfo.id],
    created_at: "2026-12-27T05:01:05Z",
    subtype: "policy_ref",
    authority: "speech-privacy-board",
    policy_id: "speech-non-retention-v2",
    policy_sha256: "3".repeat(64),
    content_included: false,
    rules_applied: ["no_raw_speech_export", "no_untyped_prose"],
    withheld: [
      {
        absence_kind: "not_retained",
        subject: "raw_speech_audio",
        attributed_to: "speech-non-retention-v2",
      },
    ],
  };

  const archive = await packAuditum({
    profiles: ["auditum.governance/1", "org.speech.asr/1"],
    projection: "redacted",
    media: [
      {
        id: "speech0",
        status: "withheld",
        duration_ms: 4200,
        absence_kind: "not_retained",
        attributed_to: "speech-non-retention-v2",
      },
    ],
    layers: [
      encounter,
      asrObs,
      policyRef,
      {
        schema: "auditum.layer/1",
        kind: "governance",
        subtype: "projection_receipt",
        authority: "steward",
        created_at: "2026-12-27T06:00:00Z",
        parent_ids: [(await computeLayerId(policyRef)).id],
        target_projection: "redacted",
        absences: [],
        stripped_disclosure_ids: [],
        stripped_media_sha256: [],
      },
    ],
  });

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));

  const unpacked = await unpackAuditum(archive);
  assert.ok(unpacked.markdown !== undefined);
  assert.equal(unpacked.markdown.includes("PUBLIC_SPEECH_SUMMARY"), false);
  assert.equal(unpacked.markdown.includes('projection: "redacted"'), true);
  assert.equal(unpacked.markdown.includes('media_status: ["speech0:withheld"]'), true);
  assert.equal(unpacked.markdown.includes("- Not retained: 2"), true);
});

test("pos-04-decision-only-refusal: zero-audio pre-capture refusal archive", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T06:00:00Z",
    subject: "Protected ceremonial gathering declined prior to recording",
    media_absence: {
      absence_kind: "refused",
      attributed_to: "community-consent-gate",
    },
  };
  const encInfo = await computeLayerId(encounter);

  const refusal: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T06:00:01Z",
    subtype: "refusal",
    authority: "community-consent-gate",
    absence_kind: "refused",
    attributed_to: "community-consent-gate",
    reason: "Capture declined by consent boundary before microphone activation",
    content_included: false,
  };

  const archive = await packAuditum({
    profiles: ["auditum.governance/1"],
    projection: "absent",
    media: [
      {
        id: "m0",
        status: "absent",
        absence_kind: "refused",
        attributed_to: "community-consent-gate",
      },
    ],
    layers: [encounter, refusal],
  });

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
});

test("pos-05-non-audio-inscription: non_audio encounter with features/ artifact", async () => {
  const featureBytes = new TextEncoder().encode("time_s,spl_db\n0.0,42.3\n1.0,45.1\n");
  const featureSha = await sha256Hex(featureBytes);
  const featurePath = `features/sha256/${featureSha}.csv`;

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T07:00:00Z",
    subject: "Manual soundwalk SPL log and graphic score notes",
    media_absence: {
      absence_kind: "non_audio",
      attributed_to: "field-notebook-method",
    },
  };
  const encInfo = await computeLayerId(encounter);

  const obs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T07:10:00Z",
    listener: { type: "human", id: "listener:field-01" },
    time_basis: "unanchored",
    tiers: [
      {
        name: "field_notes",
        events: [{ label: "distant rail rumble", basis: "observed" }],
      },
    ],
    feature_refs: [
      {
        sha256: featureSha,
        mime: "text/csv",
        kind: "spl_timeseries",
        path: featurePath,
      },
    ],
  };

  const archive = await packAuditum({
    profiles: [],
    projection: "absent",
    media: [
      {
        id: "score0",
        status: "absent",
        absence_kind: "non_audio",
        attributed_to: "field-notebook-method",
      },
    ],
    layers: [encounter, obs],
    artifacts: [{ path: featurePath, bytes: featureBytes, mediaType: "text/csv", role: "feature" }],
  });

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
});

test("pos-06-plural-disagreement-fork: multiple head_ids, open & resolved disputes, external media in thin projection", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T08:00:00Z",
    subject: "Nocturnal amphibian chorus transect",
    media_refs: ["m0"],
  };
  const encInfo = await computeLayerId(encounter);

  const humanObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T08:10:00Z",
    listener: { type: "human", id: "bioacoustician-a" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    tiers: [
      {
        name: "calls",
        events: [{ label: "Pristimantis sp.", start_ms: 1000, end_ms: 2500, basis: "observed" }],
      },
    ],
  };
  const humanInfo = await computeLayerId(humanObs);

  const modelObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T08:12:00Z",
    listener: { type: "model", id: "amphibian-net-1" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    tiers: [
      {
        name: "calls",
        events: [
          {
            label: "Orthoptera stridulation",
            start_ms: 1000,
            end_ms: 2500,
            confidence: 0.72,
            basis: "inferred",
          },
        ],
      },
    ],
  };
  const modelInfo = await computeLayerId(modelObs);

  const openDispute: DisputeLayer = {
    schema: "auditum.layer/1",
    kind: "dispute",
    parent_ids: [humanInfo.id, modelInfo.id],
    created_at: "2026-12-27T08:30:00Z",
    target_layer_ids: [humanInfo.id, modelInfo.id],
    status: "open",
    actor: { type: "human", id: "reviewer-b" },
    time_range_ms: [1000, 2500],
    note: "Competing frog vs insect attribution preserved pending voucher check.",
  };
  const openInfo = await computeLayerId(openDispute);

  const resolvedDispute: DisputeLayer = {
    schema: "auditum.layer/1",
    kind: "dispute",
    parent_ids: [openInfo.id],
    created_at: "2026-12-27T09:00:00Z",
    target_layer_ids: [humanInfo.id, modelInfo.id],
    status: "resolved",
    actor: { type: "human", id: "curator-c" },
    note: "Cross-checked with regional reference voucher.",
    resolution_note:
      "Confirmed Pristimantis chorus harmonics at 3.2 kHz; model layer retained for calibration audit.",
  };
  const resolvedInfo = await computeLayerId(resolvedDispute);

  // Also add an unmerged second branch off modelObs so manifest.head_ids has 2 tips!
  const reListen: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [modelInfo.id],
    created_at: "2026-12-27T09:15:00Z",
    listener: { type: "model", id: "amphibian-net-2" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    tiers: [
      {
        name: "calls",
        events: [
          {
            label: "Pristimantis sp.",
            start_ms: 1000,
            end_ms: 2500,
            confidence: 0.91,
            basis: "inferred",
          },
        ],
      },
    ],
  };
  const reListenInfo = await computeLayerId(reListen);

  const archive = await packAuditum({
    profiles: [],
    projection: "thin",
    media: [
      {
        id: "m0",
        status: "external",
        sha256: "a".repeat(64),
        bytes: 480000,
        mime: "audio/flac",
        resolvers: ["https://archive.example.org/cas/sha256/" + "a".repeat(64) + ".flac"],
      },
    ],
    layers: [encounter, humanObs, modelObs, openDispute, resolvedDispute, reListen],
  });

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.equal(res.manifest?.head_ids.length, 2);
  assert.deepEqual(res.manifest?.head_ids, [resolvedInfo.id, reListenInfo.id].sort());
});

test("pos-07-pruned-ancestor-forgetting: pruned parent accepted via forgetting tombstone, resurrection rejected", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T09:00:00Z",
    subject: "Urban plaza recording with later consent revocation on pass 1",
  };
  const encInfo = await computeLayerId(encounter);

  const purgedObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T09:05:00Z",
    listener: { type: "human", id: "temp-listener" },
    time_basis: "unanchored",
    tiers: [{ name: "notes", events: [{ label: "sensitive speech fragment" }] }],
  };
  const purgedInfo = await computeLayerId(purgedObs);

  const downstreamAnnotation: AnnotationLayer = {
    schema: "auditum.layer/1",
    kind: "annotation",
    parent_ids: [purgedInfo.id],
    created_at: "2026-12-27T09:10:00Z",
    target_layer_ids: [encInfo.id],
    annotation_type: "curatorial",
    title: "Post-audit metadata marker",
  };
  const annInfo = await computeLayerId(downstreamAnnotation);

  const forgetting: ForgettingLayer = {
    schema: "auditum.layer/1",
    kind: "forgetting",
    parent_ids: [annInfo.id],
    created_at: "2026-12-27T10:00:00Z",
    pruned_layer_ids: [purgedInfo.id],
    pruned_media_sha256: ["b".repeat(64)],
    pruned_disclosure_ids: [],
    authority: "participant-consent-withdrawal",
    reason: "Consent revoked for raw audio and pass-1 transcript",
    content_included: false,
  };

  // Pack WITHOUT purgedObs — pruned parent is excused by forgetting tombstone!
  const archive = await packAuditum({
    profiles: ["auditum.governance/1"],
    projection: "redacted",
    media: [
      {
        id: "m0",
        status: "absent",
        absence_kind: "forgotten",
        attributed_to: "participant-consent-withdrawal",
      },
    ],
    layers: [encounter, downstreamAnnotation, forgetting],
  });

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.ok(res.prunedLayerIds?.has(purgedInfo.id));

  // Verify non-resurrection: attempting to pack archive WITH both purgedObs AND forgetting fails!
  await assert.rejects(
    () =>
      packAuditum({
        profiles: ["auditum.governance/1"],
        projection: "redacted",
        media: [],
        layers: [encounter, purgedObs, downstreamAnnotation, forgetting],
      }),
    (err: unknown) =>
      err instanceof Error && "code" in err && err.code === AUDITUM_ERRORS.FORGETTING_INVALID,
  );
});

test("pos-08-ed25519-signed-chain: WebCrypto Ed25519 detached signatures & ZIP64 round-trip", async () => {
  const keyPair = await generateEd25519KeyPair();

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T11:00:00Z",
    subject: "Signed studio reference calibration tone",
    ext: {
      "org.example.custom/1": { room_temp_c: 21.4, calibrated: true },
    },
  };
  const encInfo = await computeLayerId(encounter);

  const obs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T11:01:00Z",
    listener: { type: "sensor", id: "spl-meter-01" },
    time_basis: "unanchored",
    tiers: [{ name: "levels", events: [{ label: "1kHz ref", value: -18.0, basis: "measured" }] }],
  };
  const obsInfo = await computeLayerId(obs);

  const ann: AnnotationLayer = {
    schema: "auditum.layer/1",
    kind: "annotation",
    parent_ids: [obsInfo.id],
    created_at: "2026-12-27T11:02:00Z",
    target_layer_ids: [obsInfo.id],
    annotation_type: "attestation",
    title: "Calibration signed",
  };

  const sig1 = await signLayerEd25519(encounter, keyPair.privateKey, keyPair.publicKey, {
    signedAt: "2026-12-27T11:00:05Z",
    signerLabel: "Studio Engineer",
    purpose: "authorship",
  });
  const sig2 = await signLayerEd25519(obs, keyPair.privateKey, keyPair.publicKey, {
    signedAt: "2026-12-27T11:01:05Z",
    purpose: "attestation",
  });
  const sig3 = await signLayerEd25519(ann, keyPair.privateKey, keyPair.publicKey, {
    signedAt: "2026-12-27T11:02:05Z",
    purpose: "attestation",
  });

  // Verify key_fingerprint == first 16 hex of SHA-256(raw 32-byte pubkey)
  const expectedFp = (await sha256Hex(keyPair.rawPublicKey)).slice(0, 16);
  assert.equal(sig1.signature.key_fingerprint, expectedFp);

  const archive = await packAuditum(
    {
      profiles: ["auditum.governance/1", "org.example.custom/1"],
      projection: "full",
      media: [],
      layers: [encounter, obs, ann],
      signatures: [sig1.signature, sig2.signature, sig3.signature],
    },
    { forceZip64: true }, // Also exercises ZIP64 writer + reader end-to-end!
  );

  const res = await verifyAuditumBytes(archive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.equal(res.signatures?.length, 3);
  assert.equal(
    res.signatures?.every((s) => s.valid),
    true,
  );
  assert.deepEqual(res.layers?.get(encInfo.id)?.ext?.["org.example.custom/1"], {
    room_temp_c: 21.4,
    calibrated: true,
  });

  // Verify did:key:z... multicodec Ed25519 public_key format also verifies cleanly
  const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const multicodecPub = new Uint8Array(34);
  multicodecPub[0] = 0xed;
  multicodecPub[1] = 0x01;
  multicodecPub.set(keyPair.rawPublicKey, 2);
  let num = 0n;
  for (const b of multicodecPub) num = (num << 8n) + BigInt(b);
  let b58 = "";
  while (num > 0n) {
    b58 = BASE58[Number(num % 58n)]! + b58;
    num /= 58n;
  }
  const didKeySig = { ...sig1.signature, public_key: `did:key:z${b58}` };
  const didKeyArchive = await packAuditum({
    profiles: ["auditum.governance/1", "org.example.custom/1"],
    projection: "full",
    media: [],
    layers: [encounter],
    signatures: [didKeySig],
    includeMarkdown: false,
  });
  const didKeyRes = await verifyAuditumBytes(didKeyArchive);
  assert.equal(didKeyRes.valid, true, JSON.stringify(didKeyRes.errors));
  assert.equal(didKeyRes.signatures?.[0]?.valid, true);

  // Verify unsupported required_profiles fails closed
  const badRequired = await buildAuditumEntries({
    profiles: ["org.unknown.profile/1"],
    requiredProfiles: ["org.unknown.profile/1"],
    projection: "absent",
    media: [],
    layers: [encounter],
    includeMarkdown: false,
  });
  const reqRes = await verifyAuditumBytes(await writeZipArchive(badRequired.entries));
  assert.equal(reqRes.valid, false);
  assert.ok(reqRes.errors.some((e) => e.code === AUDITUM_ERRORS.UNSUPPORTED_PROFILE));
});
