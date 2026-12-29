import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUDITUM_ERRORS,
  AUDITUM_VERSION,
  AuditumError,
  PolicyEnforcer,
  SUPPORTED_PROFILES,
  authorizeExport,
  buildAuditumEntries,
  buildEmbeddingFeature,
  bytesToHex,
  canonicalizeJcs,
  compileListeningMarkdown,
  computeLayerId,
  createSidecarFromManifest,
  decodeTensor,
  effectiveReconstructability,
  encodeTensor,
  evaluatePolicyConformance,
  expectedTensorBytes,
  forgetAuditum,
  formatAuditumCitation,
  generateEd25519KeyPair,
  materializeSidecar,
  packAuditum,
  parseAuditumCitation,
  policyProfileSha256,
  probeAudioHeaders,
  projectAuditum,
  sha256BytesSync,
  sha256Hex,
  signCollectionEd25519,
  signLayerBytes,
  unpackAuditum,
  validateBinaryCodeBytes,
  validateCollection,
  validateFeatureReconstructability,
  validateStaticSvg,
  verifyAuditumBytes,
  verifyAuditumEntries,
  verifyCollection,
  verifyCollectionSignature,
  type AuditumCollection,
  type AuditumLayer,
  type EmbeddingSpace,
  type NumericTensorDtype,
  type RouteDecisionLayer,
  type Sha256Ref,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");
const DEMOS_DIR = resolve(REPO_ROOT, "demos");
const PY_SRC_DIR = resolve(__dirname, "../../auditum-py/src");
const PY_VENV_BIN = resolve(__dirname, "../../auditum-py/.venv/bin/python");
const PYTHON_BIN = existsSync(PY_VENV_BIN) ? PY_VENV_BIN : "python3";
const UTF8_ENC = new TextEncoder();

const SPACE_4D: EmbeddingSpace = {
  model: "test/audio-embedder",
  revision: "rev-1",
  preprocessing_sha256: "1".repeat(64),
  dimensions: 4,
  pooling: "mean",
  metric: "cosine",
};

const LISTENING_MD = `# Domestic Night Listening Covenant

Personal narrative outside the control fence MUST never be copied into any public layer
or compiled auditum.policy/1 document. Only its UTF-8 byte range SHA-256 is committed.

\`\`\`listening-controls-v1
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
\`\`\`

Trailing personal reflection kept strictly private by commitment span only.
`;

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

function u16le(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function riffChunk(cid: string, payload: Uint8Array): Uint8Array {
  const pad = payload.byteLength & 1 ? new Uint8Array([0]) : new Uint8Array(0);
  return concatBytes(UTF8_ENC.encode(cid), u32le(payload.byteLength), payload, pad);
}

function makePcmWav(freq = 440, durationS = 0.25, sr = 16000): Uint8Array {
  const n = Math.floor(sr * durationS);
  const pcm = new Uint8Array(n * 2);
  const view = new DataView(pcm.buffer);
  for (let i = 0; i < n; i++) {
    const sample = Math.trunc(0.4 * Math.sin(2 * Math.PI * freq * (i / sr)) * 32767);
    view.setInt16(i * 2, sample, true);
  }
  const fmtBody = concatBytes(u16le(1), u16le(1), u32le(sr), u32le(sr * 2), u16le(2), u16le(16));
  const body = concatBytes(riffChunk("fmt ", fmtBody), riffChunk("data", pcm));
  return concatBytes(UTF8_ENC.encode("RIFF"), u32le(4 + body.byteLength), UTF8_ENC.encode("WAVE"), body);
}

function makeBwfFloat32Wav(sr = 48000, samples = 4800): Uint8Array {
  const fmtBody = concatBytes(u16le(3), u16le(2), u32le(sr), u32le(sr * 8), u16le(8), u16le(32));
  const bextHeader = new Uint8Array(602);
  bextHeader.set(UTF8_ENC.encode("Ridge dawn take"), 0);
  bextHeader.set(UTF8_ENC.encode("FieldRecorder-X1"), 256);
  bextHeader.set(UTF8_ENC.encode("2026-12-28"), 320);
  bextHeader.set(UTF8_ENC.encode("05:30:00"), 330);
  const bextView = new DataView(bextHeader.buffer);
  bextView.setBigUint64(338, 1440000n, true);
  bextView.setUint16(346, 2, true);
  const bextBody = concatBytes(bextHeader, UTF8_ENC.encode("A=PCM,F=48000,W=32,M=stereo\0"));

  const ixmlBody = UTF8_ENC.encode(
    "<BWFXML><PROJECT>DawnSurvey</PROJECT><SCENE>Ridge04</SCENE><TAKE>003</TAKE><NOTE>Clean breeze</NOTE></BWFXML>",
  );
  const cueBody = concatBytes(
    u32le(1),
    u32le(1),
    u32le(1200),
    UTF8_ENC.encode("data"),
    u32le(0),
    u32le(0),
    u32le(1200),
  );
  const lablSub = riffChunk("labl", concatBytes(u32le(1), UTF8_ENC.encode("Bird onset\0")));
  const adtlList = riffChunk("LIST", concatBytes(UTF8_ENC.encode("adtl"), lablSub));
  const infoList = riffChunk(
    "LIST",
    concatBytes(
      UTF8_ENC.encode("INFO"),
      riffChunk("ICMT", UTF8_ENC.encode("Recorded at 48kHz 32f GPS_PPS\0")),
    ),
  );
  const dataBody = new Uint8Array(samples * 2 * 4);

  const chunks = concatBytes(
    riffChunk("fmt ", fmtBody),
    riffChunk("bext", bextBody),
    riffChunk("iXML", ixmlBody),
    riffChunk("cue ", cueBody),
    adtlList,
    infoList,
    riffChunk("data", dataBody),
  );
  return concatBytes(UTF8_ENC.encode("RIFF"), u32le(4 + chunks.byteLength), UTF8_ENC.encode("WAVE"), chunks);
}

function makeRf64Wav(sr = 96000, samples = 9600): Uint8Array {
  const fmtBody = concatBytes(u16le(1), u16le(1), u32le(sr), u32le(sr * 3), u16le(3), u16le(24));
  const dataLen = BigInt(samples * 3);
  const ds64Body = concatBytes(u64le(4n + 36n + 24n + 8n + dataLen), u64le(dataLen), u64le(BigInt(samples)), u32le(0));
  const dataChunk = concatBytes(UTF8_ENC.encode("data"), u32le(0xffffffff), new Uint8Array(samples * 3));
  const body = concatBytes(riffChunk("ds64", ds64Body), riffChunk("fmt ", fmtBody), dataChunk);
  return concatBytes(UTF8_ENC.encode("RF64"), u32le(0xffffffff), UTF8_ENC.encode("WAVE"), body);
}

function makeMinimalFlac(sr = 44100, channels = 2, bps = 24, totalSamples = 44100): Uint8Array {
  const streaminfo = new Uint8Array(34);
  const sv = new DataView(streaminfo.buffer);
  sv.setUint16(0, 4096, false);
  sv.setUint16(2, 4096, false);
  const bits =
    ((BigInt(sr) & 0xfffffn) << 44n) |
    ((BigInt(channels - 1) & 0x7n) << 41n) |
    ((BigInt(bps - 1) & 0x1fn) << 36n) |
    (BigInt(totalSamples) & 0xfffffffffn);
  sv.setBigUint64(10, bits, false);
  const md5 = new Uint8Array([
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
  ]);
  streaminfo.set(md5, 18);

  const flacBlock = (btype: number, payload: Uint8Array, last: boolean): Uint8Array => {
    const hdr = new Uint8Array(4);
    hdr[0] = (last ? 0x80 : 0x00) | btype;
    hdr[1] = (payload.byteLength >>> 16) & 0xff;
    hdr[2] = (payload.byteLength >>> 8) & 0xff;
    hdr[3] = payload.byteLength & 0xff;
    return concatBytes(hdr, payload);
  };

  const vendor = UTF8_ENC.encode("auditum-test-flac");
  const comment = UTF8_ENC.encode("TITLE=River Study");
  const vcPayload = concatBytes(u32le(vendor.byteLength), vendor, u32le(1), u32le(comment.byteLength), comment);
  return concatBytes(
    UTF8_ENC.encode("fLaC"),
    flacBlock(0, streaminfo, false),
    flacBlock(3, new Uint8Array(18), false),
    flacBlock(4, vcPayload, true),
    new Uint8Array([0xff, 0xf8, 0x00, 0x00]),
  );
}

test("AUDITUM_VERSION is 0.3.0 and sync SHA-256 matches WebCrypto SHA-256", async () => {
  assert.equal(AUDITUM_VERSION, "0.3.0");
  for (const sample of ["", "abc", LISTENING_MD, "x".repeat(55), "y".repeat(56), "z".repeat(1024)]) {
    const bytes = UTF8_ENC.encode(sample);
    assert.equal(sha256BytesSync(bytes), await sha256Hex(bytes));
  }
});

test("policy Markdown compiler grammars, commitment_spans, and Gate 1 input window checks", async () => {
  const compiled = await compileListeningMarkdown(LISTENING_MD);
  const pol = compiled.policy;
  assert.equal(pol.schema, "auditum.policy/1");
  assert.equal(pol.policy_id, "covenant:quiet-night-v1");
  assert.equal(pol.source_grammar, "listening-controls-v1");
  const rawBytes = UTF8_ENC.encode(LISTENING_MD);
  assert.equal(pol.source_document_sha256, await sha256Hex(rawBytes));
  assert.equal(compiled.policy_profile_sha256, await policyProfileSha256(pol));

  // Personal prose MUST NOT appear in compiled policy JSON
  const polJson = canonicalizeJcs(pol);
  assert.equal(polJson.includes("Personal narrative"), false);
  assert.equal(polJson.includes("Trailing personal reflection"), false);
  assert.equal(pol.commitment_spans?.length, 2);
  for (const span of pol.commitment_spans!) {
    const slice = rawBytes.subarray(span.start_byte, span.end_byte);
    assert.equal(await sha256Hex(slice), span.sha256);
  }

  // auditum-policy-v1 JSON fence
  const jsonMd =
    '# Brief\n\n```auditum-policy-v1\n{"policy_id":"inst:brief-2","constraints":{"forbidden_extractions":["inline_audio"]}}\n```\n';
  const comp2 = await compileListeningMarkdown(jsonMd);
  assert.equal(comp2.policy.source_grammar, "auditum-policy-v1");
  assert.deepEqual(comp2.policy.constraints.forbidden_extractions, ["inline_audio"]);
  assert.equal(comp2.policy.commitment_spans?.length, 1);

  // Missing or duplicate fences rejected
  await assert.rejects(() => compileListeningMarkdown("# Just prose, no fence\n"), {
    code: AUDITUM_ERRORS.POLICY_VIOLATION,
  });
  await assert.rejects(
    () => compileListeningMarkdown("```auditum-policy-v1\n{}\n```\n```listening-controls-v1\n{}\n```\n"),
    { code: AUDITUM_ERRORS.POLICY_VIOLATION },
  );

  // Gate 1 input window checks (overnight quiet_hours_utc wrap 22..6, max_window_ms, speech)
  const enforcer = new PolicyEnforcer([compiled]);
  assert.equal(
    enforcer.checkInputWindow({
      occurredAt: "2026-12-28T12:00:00Z",
      durationMs: 1000,
      speechDetected: false,
    }).allowed,
    true,
  );
  const qNight = enforcer.checkInputWindow({
    occurredAt: "2026-12-28T23:30:00Z",
    durationMs: 1000,
    speechDetected: false,
  });
  assert.equal(qNight.allowed, false);
  assert.equal(qNight.violations[0]!.rule, "media_policy.quiet_hours_utc");
  assert.equal(
    enforcer.checkInputWindow({
      occurredAt: "2026-12-28T03:15:00Z",
      durationMs: 1000,
      speechDetected: false,
    }).allowed,
    false,
  );
  assert.equal(
    enforcer.checkInputWindow({
      occurredAt: "2026-12-28T12:00:00Z",
      durationMs: 8000,
      speechDetected: false,
    }).allowed,
    false,
  );
  assert.equal(
    enforcer.checkInputWindow({
      occurredAt: "2026-12-28T12:00:00Z",
      durationMs: 1000,
      speechDetected: true,
    }).allowed,
    false,
  );
});

test("policy dual-mode verification (Mode A + Mode B) and 6 negative policy vectors (neg-41..46)", async () => {
  const compiled = await compileListeningMarkdown(LISTENING_MD);
  const pol = compiled.policy;
  const sourceSha = compiled.source_document_sha256;
  const profileSha = compiled.policy_profile_sha256;

  // --- Conformant Mode A (external LISTENING.md) ---
  const encA: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    occurred_at: "2026-12-28T12:00:00Z",
    subject: "Conformant encounter",
    media_refs: ["m0"],
  };
  const gidA = (await computeLayerId(encA)).id;
  const polRefA: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gidA],
    created_at: "2026-12-28T12:00:01Z",
    authority: "steward:local",
    policy_id: pol.policy_id,
    policy_sha256: sourceSha,
    policy_profile_sha256: profileSha,
    policy_grammar: "listening-controls-v1",
    commitment_count: 2,
    rule_outcomes: [
      {
        rule_id: "media_policy.require_speech_free",
        outcome: "screened_negative",
        gate: "input",
        target_media_ids: ["m0"],
      },
    ],
    content_included: false,
  };
  const plidA = (await computeLayerId(polRefA)).id;
  const emb = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], SPACE_4D, {
    reidentificationRisk: "low",
  });
  const obsA: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [plidA],
    created_at: "2026-12-28T12:00:02Z",
    listener: { type: "model", id: "model:dsp" },
    time_basis: "unanchored",
    listening_mode: "signal-inspection",
    orientation_sha256: sourceSha,
    policy_layer_ids: [plidA],
    claim_permissions: {
      heard_allowed: false,
      measured_allowed: true,
      must_include_undetermined: true,
    },
    feature_refs: [emb.featureRef],
    tiers: [
      {
        name: "metrics",
        category: "signal_measurement",
        events: [
          { label: "rms_db", value: -18.2, unit: "dBFS", basis: "measured" },
          { label: "source_ambiguity", basis: "undetermined" },
        ],
      },
    ],
  };

  const archiveA = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1"],
    media: [{ id: "m0", status: "absent", absence_kind: "not_retained", attributed_to: "policy" }],
    layers: [encA, polRefA, obsA],
    artifacts: [{ path: emb.path, bytes: emb.bytes, mediaType: emb.featureRef.mime, role: "feature" }],
  });
  const repA = await verifyAuditumBytes(archiveA, { policies: [LISTENING_MD] });
  assert.equal(repA.valid, true, JSON.stringify(repA.errors));
  assert.equal(repA.policyConformance?.status, "conformant");
  assert.equal(repA.policyConformance?.checked_policies[0]!.mode, "external");

  // --- Conformant Mode B (self-contained policy_constraints disclosure) ---
  const extSha = "5".repeat(64);
  const encB: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T13:00:00Z",
    occurred_at: "2026-12-28T13:00:00Z",
    subject: "Self-contained Mode B capsule",
    media_refs: ["m0"],
  };
  const gidB = (await computeLayerId(encB)).id;
  const discPol = {
    schema: "auditum.disclosure/1" as const,
    audience: "auditor",
    category: "policy_constraints" as const,
    payload: pol as unknown as Record<string, unknown>,
  };
  const discPolSha = (await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(discPol))));
  const polRefB: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gidB],
    created_at: "2026-12-28T13:00:01Z",
    authority: "steward-local",
    policy_id: pol.policy_id,
    policy_sha256: sourceSha,
    policy_profile_sha256: profileSha,
    commitment_count: 2,
    rule_outcomes: [
      {
        rule_id: "require_speech_free",
        outcome: "screened_negative",
        gate: "input",
        target_media_ids: ["m0"],
      },
    ],
    disclosures: [`sha256:${discPolSha}`],
    content_included: false,
  };
  const archiveB = await packAuditum({
    projection: "thin",
    profiles: ["auditum.governance/1"],
    media: [
      {
        id: "m0",
        status: "external",
        sha256: extSha,
        bytes: 1024,
        mime: "audio/wav",
        duration_ms: 1000,
        resolvers: [`cas:sha256:${extSha}`],
      },
    ],
    layers: [encB, polRefB],
    disclosures: [discPol],
  });
  // No external policies option needed: Mode B auto-evaluates the disclosure!
  const repB = await verifyAuditumBytes(archiveB);
  assert.equal(repB.valid, true, JSON.stringify(repB.errors));
  assert.equal(repB.policyConformance?.status, "conformant");
  assert.equal(repB.policyConformance?.checked_policies[0]!.mode, "disclosure");

  // Stripping the Mode B policy_constraints disclosure keeps all public layer hashes intact!
  const projB = await projectAuditum(archiveB, {
    targetProjection: "redacted",
    authority: "steward-local",
    context: {
      destination_audience: "public",
      evaluation_time: "2026-12-28T15:00:00Z",
      public_fields_reviewed: true,
    },
    stripAudiences: ["auditor"],
    stripMedia: true,
  });
  const repBRed = await verifyAuditumBytes(projB.bytes, { policies: [LISTENING_MD] });
  assert.equal(repBRed.valid, true, JSON.stringify(repBRed.errors));
  assert.equal(projB.strippedDisclosureIds.length, 1);
  assert.equal(repBRed.layers?.has(gidB), true);

  // Custody policy enforcement (require_signed_governance + require_timestamps)
  const custodyPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"custody-strict","constraints":{"custody_policy":{"require_signed_governance":true,"require_timestamps":true}}}\n```\n',
  );
  const repCuFail = await verifyAuditumBytes(archiveB, { policies: [custodyPol] });
  assert.equal(repCuFail.valid, false);
  assert.equal(repCuFail.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);

  // Helper to build a base encounter + policy_ref for neg-41..46
  async function basePair(subject: string) {
    const enc: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      occurred_at: "2026-12-28T12:00:00Z",
      subject,
    };
    const gid = (await computeLayerId(enc)).id;
    const pref: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      subtype: "policy_ref",
      parent_ids: [gid],
      created_at: "2026-12-28T12:00:01Z",
      authority: "steward",
      policy_id: pol.policy_id,
      policy_sha256: sourceSha,
      rule_outcomes: [{ rule_id: "require_speech_free", outcome: "screened_negative", gate: "input" }],
      content_included: false,
    };
    const plid = (await computeLayerId(pref)).id;
    return { enc, gid, pref, plid };
  }

  // --- neg-41: Forbidden extraction (speech_transcript) ---
  {
    const { enc, pref, plid } = await basePair("neg41");
    const arc = await packAuditum({
      projection: "absent",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        enc,
        pref,
        {
          schema: "auditum.layer/1",
          kind: "observation",
          parent_ids: [plid],
          created_at: "2026-12-28T12:00:02Z",
          listener: { type: "model", id: "m:asr" },
          time_basis: "unanchored",
          listening_mode: "signal-inspection",
          policy_layer_ids: [plid],
          tiers: [
            {
              name: "speech_transcript",
              category: "voice_speech",
              events: [
                { label: "utterance", value: "hello world", basis: "inferred" },
                { label: "limit", basis: "undetermined" },
              ],
            },
          ],
        },
      ],
    });
    const r = await verifyAuditumBytes(arc, { policies: [compiled] });
    assert.equal(r.valid, false);
    assert.equal(r.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);
  }

  // --- neg-42: Feature re-ID risk ceiling exceeded ---
  {
    const { enc, pref, plid } = await basePair("neg42");
    const hi = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], SPACE_4D, {
      reidentificationRisk: "high",
    });
    const arc = await packAuditum({
      projection: "absent",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        enc,
        pref,
        {
          schema: "auditum.layer/1",
          kind: "observation",
          parent_ids: [plid],
          created_at: "2026-12-28T12:00:02Z",
          listener: { type: "model", id: "m:emb" },
          time_basis: "unanchored",
          listening_mode: "signal-inspection",
          policy_layer_ids: [plid],
          feature_refs: [hi.featureRef],
          tiers: [{ name: "t", events: [{ label: "u", basis: "undetermined" }] }],
        },
      ],
      artifacts: [{ path: hi.path, bytes: hi.bytes, mediaType: hi.featureRef.mime, role: "feature" }],
    });
    const r = await verifyAuditumBytes(arc, { policies: [compiled] });
    assert.equal(r.valid, false);
    assert.equal(r.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);
  }

  // --- neg-43: Claim-basis ceiling violated (heard_allowed: false vs basis: observed) ---
  {
    const { enc, pref, plid } = await basePair("neg43");
    const arc = await packAuditum({
      projection: "absent",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        enc,
        pref,
        {
          schema: "auditum.layer/1",
          kind: "observation",
          parent_ids: [plid],
          created_at: "2026-12-28T12:00:02Z",
          listener: { type: "model", id: "m:1" },
          time_basis: "unanchored",
          listening_mode: "signal-inspection",
          policy_layer_ids: [plid],
          tiers: [
            {
              name: "t",
              events: [
                { label: "rain", basis: "observed" },
                { label: "u", basis: "undetermined" },
              ],
            },
          ],
        },
      ],
    });
    const r = await verifyAuditumBytes(arc, { policies: [compiled] });
    assert.equal(r.valid, false);
    assert.equal(r.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);
  }

  // --- neg-44: Media retention violated (embedded media forbidden by allowed_statuses) ---
  {
    const wav = makePcmWav();
    const wavSha = await sha256Hex(wav);
    const wavPath = `media/sha256/${wavSha}.wav`;
    const enc: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      occurred_at: "2026-12-28T12:00:00Z",
      subject: "neg44",
      media_refs: ["m0"],
    };
    const gid = (await computeLayerId(enc)).id;
    const pref: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      subtype: "policy_ref",
      parent_ids: [gid],
      created_at: "2026-12-28T12:00:01Z",
      authority: "steward",
      policy_id: pol.policy_id,
      policy_sha256: sourceSha,
      rule_outcomes: [{ rule_id: "require_speech_free", outcome: "screened_negative", gate: "input" }],
      content_included: false,
    };
    const arc = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [{ id: "m0", status: "embedded", sha256: wavSha, bytes: wav.byteLength, mime: "audio/wav", path: wavPath }],
      mediaFiles: { [wavPath]: wav },
      layers: [enc, pref],
    });
    const r = await verifyAuditumBytes(arc, { policies: [compiled] });
    assert.equal(r.valid, false);
    assert.equal(r.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);
  }

  // --- neg-45: Non-ancestor policy_layer_ids (sibling branch) ---
  {
    const { enc, gid, pref, plid } = await basePair("neg45");
    await assert.rejects(
      () =>
        packAuditum({
          projection: "absent",
          profiles: ["auditum.governance/1"],
          media: [],
          layers: [
            enc,
            pref,
            {
              schema: "auditum.layer/1",
              kind: "observation",
              parent_ids: [gid], // sibling of plid, NOT descendant!
              created_at: "2026-12-28T12:00:02Z",
              listener: { type: "model", id: "m:1" },
              time_basis: "unanchored",
              policy_layer_ids: [plid],
              tiers: [],
            },
          ],
        }),
      { code: AUDITUM_ERRORS.POLICY_VIOLATION },
    );
  }

  // --- neg-46: orientation_sha256 != ancestor policy_ref.policy_sha256 ---
  {
    const { enc, pref, plid } = await basePair("neg46");
    await assert.rejects(
      () =>
        packAuditum({
          projection: "absent",
          profiles: ["auditum.governance/1"],
          media: [],
          layers: [
            enc,
            pref,
            {
              schema: "auditum.layer/1",
              kind: "observation",
              parent_ids: [plid],
              created_at: "2026-12-28T12:00:02Z",
              listener: { type: "model", id: "m:1" },
              time_basis: "unanchored",
              policy_layer_ids: [plid],
              orientation_sha256: "f".repeat(64),
              tiers: [],
            },
          ],
        }),
      { code: AUDITUM_ERRORS.POLICY_VIOLATION },
    );
  }
});

test("all 11 tensor dtypes, all 8 multimodal representation_class modalities, binary_code, and static SVG", async () => {
  const cases: Array<[NumericTensorDtype, number[], unknown[]]> = [
    ["float16", [2, 2], [[0.5, -1.0], [2.0, 0.25]]],
    ["float32", [3], [0.125, -0.5, 1.5]],
    ["float64", [2], [1.234567890123, -9.87654321]],
    ["complex64", [2], [[1.0, -2.0], { real: 0.5, imag: 0.25 }]],
    ["complex128", [1, 2], [[[1.0, 2.0], [-3.0, 4.0]]]],
    ["int8", [3], [-128, 0, 127]],
    ["uint8", [3], [0, 128, 255]],
    ["int16", [2], [-32768, 32767]],
    ["uint16", [2], [0, 65535]],
    ["int32", [2], [-100000, 100000]],
    ["uint32", [2], [0, 4000000000]],
  ];
  for (const [dtype, shape, vals] of cases) {
    const raw = encodeTensor(vals, shape, dtype);
    assert.equal(raw.byteLength, expectedTensorBytes(shape, dtype));
    const decoded = decodeTensor(raw, shape, dtype);
    assert.equal(decoded.length, shape[0]);
  }

  // Preflight overflow/limit guard, NaN/Inf, float16 overflow
  assert.throws(() => expectedTensorBytes([10000, 10000, 100], "float32", 1024), {
    code: AUDITUM_ERRORS.LIMIT_EXCEEDED,
  });
  const nanBuf = new Uint8Array(8);
  const nanView = new DataView(nanBuf.buffer);
  nanView.setFloat32(0, 1.0, true);
  nanView.setFloat32(4, Number.NaN, true);
  assert.throws(() => decodeTensor(nanBuf, [2], "float32"), {
    code: AUDITUM_ERRORS.INVALID_LAYER,
  });
  assert.throws(() => encodeTensor([70000], [1], "float16"), {
    code: AUDITUM_ERRORS.INVALID_LAYER,
  });

  // All 8 multimodal representation_class modalities inside a verified archive
  const wav = makePcmWav();
  const wavSha = await sha256Hex(wav);
  const wavPath = `media/sha256/${wavSha}.wav`;
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "All 8 multimodal non-text representations",
    media_refs: ["m0"],
  };
  const gid = (await computeLayerId(enc)).id;

  const emb3d = encodeTensor(Array(8).fill(0.5), [2, 2, 2], "float16");
  const stftC64 = encodeTensor(Array(4).fill([0.1, 0.2]), [2, 2], "complex64");
  const svgOk = UTF8_ENC.encode(
    '<svg xmlns="http://www.w3.org/2000/svg" width="100" height="40"><rect width="100" height="40" fill="#111"/></svg>',
  );
  const codecU16 = encodeTensor([10, 20, 30, 40], [2, 2], "uint16");
  const bcodeBin = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
  const bcodeHex = UTF8_ENC.encode("0102030405060708");
  const midiBytes = new Uint8Array([0x4d, 0x54, 0x68, 0x64, 0, 0, 0, 6, 0, 0, 0, 1, 1, 0xe0]);
  const doaF32 = encodeTensor([0.0, 0.5, 0.0, 1.0], [1, 1, 4], "float32");
  const dspJson = UTF8_ENC.encode('{"lufs":-16.4,"peak_dbfs":-1.2}');

  const [sEmb, sStft, sSvg, sCod, sBin, sHex, sMid, sDoa, sDsp] = await Promise.all([
    sha256Hex(emb3d),
    sha256Hex(stftC64),
    sha256Hex(svgOk),
    sha256Hex(codecU16),
    sha256Hex(bcodeBin),
    sha256Hex(bcodeHex),
    sha256Hex(midiBytes),
    sha256Hex(doaF32),
    sha256Hex(dspJson),
  ]);

  const obs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gid],
    created_at: "2026-12-28T14:00:01Z",
    listener: { type: "model", id: "model:multimodal" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    feature_refs: [
      {
        sha256: sEmb,
        mime: "application/octet-stream",
        kind: "framed_embedding",
        dtype: "float16",
        representation_class: "embedding",
        reconstructability: "non_invertible_summary",
        tensor: { shape: [2, 2, 2], axes: ["time", "freq", "dim"], layout: "c_contiguous_le" },
      },
      {
        sha256: sStft,
        mime: "application/octet-stream",
        kind: "complex_stft",
        dtype: "complex64",
        representation_class: "spectral_tensor",
        reconstructability: "reconstructable_spectral",
        source_media_ref: "m0",
        source_media_sha256: wavSha,
        tensor: { shape: [2, 2], axes: ["time", "freq"], layout: "c_contiguous_le" },
        spectral: {
          transform: "stft",
          sample_rate_hz: 16000,
          window_samples: 512,
          hop_samples: 256,
          phase_preserved: true,
        },
      },
      {
        sha256: sSvg,
        mime: "image/svg+xml",
        kind: "waveform_svg",
        representation_class: "visual_representation",
        reconstructability: "non_invertible_summary",
        visual: { visual_kind: "waveform", width_px: 100, height_px: 40, static_svg_verified: true },
      },
      {
        sha256: sCod,
        mime: "application/octet-stream",
        kind: "rvq_tokens",
        dtype: "uint16",
        representation_class: "codec_tokens",
        reconstructability: "invertible_codec_tokens",
        source_media_ref: "m0",
        source_media_sha256: wavSha,
        tensor: { shape: [2, 2], axes: ["codebook", "frame"] },
        codec_space: {
          codec_id: "test/rvq-24khz",
          frame_rate_hz: 50,
          n_codebooks: 2,
          active_codebooks: [0, 1],
          latent_kind: "discrete_rvq",
          decoder_available_publicly: true,
        },
      },
      {
        sha256: sBin,
        mime: "application/octet-stream",
        kind: "listening_bitfield",
        dtype: "binary",
        representation_class: "binary_code",
        reconstructability: "non_invertible_summary",
        binary_code: {
          grammar_id: "state-code/1",
          encoding: "raw_binary",
          record_stride_bytes: 8,
          executable: false,
          bitfield_layout: [{ name: "vad_flag", bit_offset: 0, bit_width: 1 }],
        },
      },
      {
        sha256: sHex,
        mime: "text/plain",
        kind: "listening_hex",
        dtype: "hex",
        representation_class: "binary_code",
        reconstructability: "non_invertible_summary",
        binary_code: {
          grammar_id: "state-code/1",
          encoding: "hex_utf8",
          record_stride_bytes: 8,
          executable: false,
        },
      },
      {
        sha256: sMid,
        mime: "audio/midi",
        kind: "midi_score",
        representation_class: "symbolic_stream",
        reconstructability: "non_invertible_summary",
        symbolic: { notation: "midi", time_unit: "ticks", ppq: 480, tempo_bpm: 120 },
      },
      {
        sha256: sDoa,
        mime: "application/octet-stream",
        kind: "doa_track",
        dtype: "float32",
        representation_class: "spatial_stream",
        reconstructability: "non_invertible_summary",
        tensor: { shape: [1, 1, 4], axes: ["object", "frame", "xyzw"] },
        spatial: { format: "doa_trajectory", coordinate_frame: "cartesian_xyz" },
      },
      {
        sha256: sDsp,
        mime: "application/json",
        kind: "dsp_summary",
        dtype: "json",
        representation_class: "structured_json",
      },
    ],
    tiers: [],
  };

  const arc = await packAuditum({
    projection: "full",
    media: [{ id: "m0", status: "embedded", sha256: wavSha, bytes: wav.byteLength, mime: "audio/wav", path: wavPath }],
    mediaFiles: { [wavPath]: wav },
    layers: [enc, obs],
    artifacts: [
      { path: `features/sha256/${sEmb}.f16`, bytes: emb3d, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${sStft}.c64`, bytes: stftC64, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${sSvg}.svg`, bytes: svgOk, mediaType: "image/svg+xml", role: "feature" },
      { path: `features/sha256/${sCod}.u16`, bytes: codecU16, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${sBin}.bin`, bytes: bcodeBin, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${sHex}.hex`, bytes: bcodeHex, mediaType: "text/plain", role: "feature" },
      { path: `features/sha256/${sMid}.mid`, bytes: midiBytes, mediaType: "audio/midi", role: "feature" },
      { path: `features/sha256/${sDoa}.f32`, bytes: doaF32, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${sDsp}.json`, bytes: dspJson, mediaType: "application/json", role: "feature" },
    ],
  });
  const vr = await verifyAuditumBytes(arc);
  assert.equal(vr.valid, true, JSON.stringify(vr.errors));

  // Malicious SVGs MUST be rejected
  for (const badSvg of [
    '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg" onload="evil()"/>',
    '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div/></foreignObject></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#106;avascript:alert(1)"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://evil.example/a.png"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><style>@import url("https://evil.example/x.css");</style></svg>',
    '<!DOCTYPE svg [<!ENTITY xxe "boom">]><svg xmlns="http://www.w3.org/2000/svg"/>',
  ]) {
    assert.throws(() => validateStaticSvg(UTF8_ENC.encode(badSvg)), {
      code: AUDITUM_ERRORS.INVALID_LAYER,
    });
  }

  // Bad binary_code stride / uppercase hex rejected
  assert.throws(
    () =>
      validateBinaryCodeBytes(new Uint8Array(5), {
        encoding: "raw_binary",
        record_stride_bytes: 4,
        executable: false,
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateBinaryCodeBytes(UTF8_ENC.encode("ABCD"), {
        encoding: "hex_utf8",
        executable: false,
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
});

test("5-state Reconstructability Gate: self-contradictions, export gate, projection, and Forgetting Cascade", async () => {
  // 1. Self-contradiction rejections
  for (const badRef of [
    {
      sha256: "a".repeat(64),
      mime: "application/octet-stream",
      kind: "stft",
      dtype: "complex64",
      reconstructability: "non_invertible_summary",
    },
    {
      sha256: "a".repeat(64),
      mime: "application/octet-stream",
      kind: "stft",
      dtype: "float32",
      reconstructability: "low_res_spectral",
      spectral: { transform: "stft", sample_rate_hz: 16000, phase_preserved: true },
    },
    {
      sha256: "a".repeat(64),
      mime: "application/octet-stream",
      kind: "codec",
      dtype: "uint16",
      representation_class: "codec_tokens",
      reconstructability: "non_invertible_summary",
      codec_space: {
        codec_id: "public/dac",
        frame_rate_hz: 50,
        n_codebooks: 4,
        decoder_available_publicly: true,
      },
    },
    {
      sha256: "a".repeat(64),
      mime: "application/octet-stream",
      kind: "mel",
      dtype: "float16",
      representation_class: "spectral_tensor",
      reconstructability: "non_invertible_summary",
      spectral: {
        transform: "log_mel",
        sample_rate_hz: 16000,
        hop_samples: 320, // 20ms <= 30ms
        n_bins: 64,       // >= 32
        phase_preserved: false,
      },
    },
  ]) {
    assert.throws(() => validateFeatureReconstructability(badRef as Record<string, unknown>), {
      code: AUDITUM_ERRORS.INVALID_LAYER,
    });
  }

  // 2. Export gate + stripUnreleasedMedia + Forgetting Cascade
  const wav = makePcmWav();
  const wavSha = await sha256Hex(wav);
  const wavPath = `media/sha256/${wavSha}.wav`;
  const codecRaw = encodeTensor([1, 2, 3, 4], [2, 2], "uint16");
  const codecSha = await sha256Hex(codecRaw);
  const emb = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], SPACE_4D);
  const embSha = emb.featureRef.sha256;

  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Reconstructability gate test",
    media_refs: ["m0"],
  };
  const gid = (await computeLayerId(enc)).id;
  const obs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gid],
    created_at: "2026-12-28T14:00:01Z",
    listener: { type: "model", id: "model:enc" },
    time_basis: "media_offset_ms",
    media_ref: "m0",
    feature_refs: [
      emb.featureRef,
      {
        sha256: codecSha,
        mime: "application/octet-stream",
        kind: "rvq_tokens",
        dtype: "uint16",
        representation_class: "codec_tokens",
        reconstructability: "invertible_codec_tokens",
        source_media_ref: "m0",
        source_media_sha256: wavSha,
        tensor: { shape: [2, 2] },
        codec_space: {
          codec_id: "test/rvq",
          frame_rate_hz: 50,
          n_codebooks: 2,
          decoder_available_publicly: true,
        },
      },
    ],
    tiers: [],
  };

  const fullArc = await packAuditum({
    projection: "full",
    media: [{ id: "m0", status: "embedded", sha256: wavSha, bytes: wav.byteLength, mime: "audio/wav", path: wavPath }],
    mediaFiles: { [wavPath]: wav },
    layers: [enc, obs],
    artifacts: [
      { path: emb.path, bytes: emb.bytes, mediaType: "application/octet-stream", role: "feature" },
      { path: `features/sha256/${codecSha}.u16`, bytes: codecRaw, mediaType: "application/octet-stream", role: "feature" },
    ],
  });

  const ctx = {
    destination_audience: "public",
    evaluation_time: "2026-12-28T15:00:00Z",
    public_fields_reviewed: true,
    approved_feature: [embSha, codecSha],
  };

  // Without media_release: authorizeExport MUST refuse even when codecSha is in approved_feature
  await assert.rejects(() => authorizeExport(fullArc, ctx), {
    code: AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
  });

  // projectAuditum(..., { stripUnreleasedMedia: true }) strips BOTH audio and codec tokens, keeping 1D embedding
  const projected = await projectAuditum(fullArc, {
    targetProjection: "redacted",
    authority: "recon-gate",
    context: ctx,
    stripUnreleasedMedia: true,
  });
  assert.equal((await verifyAuditumBytes(projected.bytes)).valid, true);
  assert.equal(projected.strippedFeatureSha256.includes(codecSha), true);
  assert.equal(projected.strippedFeatureSha256.includes(embSha), false);
  assert.equal(Object.hasOwn(projected.manifest.entries, emb.path), true);
  assert.equal(Object.hasOwn(projected.manifest.entries, `features/sha256/${codecSha}.u16`), false);

  // Forgetting Cascade: pruning media auto-cascades bound reconstructable feature into pruned_feature_sha256
  const forgotten = await forgetAuditum(fullArc, {
    prunedMediaSha256: [wavSha],
    authority: "owner-withdraw",
    reason: "withdrawn consent",
  });
  assert.equal((await verifyAuditumBytes(forgotten.bytes)).valid, true);
  assert.equal(forgotten.prunedFeatureSha256.includes(codecSha), true);
  assert.equal(Object.hasOwn(forgotten.manifest.entries, `features/sha256/${codecSha}.u16`), false);
  assert.equal(Object.hasOwn(forgotten.manifest.entries, emb.path), true);

  // Disabling cascade leaves surviving reconstructable feature bound to forgotten media -> MUST fail!
  await assert.rejects(
    () =>
      forgetAuditum(fullArc, {
        prunedMediaSha256: [wavSha],
        cascadeReconstructableFeatures: false,
        authority: "owner-withdraw",
        reason: "attempted incomplete forget",
      }),
    { code: AUDITUM_ERRORS.FORGETTING_INVALID },
  );

  // low_res_spectral requires allow_low_res_spectral: true in authorizeExport
  const lrsRaw = encodeTensor([10, 20, 30, 40], [2, 2], "uint8");
  const lrsSha = await sha256Hex(lrsRaw);
  const lrsEnc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Low-res spectral gate",
  };
  const lrsGid = (await computeLayerId(lrsEnc)).id;
  const lrsArc = await packAuditum({
    projection: "absent",
    media: [],
    layers: [
      lrsEnc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [lrsGid],
        created_at: "2026-12-28T14:00:01Z",
        listener: { type: "model", id: "model:spec" },
        time_basis: "unanchored",
        feature_refs: [
          {
            sha256: lrsSha,
            mime: "application/octet-stream",
            kind: "coarse_mel",
            dtype: "uint8",
            representation_class: "spectral_tensor",
            reconstructability: "low_res_spectral",
            tensor: { shape: [2, 2], axes: ["time", "mel"] },
            spectral: {
              transform: "mel",
              sample_rate_hz: 16000,
              hop_samples: 1600,
              n_bins: 2,
              phase_preserved: false,
            },
          },
        ],
        tiers: [],
      },
    ],
    artifacts: [{ path: `features/sha256/${lrsSha}.u8`, bytes: lrsRaw, mediaType: "application/octet-stream", role: "feature" }],
  });
  const lrsCtx = {
    destination_audience: "public",
    evaluation_time: "2026-12-28T15:00:00Z",
    public_fields_reviewed: true,
    approved_feature: [lrsSha],
  };
  await assert.rejects(() => authorizeExport(lrsArc, lrsCtx), {
    code: AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
  });
  assert.equal(await authorizeExport(lrsArc, { ...lrsCtx, allow_low_res_spectral: true }), true);
});

test("acoulogical modes, route_decision, tier.feature_ref_sha256, and ear_swarm causal DAG", async () => {
  const dspRaw = UTF8_ENC.encode('{"centroid_hz":1420}');
  const dspSha = await sha256Hex(dspRaw);
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Acoulogical ensemble encounter",
  };
  const gid = (await computeLayerId(enc)).id;

  const obs1: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gid],
    created_at: "2026-12-28T14:00:01Z",
    listener: { type: "model", id: "m:dsp", role: "signal_inspector" },
    time_basis: "unanchored",
    mode_frame: {
      family: "signal_material_machine",
      mode_id: "signal-inspection",
      submodes: ["spectral-envelope"],
      role: "primary",
      causal_situation: "acousmatic_unidentified",
      tradition: "spectral-dsp",
    },
    sonic_register: "machine_signal",
    auditory_scales: ["micro", "event"],
    clock_domain: "audio_buffer",
    evidence_level: "instrument_measured",
    apparatus: {
      name: "stft-analyzer",
      substrate: "dsp_deterministic",
      known_blind_spots: ["below 20 Hz infrasound"],
    },
    claim_permissions: {
      heard_allowed: false,
      measured_allowed: true,
      must_include_undetermined: true,
    },
    feature_refs: [{ sha256: dspSha, mime: "application/json", kind: "dsp_stats", dtype: "json" }],
    tiers: [
      {
        name: "centroid",
        category: "signal_measurement",
        submode: "spectral-envelope",
        auditory_scale: "micro",
        feature_ref_sha256: dspSha,
        events: [{ label: "centroid_hz", value: 1420, basis: "measured" }],
      },
      {
        name: "limits",
        category: "undetermined_limits",
        events: [{ label: "source_cause", basis: "undetermined" }],
      },
    ],
  };
  const obs1Id = (await computeLayerId(obs1)).id;

  const rd: RouteDecisionLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "route_decision",
    parent_ids: [obs1Id],
    created_at: "2026-12-28T14:00:02Z",
    authority: "router:acoulogy",
    gate: "vocal_privacy_gate",
    outcome: "abstain",
    subject: "human_voice_identification",
    reason: "Abstaining from identity inference under acousmatic boundary",
    mode_chain: ["signal-inspection", "sovereign"],
    claim_permissions: { heard_allowed: false, inferred_allowed: false },
    content_included: false,
  };
  const rdId = (await computeLayerId(rd)).id;

  const obs2: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [rdId],
    created_at: "2026-12-28T14:00:03Z",
    listener: { type: "ensemble", id: "ens:listening-swarm" },
    time_basis: "unanchored",
    mode_frame: {
      family: "perceptual_morphological",
      mode_id: "acoulogical-object",
      role: "comparative",
      causal_situation: "acousmatic_contextual",
    },
    tiers: [{ name: "morph", category: "spectral_morphology", events: [{ label: "grain", basis: "interpreted" }] }],
    ext: {
      "auditum.acoulogy/1": {
        schema: "auditum.acoulogy/1",
        clocks: [{ clock_id: "c0", domain: "audio_buffer", rate_hz: 48000 }],
        apertures: [{ kind: "frequency_band", range_hz: [20, 20000], blind_spots: ["sub-20Hz"] }],
        mediations: {
          transduction: "condenser capsule",
          encoding_compression: "24-bit lossless PCM",
          segmentation_windowing: "2048-sample Hann window",
          representation_projection: "centroid summary",
          interface_playback: "studio monitors",
          institutional_governance: "acousmatic privacy rule",
        },
        risks: {
          causal_overreach: { level: "medium", note: "acousmatic clip" },
          vococentrism: { level: "low" },
          anthropocentrism: { level: "low" },
          false_consensus: { level: "low" },
          reidentification_privacy: { level: "low" },
          machinic_hallucination: { level: "medium" },
        },
        morphology: { mass: "complex", dynamic_profile: "sustained", grain: "fine" },
        figurative: { present: false },
        ergo_auditory: { feedback_loop: false },
        ensemble: {
          kind: "ear_swarm",
          participant_layer_ids: [obs1Id, rdId],
          influence_edges: [{ from_layer_id: obs1Id, to_layer_id: rdId, relation: "routed_to" }],
          permissions_preserved: true,
          disagreements_preserved: true,
          dissolution_rule: "Dissolve after single encounter synthesis",
        },
        cross_scale_relations: [{ from_scale: "micro", to_scale: "event", relation: "aggregates_into" }],
        human_projections: [
          {
            kind: "spectrogram_tile",
            source_feature_sha256: dspSha,
            transform_description: "Log-frequency magnitude rendering",
            not_direct_human_hearing: true,
          },
        ],
      },
    },
  };

  const arc = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1", "auditum.acoulogy/1"],
    media: [],
    layers: [enc, obs1, rd, obs2],
    artifacts: [{ path: `features/sha256/${dspSha}.json`, bytes: dspRaw, mediaType: "application/json", role: "feature" }],
  });
  assert.equal((await verifyAuditumBytes(arc)).valid, true);

  // Reject must_include_undetermined without undetermined event or tier
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        media: [],
        layers: [
          enc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gid],
            created_at: "2026-12-28T14:00:05Z",
            listener: { type: "model", id: "m:strict" },
            time_basis: "unanchored",
            claim_permissions: { must_include_undetermined: true },
            tiers: [{ name: "t", category: "signal_measurement", events: [{ label: "x", basis: "measured" }] }],
          },
        ],
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // Reject unknown tier.feature_ref_sha256
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        media: [],
        layers: [
          enc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gid],
            created_at: "2026-12-28T14:00:05Z",
            listener: { type: "model", id: "m:badf" },
            time_basis: "unanchored",
            tiers: [{ name: "t", feature_ref_sha256: "9".repeat(64), events: [] }],
          },
        ],
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // Reject reversed ear_swarm causal edge (rdId -> obs1Id)
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        profiles: ["auditum.governance/1", "auditum.acoulogy/1"],
        media: [],
        layers: [
          enc,
          obs1,
          rd,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [rdId],
            created_at: "2026-12-28T14:00:06Z",
            listener: { type: "ensemble", id: "ens:bad-swarm" },
            time_basis: "unanchored",
            tiers: [],
            ext: {
              "auditum.acoulogy/1": {
                ensemble: {
                  kind: "ear_swarm",
                  participant_layer_ids: [obs1Id, rdId],
                  influence_edges: [{ from_layer_id: rdId, to_layer_id: obs1Id, relation: "informed_by" }],
                  permissions_preserved: true,
                  disagreements_preserved: true,
                },
              },
            },
          },
        ],
        artifacts: [{ path: `features/sha256/${dspSha}.json`, bytes: dspRaw, mediaType: "application/json", role: "feature" }],
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
});

test("pure Uint8Array audio prober, legal/archival fields, multi-media sidecars, hierarchical collections, and citations", async () => {
  // 1. Pure Uint8Array RIFF/BWF/RF64/FLAC header probing
  const bwf = makeBwfFloat32Wav();
  const pBwf = probeAudioHeaders(bwf);
  assert.equal(pBwf.sample_rate_hz, 48000);
  assert.equal(pBwf.channels, 2);
  assert.equal(pBwf.bit_depth, 32);
  assert.equal(pBwf.sample_format, "ieee_float");
  assert.equal(pBwf.time_reference_samples, 1440000);
  assert.equal(pBwf.bwf?.originator, "FieldRecorder-X1");
  assert.equal(pBwf.ixml?.project, "DawnSurvey");
  assert.equal(pBwf.cues?.[0]?.sample_offset, 1200);
  assert.equal(pBwf.cues?.[0]?.label, "Bird onset");
  assert.equal(pBwf.info_comments?.ICMT?.includes("GPS_PPS"), true);

  const rf64 = makeRf64Wav();
  const pRf64 = probeAudioHeaders(rf64);
  assert.equal(pRf64.format, "rf64");
  assert.equal(pRf64.sample_rate_hz, 96000);
  assert.equal(pRf64.bit_depth, 24);
  assert.equal(pRf64.total_samples, 9600);

  const flac = makeMinimalFlac();
  const pFlac = probeAudioHeaders(flac);
  assert.equal(pFlac.format, "flac");
  assert.equal(pFlac.sample_rate_hz, 44100);
  assert.equal(pFlac.channels, 2);
  assert.equal(pFlac.bit_depth, 24);
  assert.equal(pFlac.seektable_present, true);
  assert.equal(pFlac.vorbis_comments?.TITLE, "River Study");
  assert.equal(pFlac.audio_md5, "0123456789abcdef0123456789abcdef");

  // 2. Evidentiary: actor.role, media_sample, preserves_timeline_of, redacted_ranges_ms, timestamps[]
  const kp = await generateEd25519KeyPair();
  const bwfSha = await sha256Hex(bwf);
  const flacSha = await sha256Hex(flac);
  const bwfPath = `media/sha256/${bwfSha}.wav`;
  const flacPath = `media/sha256/${flacSha}.flac`;

  const encCourt: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "Public hearing audio exhibit",
    media_refs: ["m0", "m1"],
    capture_apparatus: {
      device: "CourtConsole-A",
      sample_rate_hz: 48000,
      channels: 2,
      bit_depth: 32,
      sample_format: "ieee_float",
      clock_source: "gps_pps",
    },
  };
  const gCourt = (await computeLayerId(encCourt)).id;
  const obsCourt: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gCourt],
    created_at: "2026-12-28T14:00:01Z",
    listener: { type: "human", id: "human:reporter-1", role: "court_reporter" },
    time_basis: "media_sample",
    media_ref: "m0",
    tiers: [
      {
        name: "verbatim_markers",
        events: [{ label: "sidebar_start", start_sample: 480, end_sample: 2400, basis: "observed" }],
      },
    ],
  };
  const obsCourtInfo = await computeLayerId(obsCourt);
  const obsSig = await signLayerBytes(obsCourtInfo.bytes, kp.privateKey, kp.publicKey, {
    signedAt: "2026-12-28T14:00:01Z",
    purpose: "authorship",
    timestamps: [
      {
        standard: "rfc3161",
        digest_alg: "sha256",
        target: "layer",
        token_b64: "MIIBFAKEBASE64TIMESTAMPTOKEN==",
        tsa_uri: "https://tsa.example.org/rfc3161",
      },
    ],
  });
  const derivCourt: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "derivation",
    parent_ids: [obsCourtInfo.id],
    created_at: "2026-12-28T14:00:02Z",
    operation: "mute_sidebar_exhibit",
    reversibility: "irreversible",
    new_subject: false,
    input_media_refs: ["m0"],
    output_media_refs: ["m1"],
    preserves_timeline_of: "m0",
    redacted_ranges_ms: [
      {
        start_ms: 10,
        end_ms: 50,
        absence_kind: "unavailable",
        attributed_to: "court:seal-order-12",
        reason: "Attorney-client sidebar muted in public exhibit",
      },
    ],
  };
  const courtArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [
      { id: "m0", status: "embedded", sha256: bwfSha, bytes: bwf.byteLength, mime: "audio/wav", path: bwfPath, role: "preservation_master", time_reference_samples: 1440000 },
      { id: "m1", status: "embedded", sha256: flacSha, bytes: flac.byteLength, mime: "audio/flac", path: flacPath, role: "access_proxy", seektable_present: true },
    ],
    mediaFiles: { [bwfPath]: bwf, [flacPath]: flac },
    layers: [encCourt, obsCourt, derivCourt],
    signatures: [obsSig.signature],
  });
  assert.equal((await verifyAuditumBytes(courtArc)).valid, true);

  // Reject reversed start_sample/end_sample & reversed redacted_ranges_ms
  const encSingleM0: AuditumLayer = { ...encCourt, media_refs: ["m0"] };
  const gSingleM0 = (await computeLayerId(encSingleM0)).id;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "full",
        media: [{ id: "m0", status: "embedded", sha256: bwfSha, bytes: bwf.byteLength, mime: "audio/wav", path: bwfPath }],
        mediaFiles: { [bwfPath]: bwf },
        layers: [
          encSingleM0,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [gSingleM0],
            created_at: "2026-12-28T14:00:01Z",
            listener: { type: "human", id: "h" },
            time_basis: "media_sample",
            media_ref: "m0",
            tiers: [{ name: "t", events: [{ label: "bad", start_sample: 500, end_sample: 100 }] }],
          },
        ],
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  const encSimple: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T14:00:00Z",
    subject: "s",
  };
  const gSimple = (await computeLayerId(encSimple)).id;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        media: [],
        layers: [
          encSimple,
          {
            schema: "auditum.layer/1",
            kind: "derivation",
            parent_ids: [gSimple],
            created_at: "2026-12-28T14:00:01Z",
            operation: "bad_mute",
            reversibility: "irreversible",
            new_subject: false,
            redacted_ranges_ms: [{ start_ms: 100, end_ms: 20, absence_kind: "unavailable", attributed_to: "court" }],
          },
        ],
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // 3. Institutional multi-media sidecar from manifest + multi-media materializeSidecar
  const instSidecar = await createSidecarFromManifest(
    [
      {
        id: "m0",
        sha256: bwfSha,
        bytes: bwf.byteLength,
        mime: "audio/wav",
        role: "preservation_master",
        time_reference_samples: 1440000,
        sample_rate_hz: 48000,
        channels: 2,
      },
      {
        id: "m1",
        sha256: flacSha,
        bytes: flac.byteLength,
        mime: "audio/flac",
        role: "access_proxy",
        seektable_present: true,
      },
    ],
    {
      subject: "Institutional vault item with master + proxy",
      policyRef: { policy_id: "vault:open-access", policy_sha256: "2".repeat(64) },
      signingKey: { privateKey: kp.privateKey, publicKey: kp.publicKey },
    },
  );
  const repInst = await verifyAuditumBytes(instSidecar.bytes);
  assert.equal(repInst.valid, true, JSON.stringify(repInst.errors));
  assert.equal(repInst.signatures?.length, 2);
  assert.deepEqual(
    instSidecar.manifest.media.map((m) => m.role),
    ["preservation_master", "access_proxy"],
  );

  const materialized = await materializeSidecar(instSidecar.bytes, { m0: bwf, m1: flac });
  const unpackedMat = await unpackAuditum(materialized);
  assert.equal(unpackedMat.manifest.projection, "full");
  assert.equal(unpackedMat.manifest.media.every((m) => m.status === "embedded"), true);

  // 4. Hierarchical auditum.collection/1 (child_collections + empty members[] + bound detached signature)
  const hierColUnsigned: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "archive:root-2026",
    collection_kind: "corpus",
    title: "2026 Institutional Sound Archive",
    created_at: "2026-12-28T00:00:00Z",
    orientation_sha256: "3".repeat(64),
    policy_ref: { policy_id: "vault:policy", policy_sha256: "3".repeat(64), content_included: false },
    child_collections: [
      {
        collection_id: "archive:2026-q1",
        sha256: "4".repeat(64),
        member_count: 1250,
        resolver_uri: "https://archive.example.org/collections/2026-q1.json",
        relative_path: "shards/2026-q1.collection.json",
      },
    ],
    members: [],
  };
  const { collection: hierCol } = await signCollectionEd25519(
    hierColUnsigned,
    kp.privateKey,
    kp.publicKey,
    { signedAt: "2026-12-28T00:00:01Z", purpose: "authorship" },
  );
  assert.equal(validateCollection(hierCol).collection_id, "archive:root-2026");
  assert.equal(await verifyCollectionSignature(hierCol), true);

  // Without child_collections, empty members[] MUST fail
  const { child_collections: _drop, ...badEmptyCol } = hierColUnsigned;
  assert.throws(() => validateCollection(badEmptyCol), { code: AUDITUM_ERRORS.INVALID_MANIFEST });
  // Unsafe child resolver URI rejected
  assert.throws(
    () =>
      validateCollection({
        ...hierColUnsigned,
        child_collections: [{ collection_id: "bad", resolver_uri: "https://127.0.0.1/x.json" }],
      }),
    { code: AUDITUM_ERRORS.INVALID_MANIFEST },
  );
  // Tampered collection signature fingerprint rejected
  assert.throws(
    () =>
      validateCollection({
        ...hierCol,
        signature: { ...hierCol.signature!, key_fingerprint: "0".repeat(16) },
      }),
    { code: AUDITUM_ERRORS.INVALID_SIGNATURE },
  );
  // Unrelated observation layer signature attached to collection MUST be rejected
  assert.throws(
    () => validateCollection({ ...hierColUnsigned, signature: obsSig.signature }),
    { code: AUDITUM_ERRORS.INVALID_SIGNATURE },
  );

  // 5. Normative persistent citation URN
  const urn = formatAuditumCitation(instSidecar.genesisId, {
    layerId: obsCourtInfo.id,
    mediaId: "m0",
    timeRangeMs: [1250, 4500.5],
    sampleRange: [480, 2400],
  });
  assert.equal(
    urn,
    `urn:auditum:${instSidecar.genesisId};layer=${obsCourtInfo.id};media=m0;t=1250-4500.5;s=480-2400`,
  );
  const parsedUrn = parseAuditumCitation(urn);
  assert.equal(parsedUrn.genesis_id, instSidecar.genesisId);
  assert.equal(parsedUrn.layer_id, obsCourtInfo.id);
  assert.equal(parsedUrn.media_id, "m0");
  assert.deepEqual(parsedUrn.time_range_ms, [1250, 4500.5]);
  assert.deepEqual(parsedUrn.sample_range, [480, 2400]);
  assert.throws(() => parseAuditumCitation(`urn:auditum:${instSidecar.genesisId};t=500-100`), {
    code: AUDITUM_ERRORS.INVALID_MANIFEST,
  });
});

test("cross-language byte-for-byte parity with Python reference codec (policy, tensors, citations)", async () => {
  const gid = `sha256:${"a".repeat(64)}` as Sha256Ref;
  const lid = `sha256:${"b".repeat(64)}` as Sha256Ref;

  const tsPolicy = await compileListeningMarkdown(LISTENING_MD);
  const tsF16 = encodeTensor([0.0, -0.0, 0.5, -1.0, 65504, 6.103515625e-5, 5.960464477539063e-8, 3.14159265], [2, 4], "float16");
  const tsF32 = encodeTensor([0.125, -0.5, 1.5, -3.25], [2, 2], "float32");
  const tsF64 = encodeTensor([1.234567890123, -9.87654321], [2], "float64");
  const tsC64 = encodeTensor([[1.0, -2.0], [0.5, 0.25]], [2], "complex64");
  const tsC128 = encodeTensor([[[1.0, 2.0], [-3.0, 4.0]]], [1, 2], "complex128");
  const tsI8 = encodeTensor([-128, 0, 127], [3], "int8");
  const tsU8 = encodeTensor([0, 128, 255], [3], "uint8");
  const tsI16 = encodeTensor([-32768, 32767], [2], "int16");
  const tsU16 = encodeTensor([0, 65535], [2], "uint16");
  const tsI32 = encodeTensor([-100000, 100000], [2], "int32");
  const tsU32 = encodeTensor([0, 4000000000], [2], "uint32");
  const tsUrn = formatAuditumCitation(gid, {
    layerId: lid,
    mediaId: "m0",
    timeRangeMs: [1250, 4500.5],
    sampleRange: [480, 2400],
  });

  const pyScript = `
import json, sys
sys.path.insert(0, sys.argv[1])
import auditum as a

md = sys.stdin.read()
comp = a.compile_listening_markdown(md)
out = {
  "policy_profile_sha256": comp["policy_profile_sha256"],
  "source_document_sha256": comp["source_document_sha256"],
  "policy_jcs": a.canonicalize(comp["policy"]),
  "f16": a.encode_tensor([0.0, -0.0, 0.5, -1.0, 65504, 6.103515625e-5, 5.960464477539063e-8, 3.14159265], [2, 4], "float16").hex(),
  "f32": a.encode_tensor([0.125, -0.5, 1.5, -3.25], [2, 2], "float32").hex(),
  "f64": a.encode_tensor([1.234567890123, -9.87654321], [2], "float64").hex(),
  "c64": a.encode_tensor([(1.0, -2.0), (0.5, 0.25)], [2], "complex64").hex(),
  "c128": a.encode_tensor([[(1.0, 2.0), (-3.0, 4.0)]], [1, 2], "complex128").hex(),
  "i8": a.encode_tensor([-128, 0, 127], [3], "int8").hex(),
  "u8": a.encode_tensor([0, 128, 255], [3], "uint8").hex(),
  "i16": a.encode_tensor([-32768, 32767], [2], "int16").hex(),
  "u16": a.encode_tensor([0, 65535], [2], "uint16").hex(),
  "i32": a.encode_tensor([-100000, 100000], [2], "int32").hex(),
  "u32": a.encode_tensor([0, 4000000000], [2], "uint32").hex(),
  "urn": a.format_auditum_citation(${JSON.stringify(gid)}, layer_id=${JSON.stringify(lid)}, media_id="m0", time_range_ms=(1250, 4500.5), sample_range=(480, 2400)),
}
print(json.dumps(out))
`;

  const pyOut = JSON.parse(
    execFileSync(PYTHON_BIN, ["-c", pyScript, PY_SRC_DIR], {
      input: LISTENING_MD,
      encoding: "utf-8",
    }),
  ) as Record<string, string>;

  assert.equal(tsPolicy.source_document_sha256, pyOut.source_document_sha256);
  assert.equal(canonicalizeJcs(tsPolicy.policy), pyOut.policy_jcs);
  assert.equal(tsPolicy.policy_profile_sha256, pyOut.policy_profile_sha256);

  assert.equal(bytesToHex(tsF16), pyOut.f16);
  assert.equal(bytesToHex(tsF32), pyOut.f32);
  assert.equal(bytesToHex(tsF64), pyOut.f64);
  assert.equal(bytesToHex(tsC64), pyOut.c64);
  assert.equal(bytesToHex(tsC128), pyOut.c128);
  assert.equal(bytesToHex(tsI8), pyOut.i8);
  assert.equal(bytesToHex(tsU8), pyOut.u8);
  assert.equal(bytesToHex(tsI16), pyOut.i16);
  assert.equal(bytesToHex(tsU16), pyOut.u16);
  assert.equal(bytesToHex(tsI32), pyOut.i32);
  assert.equal(bytesToHex(tsU32), pyOut.u32);
  assert.equal(tsUrn, pyOut.urn);
});

test("bidirectional TS<->Python draft3 archive interop and edge-case coverage", async () => {
  // 1. Build a rich v1.0-draft3 archive in TS and verify it with Python auditum.verify(..., policies=[...])
  const compiled = await compileListeningMarkdown(LISTENING_MD);
  const pol = compiled.policy;
  const kp = await generateEd25519KeyPair();

  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    occurred_at: "2026-12-28T12:00:00Z",
    subject: "TS-to-Python v1.0-draft3 interop archive",
  };
  const gid = (await computeLayerId(enc)).id;
  const pref: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gid],
    created_at: "2026-12-28T12:00:01Z",
    authority: "steward:interop",
    policy_id: pol.policy_id,
    policy_sha256: compiled.source_document_sha256,
    policy_profile_sha256: compiled.policy_profile_sha256,
    policy_grammar: "listening-controls-v1",
    commitment_count: 2,
    rule_outcomes: [
      {
        rule_id: "media_policy.require_speech_free",
        outcome: "screened_negative",
        gate: "input",
      },
    ],
    content_included: false,
  };
  const prefInfo = await computeLayerId(pref);
  const prefSig = await signLayerBytes(prefInfo.bytes, kp.privateKey, kp.publicKey, {
    signedAt: "2026-12-28T12:00:01Z",
    purpose: "governance",
    timestamps: [
      {
        standard: "rfc3161",
        digest_alg: "sha256",
        target: "layer",
        token_b64: "MIIBFAKEBASE64TIMESTAMPTOKEN==",
      },
    ],
  });
  const svgLocalRef = UTF8_ENC.encode(
    '<svg xmlns="http://www.w3.org/2000/svg"><defs><linearGradient id="g1"/></defs><rect fill="url(#g1)" width="10" height="10"/></svg>',
  );
  const svgSha = await sha256Hex(svgLocalRef);
  const obs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [prefInfo.id],
    created_at: "2026-12-28T12:00:02Z",
    listener: { type: "model", id: "model:ts-dsp", role: "analyzer" },
    time_basis: "unanchored",
    listening_mode: "signal-inspection",
    orientation_sha256: compiled.source_document_sha256,
    policy_layer_ids: [prefInfo.id],
    claim_permissions: { heard_allowed: false, measured_allowed: true, must_include_undetermined: true },
    feature_refs: [
      {
        sha256: svgSha,
        mime: "image/svg+xml",
        kind: "waveform_svg",
        representation_class: "visual_representation",
        reconstructability: "non_invertible_summary",
        reidentification_risk: "low",
        visual: { visual_kind: "waveform", width_px: 10, height_px: 10, static_svg_verified: true },
      },
    ],
    tiers: [
      {
        name: "limits",
        category: "undetermined_limits",
        feature_ref_sha256: svgSha,
        events: [{ label: "unverified_source", basis: "undetermined" }],
      },
    ],
  };
  const rd: RouteDecisionLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "route_decision",
    parent_ids: [(await computeLayerId(obs)).id],
    created_at: "2026-12-28T12:00:03Z",
    authority: "steward:interop",
    policy_layer_id: prefInfo.id,
    policy_sha256: compiled.source_document_sha256,
    gate: "export_gate",
    outcome: "proceed",
    subject: "interop_summary",
    reason: "Passed policy checks",
    content_included: false,
  };
  const tsArchive = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [enc, pref, obs, rd],
    signatures: [prefSig.signature],
    artifacts: [{ path: `features/sha256/${svgSha}.svg`, bytes: svgLocalRef, mediaType: "image/svg+xml", role: "feature" }],
  });

  // Verify TS-produced archive with TS and with Python
  const tsCheck = await verifyAuditumBytes(tsArchive, { policies: [LISTENING_MD] });
  assert.equal(tsCheck.valid, true, JSON.stringify(tsCheck.errors));
  assert.equal(tsCheck.policyConformance?.status, "conformant");

  const pyVerifyScript = `
import base64, json, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import auditum as a

payload = json.loads(sys.stdin.read())
raw = base64.b64decode(payload["archive_b64"])
md = payload["md"]
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "ts_interop.auditum"
    p.write_bytes(raw)
    rep = a.verify(p, policies=[md], verify_signatures=a.has_crypto())
    print(json.dumps({"ok": rep.ok, "errors": [e.to_dict() for e in rep.errors], "policy_status": rep.policy_conformance["status"] if rep.policy_conformance else None, "sigs": rep.signatures_verified, "has_crypto": a.has_crypto()}))
`;
  let bin = "";
  for (let i = 0; i < tsArchive.byteLength; i++) bin += String.fromCharCode(tsArchive[i]!);
  const pyRep = JSON.parse(
    execFileSync(PYTHON_BIN, ["-c", pyVerifyScript, PY_SRC_DIR], {
      input: JSON.stringify({ archive_b64: btoa(bin), md: LISTENING_MD }),
      encoding: "utf-8",
    }),
  ) as { ok: boolean; errors: unknown[]; policy_status: string; sigs: number; has_crypto: boolean };
  assert.equal(pyRep.ok, true, JSON.stringify(pyRep.errors));
  assert.equal(pyRep.policy_status, "conformant");
  if (pyRep.has_crypto) {
    assert.equal(pyRep.sigs, 1);
  }

  // 2. PolicyEnforcer.checkLayer & checkArchive directly
  const enforcer = new PolicyEnforcer([LISTENING_MD]);
  assert.equal(enforcer.checkLayer(obs).length, 0);
  const archiveReport = await enforcer.checkArchive(
    tsCheck.manifest!,
    tsCheck.layers!,
    tsCheck.disclosures!,
    tsCheck.signatures!.map((s) => s.signature),
    { verifiedTargets: tsCheck.verifiedTargets },
  );
  assert.equal(archiveReport.status, "conformant");

  // 3. Reconstructable feature bound to ephemeral_local media -> AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
  const c64 = encodeTensor([[1, 2]], [1], "complex64");
  const c64Sha = await sha256Hex(c64);
  const ephEnc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Ephemeral media reconstructable leak",
    media_refs: ["m0"],
  };
  const ephGid = (await computeLayerId(ephEnc)).id;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "full",
        media: [{ id: "m0", status: "ephemeral_local", absence_kind: "not_retained", attributed_to: "host" }],
        layers: [
          ephEnc,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [ephGid],
            created_at: "2026-12-28T12:00:01Z",
            listener: { type: "model", id: "m:stft" },
            time_basis: "unanchored",
            media_ref: "m0",
            feature_refs: [
              {
                sha256: c64Sha,
                mime: "application/octet-stream",
                kind: "stft",
                dtype: "complex64",
                reconstructability: "reconstructable_spectral",
                tensor: { shape: [1] },
              },
            ],
            tiers: [],
          },
        ],
        artifacts: [{ path: `features/sha256/${c64Sha}.c64`, bytes: c64, mediaType: "application/octet-stream", role: "feature" }],
      }),
    { code: AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT },
  );

  // 4. low_res_spectral bound to withheld media in absent projection requires waive_withheld_low_res_spectral
  const lrsRaw = encodeTensor([1, 2, 3, 4], [2, 2], "uint8");
  const lrsSha = await sha256Hex(lrsRaw);
  const whEnc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Withheld low-res",
    media_refs: ["m0"],
  };
  const whGid = (await computeLayerId(whEnc)).id;
  const whArc = await packAuditum({
    projection: "absent",
    media: [{ id: "m0", status: "withheld", absence_kind: "refused", attributed_to: "steward" }],
    layers: [
      whEnc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [whGid],
        created_at: "2026-12-28T12:00:01Z",
        listener: { type: "model", id: "model:spec" },
        time_basis: "unanchored",
        media_ref: "m0",
        feature_refs: [
          {
            sha256: lrsSha,
            mime: "application/octet-stream",
            kind: "coarse_mel",
            dtype: "uint8",
            representation_class: "spectral_tensor",
            reconstructability: "low_res_spectral",
            tensor: { shape: [2, 2], axes: ["time", "mel"] },
          },
        ],
        tiers: [],
      },
    ],
    artifacts: [{ path: `features/sha256/${lrsSha}.u8`, bytes: lrsRaw, mediaType: "application/octet-stream", role: "feature" }],
  });
  const baseWhCtx = {
    destination_audience: "public",
    evaluation_time: "2026-12-28T15:00:00Z",
    public_fields_reviewed: true,
    approved_feature: [lrsSha],
    allow_low_res_spectral: true,
  };
  await assert.rejects(() => authorizeExport(whArc, baseWhCtx), {
    code: AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
  });
  assert.equal(
    await authorizeExport(whArc, { ...baseWhCtx, waive_withheld_low_res_spectral: true }),
    true,
  );

  // 5. Static SVG local fragment url(#g1) passes, BOM & non-svg root fail; citation edge cases
  validateStaticSvg(svgLocalRef);
  assert.throws(() => validateStaticSvg(concatBytes(new Uint8Array([0xef, 0xbb, 0xbf]), svgLocalRef)), {
    code: AUDITUM_ERRORS.INVALID_LAYER,
  });
  assert.throws(() => validateStaticSvg(UTF8_ENC.encode("<html/>")), {
    code: AUDITUM_ERRORS.INVALID_LAYER,
  });
  assert.throws(() => parseAuditumCitation(`urn:auditum:${gid};media=m0;media=m1`), {
    code: AUDITUM_ERRORS.INVALID_MANIFEST,
  });
  assert.throws(() => parseAuditumCitation(`urn:auditum:${gid};unknown=1`), {
    code: AUDITUM_ERRORS.INVALID_MANIFEST,
  });
  assert.throws(() => parseAuditumCitation(`urn:auditum:${gid};s=100-10`), {
    code: AUDITUM_ERRORS.INVALID_MANIFEST,
  });
});

// ============================================================================
// Astra Audit Regressions (#1..#7, #9..#11, #13..#15, Low 1) + Parity + Demos
// ============================================================================

test("Audit #1 & #2: strict policy binding, 5-state verdict, and governing constraints on export/projection", async () => {
  const polA = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:a","constraints":{"redaction_policy":{"allowed_projections":["full"],"denied_audiences":["public"]}}}\n```\n',
  );
  const polB = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:b","constraints":{"redaction_policy":{"allowed_projections":["absent","redacted","full"]}}}\n```\n',
  );
  const polC = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:unreferenced","constraints":{}}\n```\n',
  );

  // 1a. 5-state verdict: partial (1 bound Mode B + 1 unverified external policy_ref)
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T10:00:00Z",
    subject: "Partial policy verdict fixture",
    media_refs: [],
  };
  const gid = (await computeLayerId(enc)).id;
  const discA = {
    schema: "auditum.disclosure/1" as const,
    audience: "research",
    category: "policy_constraints" as const,
    payload: polA.policy as unknown as Record<string, unknown>,
  };
  const discASha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(discA)));
  const prefA: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gid],
    created_at: "2026-12-28T10:00:01Z",
    authority: "steward",
    policy_id: polA.policy_id,
    policy_sha256: polA.source_document_sha256,
    policy_profile_sha256: polA.policy_profile_sha256,
    disclosures: [`sha256:${discASha}`],
    content_included: false,
  };
  const prefB: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gid],
    created_at: "2026-12-28T10:00:02Z",
    authority: "steward",
    policy_id: polB.policy_id,
    policy_sha256: polB.source_document_sha256,
    policy_profile_sha256: polB.policy_profile_sha256,
    content_included: false,
  };
  const partialArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [enc, prefA, prefB],
    disclosures: [discA],
  });
  const repPartial = await verifyAuditumBytes(partialArc);
  assert.equal(repPartial.valid, true, JSON.stringify(repPartial.errors));
  assert.equal(repPartial.policyConformance?.status, "partial");
  assert.equal(repPartial.policyConformance?.checked_policies.length, 1);
  assert.equal(repPartial.policyConformance?.unverified_external_policies.length, 1);

  // Supplying polB upgrades partial -> conformant!
  const repConf = await verifyAuditumBytes(partialArc, { policies: [polB] });
  assert.equal(repConf.valid, true, JSON.stringify(repConf.errors));
  assert.equal(repConf.policyConformance?.status, "conformant");
  assert.equal(repConf.policyConformance?.checked_policies.length, 2);

  // Supplying unmatched polC -> non_conformant (AUDITUM_E_POLICY_VIOLATION)
  const repUnmatched = await verifyAuditumBytes(partialArc, { policies: [polC] });
  assert.equal(repUnmatched.valid, false);
  assert.equal(repUnmatched.policyConformance?.status, "non_conformant");
  assert.equal(repUnmatched.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);

  // 1b. Only external unverified policy_ref -> status === "unverified_external_policy"
  const unvArc = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [enc, prefB],
  });
  const repUnv = await verifyAuditumBytes(unvArc);
  assert.equal(repUnv.valid, true);
  assert.equal(repUnv.policyConformance?.status, "unverified_external_policy");

  // 1c. Unbound policy_constraints disclosure (attached to non-policy_ref layer) -> non_conformant
  const unboundInput = {
    projection: "full" as const,
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [
      enc,
      {
        schema: "auditum.layer/1" as const,
        kind: "annotation" as const,
        parent_ids: [gid],
        created_at: "2026-12-28T10:00:01Z",
        annotation_type: "curatorial" as const,
        target_layer_ids: [gid],
        disclosures: [`sha256:${discASha}` as Sha256Ref],
      },
      { ...prefA, disclosures: undefined },
    ],
    disclosures: [discA],
  };
  await assert.rejects(() => packAuditum(unboundInput), { code: AUDITUM_ERRORS.POLICY_VIOLATION });
  const unboundBuilt = await buildAuditumEntries(unboundInput);
  const repUnbound = await verifyAuditumEntries(unboundBuilt.entries);
  assert.equal(repUnbound.valid, false);
  assert.equal(repUnbound.policyConformance?.status, "non_conformant");
  assert.equal(repUnbound.errors[0]!.code, AUDITUM_ERRORS.POLICY_VIOLATION);

  // 1d. Zero policy_ref layers -> evaluatePolicyConformance returns status === "none"
  const bareArc = await packAuditum({ projection: "absent", media: [], layers: [enc] });
  const bareRep = await verifyAuditumBytes(bareArc);
  const nonePc = await evaluatePolicyConformance(
    bareRep.manifest!,
    bareRep.layers!,
    new Map(),
    [],
  );
  assert.equal(nonePc.status, "none");

  // 2a. authorizeExport MUST enforce governing Mode B denied_audiences=["public"]
  await assert.rejects(
    () =>
      authorizeExport(partialArc, {
        destination_audience: "public",
        evaluation_time: "2026-12-28T15:00:00Z",
        public_fields_reviewed: true,
        approved_disclosure: [discASha],
      }),
    { code: AUDITUM_ERRORS.POLICY_VIOLATION },
  );

  // 2b. projectAuditum MUST preserve Mode B allowed_projections=["full"] even when stripping all disclosures!
  await assert.rejects(
    () =>
      projectAuditum(partialArc, {
        targetProjection: "redacted",
        authority: "steward",
        stripAllDisclosures: true,
        context: {
          destination_audience: "research",
          evaluation_time: "2026-12-28T15:00:00Z",
          public_fields_reviewed: true,
        },
      }),
    { code: AUDITUM_ERRORS.POLICY_VIOLATION },
  );

  // 2c. projectAuditum MUST reject destination_audience="public" under Mode B denied_audiences=["public"]
  await assert.rejects(
    () =>
      projectAuditum(partialArc, {
        targetProjection: "full",
        authority: "steward",
        context: {
          destination_audience: "public",
          evaluation_time: "2026-12-28T15:00:00Z",
          public_fields_reviewed: true,
          approved_disclosure: [discASha],
        },
      }),
    { code: AUDITUM_ERRORS.POLICY_VIOLATION },
  );
});

test("Audit #3 & #4: contradictory feature metadata and digest-only withheld low_res_spectral waiver", async () => {
  // #3a. complex64 ALWAYS >= reconstructable_spectral, even if representation_class=structured_json or embedding_space set
  assert.equal(
    effectiveReconstructability({
      dtype: "complex64",
      representation_class: "structured_json",
      mime: "application/json",
    }),
    "reconstructable_spectral",
  );
  assert.equal(
    effectiveReconstructability({
      dtype: "complex128",
      embedding_space: SPACE_4D,
      mime: "application/octet-stream",
    }),
    "reconstructable_spectral",
  );

  // #3b. structured_json rejects numeric/complex dtype or non-JSON MIME
  assert.throws(
    () =>
      validateFeatureReconstructability({
        representation_class: "structured_json",
        dtype: "float32",
        mime: "application/json",
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateFeatureReconstructability({
        representation_class: "structured_json",
        mime: "application/octet-stream",
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // #3c. embedding_space rejects complex dtype and mismatched tensor shape
  assert.throws(
    () =>
      validateFeatureReconstructability({
        dtype: "complex64",
        mime: "application/octet-stream",
        embedding_space: SPACE_4D,
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateFeatureReconstructability({
        dtype: "float32",
        mime: "application/octet-stream",
        embedding_space: SPACE_4D,
        tensor: { shape: [10, 8], axes: ["time", "dim"] },
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // #3d. spectral_tensor cross-checks n_bins and bands_hz against tensor.shape frequency axis
  assert.throws(
    () =>
      validateFeatureReconstructability({
        representation_class: "spectral_tensor",
        dtype: "float32",
        mime: "application/octet-stream",
        tensor: { shape: [10, 64], axes: ["time", "frequency"] },
        spectral: { transform: "mel", sample_rate_hz: 16000, n_bins: 16, hop_samples: 160 },
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateFeatureReconstructability({
        representation_class: "spectral_tensor",
        dtype: "float32",
        mime: "application/octet-stream",
        tensor: { shape: [10, 64], axes: ["time", "frequency"] },
        spectral: { transform: "mel", sample_rate_hz: 16000, bands_hz: [100, 200, 300] },
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  // High-res check uses actual tensor frequency axis (64 >= 32, hop=10ms <= 30ms) even if n_bins omitted
  assert.throws(
    () =>
      validateFeatureReconstructability({
        representation_class: "spectral_tensor",
        dtype: "float32",
        mime: "application/octet-stream",
        reconstructability: "non_invertible_summary",
        tensor: { shape: [10, 64], axes: ["time", "frequency"] },
        spectral: { transform: "mel", sample_rate_hz: 16000, hop_samples: 160 },
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // #4. Digest-only source_media_sha256 binding to withheld media MUST require waive_withheld_low_res_spectral
  const withheldSha = "9".repeat(64);
  const lrsRaw = encodeTensor([1, 2, 3, 4], [2, 2], "uint8");
  const lrsSha = await sha256Hex(lrsRaw);
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Digest-only withheld low_res_spectral test",
    media_refs: ["m0"],
  };
  const gid = (await computeLayerId(enc)).id;
  const arc = await packAuditum({
    projection: "absent",
    media: [
      {
        id: "m0",
        status: "withheld",
        absence_kind: "refused",
        attributed_to: "steward",
        sha256: withheldSha,
      },
    ],
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T12:00:01Z",
        listener: { type: "model", id: "model:mel" },
        time_basis: "unanchored",
        // Deliberately NO media_ref and NO source_media_ref — ONLY source_media_sha256!
        feature_refs: [
          {
            sha256: lrsSha,
            mime: "application/octet-stream",
            kind: "coarse_mel",
            dtype: "uint8",
            representation_class: "spectral_tensor",
            reconstructability: "low_res_spectral",
            source_media_sha256: withheldSha,
            tensor: { shape: [2, 2], axes: ["time", "mel"] },
          },
        ],
        tiers: [],
      },
    ],
    artifacts: [
      { path: `features/sha256/${lrsSha}.u8`, bytes: lrsRaw, mediaType: "application/octet-stream", role: "feature" },
    ],
  });
  const baseCtx = {
    destination_audience: "public",
    evaluation_time: "2026-12-28T15:00:00Z",
    public_fields_reviewed: true,
    approved_absence_metadata: ["m0"],
    approved_feature: [lrsSha],
    allow_low_res_spectral: true,
  };
  await assert.rejects(() => authorizeExport(arc, baseCtx), {
    code: AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
  });
  assert.equal(
    await authorizeExport(arc, { ...baseCtx, waive_withheld_low_res_spectral: true }),
    true,
  );
});

test("Audit #5, #6, #7, #10: scoped speech screening, strict parser, privacy/opacity controls, sample max_window_ms, empty allowlists", async () => {
  // #6. Strict policy parser rejections
  const badPolicies = [
    '```auditum-policy-v1\npolicy_id: "p"\nforbidden_extractions: [speech_transcript\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nmedia_policy: {require_speech_free: true\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nforbidden_extractions: [speech_transcript,]\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\npolicy_id: "dup"\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nforbidden_extractions: speech_transcript\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nlistening_modes:\n  deny: music\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nforbiden_extractions:\n  - affect\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nmedia_policy:\n  max_windw_ms: 1000\n```\n',
    '```auditum-policy-v1\npolicy_id: "p"\nopacity_and_silence:\n  typo_key: true\n```\n',
  ];
  for (const md of badPolicies) {
    await assert.rejects(() => compileListeningMarkdown(md), Error, `Expected parser rejection for: ${md}`);
  }

  // #5. Scoped speech screening (gate="input", speech rule_id, target_media_ids covering every captured media!)
  const speechPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:speech","constraints":{"media_policy":{"require_speech_free":true}}}\n```\n',
  );
  // PolicyEnforcer.checkInputWindow fails closed when speechDetected is omitted!
  const enf = new PolicyEnforcer([speechPol]);
  assert.equal(enf.checkInputWindow({}).allowed, false);
  assert.equal(enf.checkInputWindow({ speechDetected: false }).allowed, true);

  const wav = makePcmWav(440, 0.05, 16000);
  const wavSha = await sha256Hex(wav);
  const wav2 = makePcmWav(880, 0.05, 16000);
  const wav2Sha = await sha256Hex(wav2);

  async function buildSpeechArc(
    outcomes: Array<{ rule_id: string; outcome: "screened_negative" | "allowed"; gate?: string; target_media_ids?: string[] }>,
    addUnrelatedRoute = false,
  ) {
    const enc: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      subject: "Speech screening test",
      media_refs: ["m0", "m1"],
    };
    const gid = (await computeLayerId(enc)).id;
    const pref: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      subtype: "policy_ref",
      parent_ids: [gid],
      created_at: "2026-12-28T12:00:01Z",
      authority: "steward",
      policy_id: speechPol.policy_id,
      policy_sha256: speechPol.source_document_sha256,
      policy_profile_sha256: speechPol.policy_profile_sha256,
      ...(outcomes.length > 0 ? { rule_outcomes: outcomes } : {}),
      content_included: false,
    };
    const pid = (await computeLayerId(pref)).id;
    const layers: AuditumLayer[] = [enc, pref];
    if (addUnrelatedRoute) {
      layers.push({
        schema: "auditum.layer/1",
        kind: "governance",
        subtype: "route_decision",
        parent_ids: [pid],
        created_at: "2026-12-28T12:00:02Z",
        authority: "steward",
        gate: "export_gate",
        outcome: "proceed",
        subject: "unrelated_route",
        reason: "Unrelated export routing decision",
        content_included: false,
      });
    }
    return packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [
        { id: "m0", status: "embedded", sha256: wavSha, bytes: wav.byteLength, mime: "audio/wav", path: `media/sha256/${wavSha}.wav`, duration_ms: 50, sample_rate_hz: 16000 },
        { id: "m1", status: "embedded", sha256: wav2Sha, bytes: wav2.byteLength, mime: "audio/wav", path: `media/sha256/${wav2Sha}.wav`, duration_ms: 50, sample_rate_hz: 16000 },
      ],
      mediaFiles: { [`media/sha256/${wavSha}.wav`]: wav, [`media/sha256/${wav2Sha}.wav`]: wav2 },
      layers,
    });
  }

  // Unrelated route_decision does NOT satisfy require_speech_free
  assert.equal((await verifyAuditumBytes(await buildSpeechArc([], true), { policies: [speechPol] })).valid, false);
  // Unrelated rule_id does NOT satisfy require_speech_free
  assert.equal(
    (await verifyAuditumBytes(await buildSpeechArc([{ rule_id: "noise_floor", outcome: "screened_negative", gate: "input", target_media_ids: ["m0", "m1"] }]), { policies: [speechPol] })).valid,
    false,
  );
  // Wrong gate does NOT satisfy require_speech_free
  assert.equal(
    (await verifyAuditumBytes(await buildSpeechArc([{ rule_id: "require_speech_free", outcome: "screened_negative", gate: "export", target_media_ids: ["m0", "m1"] }]), { policies: [speechPol] })).valid,
    false,
  );
  // Incomplete target_media_ids (missing m1) does NOT satisfy require_speech_free
  assert.equal(
    (await verifyAuditumBytes(await buildSpeechArc([{ rule_id: "require_speech_free", outcome: "screened_negative", gate: "input", target_media_ids: ["m0"] }]), { policies: [speechPol] })).valid,
    false,
  );
  // Full scoped speech screening covering both m0 and m1 PASSES!
  assert.equal(
    (await verifyAuditumBytes(await buildSpeechArc([{ rule_id: "require_speech_free", outcome: "screened_negative", gate: "input", target_media_ids: ["m0", "m1"] }]), { policies: [speechPol] })).valid,
    true,
  );

  // #7. Privacy & opacity controls: exact_location, location_coarsening_km, forbid_public_prose, untyped_prose, opacity_and_silence
  const privPol = await compileListeningMarkdown(`\`\`\`auditum-policy-v1
policy_id: "pol:privacy"
constraints:
  forbidden_extractions: [exact_location, untyped_prose]
  redaction_policy:
    forbid_public_prose: true
    location_coarsening_km: 10
  opacity_and_silence:
    require_attributed_refusal: true
    forbid_silent_omission: true
    require_policy_layer_binding: true
\`\`\`
`);
  const encLoc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Privacy test",
    media_refs: [],
  };
  const gLoc = (await computeLayerId(encLoc)).id;
  const prefLoc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gLoc],
    created_at: "2026-12-28T12:00:01Z",
    authority: "steward",
    policy_id: privPol.policy_id,
    policy_sha256: privPol.source_document_sha256,
    policy_profile_sha256: privPol.policy_profile_sha256,
    rules_applied: ["no-untyped-prose"],
    content_included: false,
  };
  const pLocId = (await computeLayerId(prefLoc)).id;

  // 7a. Public prose in observation.summary / event.notes / annotation.note STILL rejected even with no-untyped-prose!
  const proseArc = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [
      encLoc,
      prefLoc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [pLocId],
        created_at: "2026-12-28T12:00:02Z",
        listener: { type: "human", id: "h1" },
        time_basis: "unanchored",
        policy_layer_ids: [pLocId],
        summary: "Leaked public prose despite no-untyped-prose",
        tiers: [{ name: "t", events: [{ label: "ev", notes: "Also leaked" }] }],
      },
    ],
  });
  const proseRep = await verifyAuditumBytes(proseArc, { policies: [privPol] });
  assert.equal(proseRep.valid, false);
  assert.ok(proseRep.policyConformance?.violations.some((v) => v.rule === "redaction_policy.forbid_public_prose"));
  assert.ok(proseRep.policyConformance?.violations.some((v) => v.rule === "forbidden_extractions.untyped_prose"));

  // 7b. Un-coarsened location disclosure rejected; coarsened (>=10km, <=2 decimals) accepted!
  const rawLocDisc = {
    schema: "auditum.disclosure/1" as const,
    audience: "research",
    category: "location" as const,
    payload: { lat: 6.2442, lon: -75.5812 },
  };
  const rawLocSha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(rawLocDisc)));
  const badLocArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [encLoc, { ...prefLoc, disclosures: [`sha256:${rawLocSha}`] }],
    disclosures: [rawLocDisc],
  });
  assert.equal((await verifyAuditumBytes(badLocArc, { policies: [privPol] })).valid, false);

  const coarseLocDisc = {
    schema: "auditum.disclosure/1" as const,
    audience: "research",
    category: "location" as const,
    payload: { lat: 6.2, lon: -75.6, coarsened: true, coarsening_km: 15 },
  };
  const coarseLocSha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(coarseLocDisc)));
  const goodLocArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [encLoc, { ...prefLoc, disclosures: [`sha256:${coarseLocSha}`] }],
    disclosures: [coarseLocDisc],
  });
  assert.equal((await verifyAuditumBytes(goodLocArc, { policies: [privPol] })).valid, true);

  // 7c. opacity_and_silence: unaccounted omission in redacted archive (forbid_silent_omission),
  // missing policy_layer_ids (require_policy_layer_binding), withheld without refusal (require_attributed_refusal)
  const encOp: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Opacity controls test",
    media_refs: ["m0"],
  };
  const gOp = (await computeLayerId(encOp)).id;
  const prefOp: AuditumLayer = { ...prefLoc, parent_ids: [gOp] };
  const pOpId = (await computeLayerId(prefOp)).id;
  const opacityBadArc = await packAuditum({
    projection: "absent",
    profiles: ["auditum.governance/1"],
    media: [{ id: "m0", status: "absent", absence_kind: "unavailable", attributed_to: "steward" }],
    layers: [
      encOp,
      prefOp,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [pOpId],
        created_at: "2026-12-28T12:00:02Z",
        listener: { type: "human", id: "h1" },
        time_basis: "unanchored",
        // Missing policy_layer_ids -> violates require_policy_layer_binding
        tiers: [{ name: "t", events: [{ label: "redacted_slot", value_status: "withheld", absence_reason: "policy" }] }],
      },
    ],
  });
  const opRep = await verifyAuditumBytes(opacityBadArc, { policies: [privPol] });
  assert.equal(opRep.valid, false);
  const opRules = new Set(opRep.policyConformance?.violations.map((v) => v.rule));
  assert.ok(opRules.has("opacity_and_silence.forbid_silent_omission"));
  assert.ok(opRules.has("opacity_and_silence.require_policy_layer_binding"));
  assert.ok(opRules.has("opacity_and_silence.require_attributed_refusal"));
  // Direct PolicyEnforcer.checkLayer also catches missing absence_reason on non-known value_status
  const privEnf = new PolicyEnforcer([privPol]);
  assert.ok(
    privEnf
      .checkLayer({
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [pOpId],
        created_at: "2026-12-28T12:00:02Z",
        listener: { type: "human", id: "h1" },
        time_basis: "unanchored",
        tiers: [{ name: "t", events: [{ label: "silent_slot", value_status: "withheld" }] }],
      })
      .some((v) => v.rule === "opacity_and_silence.forbid_silent_omission"),
  );

  // #10a. Sample-based max_window_ms (on input_rendition AND media_sample events; fails closed without sample_rate_hz)
  const winPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:win","constraints":{"media_policy":{"max_window_ms":100}}}\n```\n',
  );
  const winEnf = new PolicyEnforcer([winPol]);
  // 8000 samples at 16000 Hz = 500ms > 100ms -> violation
  const overSampleObs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gLoc],
    created_at: "2026-12-28T12:00:02Z",
    listener: { type: "model", id: "m1" },
    time_basis: "media_sample",
    input_rendition: { sample_rate_hz: 16000, start_sample: 0, end_sample: 8000 },
    tiers: [{ name: "t", events: [{ label: "ev", start_sample: 0, end_sample: 4000 }] }],
  };
  assert.ok(winEnf.checkLayer(overSampleObs).some((v) => v.rule === "media_policy.max_window_ms"));
  // Missing sample_rate_hz -> fails closed!
  const noSrObs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gLoc],
    created_at: "2026-12-28T12:00:02Z",
    listener: { type: "model", id: "m1" },
    time_basis: "media_sample",
    input_rendition: { start_sample: 0, end_sample: 100 },
    tiers: [],
  };
  assert.ok(winEnf.checkLayer(noSrObs).some((v) => v.rule === "media_policy.max_window_ms"));
  // 800 samples at 16000 Hz = 50ms <= 100ms -> OK
  const okSampleObs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [gLoc],
    created_at: "2026-12-28T12:00:02Z",
    listener: { type: "model", id: "m1" },
    time_basis: "media_sample",
    input_rendition: { sample_rate_hz: 16000, start_sample: 0, end_sample: 800 },
    tiers: [{ name: "t", events: [{ label: "ev", start_sample: 0, end_sample: 800 }] }],
  };
  assert.equal(winEnf.checkLayer(okSampleObs).length, 0);

  // #10b. Explicit empty [] allowlists MUST deny ALL across all 5 allowlists!
  const emptyAllowPol = await compileListeningMarkdown(`\`\`\`auditum-policy-v1
policy_id: "pol:deny-all"
constraints:
  listening_modes:
    allow: []
  media_policy:
    allowed_statuses: []
  feature_policy:
    allowed_embedding_spaces_sha256: []
  redaction_policy:
    allowed_projections: []
    allowed_audiences: []
\`\`\`
`);
  const emb4 = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], SPACE_4D);
  const discAud = {
    schema: "auditum.disclosure/1" as const,
    audience: "research",
    category: "private_note" as const,
    payload: { ok: true },
  };
  const discAudSha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(discAud)));
  const prefDeny: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [gLoc],
    created_at: "2026-12-28T12:00:01Z",
    authority: "steward",
    policy_id: emptyAllowPol.policy_id,
    policy_sha256: emptyAllowPol.source_document_sha256,
    policy_profile_sha256: emptyAllowPol.policy_profile_sha256,
    disclosures: [`sha256:${discAudSha}`],
    content_included: false,
  };
  const prefDenyId = (await computeLayerId(prefDeny)).id;
  const denyAllArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [{ id: "m0", status: "absent", absence_kind: "not_retained", attributed_to: "steward" }],
    layers: [
      { ...encLoc, media_refs: ["m0"] },
      { ...prefDeny, parent_ids: [(await computeLayerId({ ...encLoc, media_refs: ["m0"] })).id] },
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [
          (
            await computeLayerId({
              ...prefDeny,
              parent_ids: [(await computeLayerId({ ...encLoc, media_refs: ["m0"] })).id],
            })
          ).id,
        ],
        created_at: "2026-12-28T12:00:02Z",
        listener: { type: "model", id: "m1" },
        time_basis: "unanchored",
        listening_mode: "signal-inspection",
        feature_refs: [emb4.featureRef],
        tiers: [],
      },
    ],
    disclosures: [discAud],
    artifacts: [{ path: emb4.path, bytes: emb4.bytes, mediaType: emb4.featureRef.mime, role: "feature" }],
  });
  void prefDenyId;
  const denyRep = await verifyAuditumBytes(denyAllArc, { policies: [emptyAllowPol] });
  assert.equal(denyRep.valid, false);
  const denyRules = new Set(denyRep.policyConformance?.violations.map((v) => v.rule));
  assert.ok(denyRules.has("listening_modes.allow"));
  assert.ok(denyRules.has("media_policy.allowed_statuses"));
  assert.ok(denyRules.has("feature_policy.allowed_embedding_spaces_sha256"));
  assert.ok(denyRules.has("redaction_policy.allowed_projections"));
  assert.ok(denyRules.has("redaction_policy.allowed_audiences"));
});

test("Audit #9, #11, #13, #14, #15, Low 1 + Python parity + all 5 showcase demos authorize public export", async () => {
  // #9. Exact compiler hash parity: UTF-8 BOM + unquoted policy_version: 1.0 + tilde outer fence
  const bomMdText =
    "\ufeff# BOM Policy\n\n" +
    "~~~markdown\n" +
    "```auditum-policy-v1\n" +
    "policy_id: \"ignored:nested-in-tilde\"\n" +
    "```\n" +
    "~~~\n\n" +
    "```auditum-policy-v1\n" +
    "policy_id: bom:test-v1\n" +
    "policy_version: 1.0\n" +
    "redaction_policy:\n" +
    "  allowed_projections: [absent]\n" +
    "```\n";
  const bomBytes = UTF8_ENC.encode(bomMdText);
  assert.equal(bomBytes[0], 0xef);
  assert.equal(bomBytes[1], 0xbb);
  assert.equal(bomBytes[2], 0xbf);
  const tsBom = await compileListeningMarkdown(bomBytes);
  assert.equal(tsBom.policy_id, "bom:test-v1");
  assert.equal(tsBom.policy.policy_version, "1.0");
  assert.equal(tsBom.source_document_sha256, await sha256Hex(bomBytes));

  // #13. Lossless citation decimal formatting (no exponential notation, no rounding)
  const gidHex = `sha256:${"a".repeat(64)}` as Sha256Ref;
  const decCases: Array<[[number, number], string]> = [
    [[123456.7, 123456.9], "123456.7-123456.9"],
    [[0.00001, 0.00002], "0.00001-0.00002"],
    [[1e-10, 2e-10], "0.0000000001-0.0000000002"],
  ];
  const tsCitations: string[] = [];
  for (const [pair, expectedT] of decCases) {
    const urn = formatAuditumCitation(gidHex, { timeRangeMs: pair });
    assert.ok(urn.includes(`;t=${expectedT}`), `Got ${urn}`);
    assert.equal(urn.split(";t=")[1]!.toLowerCase().includes("e"), false);
    assert.deepEqual(parseAuditumCitation(urn).time_range_ms, pair);
    tsCitations.push(urn);
  }

  // #15. Collection signature cross-language parity with Python
  const kp = await generateEd25519KeyPair();
  const colUnsigned: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "col:sig-parity",
    title: "Signed Collection Parity",
    created_at: "2026-12-28T00:00:00Z",
    members: [{ genesis_id: gidHex, head_ids: [gidHex] }],
  };
  const { collection: tsSignedCol } = await signCollectionEd25519(
    colUnsigned,
    kp.privateKey,
    kp.publicKey,
    { signedAt: "2026-12-28T00:00:05Z", purpose: "authorship" },
  );
  assert.equal(await verifyCollectionSignature(tsSignedCol), true);
  await assert.rejects(
    () => verifyCollectionSignature({ ...tsSignedCol, title: "Tampered Title" }),
    { code: AUDITUM_ERRORS.INVALID_SIGNATURE },
  );

  // Cross-language Python parity check for #9 (BOM + tilde + 1.0), #13 (citations), and #15 (collection sig)!
  const pyParity = `
import base64, json, sys
sys.path.insert(0, sys.argv[1])
import auditum as a

inp = json.loads(sys.stdin.read())
bom_bytes = base64.b64decode(inp["bom_b64"])
py_bom = a.compile_listening_markdown(bom_bytes)
gid = inp["gid"]
py_cits = [a.format_auditum_citation(gid, time_range_ms=pair) for pair in inp["dec_pairs"]]
# Verify TS-signed collection in Python!
a.validate_collection(inp["ts_signed_col"], verify_signatures=a.has_crypto())
# Sign collection in Python and return to TS!
py_signed_col = None
if a.has_crypto():
    priv, _ = a.generate_ed25519_keypair()
    py_signed_col = a.sign_collection(inp["col_unsigned"], priv, signed_at="2026-12-28T00:00:06Z", purpose="authorship")
print(json.dumps({
    "bom_src": py_bom["source_document_sha256"],
    "bom_prof": py_bom["policy_profile_sha256"],
    "bom_ver": py_bom["policy"]["policy_version"],
    "bom_spans": py_bom["policy"].get("commitment_spans"),
    "cits": py_cits,
    "py_signed_col": py_signed_col,
    "has_crypto": a.has_crypto(),
}))
`;
  let bomBin = "";
  for (let i = 0; i < bomBytes.byteLength; i++) bomBin += String.fromCharCode(bomBytes[i]!);
  const pyOut = JSON.parse(
    execFileSync(PYTHON_BIN, ["-c", pyParity, PY_SRC_DIR], {
      input: JSON.stringify({
        bom_b64: btoa(bomBin),
        gid: gidHex,
        dec_pairs: decCases.map(([p]) => p),
        ts_signed_col: tsSignedCol,
        col_unsigned: colUnsigned,
      }),
      encoding: "utf-8",
    }),
  ) as {
    bom_src: string;
    bom_prof: string;
    bom_ver: string;
    bom_spans: unknown;
    cits: string[];
    py_signed_col: AuditumCollection | null;
    has_crypto: boolean;
  };
  assert.equal(tsBom.source_document_sha256, pyOut.bom_src);
  assert.equal(tsBom.policy_profile_sha256, pyOut.bom_prof);
  assert.equal(tsBom.policy.policy_version, pyOut.bom_ver);
  assert.deepEqual(tsBom.policy.commitment_spans, pyOut.bom_spans);
  assert.deepEqual(tsCitations, pyOut.cits);
  if (pyOut.has_crypto && pyOut.py_signed_col) {
    assert.equal(validateCollection(pyOut.py_signed_col).collection_id, "col:sig-parity");
    assert.equal(await verifyCollectionSignature(pyOut.py_signed_col), true);
  }

  // #11. Pruning causal proof: ear_swarm rejects pruned endpoints; orientation_sha256 checked against present cited policies
  const enc11: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Pruning causal proof test",
  };
  const g11 = (await computeLayerId(enc11)).id;
  const o1: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [g11],
    created_at: "2026-12-28T12:00:01Z",
    listener: { type: "model", id: "m1" },
    time_basis: "unanchored",
    tiers: [],
  };
  const o1Id = (await computeLayerId(o1)).id;
  const fgtO1: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "forgetting",
    parent_ids: [o1Id],
    created_at: "2026-12-28T12:00:02Z",
    authority: "steward",
    reason: "Prune o1",
    pruned_layer_ids: [o1Id],
    pruned_media_sha256: [],
    pruned_disclosure_ids: [],
    content_included: false,
  };
  const fgtId = (await computeLayerId(fgtO1)).id;
  const swarmObs: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [fgtId],
    created_at: "2026-12-28T12:00:03Z",
    listener: { type: "model", id: "m2" },
    time_basis: "unanchored",
    tiers: [],
    ext: {
      "auditum.acoulogy/1": {
        ensemble: {
          kind: "ear_swarm",
          participant_layer_ids: [o1Id],
          influence_edges: [{ from_layer_id: o1Id, to_layer_id: fgtId, relation: "conditioned_on" }],
        },
      },
    },
  };
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        profiles: ["auditum.governance/1", "auditum.acoulogy/1"],
        media: [],
        layers: [enc11, fgtO1, swarmObs],
        allowPrunedParents: true,
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // orientation_sha256 mismatch against present cited policy MUST fail even if sibling policy was pruned
  const polPresent: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [g11],
    created_at: "2026-12-28T12:00:01Z",
    authority: "steward",
    policy_id: "p:present",
    policy_sha256: "1".repeat(64),
    content_included: false,
  };
  const polPresentId = (await computeLayerId(polPresent)).id;
  const polPruned: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "policy_ref",
    parent_ids: [polPresentId],
    created_at: "2026-12-28T12:00:02Z",
    authority: "steward",
    policy_id: "p:pruned",
    policy_sha256: "2".repeat(64),
    content_included: false,
  };
  const polPrunedId = (await computeLayerId(polPruned)).id;
  const fgtPol: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "forgetting",
    parent_ids: [polPrunedId],
    created_at: "2026-12-28T12:00:03Z",
    authority: "steward",
    reason: "Prune sibling policy",
    pruned_layer_ids: [polPrunedId],
    pruned_media_sha256: [],
    pruned_disclosure_ids: [],
    content_included: false,
  };
  const fgtPolId = (await computeLayerId(fgtPol)).id;
  await assert.rejects(
    () =>
      packAuditum({
        projection: "absent",
        profiles: ["auditum.governance/1"],
        media: [],
        layers: [
          enc11,
          polPresent,
          fgtPol,
          {
            schema: "auditum.layer/1",
            kind: "observation",
            parent_ids: [fgtPolId],
            created_at: "2026-12-28T12:00:04Z",
            listener: { type: "model", id: "m" },
            time_basis: "unanchored",
            policy_layer_ids: [polPresentId, polPrunedId],
            orientation_sha256: "2".repeat(64), // mismatches polPresent ("1"*64)!
            tiers: [],
          },
        ],
        allowPrunedParents: true,
      }),
    { code: AUDITUM_ERRORS.POLICY_VIOLATION },
  );

  // #14. Static SVG XML well-formedness & hex_utf8 BOM rejection
  validateStaticSvg(UTF8_ENC.encode('<svg xmlns="http://www.w3.org/2000/svg"><text>A &amp; B &#65; &#x42;</text></svg>'));
  assert.throws(
    () => validateStaticSvg(UTF8_ENC.encode('<svg xmlns="http://www.w3.org/2000/svg"><G></g></svg>')),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () => validateStaticSvg(UTF8_ENC.encode('<svg xmlns="http://www.w3.org/2000/svg"><g><rect></g></rect></svg>')),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () => validateStaticSvg(UTF8_ENC.encode('<svg xmlns="http://www.w3.org/2000/svg"><text>A & B</text></svg>')),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () => validateStaticSvg(UTF8_ENC.encode('<svg xmlns="http://www.w3.org/2000/svg"><text>&bogus;</text></svg>')),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateBinaryCodeBytes(
        concatBytes(new Uint8Array([0xef, 0xbb, 0xbf]), UTF8_ENC.encode("deadbeef")),
        { encoding: "hex_utf8", executable: false, grammar_id: "g/1" },
      ),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );
  assert.throws(
    () =>
      validateBinaryCodeBytes(new Uint8Array([1, 2]), {
        encoding: "raw_binary",
        executable: false,
        grammar_id: "g/1",
        record_stride_bytes: 0,
      }),
    { code: AUDITUM_ERRORS.INVALID_LAYER },
  );

  // Low 1: auditum.acoulogy/1 is built-in in SUPPORTED_PROFILES (accepted as required_profile)
  assert.equal(SUPPORTED_PROFILES.includes("auditum.acoulogy/1"), true);
  const reqAcArc = await packAuditum({
    projection: "absent",
    profiles: ["auditum.acoulogy/1"],
    requiredProfiles: ["auditum.acoulogy/1"],
    media: [],
    layers: [enc11],
  });
  assert.equal((await verifyAuditumBytes(reqAcArc)).valid, true);

  // All 5 regenerated showcase demos verify AND authorize for public export!
  const demoNames = [
    "demo-01-bioacoustics-redacted.auditum",
    "demo-02-multi-mode-acoulogy.auditum",
    "demo-03-clap-embedding-kinship.auditum",
    "demo-04-signed-policy-custody.auditum",
    "demo-05-playing-absence-refusal.auditum",
  ];
  const quietHoursMd = readFileSync(resolve(DEMOS_DIR, "quiet-hours.listening.md"), "utf-8");
  for (const name of demoNames) {
    const raw = new Uint8Array(readFileSync(resolve(DEMOS_DIR, name)));
    const rep = await verifyAuditumBytes(raw, { verifySignatures: true });
    assert.equal(rep.valid, true, `${name} failed verify: ${JSON.stringify(rep.errors)}`);
    const receipts = [...rep.layers!.entries()]
      .filter(([, l]) => l.kind === "governance" && l.subtype === "media_release")
      .map(([id]) => id);
    const featShas = Object.values(rep.manifest!.entries)
      .filter((e) => e.role === "feature")
      .map((e) => e.sha256);
    const discShas = Object.values(rep.manifest!.entries)
      .filter((e) => e.role === "disclosure")
      .map((e) => e.sha256);
    const ctx = {
      destination_audience: "public",
      evaluation_time: "2026-12-28T23:59:59Z",
      public_fields_reviewed: true,
      approved_receipts: receipts,
      approved_feature: featShas,
      approved_disclosure: discShas,
      allow_low_res_spectral: true,
      ...(name === "demo-05-playing-absence-refusal.auditum" ? { policies: [quietHoursMd] } : {}),
    };
    assert.equal(await authorizeExport(raw, ctx), true, `${name} failed public authorizeExport`);
  }
});

test("re-audit regressions (#2/#10, #5, #7, #15): unverified policy_ref fail-closed, exact speech allowlist, proceed rejected, coord arrays, verifyCollection", async () => {
  // #2 & #10: stripped Mode B disclosure / unverified policy_ref fails closed on non-local export
  const mbPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:mode-b-ts","constraints":{"redaction_policy":{"allowed_audiences":["owner"],"allowed_projections":["absent","full"]}}}\n```\n',
  );
  const encMb: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Mode B strip TS",
    media_refs: [],
  };
  const gMb = (await computeLayerId(encMb)).id;
  const mbDisc = {
    schema: "auditum.disclosure/1" as const,
    audience: "owner",
    category: "policy_constraints" as const,
    payload: mbPol.policy,
  };
  const mbDiscSha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(mbDisc)));
  const thinArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [
      encMb,
      {
        schema: "auditum.layer/1",
        kind: "governance",
        subtype: "policy_ref",
        parent_ids: [gMb],
        created_at: "2026-12-28T12:00:01Z",
        authority: "steward",
        policy_id: mbPol.policy_id,
        policy_sha256: mbPol.source_document_sha256,
        policy_profile_sha256: mbPol.policy_profile_sha256,
        disclosures: [`sha256:${mbDiscSha}`],
        content_included: false,
      },
    ],
    disclosures: [mbDisc],
  });
  const strippedRes = await projectAuditum(thinArc, {
    targetProjection: "absent",
    authority: "steward",
    stripAudiences: ["owner"],
    context: {
      destination_audience: "owner",
      evaluation_time: "2026-12-28T15:00:00Z",
      public_fields_reviewed: true,
    },
  });
  const baseCtx = {
    destination_audience: "public",
    evaluation_time: "2026-12-28T15:00:00Z",
    public_fields_reviewed: true,
  };
  await assert.rejects(
    () => authorizeExport(strippedRes.bytes, baseCtx),
    (err: unknown) =>
      err instanceof AuditumError &&
      err.code === AUDITUM_ERRORS.POLICY_VIOLATION &&
      err.message.includes("Unverified policy_ref"),
  );
  assert.equal(await authorizeExport(strippedRes.bytes, { ...baseCtx, destination_audience: "local" }), true);
  assert.equal(
    await authorizeExport(strippedRes.bytes, { ...baseCtx, destination_audience: "local", local_only: true }),
    true,
  );
  // Contradictory local_only: true with non-local audience MUST fail closed
  for (const badAud of ["public", "partner"]) {
    await assert.rejects(
      () => authorizeExport(strippedRes.bytes, { ...baseCtx, destination_audience: badAud, local_only: true }),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
    );
  }
  // Explicit local_only: false on local destination still refuses unverified policy_ref
  await assert.rejects(
    () => authorizeExport(strippedRes.bytes, { ...baseCtx, destination_audience: "local", local_only: false }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.POLICY_VIOLATION,
  );
  // Non-boolean allowUnverifiedExternalPolicy MUST fail closed
  for (const badFlag of ["false", "true", 1, 0]) {
    await assert.rejects(
      () =>
        authorizeExport(strippedRes.bytes, {
          ...baseCtx,
          allowUnverifiedExternalPolicy: badFlag as unknown as boolean,
        }),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
    );
  }
  assert.equal(
    await authorizeExport(strippedRes.bytes, { ...baseCtx, allowUnverifiedExternalPolicy: true }),
    true,
  );
  await assert.rejects(
    () => authorizeExport(strippedRes.bytes, baseCtx, { policies: [mbPol] }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.POLICY_VIOLATION,
  );
  assert.equal(
    await authorizeExport(strippedRes.bytes, { ...baseCtx, destination_audience: "owner" }, { policies: [mbPol] }),
    true,
  );

  // #5: Exact allowlist for speech-screening rule_id
  const spPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:speech-exact-ts","constraints":{"media_policy":{"require_speech_free":true}}}\n```\n',
  );
  const wav = makePcmWav(440, 0.05);
  const wavSha = await sha256Hex(wav);
  async function buildSpeechArc(ruleId: string): Promise<Uint8Array> {
    const enc: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      subject: "Speech exact TS",
      media_refs: ["m0"],
    };
    const gid = (await computeLayerId(enc)).id;
    return packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [{ id: "m0", status: "embedded", sha256: wavSha, bytes: wav.byteLength, mime: "audio/wav", path: `media/sha256/${wavSha}.wav`, duration_ms: 50, sample_rate_hz: 16000 }],
      mediaFiles: { [`media/sha256/${wavSha}.wav`]: wav },
      layers: [
        enc,
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "policy_ref",
          parent_ids: [gid],
          created_at: "2026-12-28T12:00:01Z",
          authority: "steward",
          policy_id: spPol.policy_id,
          policy_sha256: spPol.source_document_sha256,
          policy_profile_sha256: spPol.policy_profile_sha256,
          rule_outcomes: [{ rule_id: ruleId, outcome: "screened_negative", gate: "input", target_media_ids: ["m0"] }],
          content_included: false,
        },
      ],
    });
  }
  for (const badRule of ["speech_freedom", "speech_privacy_notice", "media_policy.speech_freedom", "foo.require_speech_free"]) {
    assert.equal((await verifyAuditumBytes(await buildSpeechArc(badRule), { policies: [spPol] })).valid, false, badRule);
  }
  for (const goodRule of ["require_speech_free", "require-speech-free", "speech_free", "speech-free", "speech_privacy", "speech-privacy", "speech_screen", "speech-screen", "media_policy.require_speech_free"]) {
    assert.equal((await verifyAuditumBytes(await buildSpeechArc(goodRule), { policies: [spPol] })).valid, true, goodRule);
  }

  // #7a: outcome === "proceed" MUST NOT satisfy require_attributed_refusal or forbid_silent_omission
  const opPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:op-outcome-ts","constraints":{"opacity_and_silence":{"require_attributed_refusal":true,"forbid_silent_omission":true}}}\n```\n',
  );
  async function buildRouteArc(outcome: RouteDecisionLayer["outcome"]): Promise<Uint8Array> {
    const enc: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      subject: "Outcome TS",
      media_refs: ["m0"],
    };
    const gid = (await computeLayerId(enc)).id;
    const pref: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      subtype: "policy_ref",
      parent_ids: [gid],
      created_at: "2026-12-28T12:00:01Z",
      authority: "steward",
      policy_id: opPol.policy_id,
      policy_sha256: opPol.source_document_sha256,
      policy_profile_sha256: opPol.policy_profile_sha256,
      content_included: false,
    };
    const pid = (await computeLayerId(pref)).id;
    return packAuditum({
      projection: "absent",
      profiles: ["auditum.governance/1"],
      media: [{ id: "m0", status: "absent", absence_kind: "unavailable", attributed_to: "steward" }],
      layers: [
        enc,
        pref,
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "route_decision",
          parent_ids: [pid],
          created_at: "2026-12-28T12:00:02Z",
          authority: "steward",
          gate: "export",
          outcome,
          subject: "export_decision",
          reason: "Test outcome",
          content_included: false,
        },
      ],
    });
  }
  const repProceed = await verifyAuditumBytes(await buildRouteArc("proceed"), { policies: [opPol] });
  assert.equal(repProceed.valid, false);
  const proceedRules = new Set(repProceed.policyConformance?.violations.map((v) => v.rule));
  assert.ok(proceedRules.has("opacity_and_silence.require_attributed_refusal"));
  assert.ok(proceedRules.has("opacity_and_silence.forbid_silent_omission"));
  for (const goodOutcome of ["refuse", "withhold", "abstain", "defer", "forget", "do_not_act"] as const) {
    assert.equal((await verifyAuditumBytes(await buildRouteArc(goodOutcome), { policies: [opPol] })).valid, true, goodOutcome);
  }

  // #7b: location_coarsening_km enforced on numeric coordinate arrays
  const locPol = await compileListeningMarkdown(
    '```auditum-policy-v1\n{"policy_id":"pol:loc-arr-ts","constraints":{"forbidden_extractions":["exact_location"],"redaction_policy":{"location_coarsening_km":10}}}\n```\n',
  );
  const encLoc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Loc array TS",
    media_refs: [],
  };
  const gLoc = (await computeLayerId(encLoc)).id;
  const badLocPayloads = [
    { coordinates: [-75.5812, 6.2442], coarsened: true, coarsening_km: 15 },
    { coordinates: [-75.58, 6.24], coarsened: true, coarsening_km: 15 },
    { type: "Polygon", coordinates: [[[-75.58, 6.24], [-75.5, 6.2], [-75.5, 6.3], [-75.58, 6.24]]], coarsened: true, coarsening_km: 15 },
    { bbox: [-75.58, 6.24, -75.5, 6.3], coarsened: true, coarsening_km: 15 },
    { point: [6.24, -75.58], coarsened: true, coarsening_km: 15 },
    { type: "Feature", coarsened: true, coarsening_km: 15, geometry: { type: "Point", coordinates: [-75.58, 6.24] } },
    { coordinates: [-75.6, 6.2] },
  ];
  for (const payload of badLocPayloads) {
    const disc = { schema: "auditum.disclosure/1" as const, audience: "research", category: "location" as const, payload };
    const sha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(disc)));
    const arc = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        encLoc,
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "policy_ref",
          parent_ids: [gLoc],
          created_at: "2026-12-28T12:00:01Z",
          authority: "steward",
          policy_id: locPol.policy_id,
          policy_sha256: locPol.source_document_sha256,
          policy_profile_sha256: locPol.policy_profile_sha256,
          disclosures: [`sha256:${sha}`],
          content_included: false,
        },
      ],
      disclosures: [disc],
    });
    assert.equal((await verifyAuditumBytes(arc, { policies: [locPol] })).valid, false, JSON.stringify(payload));
  }
  const goodLocDisc = {
    schema: "auditum.disclosure/1" as const,
    audience: "research",
    category: "location" as const,
    payload: { type: "Feature", coarsened: true, coarsening_km: 15, bbox: [-75.6, 6.2, -75.5, 6.3], geometry: { type: "Point", coordinates: [-75.6, 6.2] } },
  };
  const goodLocSha = await sha256Hex(UTF8_ENC.encode(canonicalizeJcs(goodLocDisc)));
  const goodLocArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [
      encLoc,
      {
        schema: "auditum.layer/1",
        kind: "governance",
        subtype: "policy_ref",
        parent_ids: [gLoc],
        created_at: "2026-12-28T12:00:01Z",
        authority: "steward",
        policy_id: locPol.policy_id,
        policy_sha256: locPol.source_document_sha256,
        policy_profile_sha256: locPol.policy_profile_sha256,
        disclosures: [`sha256:${goodLocSha}`],
        content_included: false,
      },
    ],
    disclosures: [goodLocDisc],
  });
  assert.equal((await verifyAuditumBytes(goodLocArc, { policies: [locPol] })).valid, true);
  // Public layer coordinate array also rejected
  const pubLocArc = await packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1", "example.geo/1"],
    media: [],
    layers: [
      encLoc,
      {
        schema: "auditum.layer/1",
        kind: "governance",
        subtype: "policy_ref",
        parent_ids: [gLoc],
        created_at: "2026-12-28T12:00:01Z",
        authority: "steward",
        policy_id: locPol.policy_id,
        policy_sha256: locPol.source_document_sha256,
        policy_profile_sha256: locPol.policy_profile_sha256,
        content_included: false,
        ext: { "example.geo/1": { coordinates: [-75.5812, 6.2442], coarsened: true, coarsening_km: 15 } },
      },
    ],
  });
  assert.equal((await verifyAuditumBytes(pubLocArc, { policies: [locPol] })).valid, false);

  // #15: verifyCollection cryptographically verifies Ed25519 signature bytes
  const kp = await generateEd25519KeyPair();
  const memberGid: Sha256Ref = `sha256:${"a".repeat(64)}`;
  const baseCol: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "col:verify-sig-test",
    collection_kind: "constellation",
    title: "Signed collection",
    created_at: "2026-12-28T15:00:00Z",
    members: [{ genesis_id: memberGid, head_ids: [memberGid] }],
  };
  const { collection: signedCol } = await signCollectionEd25519(baseCol, kp.privateKey, kp.publicKey);
  assert.equal((await verifyCollection(signedCol)).collection_id, "col:verify-sig-test");
  // Flip one byte in signature while leaving target_layer_id digest completely intact
  const sigBytes = Buffer.from(signedCol.signature!.signature, "base64url");
  sigBytes[0] = (sigBytes[0] ?? 0) ^ 0xff;
  const tamperedCol: AuditumCollection = {
    ...signedCol,
    signature: { ...signedCol.signature!, signature: sigBytes.toString("base64url") },
  };
  // Structural sync validator still passes, async verifyCollection MUST reject!
  assert.equal(validateCollection(tamperedCol).collection_id, "col:verify-sig-test");
  await assert.rejects(
    () => verifyCollection(tamperedCol),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_SIGNATURE,
  );
  assert.equal((await verifyCollection(tamperedCol, { verifySignatures: false })).collection_id, "col:verify-sig-test");

  // Nested shorthand alias conflicts MUST fail closed
  const nestedConflicts = [
    '```listening-controls-v1\n{"policy_id":"pol:nc-1","media_policy":{"require_speech_free":true,"speech_free":false}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-2","media":{"require_speech_free":false,"speech_free":true}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-3","media_policy":{"require_speech_free":true,"speech_free":true}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-4","media_policy":{"allowed_statuses":["embedded"],"retain_audio":false}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-5","media":{"allowed_statuses":["absent"],"retain_audio":true}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-6","redaction_policy":{"forbid_public_prose":false,"no_untyped_prose":true}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-7","redaction":{"forbid_public_prose":true,"no_untyped_prose":false}}\n```\n',
    '```listening-controls-v1\n{"policy_id":"pol:nc-8","redaction_policy":{"forbid_public_prose":true,"no_untyped_prose":true}}\n```\n',
  ];
  for (const md of nestedConflicts) {
    await assert.rejects(
      () => compileListeningMarkdown(md),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.POLICY_VIOLATION,
    );
  }
  const okNested = await compileListeningMarkdown(
    '```listening-controls-v1\n{"policy_id":"pol:nc-ok","media":{"speech_free":true,"retain_audio":false},"redaction":{"no_untyped_prose":false}}\n```\n',
  );
  assert.equal(okNested.policy.constraints.media_policy?.require_speech_free, true);
  assert.deepEqual(okNested.policy.constraints.media_policy?.allowed_statuses, ["ephemeral_local", "withheld", "absent"]);
  assert.equal(okNested.policy.constraints.redaction_policy?.forbid_public_prose, false);
});
