import assert from "node:assert/strict";
import test from "node:test";

import {
  AUDITUM_ERRORS,
  AUDITUM_MIMETYPE,
  AuditumError,
  buildAuditumEntries,
  canonicalizeJcsBytes,
  computeLayerId,
  encodeBase64Url,
  generateEd25519KeyPair,
  packAuditum,
  authorizeExport,
  projectAuditum,
  sha256Hex,
  signLayerEd25519,
  verifyAuditumBytes,
  writeZipArchive,
} from "../src/index.ts";
import type {
  AuditumManifest,
  DisputeLayer,
  EncounterLayer,
  GovernanceLayer,
  ObservationLayer,
} from "../src/index.ts";

const enc = new TextEncoder();

async function makeMinimalValidEntries(): Promise<{
  entries: Map<string, Uint8Array>;
  manifest: AuditumManifest;
  encounter: EncounterLayer;
  encounterPath: string;
}> {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Negative test baseline encounter",
  };
  const built = await buildAuditumEntries({
    profiles: [],
    projection: "absent",
    media: [],
    layers: [encounter],
    includeMarkdown: false,
  });
  const encInfo = await computeLayerId(encounter);
  return {
    entries: built.entries,
    manifest: built.manifest,
    encounter,
    encounterPath: encInfo.path,
  };
}

test("neg-01-compressed-mimetype -> AUDITUM_E_MIMETYPE_COMPRESSED", async () => {
  const { entries } = await makeMinimalValidEntries();
  const badZip = await writeZipArchive(entries);
  badZip[8] = 8;
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.MIMETYPE_COMPRESSED),
    JSON.stringify(res.errors),
  );
});

test("neg-02-nonzero-mimetype-extra -> AUDITUM_E_MIMETYPE_EXTRA_FIELD", async () => {
  const { entries } = await makeMinimalValidEntries();
  const badZip = await writeZipArchive(entries);
  badZip[28] = 4;
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.MIMETYPE_EXTRA_FIELD),
    JSON.stringify(res.errors),
  );
});

test("neg-03-non-canonical-jcs -> AUDITUM_E_NON_CANONICAL_JCS", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Pretty-printed layer",
  };
  // Pretty-printed JSON whose filename STILL matches SHA-256 of raw file bytes!
  const prettyBytes = enc.encode(JSON.stringify(encounter, null, 2));
  const prettySha = await sha256Hex(prettyBytes);
  const layerPath = `layers/sha256/${prettySha}.json`;

  const manifest: AuditumManifest = {
    format: "auditum/1",
    profiles: [],
    required_profiles: [],
    genesis_id: `sha256:${prettySha}`,
    head_ids: [`sha256:${prettySha}`],
    logical_ids: [],
    projection: "absent",
    media: [],
    entries: {
      [layerPath]: {
        bytes: prettyBytes.byteLength,
        sha256: prettySha,
        role: "layer",
        media_type: "application/vnd.auditum.layer+json",
        compression: "deflate",
      },
    },
  };

  const entries = new Map<string, Uint8Array>([
    ["mimetype", enc.encode(AUDITUM_MIMETYPE)],
    [layerPath, prettyBytes],
    ["manifest.json", canonicalizeJcsBytes(manifest)],
  ]);

  const badZip = await writeZipArchive(entries);
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.NON_CANONICAL_JCS),
    JSON.stringify(res.errors),
  );
});

test("neg-04-tampered-ancestor-hash -> AUDITUM_E_DIGEST_MISMATCH", async () => {
  const { entries, encounterPath } = await makeMinimalValidEntries();
  const orig = entries.get(encounterPath)!;
  const tampered = new Uint8Array(orig);
  // Flip one byte inside the subject string
  tampered[tampered.byteLength - 4] = tampered[tampered.byteLength - 4]! ^ 0x01;
  entries.set(encounterPath, tampered);

  const badZip = await writeZipArchive(entries);
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.DIGEST_MISMATCH),
    JSON.stringify(res.errors),
  );
});

test("neg-05-unexcused-missing-parent -> AUDITUM_E_MISSING_PARENT", async () => {
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Missing parent test",
  };
  const missingParentId = `sha256:${"e".repeat(64)}` as const;
  const orphanObs: ObservationLayer = {
    schema: "auditum.layer/1",
    kind: "observation",
    parent_ids: [missingParentId],
    created_at: "2026-12-27T04:20:00Z",
    listener: { type: "human", id: "listener-1" },
    time_basis: "unanchored",
    tiers: [{ name: "notes", events: [{ label: "unexcused orphan" }] }],
  };

  const built = await buildAuditumEntries({
    profiles: [],
    projection: "absent",
    media: [],
    layers: [encounter, orphanObs],
    includeMarkdown: false,
  });
  const badZip = await writeZipArchive(built.entries);
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.MISSING_PARENT),
    JSON.stringify(res.errors),
  );
});

test("neg-06-invalid-ed25519-signature -> AUDITUM_E_INVALID_SIGNATURE", async () => {
  const kp = await generateEd25519KeyPair();
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Corrupted Ed25519 signature test",
  };
  const signed = await signLayerEd25519(encounter, kp.privateKey, kp.publicKey, {
    signedAt: "2026-12-27T04:15:05Z",
  });

  // Replace signature bytes with 64 corrupted bytes (valid schema, invalid Ed25519 signature)
  const bogusSigBytes = new Uint8Array(64).fill(0xab);
  const corruptedSig = {
    ...signed.signature,
    signature: encodeBase64Url(bogusSigBytes),
  };

  const built = await buildAuditumEntries({
    profiles: ["auditum.governance/1"],
    projection: "full",
    media: [],
    layers: [encounter],
    signatures: [corruptedSig],
    includeMarkdown: false,
  });

  const badZip = await writeZipArchive(built.entries);
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.INVALID_SIGNATURE),
    JSON.stringify(res.errors),
  );
});

test("neg-07-zip-slip-traversal -> AUDITUM_E_UNSAFE_PATH (.., leading /, backslash, non-NFC)", async () => {
  for (const unsafePath of [
    "../escape.txt",
    "/etc/passwd",
    "layers\\evil.json",
    "caf\u0065\u0301.txt",
  ]) {
    const { entries } = await makeMinimalValidEntries();
    entries.set(unsafePath, enc.encode("bad"));
    await assert.rejects(() => writeZipArchive(entries), { code: AUDITUM_ERRORS.UNSAFE_PATH });
    const raw = enc.encode(unsafePath);
    entries.delete(unsafePath);
    entries.set("a".repeat(raw.length), enc.encode("bad"));
    const badZip = await writeZipArchive(entries);
    const cd = findSignatureOffset(badZip, 0x02014b50, 65);
    const second = findSignatureOffset(badZip, 0x02014b50, cd + 46);
    const third = findSignatureOffset(badZip, 0x02014b50, second + 46);
    badZip.set(raw, third + 46);
    const res = await verifyAuditumBytes(badZip);
    assert.equal(res.valid, false, `Expected failure for unsafe path "${unsafePath}"`);
    assert.ok(
      res.errors.some((e) => e.code === AUDITUM_ERRORS.UNSAFE_PATH),
      `Expected AUDITUM_E_UNSAFE_PATH for "${unsafePath}", got ${JSON.stringify(res.errors)}`,
    );
  }
});

test("neg-08-undeclared-ds-store -> AUDITUM_E_UNDECLARED_ENTRY", async () => {
  for (const stray of [".DS_Store", "__MACOSX/._manifest.json"]) {
    const { entries } = await makeMinimalValidEntries();
    entries.set(stray, enc.encode("junk"));
    const badZip = await writeZipArchive(entries);
    const res = await verifyAuditumBytes(badZip);
    assert.equal(res.valid, false);
    assert.ok(
      res.errors.some((e) => e.code === AUDITUM_ERRORS.UNDECLARED_ENTRY),
      `Expected AUDITUM_E_UNDECLARED_ENTRY for "${stray}", got ${JSON.stringify(res.errors)}`,
    );
  }
});

test("neg-09-packed-ephemeral-local -> AUDITUM_E_EPHEMERAL_MEDIA_EXPORT (path, resolvers, or embedded bytes)", async () => {
  const audioBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00]);
  const audioSha = await sha256Hex(audioBytes);
  const audioPath = `media/sha256/${audioSha}.wav`;

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Ephemeral local media leak test",
  };
  const encInfo = await computeLayerId(encounter);

  // Case A: ephemeral_local with embedded media bytes & path
  const badManifest: AuditumManifest = {
    format: "auditum/1",
    profiles: ["auditum.governance/1"],
    required_profiles: [],
    genesis_id: encInfo.id,
    head_ids: [encInfo.id],
    logical_ids: [],
    projection: "redacted",
    media: [
      {
        id: "m0",
        status: "ephemeral_local",
        sha256: audioSha,
        bytes: audioBytes.byteLength,
        mime: "audio/wav",
        absence_kind: "not_retained",
        attributed_to: "local-ephemeral-lease",
        path: audioPath as never,
      },
    ],
    entries: {
      [encInfo.path]: {
        bytes: encInfo.bytes.byteLength,
        sha256: encInfo.sha256,
        role: "layer",
        media_type: "application/vnd.auditum.layer+json",
        compression: "deflate",
      },
      [audioPath]: {
        bytes: audioBytes.byteLength,
        sha256: audioSha,
        role: "media",
        media_type: "audio/wav",
        compression: "stored",
        aligned_64: true,
      },
    },
  };

  const entriesA = new Map<string, Uint8Array>([
    ["mimetype", enc.encode(AUDITUM_MIMETYPE)],
    [audioPath, audioBytes],
    [encInfo.path, encInfo.bytes],
    ["manifest.json", canonicalizeJcsBytes(badManifest)],
  ]);

  // packAuditum MUST fail closed with AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
  await assert.rejects(
    () => packAuditum(entriesA),
    (err: unknown) =>
      err instanceof AuditumError && err.code === AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT,
  );

  // verifyAuditumBytes MUST fail with AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
  const badZipA = await writeZipArchive(entriesA);
  const resA = await verifyAuditumBytes(badZipA);
  assert.equal(resA.valid, false);
  assert.ok(
    resA.errors.some((e) => e.code === AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT),
    JSON.stringify(resA.errors),
  );

  // Case B: ephemeral_local leaking a local file:// resolver
  const badManifestB: AuditumManifest = {
    ...badManifest,
    media: [
      {
        id: "m0",
        status: "ephemeral_local",
        absence_kind: "not_retained",
        attributed_to: "local-ephemeral-lease",
        resolvers: ["file:///tmp/private-recording.wav"] as never,
      },
    ],
    entries: {
      [encInfo.path]: badManifest.entries[encInfo.path]!,
    },
  };
  const entriesB = new Map<string, Uint8Array>([
    ["mimetype", enc.encode(AUDITUM_MIMETYPE)],
    [encInfo.path, encInfo.bytes],
    ["manifest.json", canonicalizeJcsBytes(badManifestB)],
  ]);
  const badZipB = await writeZipArchive(entriesB);
  const resB = await verifyAuditumBytes(badZipB);
  assert.equal(resB.valid, false);
  assert.ok(
    resB.errors.some((e) => e.code === AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT),
    JSON.stringify(resB.errors),
  );
});

test("neg-10-unreleased-nonlocal-audio -> AUDITUM_E_MISSING_MEDIA_RELEASE (missing & revoked release)", async () => {
  const wavBytes = enc.encode("RIFF0000WAVEfmt data1234567890");
  const wavSha = await sha256Hex(wavBytes);
  const wavPath = `media/sha256/${wavSha}.wav`;

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Unreleased non-local audio test",
    media_refs: ["m0"],
  };
  const encInfo = await computeLayerId(encounter);

  // Build valid local full archive first
  const fullArchive = await packAuditum({
    profiles: ["auditum.governance/1"],
    projection: "full",
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: wavSha,
        bytes: wavBytes.byteLength,
        mime: "audio/wav",
        path: wavPath,
      },
    ],
    layers: [encounter],
    mediaFiles: { [wavPath]: wavBytes },
  });

  // Attempting to project to redacted while keeping embedded audio MUST fail closed!
  await assert.rejects(
    () =>
      projectAuditum(fullArchive, {
        targetProjection: "redacted",
        authority: "export-gate",
        context: {
          destination_audience: "public",
          evaluation_time: "2026-12-27T08:00:00Z",
          public_fields_reviewed: true,
        },
      }),
    (err: unknown) =>
      err instanceof AuditumError && err.code === AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
  );

  // Build adversarial redacted archive embedding audio WITHOUT media_release
  const builtUnreleased = await buildAuditumEntries({
    profiles: ["auditum.governance/1"],
    projection: "redacted",
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: wavSha,
        bytes: wavBytes.byteLength,
        mime: "audio/wav",
        path: wavPath,
      },
    ],
    layers: [encounter],
    mediaFiles: { [wavPath]: wavBytes },
    includeMarkdown: false,
  });
  const badZip = await writeZipArchive(builtUnreleased.entries);
  const res = await verifyAuditumBytes(badZip);
  assert.equal(res.valid, false);
  assert.ok(
    res.errors.some((e) => e.code === AUDITUM_ERRORS.MISSING_MEDIA_RELEASE),
    JSON.stringify(res.errors),
  );

  // Also verify revoked media_release fails with AUDITUM_E_MISSING_MEDIA_RELEASE!
  const grantLayer: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T05:00:00Z",
    subtype: "media_release",
    authority: "steward",
    media_releases: [
      {
        media_sha256: wavSha,
        genesis_id: encInfo.id,
        audience: "public",
        authorized_by: "steward",
        basis: "initial grant",
      },
    ],
  };
  const grantInfo = await computeLayerId(grantLayer);
  const revokeLayer: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [grantInfo.id],
    created_at: "2026-12-27T06:00:00Z",
    subtype: "media_release",
    authority: "steward",
    media_releases: [
      {
        media_sha256: wavSha,
        genesis_id: encInfo.id,
        audience: "public",
        authorized_by: "steward",
        basis: "consent revoked",
        revoked: true,
      },
    ],
  };
  const builtRevoked = await buildAuditumEntries({
    profiles: ["auditum.governance/1"],
    projection: "full",
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: wavSha,
        bytes: wavBytes.byteLength,
        mime: "audio/wav",
        path: wavPath,
      },
    ],
    layers: [encounter, grantLayer, revokeLayer],
    mediaFiles: { [wavPath]: wavBytes },
    includeMarkdown: false,
  });
  const revokedZip = await writeZipArchive(builtRevoked.entries);
  const revokedRes = await verifyAuditumBytes(revokedZip);
  assert.equal(revokedRes.valid, true, JSON.stringify(revokedRes.errors));
  await assert.rejects(
    () =>
      authorizeExport(revokedZip, {
        destination_audience: "public",
        evaluation_time: "2026-12-27T07:00:00Z",
        public_fields_reviewed: true,
        approved_receipts: [grantInfo.id, ...revokedRes.manifest!.head_ids],
      }),
    { code: AUDITUM_ERRORS.MISSING_MEDIA_RELEASE },
  );
});

test("ZIP security hardening: rejects symlinks, encryption, Method 93 (ZSTD), zip-bomb ratios, content_included:true, and unresolved dispute", async () => {
  // 1. Patch a valid archive's CD entry to have Unix symlink mode 0o120777
  const { entries } = await makeMinimalValidEntries();
  const baseZip = await writeZipArchive(entries);
  const cdSigOffset = findSignatureOffset(baseZip, 0x02014b50, 65);
  assert.ok(cdSigOffset > 0);
  // Find second CD header (layer entry) and set S_IFLNK
  const secondCd = findSignatureOffset(baseZip, 0x02014b50, cdSigOffset + 46);
  assert.ok(secondCd > 0);

  const symlinkZip = new Uint8Array(baseZip);
  new DataView(symlinkZip.buffer).setUint32(secondCd + 38, (0o120777 << 16) >>> 0, true);
  const symRes = await verifyAuditumBytes(symlinkZip);
  assert.equal(symRes.valid, false);
  assert.ok(symRes.errors.some((e) => e.code === AUDITUM_ERRORS.SYMLINK_ENTRY));

  // 2. Encrypted GPBF bit 0 on layer entry
  const encZip = new Uint8Array(baseZip);
  new DataView(encZip.buffer).setUint16(secondCd + 8, 0x0001, true);
  const encRes = await verifyAuditumBytes(encZip);
  assert.equal(encRes.valid, false);
  assert.ok(encRes.errors.some((e) => e.code === AUDITUM_ERRORS.ENCRYPTED_ENTRY));

  // 3. Unsupported compression Method 93 (ZSTD)
  const zstdZip = new Uint8Array(baseZip);
  new DataView(zstdZip.buffer).setUint16(secondCd + 10, 93, true);
  const zstdRes = await verifyAuditumBytes(zstdZip);
  assert.equal(zstdRes.valid, false);
  assert.ok(zstdRes.errors.some((e) => e.code === AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION));

  // 4. Zip-bomb expansion ratio > 100:1 (64 KiB of zeroes compresses to ~75 bytes -> ~870:1)
  // Explicit DEFLATE must fail rather than use the optional STORED fallback.
  const bombEntries = [
    ...[...entries].map(([path, data]) => ({ path, data })),
    {
      path: "features/sha256/" + "0".repeat(64) + ".bin",
      data: new Uint8Array(65536),
      compression: "deflate" as const,
    },
  ];
  await assert.rejects(() => writeZipArchive(bombEntries), { code: AUDITUM_ERRORS.LIMIT_EXCEEDED });
  const bombZip = await writeZipArchive(bombEntries, { limits: { maxDeflateRatio: 2000 } });
  const bombRes = await verifyAuditumBytes(bombZip);
  assert.equal(bombRes.valid, false);
  assert.ok(bombRes.errors.some((e) => e.code === AUDITUM_ERRORS.LIMIT_EXCEEDED));

  // 5. content_included: true on governance policy_ref -> AUDITUM_E_CONTENT_INCLUDED
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-27T04:15:00Z",
    subject: "Policy content_included check",
  };
  const encInfo = await computeLayerId(encounter);
  const badPolicy = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T04:16:00Z",
    subtype: "policy_ref",
    authority: "board",
    policy_id: "pol-1",
    policy_sha256: "f".repeat(64),
    content_included: true,
  } as unknown as GovernanceLayer;
  const builtPol = await buildAuditumEntries({
    profiles: ["auditum.governance/1"],
    projection: "redacted",
    media: [],
    layers: [encounter, badPolicy],
    includeMarkdown: false,
  });
  const polRes = await verifyAuditumBytes(await writeZipArchive(builtPol.entries));
  assert.equal(polRes.valid, false);
  assert.ok(polRes.errors.some((e) => e.code === AUDITUM_ERRORS.CONTENT_INCLUDED));

  // 6. Resolved dispute missing resolution_note -> AUDITUM_E_INVALID_LAYER
  const badDispute: DisputeLayer = {
    schema: "auditum.layer/1",
    kind: "dispute",
    parent_ids: [encInfo.id],
    created_at: "2026-12-27T04:16:00Z",
    target_layer_ids: [encInfo.id],
    status: "resolved",
    actor: { type: "human", id: "reviewer" },
    note: "Resolved without resolution_note",
  };
  const builtDisp = await buildAuditumEntries({
    profiles: [],
    projection: "absent",
    media: [],
    layers: [encounter, badDispute],
    includeMarkdown: false,
  });
  const dispRes = await verifyAuditumBytes(await writeZipArchive(builtDisp.entries));
  assert.equal(dispRes.valid, false);
  assert.ok(dispRes.errors.some((e) => e.code === AUDITUM_ERRORS.INVALID_LAYER));
});

function findSignatureOffset(bytes: Uint8Array, sig: number, start: number): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = start; i <= bytes.byteLength - 4; i++) {
    if (view.getUint32(i, true) === sig) return i;
  }
  return -1;
}
