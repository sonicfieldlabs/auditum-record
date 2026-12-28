import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import * as a from "../src/index.ts";

const files = new URL("../../../conformance/", import.meta.url);
const json = (name: string) => JSON.parse(readFileSync(new URL(name, files), "utf8"));
const cases = json("validation-cases.json");
const index = json("vectors/vectors-index.json");
const archive = (n: number) =>
  readFileSync(new URL("vectors/" + index.positive[n - 1].file, files));
const ctx = {
  destination_audience: "public",
  evaluation_time: "2026-12-28T00:00:00Z",
  public_fields_reviewed: true,
};
const denied = { code: a.AUDITUM_ERRORS.MISSING_MEDIA_RELEASE };

async function bare(): Promise<a.AuditumBundleInput> {
  const { layers } = await a.unpackAuditum(archive(1));
  return { layers: [...layers.values()], projection: "full", media: [], includeMarkdown: false };
}

test("projecting caller-owned slices isolates the complete backing buffer", async () => {
  const { entries } = await a.unpackAuditum(archive(1));
  const layer = [...entries.keys()].find((p) => p.startsWith("layers/"))!;
  const bytes = entries.get(layer)!;
  const privateBuffer = Buffer.concat([archive(8), bytes]);
  const slice = privateBuffer.subarray(privateBuffer.length - bytes.length);
  entries.set(layer, slice);
  const projected = await a.projectAuditum(entries, {
    authority: "gate",
    targetProjection: "redacted",
    context: ctx,
  });
  slice.fill(0);
  const retained = structuredClone(projected.entries).get(layer)!;
  assert.deepEqual(new Uint8Array(retained.buffer), bytes);
});

test("preview bytes require a release or a positive non-audio classification", async () => {
  const r = await a.unpackAuditum(archive(8));
  const media = r.manifest.media[0]!;
  assert.ok(media.status === "embedded");
  const wave = r.entries.get(media.path)!;
  const preview = async (bytes: Uint8Array, mediaType: string) =>
    a.packAuditum({
      ...(await bare()),
      artifacts: [{ path: "previews/sample.bin", bytes, mediaType }],
    });
  const context = { ...ctx, approved_preview: [media.sha256] };
  const ambiguous = await preview(wave, "application/octet-stream");
  await assert.rejects(a.authorizeExport(ambiguous, context), denied);
  await assert.rejects(
    a.projectAuditum(ambiguous, { targetProjection: "redacted", authority: "gate", context }),
    denied,
  );
  await assert.rejects(
    a.authorizeExport(await preview(wave, "audio/wav"), {
      ...context,
      non_audio_previews: [media.sha256],
    }),
    denied,
  );
  const { manifest, layers } = await a.unpackAuditum(ambiguous);
  const release: a.GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "media_release",
    authority: "gate",
    created_at: "2026-12-27T12:00:00Z",
    parent_ids: manifest.head_ids,
    media_releases: [
      {
        genesis_id: manifest.genesis_id,
        media_sha256: media.sha256,
        audience: "public",
        basis: "consent",
        authorized_by: "gate",
      },
    ],
  };
  const released = await a.packAuditum({
    projection: "full",
    profiles: ["auditum.governance/1"],
    media: [],
    layers: [...layers.values(), release],
    artifacts: [
      { path: "previews/sample.bin", bytes: wave, mediaType: "application/octet-stream" },
    ],
  });
  assert.ok(
    await a.authorizeExport(released, {
      ...context,
      approved_receipts: [(await a.computeLayerId(release)).id],
    }),
  );
  const text = new TextEncoder().encode("waveform diagram");
  const h = await a.sha256Hex(text);
  const drawing = await preview(text, "text/plain");
  await assert.rejects(
    a.authorizeExport(drawing, {
      ...ctx,
      approved_preview: [h],
      non_audio_previews: [media.sha256],
    }),
    denied,
  );
  assert.ok(
    await a.authorizeExport(drawing, { ...ctx, approved_preview: [h], non_audio_previews: [h] }),
  );
});

test("external approval commits to the complete reviewed descriptor", async () => {
  const { manifest, layers } = await a.unpackAuditum(archive(15));
  const d = manifest.media[0]!;
  assert.ok(d.status === "embedded");
  const descriptor = {
    id: d.id,
    sha256: d.sha256,
    bytes: d.bytes,
    mime: d.mime,
    status: "external" as const,
    resolvers: ["https://archive.example.org/clip"],
  };
  const pack = () =>
    a.packAuditum({ layers: [...layers.values()], projection: "thin", media: [descriptor] });
  const first = await pack();
  await assert.rejects(a.authorizeExport(first, { ...ctx, approved_external: [d.sha256] }), denied);
  const context = { ...ctx, approved_external: [(await a.sha256Jcs(descriptor)).sha256] };
  assert.ok(await a.authorizeExport(first, context));
  descriptor.resolvers = ["https://[2606:4700:4700::1111]/clip"];
  const changed = await pack();
  await assert.rejects(a.authorizeExport(changed, context), denied);
  assert.ok(
    await a.authorizeExport(changed, {
      ...ctx,
      approved_external: [(await a.sha256Jcs(descriptor)).sha256],
    }),
  );
});

for (const resolver of cases.safe_external_resolvers)
  test("approved external resolver with valid URI separators exports " + resolver, async () => {
    const { manifest, layers } = await a.unpackAuditum(archive(15));
    const d = manifest.media[0]!;
    assert.ok(d.status === "embedded");
    const descriptor = {
      id: d.id,
      sha256: d.sha256,
      bytes: d.bytes,
      mime: d.mime,
      status: "external" as const,
      resolvers: [resolver],
    };
    const packed = await a.packAuditum({
      layers: [...layers.values()],
      projection: "thin",
      media: [descriptor],
    });
    const context = { ...ctx, approved_external: [(await a.sha256Jcs(descriptor)).sha256] };
    assert.ok((await a.verifyAuditumBytes(packed)).valid);
    assert.ok(await a.authorizeExport(packed, context));
    const projected = await a.projectAuditum(packed, {
      targetProjection: "thin",
      authority: "gate",
      context,
    });
    assert.ok(await a.authorizeExport(projected.bytes, context));
  });

for (const value of cases.unsafe_public_text)
  test("reject local text in final export " + JSON.stringify(value), async () => {
    const { entries, manifest } = await a.unpackAuditum(archive(1));
    entries.set("manifest.json", a.canonicalizeJcsBytes({ ...manifest, logical_ids: [value] }));
    assert.ok((await a.verifyAuditumEntries(entries)).valid);
    await assert.rejects(a.authorizeExport(entries, ctx), denied);
    await assert.rejects(
      a.projectAuditum(entries, { targetProjection: "redacted", authority: "gate", context: ctx }),
      denied,
    );
  });

for (const status of cases.restricted_statuses)
  for (const uri of cases.restricted_only_uris)
    test(`restricted ${status} descriptor rejects ${uri}`, async () => {
      const { entries, manifest } = await a.unpackAuditum(archive(1));
      entries.set(
        "manifest.json",
        a.canonicalizeJcsBytes({
          ...manifest,
          media: [{ id: "m0", status, absence_kind: "unavailable", attributed_to: uri }],
        }),
      );
      const issue = (await a.verifyAuditumEntries(entries)).errors[0]!;
      assert.equal(
        issue.code,
        status === "ephemeral_local"
          ? a.AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT
          : a.AUDITUM_ERRORS.INVALID_MEDIA,
      );
    });

for (const status of cases.restricted_statuses)
  test("binding-only alias of " + status + " payload", async () => {
    const r = await a.unpackAuditum(archive(15));
    const d = r.manifest.media[0]!;
    assert.ok(d.status === "embedded");
    const layer = r.layers.get(r.manifest.genesis_id)!;
    assert.ok(layer.kind === "encounter");
    layer.media_bindings = [
      { media_id: "m1", sha256: d.sha256, byte_length: d.bytes, mime_type: d.mime },
    ];
    for (const external of [false, true]) {
      const { entries } = await a.buildAuditumEntries({
        layers: [layer],
        projection: "full",
        media: [
          external
            ? {
                id: d.id,
                status: "external",
                sha256: d.sha256,
                bytes: d.bytes,
                mime: d.mime,
                resolvers: ["cas:sha256:" + d.sha256],
              }
            : d,
          { id: "m1", status, absence_kind: "unavailable", attributed_to: "gate" },
        ],
        mediaFiles: external ? undefined : new Map([[d.path, r.entries.get(d.path)!]]),
      });
      const issue = (await a.verifyAuditumEntries(entries)).errors[0]!;
      assert.equal(
        issue.code,
        status === "ephemeral_local"
          ? a.AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT
          : a.AUDITUM_ERRORS.INVALID_MEDIA,
      );
      assert.match(issue.message, /Restricted payload/);
    }
  });

test("optional STORED extension round-trips without a compression claim", async () => {
  const path = "extensions/org.example/1/mask.bin";
  const bytes = new Uint8Array(8192);
  const artifact = { path, bytes, mediaType: "application/octet-stream" };
  const bundle = { ...(await bare()), profiles: ["org.example/1"], artifacts: [artifact] };
  const packed = await a.packAuditum(bundle);
  const r = await a.unpackAuditum(packed);
  assert.equal(r.manifest.entries[path]?.compression, undefined);
  assert.equal(r.records.get(path)!.compressionMethod, 0);
  assert.ok((await a.verifyAuditumEntries(r.entries)).valid);
  const again = await a.unpackAuditum(await a.packAuditum(r.entries));
  assert.deepEqual(again.entries, r.entries);
  assert.equal(again.records.get(path)!.compressionMethod, 0);
  const retained = await a.unpackAuditum(
    await a.packAuditum(r.entries, {
      sourceRecords: r.records,
      verifyOptions: { limits: { maxDeflateRatio: 2000 } },
    }),
  );
  assert.equal(retained.records.get(path)!.compressionMethod, 0);
  await assert.rejects(
    a.packAuditum({ ...bundle, artifacts: [{ ...artifact, compression: "deflate" }] }),
    { code: a.AUDITUM_ERRORS.LIMIT_EXCEEDED },
  );
});

test("ledger reinstatement checks do not turn independent evidence into a dependency", async () => {
  const r = await a.unpackAuditum(archive(7));
  const genesisId = r.manifest.genesis_id;
  const [receiptId, cut] = [...r.layers].find(([, l]) => l.kind === "forgetting")!;
  assert.ok(cut.kind === "forgetting");
  const options = {
    approvedPruning: [{ genesisId, receiptId, scope: "encounter" as const }],
    tombstoneLedger: {
      genesisId,
      prunedLayerIds: cut.pruned_layer_ids,
      prunedMediaSha256: cut.pruned_media_sha256,
      prunedDisclosureIds: cut.pruned_disclosure_ids,
    },
  };
  const context = { ...ctx, policy_history_confirmed: true };
  const report = await a.verifyAuditumEntries(r.entries, options);
  assert.equal(report.pruning, "authorized_pruned");
  assert.equal(report.registryDependent, false);
  assert.ok(await a.authorizeExport(r.entries, context, options));
  r.layers.delete(receiptId);
  const { entries } = await a.buildAuditumEntries({
    projection: "full",
    profiles: r.manifest.profiles,
    layers: [...r.layers.values()],
    media: r.manifest.media,
  });
  assert.equal((await a.verifyAuditumEntries(entries)).valid, false);
  const dependent = await a.verifyAuditumEntries(entries, options);
  assert.ok(dependent.valid);
  assert.equal(dependent.registryDependent, true);
  await assert.rejects(a.authorizeExport(entries, context, options), denied);
  const other = await a.unpackAuditum(archive(1));
  const intact = await a.verifyAuditumEntries(other.entries, {
    tombstoneLedger: {
      ...options.tombstoneLedger,
      genesisId: other.manifest.genesis_id,
    },
  });
  assert.equal(intact.pruning, "intact");
  assert.equal(intact.registryDependent, false);
});

test("preparsed ZIP64 directory includes the recorded extras", async () => {
  const { entries, records } = await a.unpackAuditum(archive(15));
  for (const maxDirectoryBytes of [536, 537]) {
    const result = await a.verifyAuditumEntries(entries, {
      zipRecords: records,
      limits: { maxDirectoryBytes },
    });
    assert.equal(result.valid, maxDirectoryBytes === 537);
  }
  records.delete("mimetype");
  assert.equal((await a.verifyAuditumEntries(entries, { zipRecords: records })).valid, false);
});

test("offline signer URI syntax and canonical key and signature encodings", async () => {
  const { entries, manifest } = await a.unpackAuditum(archive(8));
  const path = [...entries.keys()].filter((p) => p.startsWith("signatures/")).sort()[0]!;
  const signature = JSON.parse(new TextDecoder().decode(entries.get(path)));
  const replace = async (key: string, value: string) => {
    const { bytes, sha256 } = await a.sha256Jcs({ ...signature, [key]: value });
    entries.set(path, bytes);
    manifest.entries[path] = { ...manifest.entries[path]!, bytes: bytes.length, sha256 };
    entries.set("manifest.json", a.canonicalizeJcsBytes(manifest));
    return a.verifyAuditumEntries(entries);
  };
  for (const value of cases.valid_uri) assert.ok((await replace("signer_uri", value)).valid, value);
  for (const value of cases.invalid_uri)
    assert.equal(
      (await replace("signer_uri", value)).errors[0]?.code,
      a.AUDITUM_ERRORS.INVALID_SIGNATURE,
      value,
    );
  for (const [key, value] of Object.entries<string>(cases.noncanonical_base64url)) {
    const result = await replace(key, value);
    assert.equal(result.errors[0]?.code, a.AUDITUM_ERRORS.INVALID_SIGNATURE);
    assert.match(result.errors[0]!.message, /canonical/);
  }
});
