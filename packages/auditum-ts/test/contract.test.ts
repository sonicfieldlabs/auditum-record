import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as a from "../src/index.ts";
import { safeResolver } from "../src/manifest.ts";
const root = fileURLToPath(new URL("../../../", import.meta.url));
const m = JSON.parse(readFileSync(join(root, "conformance/matrix.json"), "utf8"));
const idx = JSON.parse(readFileSync(join(root, "conformance/vectors/vectors-index.json"), "utf8"));
const get = (id: string) =>
  new Uint8Array(readFileSync(join(root, "conformance/vectors", id + ".auditum")));
const pos = (n: number) => get(m.positive_vectors[n - 1].id);
assert.equal(m.authorization_vectors.length, 9);
for (const row of m.authorization_vectors)
  test(row.id, async () => {
    const input = get(row.archive_id);
    const r = await a.verifyAuditumBytes(input);
    assert.ok(r.valid);
    const layers = [...r.layers!];
    if (row.operation === "assess_pruning") {
      const [receiptId, f] = layers.find(([, l]) => l.kind === "forgetting")!;
      assert.ok(f.kind === "forgetting");
      const genesisId = r.manifest!.genesis_id;
      assert.deepEqual(r.manifest!.head_ids, [genesisId, receiptId].sort());
      assert.equal(r.pruning, "declared_pruned");
      const approved = row.id.startsWith("auth-09");
      const report = await a.verifyAuditumBytes(input, {
        approvedPruning: approved ? [{ genesisId, receiptId, scope: "encounter" }] : [],
      });
      assert.equal(report.pruning, row.expected_result);
      if (approved) {
        const ledger = { genesisId, prunedMediaSha256: f.pruned_media_sha256 };
        const other = await a.verifyAuditumBytes(pos(8), { tombstoneLedger: ledger });
        assert.ok(other.valid);
        assert.equal(other.manifest!.media[0]!.sha256, f.pruned_media_sha256[0]);
        const conflict = await a.verifyAuditumBytes(pos(8), {
          tombstoneLedger: { ...ledger, genesisId: other.manifest!.genesis_id },
        });
        assert.equal(conflict.errors[0]!.code, a.AUDITUM_ERRORS.FORGETTING_INVALID);
      }
      return;
    }
    const ctx = {
      ...row.context,
      public_fields_reviewed: true,
      approved_receipts: layers
        .filter(
          ([, l]) =>
            l.kind === "governance" && l.authority === "steward" && l.subtype === "media_release",
        )
        .map(([k]) => k),
    };
    if (row.expected_result === "authorized") {
      assert.ok(await a.authorizeExport(input, ctx));
      await assert.rejects(() => a.authorizeExport(input, { ...ctx, approved_receipts: [] }), {
        code: a.AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
      });
    } else
      await assert.rejects(() => a.authorizeExport(input, ctx), { code: row.expected_error_code });
  });
test("exact golden summaries and suppression aliases", async () => {
  for (const n of [12, 19]) {
    const r = await a.unpackAuditum(pos(n));
    const expected =
      m.markdown_contract["pos-" + n]
        .join("\n")
        .replaceAll("<genesis_id>", r.manifest.genesis_id)
        .replace("<sole_head_id>", r.manifest.head_ids[0]) + "\n";
    assert.equal(r.markdown, expected);
    if (n === 12) {
      const l = r.layers.get(r.manifest.head_ids[0]!)!;
      assert.ok(l.kind === "governance");
      r.layers.delete(r.manifest.head_ids[0]!);
      for (const rule of [
        "no_untyped_prose",
        "structured-headers-only",
        "NO-FREE-TEXT ",
        "suppress-free-text",
        "unrelated-free-text",
      ]) {
        const changed = { ...l, rules_applied: [rule] };
        const id = (await a.computeLayerId(changed)).id;
        const text = a.renderAuditumMarkdown(
          { ...r.manifest, head_ids: [id] },
          new Map([...r.layers, [id, changed]]),
        );
        assert.equal(text.includes("PUBLIC"), rule.startsWith("unrelated"));
      }
    }
  }
});
test("no private markers in public entries and exact pos-02 reprojection", async () => {
  const src = get("pairs/pos-02-bioacoustics-audiomoth-birdnet-full");
  const full = await a.unpackAuditum(src);
  for (const n of [2, 3]) {
    const publicRecord = await a.unpackAuditum(pos(n));
    for (const [k, v] of publicRecord.entries)
      assert.doesNotMatch(
        k + new TextDecoder().decode(v),
        /PRIVATE_TRANSCRIPT_03|protected-ridge-04|6\.31415/,
      );
    assert.equal(publicRecord.disclosures.size, 0);
    if (n === 2) {
      const p = await a.projectAuditum(src, {
        targetProjection: "redacted",
        authority: "endangered-species-protection-policy",
        createdAt: "2026-12-27T06:15:00Z",
        note: "Stripped exact endangered-species nest GPS coordinates for public sharing.",
        context: {
          reviewed_profiles: ["org.birdnet.bioacoustics/1"],
          destination_audience: "public_bioacoustics",
          evaluation_time: "2026-12-27T06:15:00Z",
          approved_receipts: full.manifest.head_ids,
          public_fields_reviewed: true,
        },
      });
      assert.deepEqual(p.entries, publicRecord.entries);
      for (const [path, data] of structuredClone(p.entries)) {
        assert.deepEqual(new Uint8Array(data.buffer), publicRecord.entries.get(path), path);
        assert.equal(data.byteOffset, 0);
      }
      for (const value of full.entries.values()) {
        assert.notEqual(value.buffer, src.buffer);
        assert.equal(value.byteLength, value.buffer.byteLength);
      }
    } else {
      assert.equal(publicRecord.manifest.media[0]?.absence_kind, "not_retained");
      const receipt = publicRecord.layers.get(publicRecord.manifest.head_ids[0]!)!;
      assert.ok(receipt.kind === "governance");
      assert.deepEqual(receipt.stripped_disclosure_ids, [
        (
          await a.sha256Jcs({
            schema: "auditum.disclosure/1",
            audience: "private",
            category: "private_note",
            payload: { text: "PRIVATE_TRANSCRIPT_03" },
          })
        ).ref,
      ]);
    }
  }
});
test("host limits across byte, map, pack and locator", async () => {
  const bytes = pos(15),
    r = await a.unpackAuditum(bytes);
  for (const limits of [
    { maxJsonEntryBytes: 1 },
    { maxJsonDepth: 1 },
    { maxPathBytes: 1 },
    { maxDirectoryBytes: 1 },
    { maxMetadataBytes: 1 },
    { maxMediaBytes: 0 },
    { maxEntries: 2 },
    { maxDeflateRatio: 1 },
    { maxTailCompressedBytes: 10 },
    { maxMemoryBytes: 32 },
  ]) {
    const result = await a.verifyAuditumBytes(bytes, { limits });
    assert.equal(result.valid, false);
    const parsed = await a.verifyAuditumEntries(r.entries, { limits, zipRecords: r.records });
    assert.equal(parsed.valid, false);
    assert.equal(parsed.errors[0]?.code, result.errors[0]?.code);
    assert.equal((await a.verifyAuditumEntries(r.entries, { limits })).valid, false);
    await assert.rejects(
      () => a.packAuditum(r.entries, { verifyOptions: { limits } }),
      a.AuditumError,
    );
    await assert.rejects(
      () => a.locateMediaSlice(new Blob([bytes]), r.manifest.media[0]!.sha256!, limits),
      a.AuditumError,
    );
  }
});
test("explicit false alignment survives ordinary and forced ZIP64 repacks", async () => {
  const mediaFiles = new Map<string, Uint8Array>();
  const media = [];
  for (let i = 0; i < 2; i++) {
    const bytes = new Uint8Array(17).fill(i);
    const sha256 = await a.sha256Hex(bytes);
    const path = "media/sha256/" + sha256 + ".wav";
    mediaFiles.set(path, bytes);
    media.push({
      id: "m" + i,
      status: "embedded" as const,
      sha256,
      path,
      bytes: 17,
      mime: "audio/wav",
    });
  }
  const { entries, manifest } = await a.buildAuditumEntries({
    projection: "full",
    media,
    mediaFiles,
    layers: [...(await a.unpackAuditum(pos(15))).layers.values()],
  });
  const meta = manifest.entries[[...mediaFiles.keys()].sort()[1]!]!;
  meta.aligned_64 = false;
  entries.set("manifest.json", a.canonicalizeJcsBytes(manifest));
  for (const forceZip64 of [false, true]) {
    const bytes = await a.packAuditum(entries, { forceZip64 });
    assert.deepEqual((await a.unpackAuditum(bytes)).entries, entries);
    assert.equal((await a.locateMediaSlice(bytes, meta.sha256)).aligned64, false);
  }
});
test("trusted binding, skipped signatures, historical snapshot", async () => {
  for (const n of [8, 18]) {
    const r = await a.verifyAuditumBytes(pos(n), {
      trustedMediaKeys: [idx.test_ed25519_public_key_b64url],
    });
    assert.equal(r.currentSnapshot, n === 18);
    assert.deepEqual(r.authenticatedMedia, ["m0"]);
    assert.deepEqual(
      r.verifiedTargets,
      r.signatures!.map((s) => s.signature.target_layer_id).sort(),
    );
    const skipped = await a.verifyAuditumBytes(pos(n), { verifySignatures: false });
    assert.equal(skipped.assurance, "skipped");
    assert.equal(skipped.currentSnapshot, false);
    assert.deepEqual(skipped.signedMedia, []);
    assert.deepEqual(skipped.verifiedTargets, []);
  }
  const r = await a.unpackAuditum(pos(18));
  const m = r.manifest,
    media = m.media[0]!;
  const later = await a.packAuditum({
    projection: "full",
    profiles: m.profiles,
    requiredProfiles: m.required_profiles,
    media: m.media,
    mediaFiles: new Map([[media.path!, r.entries.get(media.path!)!]]),
    layers: [
      ...r.layers.values(),
      {
        schema: "auditum.layer/1",
        kind: "annotation",
        annotation_type: "other",
        target_layer_ids: m.head_ids,
        parent_ids: m.head_ids,
        created_at: "2026-12-27T10:20:00Z",
      },
    ],
    signatures: r.signatures.map((s) => s.signature),
  });
  const v = await a.verifyAuditumBytes(later);
  assert.ok(v.valid && !v.currentSnapshot && v.signatures!.length === 2);
});
test("standalone isolated stdlib emitter", async () => {
  const dir = mkdtempSync(join(tmpdir(), "auditum-emitter-"));
  try {
    const p = join(dir, "minimal.auditum");
    execFileSync("python3", ["-I", "-S", join(root, "examples/minimal_emitter.py"), p]);
    const bytes = readFileSync(p);
    assert.ok((await a.verifyAuditumBytes(bytes)).valid);
    assert.deepEqual(new Uint8Array(bytes), pos(1));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
test("offline resolver classifications", () => {
  for (const host of [
    "127.0.0.1",
    "example.local",
    "test.home.arpa",
    "192.0.2.32",
    "100.64.0.1",
    "localhost",
    "0x7f.1",
    "[::1]",
    "[2001:db8::4]",
    "[2002::]",
    "x.invalid:65536",
  ])
    assert.equal(safeResolver("https://" + host + "/a"), false);
  for (const host of ["archive.example.org:443", "[2606:4700:4700::1111]", "8.8.8.8"])
    assert.ok(safeResolver("https://" + host + "/abc?q=1"));
});
test("duplicate media digests, thin conversion and feature removal", async () => {
  const ctx = {
    destination_audience: "public",
    evaluation_time: "2026-12-27T10:00:00Z",
    public_fields_reviewed: true,
  };
  const r = await a.unpackAuditum(pos(15)),
    d = r.manifest.media[0]!;
  assert.ok(d.status === "embedded");
  const src = await a.packAuditum({
    projection: "full",
    media: [d, { ...d, id: "m1" }],
    layers: [...r.layers.values()],
    mediaFiles: new Map([[d.path, r.entries.get(d.path)!]]),
  });
  const out = await a.projectAuditum(src, {
    targetProjection: "redacted",
    authority: "policy",
    context: ctx,
    stripMediaSha256: [d.sha256],
  });
  assert.deepEqual(out.strippedMediaSha256, [d.sha256]);
  assert.deepEqual(
    out.manifest.media.map((d) => d.status),
    ["withheld", "withheld"],
  );
  const thin = await a.projectAuditum(src, {
    targetProjection: "thin",
    authority: "policy",
    context: {
      ...ctx,
      approved_external: await Promise.all(
        [d.id, "m1"].map(
          async (id) =>
            (
              await a.sha256Jcs({
                id,
                sha256: d.sha256,
                bytes: d.bytes,
                mime: d.mime,
                status: "external",
                resolvers: ["cas:sha256:" + d.sha256],
              })
            ).sha256,
        ),
      ),
    },
    externalResolvers: { [d.sha256]: ["cas:sha256:" + d.sha256] },
  });
  assert.deepEqual(thin.strippedMediaSha256, [d.sha256]);
  assert.ok(thin.manifest.media.every((d) => d.status === "external" && !d.path));
  const stripped = await a.projectAuditum(pos(5), {
    targetProjection: "absent",
    authority: "policy",
    context: ctx,
  });
  assert.ok(![...stripped.entries.keys()].some((p) => p.startsWith("features/")));
  await assert.rejects(
    () => a.projectAuditum(pos(5), { targetProjection: "full", authority: "policy", context: ctx }),
    a.AuditumError,
  );
  await assert.rejects(
    () =>
      a.projectAuditum(pos(9), { targetProjection: "redacted", authority: "policy", context: ctx }),
    a.AuditumError,
  );
});
test("section preflight is shared by all locators", async () => {
  for (const n of [19, 20, 21, 22, 23, 24, 25, 37, 38]) {
    const neg = m.negative_vectors[n - 1];
    await assert.rejects(() => a.locateMediaSlice(new Blob([get(neg.id)]), "0".repeat(64)), {
      code: neg.expected_error_code,
    });
  }
  const bytes = pos(15),
    r = await a.unpackAuditum(bytes);
  const slice = await a.locateMediaSlice(new Blob([bytes]), r.manifest.media[0]!.sha256!);
  assert.equal(slice.integrity, "unverified");
  assert.equal(slice.dataStart % 64, 0);
});
test("canonical key encoding, calendar timestamps and code point lengths", async () => {
  assert.throws(() => a.decodeBase64Url("AB"), a.AuditumError);
  const g: a.EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    subject: "🌳".repeat(2048),
    created_at: "2024-02-29T12:00:00.123456789Z",
    parent_ids: [],
  };
  const pack = (layer: a.EncounterLayer) =>
    a.packAuditum({ layers: [layer], media: [], projection: "absent", includeMarkdown: false });
  await pack(g);
  for (const change of [
    { created_at: "2025-02-29T12:00:00Z" },
    { subject: g.subject + "a" },
    { capture_apparatus: { channels: true } },
  ])
    await assert.rejects(() => pack({ ...g, ...change } as a.EncounterLayer), a.AuditumError);
});
