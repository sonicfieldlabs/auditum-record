/** Node harness for Python's independent verification of web-standard outputs. */
import * as a from "../src/index.ts";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const dir = process.argv[2]!;
const src = readFileSync(
  new URL(
    "../../../conformance/vectors/pairs/pos-02-bioacoustics-audiomoth-birdnet-full.auditum",
    import.meta.url,
  ),
);
const source = await a.unpackAuditum(src);
const key = await a.generateEd25519KeyPair();
const at = "2026-12-27T06:15:00Z";
const project = await a.projectAuditum(src, {
  targetProjection: "redacted",
  authority: "endangered-species-protection-policy",
  createdAt: at,
  note: "Stripped exact endangered-species nest GPS coordinates for public sharing.",
  signingKey: { privateKey: key.privateKey, publicKey: key.publicKey, signedAt: at },
  context: {
    reviewed_profiles: ["org.birdnet.bioacoustics/1"],
    destination_audience: "public_bioacoustics",
    evaluation_time: at,
    approved_receipts: source.manifest.head_ids,
    public_fields_reviewed: true,
  },
});
writeFileSync(join(dir, "projected.auditum"), project.bytes);
writeFileSync(
  join(dir, "wide.auditum"),
  await a.packAuditum(project.entries, { forceZip64: true }),
);
const media = source.manifest.media[0]!;
if (media.status !== "embedded") throw Error("Missing test WAV");
const encounter: a.EncounterLayer = {
  schema: "auditum.layer/1",
  kind: "encounter",
  created_at: at,
  parent_ids: [],
  subject: "Reference audio",
  media_bindings: [
    { media_id: media.id, sha256: media.sha256, byte_length: media.bytes, mime_type: media.mime },
  ],
};
const sig = await a.signLayerEd25519(encounter, key.privateKey, key.publicKey, { signedAt: at });
const signed = await a.packAuditum({
  profiles: ["auditum.governance/1"],
  projection: "full",
  media: [media],
  mediaFiles: new Map([[media.path, source.entries.get(media.path)!]]),
  layers: [encounter],
  signatures: [sig.signature],
});
writeFileSync(join(dir, "signed.auditum"), signed);
