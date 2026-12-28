/**
 * Lightweight tamper-evident sidecar (.auditum) creation, verification, and materialization
 * for browser and Node environments (zero filesystem path leakage).
 */

import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import { ancestors } from "./graph.ts";
import { sha256Hex } from "./jcs.ts";
import { packAuditum, type BinaryArtifactInput } from "./project.ts";
import type {
  AuditumLayer,
  AuditumSignature,
  EncounterLayer,
  ExternalMediaEntry,
  ForgettingLayer,
  GovernanceLayer,
  MediaEntry,
  Rfc3339Timestamp,
  Sha256Hex,
  Sha256Ref,
} from "./types.ts";
import { verifyAuditumEntries } from "./verify.ts";
import { readZipArchive, type ArchiveInput } from "./zip.ts";

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

export interface CreateSidecarOptions {
  subject: string;
  mime: string;
  mediaId?: string;
  createdAt?: Rfc3339Timestamp;
  occurredAt?: Rfc3339Timestamp;
  timeZone?: string;
  durationMs?: number;
  sampleRateHz?: number;
  channels?: number;
  profiles?: string[];
  logicalIds?: string[];
  includeMarkdown?: boolean;
}

export interface VerifiedSidecarMedia {
  ok: true;
  genesisId: Sha256Ref;
  mediaId: string;
  sha256: Sha256Hex;
  bytes: number;
  mime: string;
}

export async function createSidecar(
  audioBytes: Uint8Array,
  options: CreateSidecarOptions,
): Promise<{ bytes: Uint8Array; sha256: Sha256Hex; mediaId: string }> {
  const mediaId = options.mediaId ?? "m0";
  const digest = await sha256Hex(audioBytes);
  const createdAt = options.createdAt ?? (new Date().toISOString().replace(/\.\d{3}Z$/, "Z") as Rfc3339Timestamp);
  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: createdAt,
    subject: options.subject,
    media_refs: [mediaId],
    ...(options.occurredAt ? { occurred_at: options.occurredAt } : {}),
    ...(options.timeZone ? { time_zone: options.timeZone } : {}),
  };
  const mediaEntry: ExternalMediaEntry = {
    id: mediaId,
    status: "external",
    sha256: digest,
    bytes: audioBytes.byteLength,
    mime: options.mime,
    resolvers: [`cas:sha256:${digest}`],
    ...(options.durationMs !== undefined ? { duration_ms: options.durationMs } : {}),
    ...(options.sampleRateHz !== undefined ? { sample_rate_hz: options.sampleRateHz } : {}),
    ...(options.channels !== undefined ? { channels: options.channels } : {}),
  };
  const archiveBytes = await packAuditum({
    projection: "thin",
    profiles: options.profiles ?? [],
    logicalIds: options.logicalIds ?? [],
    layers: [encounter],
    media: [mediaEntry],
    includeMarkdown: options.includeMarkdown ?? true,
  });
  return { bytes: archiveBytes, sha256: digest, mediaId };
}

export async function verifySidecarMedia(
  archiveInput: ArchiveInput,
  audioBytes: Uint8Array,
  options: { mediaId?: string; verifySignatures?: boolean } = {},
): Promise<VerifiedSidecarMedia> {
  const mediaId = options.mediaId ?? "m0";
  const parsed = await readZipArchive(archiveInput);
  const vr = await verifyAuditumEntries(parsed.entries, {
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
    verifySignatures: options.verifySignatures ?? true,
  });
  if (!vr.valid || !vr.manifest) {
    if (vr.errors.length > 0) {
      const first = vr.errors[0]!;
      throw new AuditumError(first.code, first.message, { path: first.path });
    }
    throw new AuditumError(E.INVALID_MANIFEST, "Sidecar archive failed verification");
  }
  const target = vr.manifest.media.find((m) => m.id === mediaId);
  if (!target) {
    throw new AuditumError(E.INVALID_MEDIA, `Unknown media_id: ${mediaId}`);
  }
  if (target.status !== "external") {
    throw new AuditumError(
      E.INVALID_MEDIA,
      `Media ${mediaId} has status ${target.status}, expected external`,
    );
  }
  const digest = await sha256Hex(audioBytes);
  if (digest !== target.sha256 || audioBytes.byteLength !== target.bytes) {
    throw new AuditumError(
      E.DIGEST_MISMATCH,
      `Sibling audio mismatch: expected ${target.sha256} (${target.bytes} B), got ${digest} (${audioBytes.byteLength} B)`,
    );
  }
  return {
    ok: true,
    genesisId: vr.manifest.genesis_id,
    mediaId,
    sha256: digest,
    bytes: audioBytes.byteLength,
    mime: target.mime,
  };
}

export async function materializeSidecar(
  archiveInput: ArchiveInput,
  audioBytes: Uint8Array,
  options: { mediaId?: string; extension?: string; includeMarkdown?: boolean } = {},
): Promise<Uint8Array> {
  const mediaId = options.mediaId ?? "m0";
  const verified = await verifySidecarMedia(archiveInput, audioBytes, { mediaId });
  const parsed = await readZipArchive(archiveInput);
  const vr = await verifyAuditumEntries(parsed.entries, {
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
  });
  if (!vr.valid || !vr.manifest || !vr.layers) {
    if (vr.errors.length > 0) {
      const first = vr.errors[0]!;
      throw new AuditumError(first.code, first.message, { path: first.path });
    }
    throw new AuditumError(E.INVALID_MANIFEST, "Sidecar archive failed verification");
  }
  if (vr.manifest.head_ids.length === 1) {
    const soleHead = vr.layers.get(vr.manifest.head_ids[0]!);
    if (
      soleHead?.kind === "governance" &&
      (soleHead as GovernanceLayer).subtype === "snapshot_attestation"
    ) {
      throw new AuditumError(
        E.DIGEST_MISMATCH,
        "Cannot materialize sidecar whose sole head is a snapshot_attestation",
      );
    }
  }
  const receipts = new Map<Sha256Ref, GovernanceLayer>();
  for (const [lid, layer] of vr.layers.entries()) {
    if (
      layer.kind === "forgetting" &&
      (layer as ForgettingLayer).pruned_media_sha256.includes(verified.sha256)
    ) {
      throw new AuditumError(
        E.FORGETTING_INVALID,
        `Cannot materialize media ${verified.sha256} pruned by forgetting receipt ${lid}`,
      );
    }
    if (layer.kind === "governance" && (layer as GovernanceLayer).subtype === "projection_receipt") {
      const gov = layer as GovernanceLayer;
      if (gov.stripped_media_sha256?.includes(verified.sha256)) {
        throw new AuditumError(
          E.INVALID_DISCLOSURE,
          `Cannot materialize media ${verified.sha256} stripped by projection receipt ${lid}`,
        );
      }
      receipts.set(lid, gov);
    }
  }
  if (receipts.size > 0) {
    const maximal = new Set(receipts.keys());
    for (const lid of receipts.keys()) {
      for (const p of ancestors(vr.layers, lid)) maximal.delete(p);
    }
    for (const lid of maximal) {
      if (receipts.get(lid)?.target_projection !== "full") {
        throw new AuditumError(
          E.INVALID_DISCLOSURE,
          "Cannot materialize sidecar carrying a non-full maximal projection_receipt",
        );
      }
    }
  }
  const ext = (
    options.extension ??
    (verified.mime === "audio/wav" ? "wav" : verified.mime === "audio/flac" ? "flac" : "bin")
  )
    .replace(/^\./, "")
    .toLowerCase();
  const relPath = `media/sha256/${verified.sha256}.${ext}`;

  const media: MediaEntry[] = vr.manifest.media.map((m) => {
    if (m.id !== mediaId) return m;
    const copy: Record<string, unknown> = { ...m, status: "embedded", path: relPath };
    delete copy.resolvers;
    return copy as unknown as MediaEntry;
  });

  const mediaFiles: Record<string, Uint8Array> = { [relPath]: audioBytes };
  const artifacts: BinaryArtifactInput[] = [];
  const signatures: AuditumSignature[] = [];
  for (const [p, meta] of Object.entries(vr.manifest.entries)) {
    const raw = parsed.entries.get(p);
    if (!raw) continue;
    if (meta.role === "media") mediaFiles[p] = raw;
    else if (meta.role === "feature" || meta.role === "preview" || meta.role === "extension") {
      artifacts.push({
        path: p,
        bytes: raw,
        mediaType: meta.media_type,
        role: meta.role,
        ...(meta.compression ? { compression: meta.compression } : {}),
      });
    } else if (meta.role === "signature") {
      signatures.push(JSON.parse(UTF8_DECODER.decode(raw)) as AuditumSignature);
    }
  }

  return packAuditum({
    specRevision: vr.manifest.spec_revision,
    projection: "full",
    profiles: vr.manifest.profiles,
    requiredProfiles: vr.manifest.required_profiles,
    logicalIds: vr.manifest.logical_ids,
    layers: [...vr.layers.values()] as AuditumLayer[],
    disclosures: [...(vr.disclosures?.values() ?? [])],
    signatures,
    media,
    mediaFiles,
    artifacts,
    includeMarkdown: options.includeMarkdown ?? parsed.entries.has("AUDITUM.md"),
  });
}

export const exportSidecar = createSidecar;
