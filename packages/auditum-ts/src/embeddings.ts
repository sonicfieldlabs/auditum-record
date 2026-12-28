/**
 * Standardized dense float32 embedding artifacts in features/sha256/*.f32.
 */

import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import { canonicalizeJcs, sha256Hex, sha256Jcs } from "./jcs.ts";
import { validate } from "./schema.ts";
import type {
  AuditumManifest,
  EmbeddingSpace,
  FeatureRef,
  ObservationLayer,
  ReidentificationRisk,
  Sha256Ref,
} from "./types.ts";
import { verifyAuditumEntries } from "./verify.ts";
import { readZipArchive, type ArchiveInput } from "./zip.ts";

export const EMBEDDING_MIME = "application/octet-stream";

export interface BuiltEmbeddingFeature {
  featureRef: FeatureRef;
  path: string;
  bytes: Uint8Array;
}

export interface ExtractedEmbedding {
  readonly layerId: Sha256Ref;
  readonly featureRef: Readonly<FeatureRef>;
  readonly space: Readonly<EmbeddingSpace>;
  readonly spaceId: string;
  readonly vector: readonly number[];
  readonly path: string;
}

export function validateEmbeddingSpace(space: EmbeddingSpace): EmbeddingSpace {
  validate(space, "layer", E.INVALID_LAYER, undefined, "embeddingSpace");
  return space;
}

export async function embeddingSpaceId(space: EmbeddingSpace): Promise<string> {
  validateEmbeddingSpace(space);
  return (await sha256Jcs(space)).sha256;
}

export function encodeEmbeddingF32(vector: readonly number[]): Uint8Array {
  if (!Array.isArray(vector) || vector.length < 2) {
    throw new AuditumError(E.INVALID_LAYER, "Embedding vector must have >= 2 dimensions");
  }
  const out = new Uint8Array(vector.length * 4);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  for (let i = 0; i < vector.length; i++) {
    const v = vector[i]!;
    if (typeof v !== "number" || !Number.isFinite(v)) {
      throw new AuditumError(E.INVALID_LAYER, "Embedding vector must contain finite numbers");
    }
    view.setFloat32(i * 4, v, true);
    if (!Number.isFinite(view.getFloat32(i * 4, true))) {
      throw new AuditumError(E.INVALID_LAYER, "Embedding value overflows float32");
    }
  }
  return out;
}

export function decodeEmbeddingF32(raw: Uint8Array, dimensions: number): number[] {
  if (!Number.isInteger(dimensions) || dimensions < 2) {
    throw new AuditumError(E.INVALID_LAYER, "Invalid embedding dimensions");
  }
  const expected = dimensions * 4;
  if (raw.byteLength !== expected) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `Embedding float32 length mismatch: expected ${expected} bytes, got ${raw.byteLength}`,
    );
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const out: number[] = new Array(dimensions);
  for (let i = 0; i < dimensions; i++) {
    const v = view.getFloat32(i * 4, true);
    if (!Number.isFinite(v)) {
      throw new AuditumError(E.INVALID_LAYER, "Embedding float32 contains non-finite value");
    }
    out[i] = v;
  }
  return out;
}

export async function buildEmbeddingFeature(
  vector: readonly number[],
  space: EmbeddingSpace,
  options: {
    windowMs?: [number, number];
    reidentificationRisk?: ReidentificationRisk;
    kind?: string;
  } = {},
): Promise<BuiltEmbeddingFeature> {
  validateEmbeddingSpace(space);
  if (vector.length !== space.dimensions) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `Vector length ${vector.length} does not match space dimensions ${space.dimensions}`,
    );
  }
  const bytes = encodeEmbeddingF32(vector);
  const digest = await sha256Hex(bytes);
  const path = `features/sha256/${digest}.f32`;
  const featureRef: FeatureRef = {
    sha256: digest,
    mime: EMBEDDING_MIME,
    kind: options.kind ?? "embedding",
    path,
    dtype: "float32",
    embedding_space: { ...space },
    reidentification_risk: options.reidentificationRisk ?? "unknown",
  };
  if (options.windowMs !== undefined) {
    if (options.windowMs[0] < 0 || options.windowMs[1] < options.windowMs[0]) {
      throw new AuditumError(E.INVALID_LAYER, "Invalid embedding window_ms");
    }
    featureRef.window_ms = [options.windowMs[0], options.windowMs[1]];
  }
  validate(featureRef, "layer", E.INVALID_LAYER, undefined, "featureRef");
  return { featureRef, path, bytes };
}

export async function extractEmbeddings(
  input: ArchiveInput,
): Promise<ExtractedEmbedding[]> {
  const parsed = await readZipArchive(input);
  const vr = await verifyAuditumEntries(parsed.entries, {
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
  });
  if (!vr.valid || !vr.manifest || !vr.layers) {
    throw new AuditumError(E.INVALID_LAYER, "Cannot extract embeddings from invalid archive");
  }
  return extractEmbeddingsFromVerified(vr.manifest, vr.layers, parsed.entries);
}

export async function extractEmbeddingsFromVerified(
  manifest: AuditumManifest,
  layers: Map<Sha256Ref, { kind: string; feature_refs?: FeatureRef[] }>,
  entries: Map<string, Uint8Array>,
): Promise<ExtractedEmbedding[]> {
  const entriesBySha = new Map<string, string[]>();
  for (const [p, meta] of Object.entries(manifest.entries)) {
    if (meta.role === "feature") {
      const list = entriesBySha.get(meta.sha256) ?? [];
      list.push(p);
      entriesBySha.set(meta.sha256, list);
    }
  }
  const out: ExtractedEmbedding[] = [];
  const sortedIds = [...layers.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const lid of sortedIds) {
    const layer = layers.get(lid)!;
    if (layer.kind !== "observation") continue;
    const obs = layer as ObservationLayer;
    for (const ref of obs.feature_refs ?? []) {
      if (!ref.embedding_space) continue;
      const candidates = entriesBySha.get(ref.sha256) ?? [];
      const matched = candidates.filter(
        (p) => (!ref.path || ref.path === p) && manifest.entries[p]?.media_type === ref.mime,
      );
      if (matched.length !== 1) continue;
      const fpath = matched[0]!;
      const effectiveDtype = ref.dtype ?? (fpath.endsWith(".f32") ? "float32" : undefined);
      if (effectiveDtype !== "float32" || ref.mime !== EMBEDDING_MIME) continue;
      const raw = entries.get(fpath);
      if (!raw) continue;
      const vector = decodeEmbeddingF32(raw, ref.embedding_space.dimensions);
      const frozenSpace = Object.freeze({ ...ref.embedding_space });
      const frozenRef = Object.freeze({
        ...ref,
        embedding_space: frozenSpace,
        ...(ref.window_ms ? { window_ms: Object.freeze([...ref.window_ms]) as [number, number] } : {}),
      });
      out.push(
        Object.freeze({
          layerId: lid,
          featureRef: frozenRef,
          space: frozenSpace,
          spaceId: await embeddingSpaceId(frozenSpace),
          vector: Object.freeze(vector),
          path: fpath,
        }),
      );
    }
  }
  return out;
}

export function cosineSimilarity(vecA: readonly number[], vecB: readonly number[]): number | null {
  if (vecA.length !== vecB.length || vecA.length < 2) return null;
  let normSqA = 0;
  let normSqB = 0;
  for (let i = 0; i < vecA.length; i++) {
    const a = vecA[i]!;
    const b = vecB[i]!;
    if (typeof a !== "number" || typeof b !== "number" || !Number.isFinite(a) || !Number.isFinite(b)) {
      return null;
    }
    normSqA += a * a;
    normSqB += b * b;
  }
  const na = Math.sqrt(normSqA);
  const nb = Math.sqrt(normSqB);
  if (!Number.isFinite(na) || !Number.isFinite(nb) || na <= 1e-12 || nb <= 1e-12) return null;
  let dot = 0;
  for (let i = 0; i < vecA.length; i++) {
    dot += (vecA[i]! / na) * (vecB[i]! / nb);
  }
  return Math.max(-1, Math.min(1, dot));
}

export function compareEmbeddings(a: ExtractedEmbedding, b: ExtractedEmbedding): number | null {
  try {
    validateEmbeddingSpace(a.space);
    validateEmbeddingSpace(b.space);
  } catch {
    return null;
  }
  if (a.spaceId !== b.spaceId || a.space.metric !== "cosine") return null;
  if (canonicalizeJcs(a.space) !== canonicalizeJcs(b.space)) return null;
  return cosineSimilarity(a.vector, b.vector);
}
