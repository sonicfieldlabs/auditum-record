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

const UTF8_ENCODER = new TextEncoder();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Utf8HexSync(text: string): string {
  const bytes = UTF8_ENCODER.encode(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^ ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^ (w[i - 15]! >>> 3);
      const s1 = ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^ ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, "0")).join("");
}

export function compareEmbeddings(a: ExtractedEmbedding, b: ExtractedEmbedding): number | null {
  let idA: string;
  let idB: string;
  try {
    validateEmbeddingSpace(a.space);
    validateEmbeddingSpace(b.space);
    idA = sha256Utf8HexSync(canonicalizeJcs(a.space));
    idB = sha256Utf8HexSync(canonicalizeJcs(b.space));
  } catch {
    return null;
  }
  if (a.spaceId !== idA || b.spaceId !== idB || idA !== idB || a.space.metric !== "cosine") {
    return null;
  }
  if (a.vector.length !== a.space.dimensions || b.vector.length !== b.space.dimensions) {
    return null;
  }
  return cosineSimilarity(a.vector, b.vector);
}
