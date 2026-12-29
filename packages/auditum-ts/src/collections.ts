/**
 * Tier 2 composable collections (auditum.collection/1): constellations, session weaves, and listening scores.
 */

import {
  computeEd25519KeyFingerprint,
  encodeBase64Url,
  validateSignatureStructure,
  verifyEd25519DetachedSignature,
  type SignLayerOptions,
} from "./crypto.ts";
import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import { canonicalizeJcsBytes, sha256BytesSync, sha256Hex, toOwnedBuffer } from "./jcs.ts";
import { safeResolver } from "./manifest.ts";
import { validate } from "./schema.ts";
import type {
  AuditumSignature,
  ExtMap,
  ProfileId,
  Rfc3339Timestamp,
  Sha256Hex,
  Sha256Ref,
} from "./types.ts";

export type CollectionKind = "corpus" | "constellation" | "session_weave" | "listening_score";
export type CollectionMemberStatus = "present" | "forgotten" | "withheld" | "unavailable";
export type ScoreTrackKind = "sound" | "listening" | "text" | "coded_silence";

export interface CollectionMember {
  genesis_id: Sha256Ref;
  status?: CollectionMemberStatus;
  absence_reason?: string;
  head_ids?: Sha256Ref[];
  logical_ids?: string[];
  role?: string;
  offset_ms?: number;
  start_utc?: Rfc3339Timestamp;
  duration_ms?: number;
  resolver_uri?: string;
  relative_path?: string;
}

export interface CollectionTie {
  from_genesis_id: Sha256Ref;
  to_genesis_id: Sha256Ref;
  from_layer_id?: Sha256Ref;
  to_layer_id?: Sha256Ref;
  from_time_range_ms?: [number, number];
  to_time_range_ms?: [number, number];
  relation_type: string;
  note?: string;
}

export interface CollectionMove {
  move_id?: string;
  role: "listening" | "reasoning" | "sounding" | "decision" | "evaluation";
  timestamp: Rfc3339Timestamp;
  genesis_id?: Sha256Ref;
  layer_id?: Sha256Ref;
  decision_outcome?: string;
  summary?: string;
}

export interface ScoreAutomationLane {
  parameter: "gain_db" | "pan";
  points: Array<{ at_ms: number; value: number }>;
}

export interface ScoreCue {
  cue_id: string;
  start_ms: number;
  end_ms: number;
  member_genesis_id?: Sha256Ref;
  layer_id?: Sha256Ref;
  media_id?: string;
  source_start_ms?: number;
  source_end_ms?: number;
  fade_in_ms?: number;
  fade_out_ms?: number;
  text?: string;
  overrides_sound?: boolean;
  absence_reason?: string;
  automation?: ScoreAutomationLane[];
}

export interface ScoreTrack {
  track_id: string;
  kind: ScoreTrackKind;
  label?: string;
  mute?: boolean;
  solo?: boolean;
  gain_db?: number;
  pan?: number;
  cues: ScoreCue[];
}

export interface ChildCollectionRef {
  collection_id: string;
  sha256?: Sha256Hex;
  member_count?: number;
  resolver_uri?: string;
  relative_path?: string;
}

export interface CollectionPolicyRef {
  policy_id: string;
  policy_sha256: Sha256Hex;
  policy_profile_sha256?: Sha256Hex;
  content_included: false;
}

export interface AuditumCollection {
  schema: "auditum.collection/1";
  collection_id: string;
  collection_kind?: CollectionKind;
  missing_member_policy?: "surface_absence" | "fail_closed";
  title: string;
  description?: string;
  created_at: Rfc3339Timestamp;
  profiles?: ProfileId[];
  logical_ids?: string[];
  orientation_sha256?: Sha256Hex;
  policy_ref?: CollectionPolicyRef;
  child_collections?: ChildCollectionRef[];
  members: CollectionMember[];
  ties?: CollectionTie[];
  moves?: CollectionMove[];
  score_tracks?: ScoreTrack[];
  signature?: AuditumSignature;
  ext?: ExtMap;
}

export interface ActiveScoreCue extends ScoreCue {
  track_id: string;
}

export interface AbsentScoreCue extends ActiveScoreCue {
  member_status: Exclude<CollectionMemberStatus, "present">;
}

export interface ScoreEvaluation {
  time_ms: number;
  coded_silence_active: boolean;
  sound_overridden_by_coded_silence: boolean;
  audible_sound_cues: ActiveScoreCue[];
  suppressed_sound_cues: ActiveScoreCue[];
  absent_sound_cues: AbsentScoreCue[];
  listening_cues: ActiveScoreCue[];
  text_cues: ActiveScoreCue[];
  coded_silence_cues: ActiveScoreCue[];
}

export function canonicalCollectionPayloadBytes(collection: AuditumCollection): Uint8Array {
  const { signature: _sig, ...unsigned } = collection;
  return canonicalizeJcsBytes(unsigned);
}

/**
 * Sign an auditum.collection/1 document over the canonical JCS bytes of the document
 * without its top-level `signature` field.
 */
export async function signCollectionEd25519(
  collection: AuditumCollection,
  privateKey: CryptoKey,
  publicKey: CryptoKey | Uint8Array,
  options?: SignLayerOptions,
): Promise<{
  collection: AuditumCollection;
  signature: AuditumSignature;
  digest: Sha256Hex;
}> {
  const { signature: _existing, ...unsigned } = collection;
  validateCollection(unsigned);
  const payloadBytes = canonicalizeJcsBytes(unsigned);
  const digest = await sha256Hex(payloadBytes);
  const rawPub =
    publicKey instanceof Uint8Array
      ? publicKey
      : new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  if (rawPub.byteLength !== 32) {
    throw new AuditumError(
      E.INVALID_SIGNATURE,
      `Ed25519 public key must be 32 bytes, got ${rawPub.byteLength}`,
    );
  }
  const keyFingerprint = await computeEd25519KeyFingerprint(rawPub);
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    toOwnedBuffer(payloadBytes),
  );
  const sigBytes = new Uint8Array(sigBuf);
  if (sigBytes.byteLength !== 64) {
    throw new AuditumError(E.INVALID_SIGNATURE, `Unexpected Ed25519 signature length: ${sigBytes.byteLength}`);
  }
  const sigObj: AuditumSignature = {
    schema: "auditum.signature/1",
    alg: "Ed25519",
    target_layer_id: `sha256:${digest}`,
    public_key: encodeBase64Url(rawPub),
    key_fingerprint: keyFingerprint,
    signature: encodeBase64Url(sigBytes),
    signed_at: options?.signedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    ...(options?.signerLabel !== undefined ? { signer_label: options.signerLabel } : {}),
    ...(options?.signerUri !== undefined ? { signer_uri: options.signerUri } : {}),
    ...(options?.purpose !== undefined ? { purpose: options.purpose } : {}),
    ...(options?.timestamps !== undefined ? { timestamps: options.timestamps } : {}),
    ...(options?.ext !== undefined ? { ext: options.ext } : {}),
  };
  const signed: AuditumCollection = { ...unsigned, signature: sigObj };
  validateCollection(signed);
  return { collection: signed, signature: sigObj, digest };
}

/**
 * Cryptographically verify the detached Ed25519 signature bound to an auditum.collection/1
 * document over the canonical RFC 8785 JCS bytes of the document without `signature`.
 */
export async function verifyCollectionSignature(doc: unknown): Promise<boolean> {
  const col = validateCollection(doc);
  if (col.signature === undefined) {
    throw new AuditumError(E.INVALID_SIGNATURE, "Collection does not carry a detached signature");
  }
  const payloadBytes = canonicalCollectionPayloadBytes(col);
  const ok = await verifyEd25519DetachedSignature(col.signature, payloadBytes);
  if (!ok) {
    throw new AuditumError(
      E.INVALID_SIGNATURE,
      "Invalid Ed25519 signature over canonical collection payload",
    );
  }
  return true;
}

/**
 * Validate an auditum.collection/1 document and cryptographically verify its
 * detached Ed25519 signature when present (unless `verifySignatures: false`).
 */
export async function verifyCollection(
  doc: unknown,
  options?: { verifySignatures?: boolean },
): Promise<AuditumCollection> {
  const col = validateCollection(doc);
  if (col.signature !== undefined && options?.verifySignatures !== false) {
    await verifyCollectionSignature(col);
  }
  return col;
}

/**
 * Synchronously validate collection schema, member declarations, signature
 * structure, and canonical target digest. Does NOT cryptographically verify the
 * Ed25519 signature bytes — use async `verifyCollection()` for full verification.
 */
export function validateCollection(doc: unknown): AuditumCollection {
  validate(doc, "collection", E.INVALID_MANIFEST);
  const col = doc as AuditumCollection;
  const policy = col.missing_member_policy ?? "surface_absence";
  const seenChildren = new Set<string>();
  for (const child of col.child_collections ?? []) {
    if (seenChildren.has(child.collection_id)) {
      throw new AuditumError(E.INVALID_MANIFEST, "Duplicate child collection_id");
    }
    seenChildren.add(child.collection_id);
    if (child.resolver_uri !== undefined && !safeResolver(child.resolver_uri, child.sha256)) {
      throw new AuditumError(E.INVALID_MANIFEST, "Unsafe child collection resolver_uri");
    }
  }
  if (col.signature !== undefined) {
    validateSignatureStructure(col.signature);
    const expectedTarget: Sha256Ref = `sha256:${sha256BytesSync(canonicalCollectionPayloadBytes(col))}`;
    if (col.signature.target_layer_id !== expectedTarget) {
      throw new AuditumError(
        E.INVALID_SIGNATURE,
        `Collection signature target_layer_id ${col.signature.target_layer_id} does not match canonical collection digest ${expectedTarget}`,
      );
    }
  }
  const memberIds = new Set<Sha256Ref>();
  const memberMeta = new Map<Sha256Ref, { status: CollectionMemberStatus; reason?: string }>();
  for (const m of col.members) {
    const st: CollectionMemberStatus = m.status ?? "present";
    const prior = memberMeta.get(m.genesis_id);
    if (prior !== undefined) {
      if (prior.status !== st) {
        throw new AuditumError(
          E.INVALID_MANIFEST,
          `Member ${m.genesis_id} declares conflicting statuses`,
        );
      }
      if (prior.reason !== m.absence_reason) {
        throw new AuditumError(
          E.INVALID_MANIFEST,
          `Member ${m.genesis_id} declares conflicting absence reasons`,
        );
      }
    }
    memberMeta.set(m.genesis_id, { status: st, reason: m.absence_reason });
    memberIds.add(m.genesis_id);
    if (policy === "fail_closed" && st !== "present") {
      throw new AuditumError(
        E.INVALID_MANIFEST,
        `Member ${m.genesis_id} is ${st} under fail_closed policy`,
      );
    }
  }
  for (const tie of col.ties ?? []) {
    if (!memberIds.has(tie.from_genesis_id) || !memberIds.has(tie.to_genesis_id)) {
      throw new AuditumError(E.INVALID_MANIFEST, "Collection tie references undeclared member");
    }
    if (tie.from_time_range_ms && tie.from_time_range_ms[0] > tie.from_time_range_ms[1]) {
      throw new AuditumError(E.INVALID_MANIFEST, "Reversed tie range");
    }
    if (tie.to_time_range_ms && tie.to_time_range_ms[0] > tie.to_time_range_ms[1]) {
      throw new AuditumError(E.INVALID_MANIFEST, "Reversed tie range");
    }
  }
  for (const move of col.moves ?? []) {
    if (move.genesis_id && !memberIds.has(move.genesis_id)) {
      throw new AuditumError(E.INVALID_MANIFEST, "Collection move references undeclared member");
    }
  }
  const seenTracks = new Set<string>();
  for (const track of col.score_tracks ?? []) {
    if (seenTracks.has(track.track_id)) {
      throw new AuditumError(E.INVALID_MANIFEST, "Duplicate score track_id");
    }
    seenTracks.add(track.track_id);
    const seenCues = new Set<string>();
    for (const cue of track.cues) {
      if (seenCues.has(cue.cue_id)) {
        throw new AuditumError(E.INVALID_MANIFEST, "Duplicate cue_id in track");
      }
      seenCues.add(cue.cue_id);
      if (cue.start_ms > cue.end_ms) {
        throw new AuditumError(E.INVALID_MANIFEST, "Reversed cue interval");
      }
      if (
        cue.source_start_ms !== undefined &&
        cue.source_end_ms !== undefined &&
        cue.source_start_ms > cue.source_end_ms
      ) {
        throw new AuditumError(E.INVALID_MANIFEST, "Reversed cue source interval");
      }
      if (cue.member_genesis_id && !memberIds.has(cue.member_genesis_id)) {
        throw new AuditumError(E.INVALID_MANIFEST, "Score cue references undeclared member");
      }
    }
  }
  return col;
}

export function scoreDurationMs(collection: AuditumCollection): number {
  let max = 0;
  for (const track of collection.score_tracks ?? []) {
    for (const cue of track.cues) {
      if (cue.end_ms > max) max = cue.end_ms;
    }
  }
  for (const m of collection.members) {
    if (typeof m.duration_ms === "number") {
      const end = (m.offset_ms ?? 0) + m.duration_ms;
      if (end > max) max = end;
    }
  }
  return max;
}

export function evaluateScoreAtTime(
  collection: AuditumCollection,
  timeMs: number,
): ScoreEvaluation {
  validateCollection(collection);
  const membersByGid = new Map<Sha256Ref, CollectionMember>();
  for (const m of collection.members) {
    membersByGid.set(m.genesis_id, m);
  }
  const tracks = collection.score_tracks ?? [];
  const hasSoloSound = tracks.some((t) => t.kind === "sound" && t.solo);
  const activeCodedSilence: ActiveScoreCue[] = [];
  const activeSoundPresent: ActiveScoreCue[] = [];
  const activeSoundAbsent: AbsentScoreCue[] = [];
  const activeListening: ActiveScoreCue[] = [];
  const activeText: ActiveScoreCue[] = [];

  for (const track of tracks) {
    for (const cue of track.cues) {
      if (!(cue.start_ms <= timeMs && timeMs < cue.end_ms)) continue;
      const item: ActiveScoreCue = { track_id: track.track_id, ...cue };
      if (track.kind === "coded_silence") {
        if (!track.mute) activeCodedSilence.push(item);
      } else if (track.kind === "sound") {
        if (track.mute || (hasSoloSound && !track.solo)) continue;
        const member = cue.member_genesis_id ? membersByGid.get(cue.member_genesis_id) : undefined;
        const status: CollectionMemberStatus = member?.status ?? "present";
        if (status !== "present") {
          const reason = cue.absence_reason ?? member?.absence_reason;
          activeSoundAbsent.push({
            ...item,
            member_status: status,
            ...(reason ? { absence_reason: reason } : {}),
          });
        } else {
          activeSoundPresent.push(item);
        }
      } else if (track.kind === "listening") {
        if (!track.mute) activeListening.push(item);
      } else if (track.kind === "text") {
        if (!track.mute) activeText.push(item);
      }
    }
  }

  const soundOverridden = activeCodedSilence.some((c) => c.overrides_sound !== false);
  return {
    time_ms: timeMs,
    coded_silence_active: activeCodedSilence.length > 0,
    sound_overridden_by_coded_silence: soundOverridden,
    audible_sound_cues: soundOverridden ? [] : activeSoundPresent,
    suppressed_sound_cues: soundOverridden ? activeSoundPresent : [],
    absent_sound_cues: activeSoundAbsent,
    listening_cues: activeListening,
    text_cues: activeText,
    coded_silence_cues: activeCodedSilence,
  };
}
