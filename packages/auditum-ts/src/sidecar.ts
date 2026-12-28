/**
 * Lightweight tamper-evident sidecar (.auditum) creation, pure-Uint8Array RIFF/RF64/BWF/FLAC
 * header probing, institutional manifest sidecar generation, sibling verification, and
 * single/multi-media materialization for browser and Node environments.
 */

import { signLayerEd25519 } from "./crypto.ts";
import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import { ancestors } from "./graph.ts";
import { bytesToHex, sha256Hex } from "./jcs.ts";
import {
  computeLayerId,
  packAuditum,
  type BinaryArtifactInput,
  type ProjectSigningConfig,
} from "./project.ts";
import type {
  AbsenceRecord,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  CaptureApparatus,
  EncounterEnvironment,
  EncounterLayer,
  ExtMap,
  ExternalMediaEntry,
  ForgettingLayer,
  GovernanceLayer,
  MediaBinding,
  MediaEntry,
  MediaRole,
  Rfc3339Timestamp,
  RuleOutcome,
  SampleFormat,
  Sha256Hex,
  Sha256Ref,
  SoftBinding,
} from "./types.ts";
import { verifyAuditumEntries } from "./verify.ts";
import { readZipArchive, type ArchiveInput } from "./zip.ts";

const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true });
const UTF8_DECODER_LENIENT = new TextDecoder("utf-8", { fatal: false });
const MAX_META_CHUNK = 1024 * 1024;

const IXML_FIELDS = new Set([
  "PROJECT",
  "SCENE",
  "TAKE",
  "TAPE",
  "NOTE",
  "UBITS",
  "BWF_ORIGINATOR",
  "TIMECODE_RATE",
  "TIMECODE_FLAG",
  "FILE_UID",
]);

const MIME_BY_EXT: Readonly<Record<string, string>> = {
  ".wav": "audio/wav",
  ".rf64": "audio/wav",
  ".bwf": "audio/wav",
  ".flac": "audio/flac",
  ".opus": "audio/ogg",
  ".ogg": "audio/ogg",
  ".mp3": "audio/mpeg",
  ".m4a": "audio/mp4",
  ".aif": "audio/aiff",
  ".aiff": "audio/aiff",
  ".webm": "audio/webm",
};

const EXT_BY_MIME: Readonly<Record<string, string>> = {
  "audio/wav": "wav",
  "audio/x-wav": "wav",
  "audio/flac": "flac",
  "audio/ogg": "ogg",
  "audio/mpeg": "mp3",
  "audio/mp4": "m4a",
  "audio/aiff": "aiff",
  "audio/webm": "webm",
};

export interface ProbedBwfInfo {
  version: number;
  time_reference_samples: number;
  description?: string;
  originator?: string;
  originator_reference?: string;
  origination_date?: string;
  origination_time?: string;
  coding_history?: string;
}

export interface ProbedCuePoint {
  cue_id: number;
  sample_offset: number;
  label?: string;
}

export interface ProbedAudioHeaders {
  format: string;
  mime: string;
  sample_rate_hz?: number;
  channels?: number;
  bit_depth?: number;
  sample_format?: SampleFormat;
  total_samples?: number;
  duration_ms?: number;
  time_reference_samples?: number;
  bwf?: ProbedBwfInfo;
  ixml?: Record<string, string>;
  cues?: ProbedCuePoint[];
  info_comments?: Record<string, string>;
  seektable_present?: boolean;
  audio_md5?: string;
  vorbis_comments?: Record<string, string>;
}

function asciiTag(bytes: Uint8Array, offset: number, len = 4): string {
  let s = "";
  for (let i = 0; i < len && offset + i < bytes.byteLength; i++) {
    s += String.fromCharCode(bytes[offset + i]!);
  }
  return s;
}

function cleanCstr(bytes: Uint8Array): string {
  let end = bytes.byteLength;
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) {
      end = i;
      break;
    }
  }
  return UTF8_DECODER_LENIENT.decode(bytes.subarray(0, end)).trim();
}

function extractIxmlFields(rawXml: string): Record<string, string> {
  const upper = rawXml.toUpperCase();
  if (!rawXml || upper.includes("<!DOCTYPE") || upper.includes("<!ENTITY")) {
    return {};
  }
  const out: Record<string, string> = {};
  const tagRe = /<([A-Za-z_][\w.:-]*)(?:\s[^>]*)?>([^<]*)<\/\1>/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(rawXml)) !== null) {
    const rawTag = m[1]!;
    const colon = rawTag.lastIndexOf(":");
    const local = (colon >= 0 ? rawTag.slice(colon + 1) : rawTag).toUpperCase();
    const val = (m[2] ?? "").trim();
    if (IXML_FIELDS.has(local) && val) {
      out[local.toLowerCase()] = val;
    }
  }
  return out;
}

function probeWavRiffRf64(bytes: Uint8Array): ProbedAudioHeaders | null {
  if (bytes.byteLength < 12) return null;
  const head = asciiTag(bytes, 0, 4);
  const form = asciiTag(bytes, 8, 4);
  if ((head !== "RIFF" && head !== "RF64") || form !== "WAVE") return null;

  const isRf64 = head === "RF64";
  const out: ProbedAudioHeaders = {
    format: isRf64 ? "rf64" : "wav",
    mime: "audio/wav",
  };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fileSize = bytes.byteLength;

  let ds64DataSize: number | undefined;
  let ds64SampleCount: number | undefined;
  let dataBytes: number | undefined;
  let blockAlign: number | undefined;
  const cuesById = new Map<number, ProbedCuePoint>();
  const cueOrder: number[] = [];
  const cueLabels = new Map<number, string>();
  const infoComments: Record<string, string> = {};

  let offset = 12;
  while (offset + 8 <= fileSize) {
    const cid = asciiTag(bytes, offset, 4);
    const csize = view.getUint32(offset + 4, true);
    const payloadStart = offset + 8;
    const avail = Math.min(csize, fileSize - payloadStart);

    if (cid === "ds64" && csize >= 24 && csize <= MAX_META_CHUNK && avail >= 24) {
      ds64DataSize = Number(view.getBigUint64(payloadStart + 8, true));
      ds64SampleCount = Number(view.getBigUint64(payloadStart + 16, true));
    } else if (cid === "fmt " && csize >= 16 && csize <= MAX_META_CHUNK && avail >= 16) {
      const wfmt = view.getUint16(payloadStart, true);
      const ch = view.getUint16(payloadStart + 2, true);
      const sr = view.getUint32(payloadStart + 4, true);
      const blk = view.getUint16(payloadStart + 12, true);
      const bits = view.getUint16(payloadStart + 14, true);
      if (sr > 0) out.sample_rate_hz = sr;
      if (ch > 0) out.channels = ch;
      if (bits > 0) out.bit_depth = bits;
      if (blk > 0) blockAlign = blk;
      if (wfmt === 1) {
        out.sample_format = "pcm_int";
      } else if (wfmt === 3) {
        out.sample_format = "ieee_float";
      } else if (wfmt === 0xfffe && avail >= 40) {
        const subfmt = view.getUint16(payloadStart + 24, true);
        out.sample_format = subfmt === 1 ? "pcm_int" : subfmt === 3 ? "ieee_float" : "other";
      } else {
        out.sample_format = "compressed";
      }
    } else if (cid === "data") {
      const actualSize =
        isRf64 && csize === 0xffffffff && ds64DataSize !== undefined ? ds64DataSize : csize;
      dataBytes = actualSize;
      const seekSize = actualSize + (actualSize & 1);
      offset = Math.min(fileSize, payloadStart + seekSize);
      continue;
    } else if (cid === "bext" && csize >= 348 && csize <= MAX_META_CHUNK && avail >= 348) {
      const body = bytes.subarray(payloadStart, payloadStart + avail);
      const timeRef = Number(view.getBigUint64(payloadStart + 338, true));
      const bextVer = view.getUint16(payloadStart + 346, true);
      const bwf: ProbedBwfInfo = {
        version: bextVer,
        time_reference_samples: timeRef,
      };
      const desc = cleanCstr(body.subarray(0, 256));
      const orig = cleanCstr(body.subarray(256, 288));
      const origRef = cleanCstr(body.subarray(288, 320));
      const origDate = cleanCstr(body.subarray(320, 330));
      const origTime = cleanCstr(body.subarray(330, 338));
      if (desc) bwf.description = desc;
      if (orig) bwf.originator = orig;
      if (origRef) bwf.originator_reference = origRef;
      if (origDate) bwf.origination_date = origDate;
      if (origTime) bwf.origination_time = origTime;
      if (body.byteLength > 602) {
        const chist = cleanCstr(body.subarray(602));
        if (chist) bwf.coding_history = chist;
      }
      out.bwf = bwf;
      out.time_reference_samples = timeRef;
    } else if (cid.toLowerCase() === "ixml" && csize > 0 && csize <= MAX_META_CHUNK && avail > 0) {
      const rawXml = cleanCstr(bytes.subarray(payloadStart, payloadStart + avail));
      const ixmlData = extractIxmlFields(rawXml);
      if (Object.keys(ixmlData).length > 0) {
        out.ixml = ixmlData;
      }
    } else if (cid === "cue " && csize >= 4 && csize <= MAX_META_CHUNK && avail >= 4) {
      const ncues = view.getUint32(payloadStart, true);
      for (let idx = 0; idx < ncues; idx++) {
        const off = payloadStart + 4 + idx * 24;
        if (off + 24 > payloadStart + avail) break;
        const cueId = view.getUint32(off, true);
        const smpOff = view.getUint32(off + 20, true);
        cuesById.set(cueId, { cue_id: cueId, sample_offset: smpOff });
        cueOrder.push(cueId);
      }
    } else if (cid === "LIST" && csize >= 4 && csize <= MAX_META_CHUNK && avail >= 4) {
      const ltype = asciiTag(bytes, payloadStart, 4);
      let pos = payloadStart + 4;
      const listEnd = payloadStart + avail;
      while (pos + 8 <= listEnd) {
        const subId = asciiTag(bytes, pos, 4);
        const subSz = view.getUint32(pos + 4, true);
        pos += 8;
        const subAvail = Math.min(subSz, listEnd - pos);
        const subData = bytes.subarray(pos, pos + subAvail);
        pos += subSz + (subSz & 1);
        if (ltype === "adtl" && subId === "labl" && subData.byteLength >= 4) {
          const cidVal = new DataView(
            subData.buffer,
            subData.byteOffset,
            subData.byteLength,
          ).getUint32(0, true);
          const lbl = cleanCstr(subData.subarray(4));
          if (lbl) cueLabels.set(cidVal, lbl);
        } else if (ltype === "INFO") {
          const key = subId.trim();
          const val = cleanCstr(subData);
          if (key && val) infoComments[key] = val;
        }
      }
    }

    const nextPos = payloadStart + csize + (csize & 1);
    if (nextPos <= payloadStart) break;
    offset = Math.min(fileSize, nextPos);
  }

  if (cueOrder.length > 0) {
    out.cues = cueOrder.map((cidVal) => {
      const base = cuesById.get(cidVal)!;
      const lbl = cueLabels.get(cidVal);
      return lbl !== undefined ? { ...base, label: lbl } : { ...base };
    });
  }
  if (Object.keys(infoComments).length > 0) {
    out.info_comments = infoComments;
  }

  let totalSamples: number | undefined;
  if (isRf64 && ds64SampleCount !== undefined && ds64SampleCount > 0) {
    totalSamples = ds64SampleCount;
  } else if (dataBytes !== undefined && blockAlign !== undefined && blockAlign > 0) {
    totalSamples = Math.floor(dataBytes / blockAlign);
  }
  if (totalSamples !== undefined) {
    out.total_samples = totalSamples;
    if (out.sample_rate_hz !== undefined && out.sample_rate_hz > 0) {
      out.duration_ms = Math.round((totalSamples / out.sample_rate_hz) * 1000 * 1000) / 1000;
    }
  }
  return out;
}

function probeFlac(bytes: Uint8Array): ProbedAudioHeaders | null {
  if (bytes.byteLength < 4 || asciiTag(bytes, 0, 4) !== "fLaC") return null;
  const out: ProbedAudioHeaders = {
    format: "flac",
    mime: "audio/flac",
    seektable_present: false,
  };
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const fileSize = bytes.byteLength;
  let offset = 4;

  while (offset + 4 <= fileSize) {
    const b0 = bytes[offset]!;
    const isLast = (b0 & 0x80) !== 0;
    const btype = b0 & 0x7f;
    const blen = (bytes[offset + 1]! << 16) | (bytes[offset + 2]! << 8) | bytes[offset + 3]!;
    const payloadStart = offset + 4;
    const avail = Math.min(blen, fileSize - payloadStart);

    if (btype === 0 && blen >= 34 && avail >= 34) {
      const bits = view.getBigUint64(payloadStart + 10, false);
      const sr = Number((bits >> 44n) & 0xfffffn);
      const ch = Number((bits >> 41n) & 0x7n) + 1;
      const bps = Number((bits >> 36n) & 0x1fn) + 1;
      const totalSamples = Number(bits & 0xfffffffffn);
      if (sr > 0) out.sample_rate_hz = sr;
      out.channels = ch;
      out.bit_depth = bps;
      out.sample_format = "pcm_int";
      if (totalSamples > 0) {
        out.total_samples = totalSamples;
        if (sr > 0) {
          out.duration_ms = Math.round((totalSamples / sr) * 1000 * 1000) / 1000;
        }
      }
      out.audio_md5 = bytesToHex(bytes.subarray(payloadStart + 18, payloadStart + 34));
    } else if (btype === 3) {
      out.seektable_present = true;
    } else if (btype === 4 && blen <= MAX_META_CHUNK && avail >= 4) {
      const vlen = view.getUint32(payloadStart, true);
      let pos = payloadStart + 4 + vlen;
      const blockEnd = payloadStart + avail;
      const comments: Record<string, string> = {};
      if (pos + 4 <= blockEnd) {
        const count = view.getUint32(pos, true);
        pos += 4;
        for (let i = 0; i < count; i++) {
          if (pos + 4 > blockEnd) break;
          const clen = view.getUint32(pos, true);
          pos += 4;
          if (pos + clen > blockEnd) break;
          const entry = UTF8_DECODER_LENIENT.decode(bytes.subarray(pos, pos + clen));
          pos += clen;
          const eq = entry.indexOf("=");
          if (eq >= 0) {
            comments[entry.slice(0, eq).trim().toUpperCase()] = entry.slice(eq + 1).trim();
          }
        }
      }
      if (Object.keys(comments).length > 0) {
        out.vorbis_comments = comments;
      }
    }

    offset = Math.min(fileSize, payloadStart + blen);
    if (isLast) break;
  }
  return out;
}

/**
 * Pure Uint8Array / DataView audio header prober for RIFF WAV, RF64, BWF
 * (ds64, fmt, bext, iXML, cue, labl, INFO) and FLAC (STREAMINFO, SEEKTABLE, VORBIS_COMMENT).
 * Zero dependencies, 100% browser-safe and Node-safe.
 */
export function probeAudioHeaders(
  audioBytes: Uint8Array,
  options?: { filename?: string; mime?: string },
): ProbedAudioHeaders {
  const wav = probeWavRiffRf64(audioBytes);
  if (wav) return wav;
  const flac = probeFlac(audioBytes);
  if (flac) return flac;

  const dotIdx = options?.filename ? options.filename.lastIndexOf(".") : -1;
  const ext = dotIdx >= 0 ? options!.filename!.slice(dotIdx).toLowerCase() : "";
  const resolvedMime = options?.mime ?? MIME_BY_EXT[ext] ?? "application/octet-stream";
  return {
    format: ext ? ext.slice(1) : "unknown",
    mime: resolvedMime,
  };
}

export interface CreateSidecarOptions {
  subject: string;
  mime: string;
  mediaId?: string;
  role?: MediaRole;
  createdAt?: Rfc3339Timestamp;
  occurredAt?: Rfc3339Timestamp;
  timeZone?: string;
  durationMs?: number;
  sampleRateHz?: number;
  channels?: number;
  timeReferenceSamples?: number;
  seektablePresent?: boolean;
  profiles?: string[];
  logicalIds?: string[];
  captureApparatus?: CaptureApparatus;
  environment?: EncounterEnvironment;
  includeMediaBindings?: boolean;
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
  const createdAt =
    options.createdAt ?? (new Date().toISOString().replace(/\.\d{3}Z$/, "Z") as Rfc3339Timestamp);
  const probed = probeAudioHeaders(audioBytes, { mime: options.mime });

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: createdAt,
    subject: options.subject,
    media_refs: [mediaId],
    ...(options.occurredAt ? { occurred_at: options.occurredAt } : {}),
    ...(options.timeZone ? { time_zone: options.timeZone } : {}),
    ...(options.captureApparatus ? { capture_apparatus: options.captureApparatus } : {}),
    ...(options.environment ? { environment: options.environment } : {}),
    ...(options.includeMediaBindings
      ? {
          media_bindings: [
            {
              media_id: mediaId,
              sha256: digest,
              byte_length: audioBytes.byteLength,
              mime_type: options.mime,
            },
          ],
        }
      : {}),
  };

  const durationMs = options.durationMs ?? probed.duration_ms;
  const sampleRateHz = options.sampleRateHz ?? probed.sample_rate_hz;
  const channels = options.channels ?? probed.channels;
  const timeRef = options.timeReferenceSamples ?? probed.time_reference_samples;
  const seektablePresent = options.seektablePresent ?? probed.seektable_present;

  const mediaEntry: ExternalMediaEntry = {
    id: mediaId,
    status: "external",
    sha256: digest,
    bytes: audioBytes.byteLength,
    mime: options.mime,
    resolvers: [`cas:sha256:${digest}`],
    ...(options.role !== undefined ? { role: options.role } : {}),
    ...(durationMs !== undefined ? { duration_ms: durationMs } : {}),
    ...(sampleRateHz !== undefined ? { sample_rate_hz: sampleRateHz } : {}),
    ...(channels !== undefined ? { channels } : {}),
    ...(timeRef !== undefined ? { time_reference_samples: timeRef } : {}),
    ...(seektablePresent !== undefined ? { seektable_present: seektablePresent } : {}),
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

export interface SidecarManifestMediaItem {
  id?: string;
  sha256: Sha256Hex;
  bytes: number;
  mime: string;
  resolvers?: string[];
  role?: MediaRole;
  duration_ms?: number;
  sample_rate_hz?: number;
  channels?: number;
  time_reference_samples?: number;
  seektable_present?: boolean;
  soft_bindings?: SoftBinding[];
  note?: string;
  ext?: ExtMap;
}

export interface SidecarPolicyRefInput {
  policy_id: string;
  policy_sha256: Sha256Hex;
  authority?: string;
  policy_profile_sha256?: Sha256Hex;
  policy_grammar?: string;
  commitment_count?: number;
  rules_applied?: string[];
  rule_outcomes?: RuleOutcome[];
  withheld?: AbsenceRecord[];
  note?: string;
}

export interface CreateSidecarFromManifestOptions {
  subject: string;
  createdAt?: Rfc3339Timestamp;
  occurredAt?: Rfc3339Timestamp;
  timeZone?: string;
  profiles?: string[];
  logicalIds?: string[];
  captureApparatus?: CaptureApparatus;
  environment?: EncounterEnvironment;
  includeMediaBindings?: boolean;
  policyRef?: SidecarPolicyRefInput;
  policyAuthority?: string;
  signingKey?: ProjectSigningConfig;
  includeMarkdown?: boolean;
}

/**
 * Create a multi-media institutional .auditum sidecar directly from pre-computed fixity digests
 * without requiring audio bytes to be re-hashed in memory.
 */
export async function createSidecarFromManifest(
  mediaItems: readonly SidecarManifestMediaItem[],
  options: CreateSidecarFromManifestOptions,
): Promise<{ bytes: Uint8Array; manifest: AuditumManifest; genesisId: Sha256Ref }> {
  if (!Array.isArray(mediaItems) || mediaItems.length === 0) {
    throw new AuditumError(E.INVALID_MEDIA, "mediaItems must be non-empty");
  }

  const mediaEntries: ExternalMediaEntry[] = [];
  const mediaBindings: MediaBinding[] = [];
  const mediaRefs: string[] = [];

  for (let idx = 0; idx < mediaItems.length; idx++) {
    const item = mediaItems[idx];
    if (!item || typeof item !== "object") {
      throw new AuditumError(E.INVALID_MEDIA, "Each mediaItem must be an object");
    }
    if (
      typeof item.sha256 !== "string" ||
      typeof item.bytes !== "number" ||
      typeof item.mime !== "string"
    ) {
      throw new AuditumError(E.INVALID_MEDIA, "mediaItem requires sha256, bytes, and mime");
    }
    const mid = item.id ?? `m${idx}`;
    const entry: ExternalMediaEntry = {
      id: mid,
      status: "external",
      sha256: item.sha256,
      bytes: item.bytes,
      mime: item.mime,
      resolvers:
        item.resolvers && item.resolvers.length > 0
          ? [...item.resolvers]
          : [`cas:sha256:${item.sha256}`],
      ...(item.role !== undefined ? { role: item.role } : {}),
      ...(item.duration_ms !== undefined ? { duration_ms: item.duration_ms } : {}),
      ...(item.sample_rate_hz !== undefined ? { sample_rate_hz: item.sample_rate_hz } : {}),
      ...(item.channels !== undefined ? { channels: item.channels } : {}),
      ...(item.time_reference_samples !== undefined
        ? { time_reference_samples: item.time_reference_samples }
        : {}),
      ...(item.seektable_present !== undefined
        ? { seektable_present: item.seektable_present }
        : {}),
      ...(item.soft_bindings !== undefined ? { soft_bindings: item.soft_bindings } : {}),
      ...(item.note !== undefined ? { note: item.note } : {}),
      ...(item.ext !== undefined ? { ext: item.ext } : {}),
    };
    mediaEntries.push(entry);
    mediaRefs.push(mid);
    mediaBindings.push({
      media_id: mid,
      sha256: item.sha256,
      byte_length: item.bytes,
      mime_type: item.mime,
    });
  }

  const createdAt =
    options.createdAt ?? (new Date().toISOString().replace(/\.\d{3}Z$/, "Z") as Rfc3339Timestamp);
  const includeBindings = options.includeMediaBindings ?? true;

  const encounter: EncounterLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: createdAt,
    subject: options.subject,
    media_refs: mediaRefs,
    ...(options.occurredAt ? { occurred_at: options.occurredAt } : {}),
    ...(options.timeZone ? { time_zone: options.timeZone } : {}),
    ...(options.captureApparatus ? { capture_apparatus: options.captureApparatus } : {}),
    ...(options.environment ? { environment: options.environment } : {}),
    ...(includeBindings ? { media_bindings: mediaBindings } : {}),
  };

  const encComputed = await computeLayerId(encounter);
  const layers: AuditumLayer[] = [encounter];
  const signatures: AuditumSignature[] = [];

  if (options.signingKey !== undefined) {
    const sig = await signLayerEd25519(
      encComputed.bytes,
      options.signingKey.privateKey,
      options.signingKey.publicKey,
      {
        signedAt: options.signingKey.signedAt ?? createdAt,
        signerLabel: options.signingKey.signerLabel,
        signerUri: options.signingKey.signerUri,
        purpose: options.signingKey.purpose ?? "custody",
        timestamps: options.signingKey.timestamps,
        ext: options.signingKey.ext,
      },
    );
    signatures.push(sig.signature);
  }

  if (options.policyRef !== undefined) {
    const pr = options.policyRef;
    const polLayer: GovernanceLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      parent_ids: [encComputed.id],
      created_at: createdAt,
      subtype: "policy_ref",
      authority: pr.authority ?? options.policyAuthority ?? "archive-policy",
      policy_id: pr.policy_id,
      policy_sha256: pr.policy_sha256,
      content_included: false,
      ...(pr.policy_profile_sha256 !== undefined
        ? { policy_profile_sha256: pr.policy_profile_sha256 }
        : {}),
      ...(pr.policy_grammar !== undefined ? { policy_grammar: pr.policy_grammar } : {}),
      ...(pr.commitment_count !== undefined ? { commitment_count: pr.commitment_count } : {}),
      ...(pr.rules_applied !== undefined ? { rules_applied: pr.rules_applied } : {}),
      ...(pr.rule_outcomes !== undefined ? { rule_outcomes: pr.rule_outcomes } : {}),
      ...(pr.withheld !== undefined ? { withheld: pr.withheld } : {}),
      ...(pr.note !== undefined ? { note: pr.note } : {}),
    };
    layers.push(polLayer);
    if (options.signingKey !== undefined) {
      const polComputed = await computeLayerId(polLayer);
      const sig = await signLayerEd25519(
        polComputed.bytes,
        options.signingKey.privateKey,
        options.signingKey.publicKey,
        {
          signedAt: options.signingKey.signedAt ?? createdAt,
          signerLabel: options.signingKey.signerLabel,
          signerUri: options.signingKey.signerUri,
          purpose: "governance",
          timestamps: options.signingKey.timestamps,
          ext: options.signingKey.ext,
        },
      );
      signatures.push(sig.signature);
    }
  }

  const profSet = new Set<string>(options.profiles ?? []);
  if (options.policyRef !== undefined || options.signingKey !== undefined) {
    profSet.add("auditum.governance/1");
  }
  for (const m of mediaEntries) {
    if (m.ext) for (const k of Object.keys(m.ext)) profSet.add(k);
  }

  const archiveBytes = await packAuditum({
    projection: "thin",
    profiles: [...profSet].sort(),
    logicalIds: options.logicalIds ?? [],
    layers,
    signatures,
    media: mediaEntries,
    includeMarkdown: options.includeMarkdown ?? true,
  });

  const parsed = await readZipArchive(archiveBytes);
  const vr = await verifyAuditumEntries(parsed.entries, {
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
  });
  if (!vr.valid || !vr.manifest) {
    throw new AuditumError(E.INVALID_MANIFEST, "Sidecar archive failed verification");
  }
  return { bytes: archiveBytes, manifest: vr.manifest, genesisId: encComputed.id };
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

export interface MaterializeSidecarOptions {
  mediaId?: string;
  extension?: string;
  extensions?: Record<string, string>;
  includeMarkdown?: boolean;
}

/**
 * Upgrade a verified external sidecar .auditum into a packed full archive.
 * Supports either a single `Uint8Array` (for `mediaId`, default `"m0"`) or a mapping
 * `{ [mediaId]: Uint8Array }` / `Map<string, Uint8Array>` to materialize multiple external
 * media streams in one pass.
 */
export async function materializeSidecar(
  archiveInput: ArchiveInput,
  audioInput: Uint8Array | ReadonlyMap<string, Uint8Array> | Record<string, Uint8Array>,
  options: MaterializeSidecarOptions = {},
): Promise<Uint8Array> {
  const targets = new Map<string, Uint8Array>();
  if (audioInput instanceof Uint8Array) {
    targets.set(options.mediaId ?? "m0", audioInput);
  } else if (audioInput instanceof Map) {
    for (const [mid, bytes] of audioInput.entries()) targets.set(mid, bytes);
  } else {
    for (const [mid, bytes] of Object.entries(audioInput)) targets.set(mid, bytes);
  }
  if (targets.size === 0) {
    throw new AuditumError(E.INVALID_MEDIA, "audioInput mapping must be non-empty");
  }

  const verifiedMap = new Map<string, VerifiedSidecarMedia>();
  for (const [mid, audioBytes] of targets) {
    verifiedMap.set(mid, await verifySidecarMedia(archiveInput, audioBytes, { mediaId: mid }));
  }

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

  const targetShas = new Set<Sha256Hex>([...verifiedMap.values()].map((v) => v.sha256));
  const receipts = new Map<Sha256Ref, GovernanceLayer>();
  for (const [lid, layer] of vr.layers.entries()) {
    if (
      layer.kind === "forgetting" &&
      (layer as ForgettingLayer).pruned_media_sha256.some((h) => targetShas.has(h))
    ) {
      throw new AuditumError(
        E.FORGETTING_INVALID,
        `Cannot materialize media pruned by forgetting receipt ${lid}`,
      );
    }
    if (layer.kind === "governance" && (layer as GovernanceLayer).subtype === "projection_receipt") {
      const gov = layer as GovernanceLayer;
      if (gov.stripped_media_sha256?.some((h) => targetShas.has(h))) {
        throw new AuditumError(
          E.INVALID_DISCLOSURE,
          `Cannot materialize media stripped by projection receipt ${lid}`,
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

  const relPathByMediaId = new Map<string, string>();
  const mediaFiles: Record<string, Uint8Array> = {};
  for (const [mid, audioBytes] of targets) {
    const ver = verifiedMap.get(mid)!;
    const rawExt =
      options.extensions?.[mid] ??
      (targets.size === 1 ? options.extension : undefined) ??
      EXT_BY_MIME[ver.mime.toLowerCase()] ??
      "bin";
    const ext = rawExt.replace(/^\./, "").toLowerCase();
    const relPath = `media/sha256/${ver.sha256}.${ext}`;
    relPathByMediaId.set(mid, relPath);
    mediaFiles[relPath] = audioBytes;
  }

  const media: MediaEntry[] = vr.manifest.media.map((m) => {
    const relPath = relPathByMediaId.get(m.id);
    if (relPath === undefined) return m;
    const copy: Record<string, unknown> = { ...m, status: "embedded", path: relPath };
    delete copy.resolvers;
    return copy as unknown as MediaEntry;
  });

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
      signatures.push(JSON.parse(UTF8_DECODER_FATAL.decode(raw)) as AuditumSignature);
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
