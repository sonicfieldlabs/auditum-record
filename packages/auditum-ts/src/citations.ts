/**
 * Normative persistent citation URN formatter and parser (urn:auditum:sha256:...).
 */

import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import type { MediaRefId, Sha256Ref } from "./types.ts";

const SHA256_REF_RE = /^sha256:[0-9a-f]{64}$/;
const MEDIA_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const NUM_RE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;
const INT_RE = /^(?:0|[1-9][0-9]*)$/;

export interface FormatCitationOptions {
  layerId?: Sha256Ref;
  mediaId?: MediaRefId;
  timeRangeMs?: readonly [number, number];
  sampleRange?: readonly [number, number];
}

export interface ParsedAuditumCitation {
  urn: string;
  genesis_id: Sha256Ref;
  layer_id: Sha256Ref | null;
  media_id: MediaRefId | null;
  time_range_ms: [number, number] | null;
  sample_range: [number, number] | null;
}

function fmtMs(val: number): string {
  if (typeof val !== "number" || !Number.isFinite(val) || val < 0) {
    throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation millisecond value: ${String(val)}`);
  }
  if (Object.is(val, -0) || val === 0) return "0";
  const raw = String(val);
  const expIdx = raw.search(/[eE]/);
  if (expIdx < 0) {
    return raw;
  }
  const mantissa = raw.slice(0, expIdx);
  const exp = Number.parseInt(raw.slice(expIdx + 1), 10);
  const dotIdx = mantissa.indexOf(".");
  const digits = dotIdx >= 0 ? mantissa.slice(0, dotIdx) + mantissa.slice(dotIdx + 1) : mantissa;
  const fracLen = dotIdx >= 0 ? mantissa.length - dotIdx - 1 : 0;
  const newPoint = digits.length - fracLen + exp;
  if (newPoint <= 0) {
    const trimmed = digits.replace(/0+$/, "");
    return trimmed.length > 0 ? `0.${"0".repeat(-newPoint)}${trimmed}` : "0";
  }
  if (newPoint >= digits.length) {
    return digits + "0".repeat(newPoint - digits.length);
  }
  const intPart = digits.slice(0, newPoint).replace(/^0+(?=[0-9])/, "") || "0";
  const fracPart = digits.slice(newPoint).replace(/0+$/, "");
  return fracPart.length > 0 ? `${intPart}.${fracPart}` : intPart;
}

/**
 * Format a canonical persistent Auditum citation URN.
 *
 * Grammar:
 *   urn:auditum:sha256:<64-hex>[;layer=sha256:<64-hex>][;media=<id>][;t=<s_ms>-<e_ms>][;s=<s_smp>-<e_smp>]
 */
export function formatAuditumCitation(
  genesisId: Sha256Ref,
  options?: FormatCitationOptions,
): string {
  if (typeof genesisId !== "string" || !SHA256_REF_RE.test(genesisId)) {
    throw new AuditumError(
      E.INVALID_MANIFEST,
      `Invalid genesis_id for citation: ${String(genesisId)}`,
    );
  }
  const parts: string[] = [`urn:auditum:${genesisId}`];

  if (options?.layerId !== undefined) {
    if (typeof options.layerId !== "string" || !SHA256_REF_RE.test(options.layerId)) {
      throw new AuditumError(
        E.INVALID_MANIFEST,
        `Invalid layer_id for citation: ${String(options.layerId)}`,
      );
    }
    parts.push(`layer=${options.layerId}`);
  }

  if (options?.mediaId !== undefined) {
    if (typeof options.mediaId !== "string" || !MEDIA_ID_RE.test(options.mediaId)) {
      throw new AuditumError(
        E.INVALID_MANIFEST,
        `Invalid media_id for citation: ${String(options.mediaId)}`,
      );
    }
    parts.push(`media=${options.mediaId}`);
  }

  if (options?.timeRangeMs !== undefined) {
    const tr = options.timeRangeMs;
    if (!Array.isArray(tr) || tr.length !== 2) {
      throw new AuditumError(E.INVALID_MANIFEST, "timeRangeMs must be a 2-element tuple");
    }
    const sVal = tr[0]!;
    const eVal = tr[1]!;
    const sStr = fmtMs(sVal);
    const eStr = fmtMs(eVal);
    if (sVal > eVal) {
      throw new AuditumError(E.INVALID_MANIFEST, "Reversed citation timeRangeMs");
    }
    parts.push(`t=${sStr}-${eStr}`);
  }

  if (options?.sampleRange !== undefined) {
    const sr = options.sampleRange;
    if (!Array.isArray(sr) || sr.length !== 2) {
      throw new AuditumError(E.INVALID_MANIFEST, "sampleRange must be a 2-element tuple");
    }
    const sSmp = sr[0]!;
    const eSmp = sr[1]!;
    if (
      typeof sSmp !== "number" ||
      typeof eSmp !== "number" ||
      !Number.isSafeInteger(sSmp) ||
      !Number.isSafeInteger(eSmp) ||
      sSmp < 0 ||
      eSmp < 0 ||
      sSmp > eSmp
    ) {
      throw new AuditumError(E.INVALID_MANIFEST, "Invalid citation sampleRange");
    }
    parts.push(`s=${sSmp}-${eSmp}`);
  }

  return parts.join(";");
}

/**
 * Strictly parse a normative urn:auditum:sha256:... citation into structured components.
 */
export function parseAuditumCitation(urn: string): ParsedAuditumCitation {
  if (typeof urn !== "string" || !urn.startsWith("urn:auditum:")) {
    throw new AuditumError(E.INVALID_MANIFEST, `Invalid Auditum citation URN: ${String(urn)}`);
  }
  if (urn !== urn.trim() || /\s/.test(urn)) {
    throw new AuditumError(E.INVALID_MANIFEST, "Auditum citation URN must not contain whitespace");
  }

  const segments = urn.split(";");
  const genesisId = segments[0]!.slice("urn:auditum:".length);
  if (!SHA256_REF_RE.test(genesisId)) {
    throw new AuditumError(E.INVALID_MANIFEST, `Malformed citation genesis_id: ${genesisId}`);
  }

  const parsed: ParsedAuditumCitation = {
    urn,
    genesis_id: genesisId as Sha256Ref,
    layer_id: null,
    media_id: null,
    time_range_ms: null,
    sample_range: null,
  };
  const seen = new Set<string>();

  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i]!;
    const eqIdx = seg.indexOf("=");
    if (eqIdx < 0) {
      throw new AuditumError(E.INVALID_MANIFEST, `Malformed citation parameter: ${seg}`);
    }
    const key = seg.slice(0, eqIdx);
    const val = seg.slice(eqIdx + 1);
    if (seen.has(key)) {
      throw new AuditumError(E.INVALID_MANIFEST, `Duplicate citation parameter: ${key}`);
    }
    seen.add(key);

    if (key === "layer") {
      if (!SHA256_REF_RE.test(val)) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation layer parameter: ${val}`);
      }
      parsed.layer_id = val as Sha256Ref;
    } else if (key === "media") {
      if (!MEDIA_ID_RE.test(val)) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation media parameter: ${val}`);
      }
      parsed.media_id = val;
    } else if (key === "t") {
      const dashIdx = val.indexOf("-");
      if (dashIdx < 0) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation time range: ${val}`);
      }
      const sRaw = val.slice(0, dashIdx);
      const eRaw = val.slice(dashIdx + 1);
      if (!NUM_RE.test(sRaw) || !NUM_RE.test(eRaw)) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation time endpoints: ${val}`);
      }
      const sVal = Number(sRaw);
      const eVal = Number(eRaw);
      if (!Number.isFinite(sVal) || !Number.isFinite(eVal) || sVal > eVal) {
        throw new AuditumError(
          E.INVALID_MANIFEST,
          `Reversed or non-finite citation time range: ${val}`,
        );
      }
      parsed.time_range_ms = [sVal, eVal];
    } else if (key === "s") {
      const dashIdx = val.indexOf("-");
      if (dashIdx < 0) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation sample range: ${val}`);
      }
      const sRaw = val.slice(0, dashIdx);
      const eRaw = val.slice(dashIdx + 1);
      if (!INT_RE.test(sRaw) || !INT_RE.test(eRaw)) {
        throw new AuditumError(E.INVALID_MANIFEST, `Invalid citation sample endpoints: ${val}`);
      }
      const sInt = Number(sRaw);
      const eInt = Number(eRaw);
      if (!Number.isSafeInteger(sInt) || !Number.isSafeInteger(eInt) || sInt > eInt) {
        throw new AuditumError(E.INVALID_MANIFEST, `Reversed or unsafe citation sample range: ${val}`);
      }
      parsed.sample_range = [sInt, eInt];
    } else {
      throw new AuditumError(E.INVALID_MANIFEST, `Unknown citation parameter: ${key}`);
    }
  }

  return parsed;
}
