/**
 * Deterministic listening-policy compiler (auditum.policy/1) and conformance enforcer.
 *
 * 1-to-1 parity with Python's auditum/policy.py. Zero dependencies, 100% browser-safe.
 */

import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import {
  canonicalizeJcs,
  parseJsonStrictBytes,
  sha256BytesSync,
  sha256Hex,
  sha256Jcs,
} from "./jcs.ts";
import { instant, validate } from "./schema.ts";
import { effectiveReconstructability } from "./tensors.ts";
import type {
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  CheckedPolicySummary,
  CompiledPolicy,
  CompiledPolicyResult,
  PolicyCommitmentSpan,
  PolicyConformanceReport,
  PolicyViolation,
  QuietHoursWindow,
  RouteDecisionOutcome,
  Sha256Hex,
  Sha256Ref,
  TierEvent,
  UnverifiedExternalPolicy,
} from "./types.ts";

export const POLICY_SCHEMA = "auditum.policy/1" as const;
export const SUPPORTED_POLICY_FENCES = ["auditum-policy-v1", "listening-controls-v1"] as const;

export type PolicyInput = CompiledPolicy | CompiledPolicyResult | string | Uint8Array;

export interface CompileListeningMarkdownOptions {
  policyId?: string;
}

export interface InputWindowCheckOptions {
  occurredAt?: string;
  durationMs?: number;
  speechDetected?: boolean;
}

export interface InputWindowCheckResult {
  allowed: boolean;
  violations: PolicyViolation[];
  recommended_outcome: RouteDecisionOutcome;
}

export interface CheckLayerOptions {
  layerId?: Sha256Ref;
  proseSuppressed?: boolean;
}

export interface EvaluatePolicyOptions {
  policies?: readonly PolicyInput[];
  verifiedTargets?: Iterable<Sha256Ref>;
  currentSnapshot?: boolean;
}

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true });

const PROSE_SUPPRESSION_RULES = new Set([
  "no-untyped-prose",
  "suppress-free-text",
  "no-free-text",
  "structured-headers-only",
]);

const REID_RANK: Readonly<Record<string, number>> = {
  low: 0,
  medium: 1,
  high: 2,
  unknown: 3,
};

const CLAIM_PERMISSION_BASIS: ReadonlyArray<readonly [string, string]> = [
  ["heard_allowed", "observed"],
  ["measured_allowed", "measured"],
  ["inferred_allowed", "inferred"],
  ["interpreted_allowed", "interpreted"],
  ["speculative_allowed", "speculative"],
];

const FENCE_OPEN_RE = /^```(auditum-policy-v1|listening-controls-v1)[ \t]*\r?$/;
const FENCE_CLOSE_RE = /^```[ \t]*\r?$/;
const COORD_RE =
  /(?:^|[^0-9.-])-?(?:[0-8]?[0-9]\.[0-9]{3,}|90\.0+)\s*,\s*-?(?:1?[0-7]?[0-9]\.[0-9]{3,}|180\.0+)/;
const ABSENT_VALUE_STATUSES = new Set(["unknown", "withheld", "unavailable", "not_applicable"]);

const EXTRACTION_KEYWORDS: Readonly<Record<string, readonly string[]>> = {
  speech_transcript: [
    "transcript",
    "speech_transcript",
    "verbatim_speech",
    "utterance",
    "asr_text",
  ],
  speaker_identity: ["speaker_id", "speaker_identity", "speaker_name", "voiceprint_id"],
  speaker_biometrics: [
    "speaker_embedding",
    "biometric",
    "voiceprint",
    "xvector",
    "ecapa",
    "dvector",
  ],
  affect: ["affect", "emotion", "sentiment", "mood"],
  song_identity: [
    "song_id",
    "song_identity",
    "track_identity",
    "acoustid",
    "chromaprint",
    "music_fingerprint",
  ],
  exact_location: ["exact_location", "gps", "latitude", "longitude", "coordinates"],
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function hasNonAsciiWhitespaceBytes(slice: Uint8Array): boolean {
  for (let i = 0; i < slice.byteLength; i++) {
    const b = slice[i]!;
    if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0b && b !== 0x0c && b !== 0x0d) {
      return true;
    }
  }
  return false;
}

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let idx = 0; idx < line.length; idx++) {
    const ch = line[idx]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "#" && !inSingle && !inDouble) {
      if (idx === 0 || line[idx - 1] === " " || line[idx - 1] === "\t") {
        return line.slice(0, idx).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function splitInlineCsv(text: string): string[] {
  const parts: string[] = [];
  let buf = "";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (escaped) {
      buf += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      buf += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") {
        depth++;
      } else if (ch === "]" || ch === "}") {
        depth--;
      } else if (ch === "," && depth === 0) {
        parts.push(buf.trim());
        buf = "";
        continue;
      }
    }
    buf += ch;
  }
  if (buf.length > 0) {
    parts.push(buf.trim());
  }
  return parts;
}

function parseScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === "") return "";
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    try {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    } catch {
      return splitInlineCsv(inner).map((part) => parseScalar(part));
    }
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    try {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    } catch {
      const inner = s.slice(1, -1).trim();
      const out: Record<string, unknown> = {};
      if (inner) {
        for (const part of splitInlineCsv(inner)) {
          const colon = part.indexOf(":");
          if (colon < 0) {
            throw new AuditumError(E.POLICY_VIOLATION, `Invalid inline mapping item: ${part}`);
          }
          const k = String(parseScalar(part.slice(0, colon)));
          const v = parseScalar(part.slice(colon + 1));
          out[k] = v;
        }
      }
      return out;
    }
  }
  const low = s.toLowerCase();
  if (low === "true") return true;
  if (low === "false") return false;
  if (low === "null" || low === "~") return null;
  if (/^-?(?:0|[1-9][0-9]*)$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?(?:0|[1-9][0-9]*)\.[0-9]+(?:[eE][+-]?[0-9]+)?$/.test(s)) return Number.parseFloat(s);
  return s;
}

function parseYamlBlock(
  lines: ReadonlyArray<readonly [number, string]>,
  start: number,
  minIndent: number,
): [unknown, number] {
  if (start >= lines.length) return [{}, start];
  const [firstIndent, firstText] = lines[start]!;
  if (firstIndent < minIndent) return [{}, start];

  if (firstText.startsWith("- ") || firstText === "-") {
    const items: unknown[] = [];
    let idx = start;
    while (idx < lines.length) {
      const [indent, text] = lines[idx]!;
      if (indent < firstIndent) break;
      if (indent > firstIndent) {
        throw new AuditumError(E.POLICY_VIOLATION, `Unexpected list indentation near ${text}`);
      }
      if (!(text.startsWith("- ") || text === "-")) break;
      const rest = text.startsWith("- ") ? text.slice(2).trim() : "";
      idx++;
      if (!rest) {
        if (idx < lines.length && lines[idx]![0] > indent) {
          const [val, nextIdx] = parseYamlBlock(lines, idx, lines[idx]![0]);
          items.push(val);
          idx = nextIdx;
        } else {
          items.push(null);
        }
      } else if (
        rest.includes(":") &&
        !rest.startsWith('"') &&
        !rest.startsWith("'") &&
        !rest.startsWith("[") &&
        !rest.startsWith("{")
      ) {
        const colon = rest.indexOf(":");
        const key = rest.slice(0, colon).trim();
        const vraw = rest.slice(colon + 1).trim();
        const itemObj: Record<string, unknown> = {};
        if (vraw) {
          itemObj[key] = parseScalar(vraw);
        } else if (idx < lines.length && lines[idx]![0] > indent + 2) {
          const [val, nextIdx] = parseYamlBlock(lines, idx, lines[idx]![0]);
          itemObj[key] = val;
          idx = nextIdx;
        } else {
          itemObj[key] = null;
        }
        if (idx < lines.length && lines[idx]![0] > indent) {
          const [more, nextIdx] = parseYamlBlock(lines, idx, lines[idx]![0]);
          idx = nextIdx;
          if (!isRecord(more)) {
            throw new AuditumError(
              E.POLICY_VIOLATION,
              "Expected mapping continuation in list item",
            );
          }
          Object.assign(itemObj, more);
        }
        items.push(itemObj);
      } else {
        items.push(parseScalar(rest));
      }
    }
    return [items, idx];
  }

  const mapping: Record<string, unknown> = {};
  let idx = start;
  while (idx < lines.length) {
    const [indent, text] = lines[idx]!;
    if (indent < firstIndent) break;
    if (indent > firstIndent) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unexpected mapping indentation near ${text}`);
    }
    const colon = text.indexOf(":");
    if (colon < 0) {
      throw new AuditumError(E.POLICY_VIOLATION, `Expected key: value line, got ${text}`);
    }
    const key = text.slice(0, colon).trim();
    if (!key) {
      throw new AuditumError(E.POLICY_VIOLATION, "Empty key in policy control block");
    }
    if (Object.hasOwn(mapping, key)) {
      throw new AuditumError(E.POLICY_VIOLATION, `Duplicate key ${key} in policy control block`);
    }
    const vraw = text.slice(colon + 1).trim();
    idx++;
    if (vraw) {
      mapping[key] = parseScalar(vraw);
    } else if (idx < lines.length && lines[idx]![0] > indent) {
      const [val, nextIdx] = parseYamlBlock(lines, idx, lines[idx]![0]);
      mapping[key] = val;
      idx = nextIdx;
    } else {
      mapping[key] = {};
    }
  }
  return [mapping, idx];
}

function parseControlBlock(blockText: string): Record<string, unknown> {
  const stripped = blockText.trim();
  if (!stripped) return {};
  if (stripped.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(stripped));
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Invalid JSON in policy control block", { cause });
    }
    if (!isRecord(parsed)) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy control JSON block must be an object");
    }
    return parsed;
  }

  const tokenized: Array<[number, string]> = [];
  const rawLines = blockText.split(/\r\n|\r|\n/);
  for (const rawLine of rawLines) {
    const leadingWsLen = rawLine.length - rawLine.replace(/^[ \t]+/, "").length;
    if (rawLine.slice(0, leadingWsLen).includes("\t")) {
      throw new AuditumError(
        E.POLICY_VIOLATION,
        "Tabs are not permitted for indentation in policy blocks",
      );
    }
    const cleaned = stripYamlComment(rawLine);
    if (!cleaned.trim()) continue;
    const indent = cleaned.length - cleaned.replace(/^ +/, "").length;
    tokenized.push([indent, cleaned.trim()]);
  }
  if (tokenized.length === 0) return {};
  const [result, nextIdx] = parseYamlBlock(tokenized, 0, tokenized[0]![0]);
  if (nextIdx !== tokenized.length || !isRecord(result)) {
    throw new AuditumError(
      E.POLICY_VIOLATION,
      "Policy control block must parse to a top-level object",
    );
  }
  return result;
}

function normalizeConstraints(
  rawCfg: Record<string, unknown>,
  grammar: string,
): { policyId?: string; policyVersion?: string; constraints: Record<string, unknown> } {
  const pid = rawCfg.policy_id ?? rawCfg.id ?? rawCfg.profile_id;
  const pver = rawCfg.policy_version ?? rawCfg.version;
  const src = isRecord(rawCfg.constraints) ? rawCfg.constraints : rawCfg;
  const constraints: Record<string, unknown> = {};

  // 1. listening_modes
  const lm: Record<string, unknown> = {};
  const rawLm = Object.hasOwn(src, "listening_modes") ? src.listening_modes : src.modes;
  if (isRecord(rawLm)) {
    if (Object.hasOwn(rawLm, "allow") && Array.isArray(rawLm.allow)) lm.allow = [...rawLm.allow];
    if (Object.hasOwn(rawLm, "deny") && Array.isArray(rawLm.deny)) lm.deny = [...rawLm.deny];
  } else if (Array.isArray(rawLm)) {
    lm.allow = [...rawLm];
  }
  for (const ak of ["allow_modes", "allowed_modes"]) {
    if (Array.isArray(src[ak])) lm.allow = [...(src[ak] as unknown[])];
  }
  for (const dk of ["deny_modes", "denied_modes"]) {
    if (Array.isArray(src[dk])) lm.deny = [...(src[dk] as unknown[])];
  }
  if (Object.keys(lm).length > 0) constraints.listening_modes = lm;

  // 2. claim_permissions
  const rawCp = Object.hasOwn(src, "claim_permissions") ? src.claim_permissions : src.claims;
  if (isRecord(rawCp)) constraints.claim_permissions = { ...rawCp };

  // 3. forbidden_extractions
  for (const fk of ["forbidden_extractions", "forbid", "forbidden", "never_extract"]) {
    if (Array.isArray(src[fk])) {
      constraints.forbidden_extractions = [...(src[fk] as unknown[])];
      break;
    }
  }

  // 4. denied_tier_names
  for (const tk of ["denied_tier_names", "denied_tiers"]) {
    if (Array.isArray(src[tk])) {
      constraints.denied_tier_names = [...(src[tk] as unknown[])];
      break;
    }
  }

  // 5. media_policy
  const rawMp = Object.hasOwn(src, "media_policy") ? src.media_policy : src.media;
  if (isRecord(rawMp)) {
    const mp: Record<string, unknown> = {};
    for (const k of [
      "allowed_statuses",
      "max_window_ms",
      "quiet_hours_utc",
      "require_speech_free",
      "require_media_binding",
      "forbid_audio_previews",
    ]) {
      if (Object.hasOwn(rawMp, k)) mp[k] = rawMp[k];
    }
    if (rawMp.retain_audio === false && !Object.hasOwn(mp, "allowed_statuses")) {
      mp.allowed_statuses = ["ephemeral_local", "withheld", "absent"];
    }
    if (Object.hasOwn(rawMp, "speech_free") && !Object.hasOwn(mp, "require_speech_free")) {
      mp.require_speech_free = Boolean(rawMp.speech_free);
    }
    if (Object.keys(mp).length > 0) constraints.media_policy = mp;
  }

  // 6. feature_policy
  const rawFp = Object.hasOwn(src, "feature_policy") ? src.feature_policy : src.features;
  if (isRecord(rawFp)) {
    const fp: Record<string, unknown> = {};
    for (const k of [
      "max_reidentification_risk",
      "denied_feature_kinds",
      "max_embedding_dimensions",
      "allowed_embedding_spaces_sha256",
      "forbid_reconstructable_features",
      "allow_low_res_spectral",
    ]) {
      if (Object.hasOwn(rawFp, k)) fp[k] = rawFp[k];
    }
    if (Object.keys(fp).length > 0) constraints.feature_policy = fp;
  }

  // 7. redaction_policy
  const rawRp = Object.hasOwn(src, "redaction_policy") ? src.redaction_policy : src.redaction;
  if (isRecord(rawRp)) {
    const rp: Record<string, unknown> = {};
    for (const k of [
      "forbid_public_prose",
      "isolate_categories",
      "location_coarsening_km",
      "allowed_projections",
      "allowed_audiences",
      "denied_audiences",
    ]) {
      if (Object.hasOwn(rawRp, k)) rp[k] = rawRp[k];
    }
    if (rawRp.no_untyped_prose === true && !Object.hasOwn(rp, "forbid_public_prose")) {
      rp.forbid_public_prose = true;
    }
    if (Object.keys(rp).length > 0) constraints.redaction_policy = rp;
  }

  // 8. opacity_and_silence
  const rawOs = Object.hasOwn(src, "opacity_and_silence")
    ? src.opacity_and_silence
    : src.opacity;
  if (isRecord(rawOs)) {
    const osObj: Record<string, unknown> = {};
    for (const k of [
      "forbid_policy_prose_in_public_layers",
      "coded_silence_default_outcome",
      "require_attributed_refusal",
      "require_coded_silence_on_violation",
    ]) {
      if (Object.hasOwn(rawOs, k)) osObj[k] = rawOs[k];
    }
    if (Object.keys(osObj).length > 0) constraints.opacity_and_silence = osObj;
  }

  // 9. custody_policy
  const rawCu = Object.hasOwn(src, "custody_policy") ? src.custody_policy : src.custody;
  if (isRecord(rawCu)) {
    const cu: Record<string, unknown> = {};
    for (const k of [
      "require_signed_governance",
      "require_signed_observations",
      "require_snapshot_attestation",
      "require_timestamps",
    ]) {
      if (Object.hasOwn(rawCu, k)) cu[k] = rawCu[k];
    }
    if (Object.keys(cu).length > 0) constraints.custody_policy = cu;
  }

  if (grammar === "auditum-policy-v1" && isRecord(rawCfg.constraints)) {
    for (const [k, v] of Object.entries(rawCfg.constraints)) {
      if (!Object.hasOwn(constraints, k)) {
        constraints[k] = v;
      }
    }
  }

  return {
    ...(pid !== undefined && pid !== null ? { policyId: String(pid) } : {}),
    ...(pver !== undefined && pver !== null ? { policyVersion: String(pver) } : {}),
    constraints,
  };
}

/**
 * Validate a compiled auditum.policy/1 document against policy.schema.json and span checks.
 */
export function validatePolicy(doc: unknown): CompiledPolicy {
  if (!isRecord(doc)) {
    throw new AuditumError(E.POLICY_VIOLATION, "Policy must be a JSON object");
  }
  const obj = { ...doc };
  validate(obj, "policy", E.POLICY_VIOLATION);
  const compiled = obj as unknown as CompiledPolicy;
  for (const span of compiled.commitment_spans ?? []) {
    if (span.start_byte > span.end_byte) {
      throw new AuditumError(E.POLICY_VIOLATION, "Reversed policy commitment_span byte range");
    }
  }
  return compiled;
}

/**
 * Compute canonical RFC 8785 JCS SHA-256 hex digest of a compiled auditum.policy/1 document.
 */
export async function policyProfileSha256(doc: CompiledPolicy): Promise<Sha256Hex> {
  return (await sha256Jcs(validatePolicy(doc))).sha256;
}

function splitLinesKeepEnds(text: string): string[] {
  const lines: string[] = [];
  const re = /[^\r\n]*(?:\r\n|\r|\n|$)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) break;
    lines.push(m[0]);
    if (re.lastIndex >= text.length) break;
  }
  return lines;
}

function parseListeningMarkdownStructure(
  rawMarkdown: string | Uint8Array,
  options?: CompileListeningMarkdownOptions,
): {
  rawBytes: Uint8Array;
  grammar: string;
  fenceStart: number;
  fenceEnd: number;
  parsedPid?: string;
  parsedVer?: string;
  constraints: Record<string, unknown>;
} {
  let rawBytes: Uint8Array;
  let text: string;
  if (rawMarkdown instanceof Uint8Array) {
    rawBytes = rawMarkdown;
    try {
      text = UTF8_DECODER_FATAL.decode(rawBytes);
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy Markdown must be valid UTF-8", { cause });
    }
  } else if (typeof rawMarkdown === "string") {
    text = rawMarkdown;
    rawBytes = UTF8_ENCODER.encode(text);
  } else {
    throw new AuditumError(E.POLICY_VIOLATION, "Policy Markdown must be string or Uint8Array");
  }

  const lines = splitLinesKeepEnds(text);
  const matches: Array<{ grammar: string; openStart: number; closeEnd: number; body: string }> = [];
  let pos = 0;
  let inOtherFence = false;
  let activeFence: { grammar: string; openStart: number; bodyLines: string[] } | null = null;

  for (const line of lines) {
    const lineBytes = UTF8_ENCODER.encode(line);
    const lineStart = pos;
    const lineEnd = pos + lineBytes.byteLength;
    pos = lineEnd;
    const strippedNl = line.replace(/\r?\n$/, "").replace(/\r$/, "");

    if (activeFence !== null) {
      if (FENCE_CLOSE_RE.test(strippedNl)) {
        matches.push({
          grammar: activeFence.grammar,
          openStart: activeFence.openStart,
          closeEnd: lineEnd,
          body: activeFence.bodyLines.join(""),
        });
        activeFence = null;
      } else {
        activeFence.bodyLines.push(line);
      }
      continue;
    }

    if (inOtherFence) {
      if (FENCE_CLOSE_RE.test(strippedNl)) {
        inOtherFence = false;
      }
      continue;
    }

    const openMatch = FENCE_OPEN_RE.exec(strippedNl);
    if (openMatch) {
      activeFence = { grammar: openMatch[1]!, openStart: lineStart, bodyLines: [] };
    } else if (strippedNl.startsWith("```")) {
      inOtherFence = true;
    }
  }

  if (activeFence !== null) {
    throw new AuditumError(E.POLICY_VIOLATION, "Unterminated policy control fence");
  }
  if (matches.length === 0) {
    throw new AuditumError(
      E.POLICY_VIOLATION,
      "No top-level auditum-policy-v1 or listening-controls-v1 fence found",
    );
  }
  if (matches.length > 1) {
    throw new AuditumError(
      E.POLICY_VIOLATION,
      "Multiple top-level policy control fences found; policy must be unambiguous",
    );
  }

  const found = matches[0]!;
  const parsedCfg = parseControlBlock(found.body);
  const { policyId, policyVersion, constraints } = normalizeConstraints(parsedCfg, found.grammar);
  return {
    rawBytes,
    grammar: found.grammar,
    fenceStart: found.openStart,
    fenceEnd: found.closeEnd,
    parsedPid: options?.policyId ?? policyId,
    parsedVer: policyVersion,
    constraints,
  };
}

function compileListeningMarkdownSync(
  rawMarkdown: string | Uint8Array,
  options?: CompileListeningMarkdownOptions,
): CompiledPolicyResult {
  const s = parseListeningMarkdownStructure(rawMarkdown, options);
  const sourceSha = sha256BytesSync(s.rawBytes);
  const resolvedPid = s.parsedPid ?? `policy:${sourceSha.slice(0, 16)}`;

  const commitmentSpans: PolicyCommitmentSpan[] = [];
  for (const [sByte, eByte] of [
    [0, s.fenceStart],
    [s.fenceEnd, s.rawBytes.byteLength],
  ] as const) {
    if (eByte > sByte) {
      const slice = s.rawBytes.subarray(sByte, eByte);
      if (hasNonAsciiWhitespaceBytes(slice)) {
        commitmentSpans.push({
          start_byte: sByte,
          end_byte: eByte,
          sha256: sha256BytesSync(slice),
        });
      }
    }
  }

  const policyDoc: Record<string, unknown> = {
    schema: POLICY_SCHEMA,
    policy_id: resolvedPid,
    source_grammar: s.grammar,
    source_document_sha256: sourceSha,
    constraints: s.constraints,
  };
  if (s.parsedVer !== undefined) policyDoc.policy_version = s.parsedVer;
  if (commitmentSpans.length > 0) policyDoc.commitment_spans = commitmentSpans;

  const validated = validatePolicy(policyDoc);
  const profileSha = sha256BytesSync(UTF8_ENCODER.encode(canonicalizeJcs(validated)));
  return {
    policy: validated,
    policy_id: resolvedPid,
    source_document_sha256: sourceSha,
    policy_profile_sha256: profileSha,
  };
}

/**
 * Deterministically compile a listening Markdown document into auditum.policy/1 + profile hash.
 *
 * Extracts exactly one top-level ```auditum-policy-v1 or ```listening-controls-v1 fence,
 * hashes the raw document bytes into source_document_sha256, hashes surrounding prose into
 * commitment_spans[] without ever copying personal prose into the compiled policy, and
 * returns { policy, policy_id, source_document_sha256, policy_profile_sha256 }.
 */
export async function compileListeningMarkdown(
  rawMarkdown: string | Uint8Array,
  options?: CompileListeningMarkdownOptions,
): Promise<CompiledPolicyResult> {
  const s = parseListeningMarkdownStructure(rawMarkdown, options);
  const sourceSha = await sha256Hex(s.rawBytes);
  const resolvedPid = s.parsedPid ?? `policy:${sourceSha.slice(0, 16)}`;

  const commitmentSpans: PolicyCommitmentSpan[] = [];
  for (const [sByte, eByte] of [
    [0, s.fenceStart],
    [s.fenceEnd, s.rawBytes.byteLength],
  ] as const) {
    if (eByte > sByte) {
      const slice = s.rawBytes.subarray(sByte, eByte);
      if (hasNonAsciiWhitespaceBytes(slice)) {
        commitmentSpans.push({
          start_byte: sByte,
          end_byte: eByte,
          sha256: await sha256Hex(slice),
        });
      }
    }
  }

  const policyDoc: Record<string, unknown> = {
    schema: POLICY_SCHEMA,
    policy_id: resolvedPid,
    source_grammar: s.grammar,
    source_document_sha256: sourceSha,
    constraints: s.constraints,
  };
  if (s.parsedVer !== undefined) policyDoc.policy_version = s.parsedVer;
  if (commitmentSpans.length > 0) policyDoc.commitment_spans = commitmentSpans;

  const validated = validatePolicy(policyDoc);
  const profileSha = (await sha256Jcs(validated)).sha256;
  return {
    policy: validated,
    policy_id: resolvedPid,
    source_document_sha256: sourceSha,
    policy_profile_sha256: profileSha,
  };
}

function coercePolicySync(item: PolicyInput): [CompiledPolicy, Sha256Hex] {
  if (item instanceof Uint8Array) {
    let text: string;
    try {
      text = UTF8_DECODER_FATAL.decode(item);
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy bytes must be valid UTF-8", { cause });
    }
    if (text.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(item);
      return coercePolicySync(parsed as PolicyInput);
    }
    const compiled = compileListeningMarkdownSync(item);
    return [compiled.policy, compiled.policy_profile_sha256];
  }
  if (typeof item === "string") {
    if (item.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(item));
      return coercePolicySync(parsed as PolicyInput);
    }
    const compiled = compileListeningMarkdownSync(item);
    return [compiled.policy, compiled.policy_profile_sha256];
  }
  if (isRecord(item)) {
    if (isRecord(item.policy)) {
      const pol = validatePolicy(item.policy);
      return [pol, sha256BytesSync(UTF8_ENCODER.encode(canonicalizeJcs(pol)))];
    }
    const pol = validatePolicy(item);
    return [pol, sha256BytesSync(UTF8_ENCODER.encode(canonicalizeJcs(pol)))];
  }
  throw new AuditumError(E.POLICY_VIOLATION, `Unsupported policy input type: ${typeof item}`);
}

async function coercePolicy(item: PolicyInput): Promise<[CompiledPolicy, Sha256Hex]> {
  if (item instanceof Uint8Array) {
    let text: string;
    try {
      text = UTF8_DECODER_FATAL.decode(item);
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy bytes must be valid UTF-8", { cause });
    }
    if (text.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(item);
      return coercePolicy(parsed as PolicyInput);
    }
    const compiled = await compileListeningMarkdown(item);
    return [compiled.policy, compiled.policy_profile_sha256];
  }
  if (typeof item === "string") {
    if (item.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(item));
      return coercePolicy(parsed as PolicyInput);
    }
    const compiled = await compileListeningMarkdown(item);
    return [compiled.policy, compiled.policy_profile_sha256];
  }
  if (isRecord(item)) {
    if (isRecord(item.policy)) {
      const pol = validatePolicy(item.policy);
      return [pol, (await sha256Jcs(pol)).sha256];
    }
    const pol = validatePolicy(item);
    return [pol, (await sha256Jcs(pol)).sha256];
  }
  throw new AuditumError(E.POLICY_VIOLATION, `Unsupported policy input type: ${typeof item}`);
}

function inQuietHours(ts: string, quietHours: readonly QuietHoursWindow[]): boolean {
  const inst = instant(ts);
  if (!inst) return false;
  const hh = Number.parseInt(inst.slice(11, 13), 10);
  const mm = Number.parseInt(inst.slice(14, 16), 10);
  const curMin = hh * 60 + mm;
  for (const win of quietHours) {
    const startMin = win.start_hour * 60 + (win.start_minute ?? 0);
    const endMin = win.end_hour * 60 + (win.end_minute ?? 0);
    if (startMin === endMin) return true;
    if (startMin < endMin) {
      if (startMin <= curMin && curMin < endMin) return true;
    } else {
      // Overnight wrap (e.g. 22:00 .. 06:00)
      if (curMin >= startMin || curMin < endMin) return true;
    }
  }
  return false;
}

function eventIsAbsentOrUndetermined(event: TierEvent): boolean {
  if (event.value_status !== undefined && ABSENT_VALUE_STATUSES.has(event.value_status)) {
    return true;
  }
  if (event.basis === "undetermined" && !Object.hasOwn(event, "value")) {
    return true;
  }
  return false;
}

function matchesKeywords(text: string, keywords: readonly string[]): boolean {
  const low = text.toLowerCase();
  return keywords.some((kw) => low.includes(kw));
}

function checkLayerAgainstPolicy(
  layer: AuditumLayer,
  pol: CompiledPolicy,
  options?: CheckLayerOptions,
): PolicyViolation[] {
  const violations: PolicyViolation[] = [];
  const pid = pol.policy_id;
  const constraints = pol.constraints ?? {};
  const layerId = options?.layerId;
  const proseSuppressed = options?.proseSuppressed ?? false;

  const add = (rule: string, message: string): void => {
    const item: PolicyViolation = {
      code: E.POLICY_VIOLATION,
      policy_id: pid,
      rule,
      message,
    };
    if (layerId !== undefined) item.layer_id = layerId;
    violations.push(item);
  };

  if (layer.kind === "observation") {
    // listening_modes allow/deny
    const lm = constraints.listening_modes;
    if (lm) {
      const candidates = [
        layer.listening_mode,
        layer.mode_frame?.mode_id,
        layer.mode_frame?.family,
      ].filter((x): x is string => typeof x === "string");
      const denySet = new Set(lm.deny ?? []);
      const allowSet = new Set(lm.allow ?? []);
      for (const modeVal of candidates) {
        if (denySet.has(modeVal)) {
          add("listening_modes.deny", `Listening mode ${modeVal} is denied by policy ${pid}`);
        }
      }
      if (allowSet.size > 0) {
        if (candidates.length === 0 || !candidates.some((c) => allowSet.has(c))) {
          add(
            "listening_modes.allow",
            `Observation listening mode [${candidates.length ? candidates.join(", ") : "(unset)"}] not in allowed set`,
          );
        }
      }
    }

    // claim_permissions ceiling
    const cp = constraints.claim_permissions;
    if (cp) {
      const obsCp = (layer.claim_permissions ?? {}) as Record<string, unknown>;
      const cpRec = cp as Record<string, unknown>;
      for (const [permKey, blockedBasis] of CLAIM_PERMISSION_BASIS) {
        if (cpRec[permKey] === false) {
          if (obsCp[permKey] === true) {
            add(
              `claim_permissions.${permKey}`,
              `Observation sets ${permKey}=true, exceeding policy ceiling`,
            );
          }
          for (const tier of layer.tiers) {
            for (const ev of tier.events) {
              if (ev.basis === blockedBasis) {
                add(
                  `claim_permissions.${permKey}`,
                  `Event ${ev.label} uses basis ${blockedBasis} disallowed by policy`,
                );
              }
            }
          }
        }
      }
      if (cp.must_include_undetermined === true) {
        const hasUndet = layer.tiers.some(
          (tier) =>
            tier.category === "undetermined_limits" ||
            tier.events.some((ev) => ev.basis === "undetermined"),
        );
        if (!hasUndet) {
          add(
            "claim_permissions.must_include_undetermined",
            "Policy requires at least one undetermined event or undetermined_limits tier",
          );
        }
      }
    }

    // denied_tier_names
    const deniedTiers = new Set(constraints.denied_tier_names ?? []);
    if (deniedTiers.size > 0) {
      for (const tier of layer.tiers) {
        if (deniedTiers.has(tier.name)) {
          add("denied_tier_names", `Tier name ${tier.name} is denied by policy`);
        }
      }
    }

    // forbidden_extractions & isolate_categories
    const forbidExt = new Set<string>(constraints.forbidden_extractions ?? []);
    const isolateCats = new Set<string>(constraints.redaction_policy?.isolate_categories ?? []);

    if (forbidExt.has("untyped_prose") && layer.summary && !proseSuppressed) {
      add("forbidden_extractions.untyped_prose", "Observation summary violates forbidden untyped_prose");
    }
    if (constraints.redaction_policy?.forbid_public_prose === true && layer.summary) {
      add(
        "redaction_policy.forbid_public_prose",
        "Public observation summary forbidden by redaction_policy",
      );
    }

    if (forbidExt.has("raw_events")) {
      for (const tier of layer.tiers) {
        for (const ev of tier.events) {
          if (
            !eventIsAbsentOrUndetermined(ev) &&
            (ev.start_ms !== undefined || ev.start_sample !== undefined || ev.start_utc !== undefined)
          ) {
            add("forbidden_extractions.raw_events", "Timed raw events forbidden by policy");
            break;
          }
        }
      }
    }

    for (const tier of layer.tiers) {
      const tname = tier.name;
      const tcat = tier.category;
      if (forbidExt.has("speech_transcript") || isolateCats.has("transcript")) {
        const ruleName = forbidExt.has("speech_transcript")
          ? "forbidden_extractions.speech_transcript"
          : "redaction_policy.isolate_categories.transcript";
        if (
          tcat === "voice_speech" ||
          matchesKeywords(tname, EXTRACTION_KEYWORDS.speech_transcript!)
        ) {
          if (tier.events.some((ev) => !eventIsAbsentOrUndetermined(ev))) {
            add(ruleName, `Tier ${tname} exposes speech/transcript data in public observation`);
          }
        }
      }
      if (forbidExt.has("affect")) {
        if (tcat === "affect_embodiment" || matchesKeywords(tname, EXTRACTION_KEYWORDS.affect!)) {
          if (tier.events.some((ev) => !eventIsAbsentOrUndetermined(ev))) {
            add("forbidden_extractions.affect", `Tier ${tname} extracts forbidden affect data`);
          }
        }
      }
      if (forbidExt.has("spectral_detail") && tcat === "spectral_morphology") {
        if (tier.events.some((ev) => !eventIsAbsentOrUndetermined(ev))) {
          add(
            "forbidden_extractions.spectral_detail",
            `Tier ${tname} extracts forbidden spectral_detail`,
          );
        }
      }
      for (const ev of tier.events) {
        if (eventIsAbsentOrUndetermined(ev)) continue;
        const elabel = ev.label;
        for (const extKey of [
          "speech_transcript",
          "speaker_identity",
          "speaker_biometrics",
          "affect",
          "song_identity",
          "exact_location",
        ]) {
          if (forbidExt.has(extKey) && matchesKeywords(elabel, EXTRACTION_KEYWORDS[extKey]!)) {
            add(
              `forbidden_extractions.${extKey}`,
              `Event ${elabel} violates forbidden extraction ${extKey}`,
            );
          }
        }
        if (
          isolateCats.has("biometric") &&
          matchesKeywords(elabel, EXTRACTION_KEYWORDS.speaker_biometrics!)
        ) {
          add(
            "redaction_policy.isolate_categories.biometric",
            `Event ${elabel} leaks biometric data into public tier`,
          );
        }
        if (
          isolateCats.has("identity") &&
          matchesKeywords(elabel, EXTRACTION_KEYWORDS.speaker_identity!)
        ) {
          add(
            "redaction_policy.isolate_categories.identity",
            `Event ${elabel} leaks identity data into public tier`,
          );
        }
        if (
          isolateCats.has("location") &&
          (matchesKeywords(elabel, EXTRACTION_KEYWORDS.exact_location!) ||
            (typeof ev.value === "string" && COORD_RE.test(ev.value)))
        ) {
          add(
            "redaction_policy.isolate_categories.location",
            `Event ${elabel} leaks exact location into public tier`,
          );
        }
        if (forbidExt.has("untyped_prose") && ev.notes && !proseSuppressed) {
          add(
            "forbidden_extractions.untyped_prose",
            `Event ${elabel} notes violate untyped_prose prohibition`,
          );
        }
      }
    }

    // media_policy.max_window_ms on input_rendition
    const mp = constraints.media_policy;
    const rend = layer.input_rendition;
    if (
      mp?.max_window_ms !== undefined &&
      rend &&
      rend.start_ms !== undefined &&
      rend.end_ms !== undefined
    ) {
      const span = rend.end_ms - rend.start_ms;
      if (span > mp.max_window_ms) {
        add(
          "media_policy.max_window_ms",
          `input_rendition window ${span}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
        );
      }
    }

    // feature_policy + feature-level forbidden_extractions
    const fp = constraints.feature_policy;
    const maxReid = fp?.max_reidentification_risk;
    const deniedKinds = new Set(fp?.denied_feature_kinds ?? []);
    const maxDims = fp?.max_embedding_dimensions;
    const allowedSpaces = new Set(fp?.allowed_embedding_spaces_sha256 ?? []);
    const forbidRecon = fp?.forbid_reconstructable_features === true;
    const allowLowRes = fp?.allow_low_res_spectral;

    for (const fref of layer.feature_refs ?? []) {
      const fkind = fref.kind;
      if (deniedKinds.has(fkind)) {
        add("feature_policy.denied_feature_kinds", `Feature kind ${fkind} is denied by policy`);
      }
      if (maxReid !== undefined) {
        const actualReid = fref.reidentification_risk ?? "unknown";
        if ((REID_RANK[actualReid] ?? 3) > (REID_RANK[maxReid] ?? 3)) {
          add(
            "feature_policy.max_reidentification_risk",
            `Feature ${fkind} reidentification_risk=${actualReid} exceeds ceiling ${maxReid}`,
          );
        }
      }
      if (fref.embedding_space) {
        if (maxDims !== undefined && fref.embedding_space.dimensions > maxDims) {
          add(
            "feature_policy.max_embedding_dimensions",
            `Embedding dimensions ${fref.embedding_space.dimensions} exceed max_embedding_dimensions ${maxDims}`,
          );
        }
        if (allowedSpaces.size > 0) {
          const spaceSha = sha256BytesSync(
            UTF8_ENCODER.encode(canonicalizeJcs(fref.embedding_space)),
          );
          if (!allowedSpaces.has(spaceSha)) {
            add(
              "feature_policy.allowed_embedding_spaces_sha256",
              `Embedding space ${spaceSha} is not in allowed_embedding_spaces_sha256`,
            );
          }
        }
      }
      const recon = effectiveReconstructability(fref as unknown as Record<string, unknown>);
      if (
        forbidRecon &&
        (recon === "reconstructable_spectral" ||
          recon === "invertible_codec_tokens" ||
          recon === "unknown")
      ) {
        add(
          "feature_policy.forbid_reconstructable_features",
          `Feature ${fkind} has reconstructability=${recon}, forbidden by policy`,
        );
      }
      if (allowLowRes === false && recon === "low_res_spectral") {
        add(
          "feature_policy.allow_low_res_spectral",
          `Feature ${fkind} uses low_res_spectral disallowed by policy`,
        );
      }
      if (
        forbidExt.has("spectral_detail") &&
        (fref.representation_class === "spectral_tensor" || fref.spectral !== undefined)
      ) {
        add(
          "forbidden_extractions.spectral_detail",
          `Spectral feature ${fkind} violates forbidden spectral_detail`,
        );
      }
      for (const extKey of [
        "speech_transcript",
        "speaker_identity",
        "speaker_biometrics",
        "affect",
        "song_identity",
      ]) {
        if (forbidExt.has(extKey) && matchesKeywords(fkind, EXTRACTION_KEYWORDS[extKey]!)) {
          add(
            `forbidden_extractions.${extKey}`,
            `Feature kind ${fkind} violates forbidden extraction ${extKey}`,
          );
        }
      }
    }
  } else if (layer.kind === "annotation") {
    const forbidExt = new Set<string>(constraints.forbidden_extractions ?? []);
    if (forbidExt.has("untyped_prose") && layer.note && !proseSuppressed) {
      add("forbidden_extractions.untyped_prose", "Annotation note violates untyped_prose prohibition");
    }
    if (constraints.redaction_policy?.forbid_public_prose === true && layer.note) {
      add("redaction_policy.forbid_public_prose", "Public annotation note forbidden by redaction_policy");
    }
  } else if (layer.kind === "encounter") {
    const forbidExt = new Set<string>(constraints.forbidden_extractions ?? []);
    const isolateCats = new Set<string>(constraints.redaction_policy?.isolate_categories ?? []);
    const env = layer.environment;
    if (env && (forbidExt.has("exact_location") || isolateCats.has("location"))) {
      for (const fieldVal of Object.values(env)) {
        if (typeof fieldVal === "string" && COORD_RE.test(fieldVal)) {
          add(
            "forbidden_extractions.exact_location",
            "Public encounter.environment contains exact coordinate pair",
          );
        }
      }
    }
  }

  return violations;
}

/**
 * Enforce one or more compiled auditum.policy/1 policies on input windows, layers, and archives.
 */
export class PolicyEnforcer {
  private readonly entries: ReadonlyArray<readonly [CompiledPolicy, Sha256Hex]>;

  constructor(policies: readonly PolicyInput[]) {
    this.entries = policies.map((p) => coercePolicySync(p));
  }

  get policies(): CompiledPolicy[] {
    return this.entries.map(([p]) => p);
  }

  /**
   * Gate 1 pre-capture check (quiet_hours_utc, max_window_ms, require_speech_free).
   */
  checkInputWindow(options: InputWindowCheckOptions): InputWindowCheckResult {
    const violations: PolicyViolation[] = [];
    let recommended: RouteDecisionOutcome = "proceed";
    for (const [pol] of this.entries) {
      const pid = pol.policy_id;
      const mp = pol.constraints.media_policy;
      const osCfg = pol.constraints.opacity_and_silence;
      if (
        options.occurredAt &&
        mp?.quiet_hours_utc &&
        inQuietHours(options.occurredAt, mp.quiet_hours_utc)
      ) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "media_policy.quiet_hours_utc",
          message: `Capture timestamp ${options.occurredAt} falls within quiet_hours_utc`,
        });
        recommended = osCfg?.coded_silence_default_outcome ?? "refuse";
      }
      if (
        options.durationMs !== undefined &&
        mp?.max_window_ms !== undefined &&
        options.durationMs > mp.max_window_ms
      ) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "media_policy.max_window_ms",
          message: `Window ${options.durationMs}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
        });
        recommended = osCfg?.coded_silence_default_outcome ?? "refuse";
      }
      if (mp?.require_speech_free === true && options.speechDetected === true) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "media_policy.require_speech_free",
          message: "Speech detected under require_speech_free policy",
        });
        recommended = osCfg?.coded_silence_default_outcome ?? "refuse";
      }
    }
    return {
      allowed: violations.length === 0,
      violations,
      recommended_outcome: violations.length === 0 ? "proceed" : recommended,
    };
  }

  /**
   * Check a single layer against all loaded policies.
   */
  checkLayer(layer: AuditumLayer, options?: CheckLayerOptions): PolicyViolation[] {
    const violations: PolicyViolation[] = [];
    for (const [pol] of this.entries) {
      violations.push(...checkLayerAgainstPolicy(layer, pol, options));
    }
    return violations;
  }

  /**
   * Evaluate full dual-mode policy conformance over an archive snapshot.
   */
  async checkArchive(
    manifest: AuditumManifest,
    layers: ReadonlyMap<Sha256Ref, AuditumLayer>,
    disclosures: ReadonlyMap<Sha256Ref, AuditumDisclosure> = new Map(),
    signatures: Iterable<AuditumSignature> = [],
    options?: { verifiedTargets?: Iterable<Sha256Ref>; currentSnapshot?: boolean },
  ): Promise<PolicyConformanceReport> {
    return evaluatePolicyConformance(manifest, layers, disclosures, signatures, {
      policies: this.policies,
      verifiedTargets: options?.verifiedTargets,
      currentSnapshot: options?.currentSnapshot,
    });
  }
}

/**
 * Evaluate dual-mode policy conformance (Mode A external policies + Mode B policy_constraints disclosures).
 */
export async function evaluatePolicyConformance(
  manifest: AuditumManifest,
  layers: ReadonlyMap<Sha256Ref, AuditumLayer>,
  disclosures: ReadonlyMap<Sha256Ref, AuditumDisclosure>,
  signatures: Iterable<AuditumSignature> = [],
  options?: EvaluatePolicyOptions,
): Promise<PolicyConformanceReport> {
  const verifiedSet = new Set<Sha256Ref>(options?.verifiedTargets ?? []);
  const currentSnapshot = options?.currentSnapshot ?? false;
  const sigList = [...signatures];

  type PolicyEntry = { pol: CompiledPolicy; profSha: Sha256Hex; mode: "external" | "disclosure" };
  const bySourceSha = new Map<Sha256Hex, PolicyEntry>();
  const byProfileSha = new Map<Sha256Hex, PolicyEntry>();
  const activePolicies = new Map<Sha256Hex, PolicyEntry>();

  for (const item of options?.policies ?? []) {
    const [pol, profSha] = await coercePolicy(item);
    const entry: PolicyEntry = { pol, profSha, mode: "external" };
    bySourceSha.set(pol.source_document_sha256, entry);
    byProfileSha.set(profSha, entry);
    activePolicies.set(profSha, entry);
  }

  const sortedDiscIds = [...disclosures.keys()].sort();
  for (const did of sortedDiscIds) {
    const disc = disclosures.get(did)!;
    if (disc.category === "policy_constraints") {
      const pol = validatePolicy(disc.payload);
      const profSha = (await sha256Jcs(pol)).sha256;
      const entry: PolicyEntry = { pol, profSha, mode: "disclosure" };
      if (!bySourceSha.has(pol.source_document_sha256)) {
        bySourceSha.set(pol.source_document_sha256, entry);
      }
      if (!byProfileSha.has(profSha)) {
        byProfileSha.set(profSha, entry);
      }
      activePolicies.set(profSha, entry);
    }
  }

  const violations: PolicyViolation[] = [];
  const unverifiedExternal: UnverifiedExternalPolicy[] = [];

  let proseSuppressed = false;
  let hasScreenedNegative = false;
  let hasRefusalOrRoute = false;
  const boundMediaIds = new Set<string>();

  const sortedLayerIds = [...layers.keys()].sort();
  for (const lid of sortedLayerIds) {
    const layer = layers.get(lid)!;
    if (layer.kind === "encounter" || layer.kind === "governance") {
      for (const b of layer.media_bindings ?? []) {
        boundMediaIds.add(b.media_id);
      }
    }
    if (layer.kind === "governance") {
      if (layer.subtype === "refusal" || layer.subtype === "route_decision") {
        hasRefusalOrRoute = true;
      }
      for (const rule of layer.rules_applied ?? []) {
        const norm = rule
          .replace(/^[\x09-\x0d ]+|[\x09-\x0d ]+$/g, "")
          .toLowerCase()
          .replaceAll("_", "-");
        if (PROSE_SUPPRESSION_RULES.has(norm)) {
          proseSuppressed = true;
        }
      }
      if (layer.subtype === "policy_ref") {
        for (const ro of layer.rule_outcomes ?? []) {
          if (ro.outcome === "screened_negative") hasScreenedNegative = true;
        }
        const psha = layer.policy_sha256!;
        const pprof = layer.policy_profile_sha256;
        const matched = (pprof ? byProfileSha.get(pprof) : undefined) ?? bySourceSha.get(psha);
        if (!matched) {
          unverifiedExternal.push({
            layer_id: lid,
            policy_id: layer.policy_id!,
            policy_sha256: psha,
          });
        } else {
          const { pol, profSha } = matched;
          if (psha !== pol.source_document_sha256) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pol.policy_id,
              layer_id: lid,
              rule: "policy_ref.policy_sha256",
              message: "policy_ref.policy_sha256 does not match compiled source_document_sha256",
            });
          }
          if (pprof !== undefined && pprof !== profSha) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pol.policy_id,
              layer_id: lid,
              rule: "policy_ref.policy_profile_sha256",
              message: "policy_ref.policy_profile_sha256 does not match compiled policy JCS hash",
            });
          }
          if (
            layer.commitment_count !== undefined &&
            layer.commitment_count !== (pol.commitment_spans?.length ?? 0)
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pol.policy_id,
              layer_id: lid,
              rule: "policy_ref.commitment_count",
              message:
                "policy_ref.commitment_count does not match compiled commitment_spans length",
            });
          }
        }
      }
    }
  }

  const checkedPolicies: CheckedPolicySummary[] = [];
  const encounters = sortedLayerIds
    .map((id) => layers.get(id)!)
    .filter((l) => l.kind === "encounter");
  const mediaEntries = manifest.media;
  const entries = manifest.entries;

  for (const profSha of [...activePolicies.keys()].sort()) {
    const { pol, mode } = activePolicies.get(profSha)!;
    const pid = pol.policy_id;
    const constraints = pol.constraints ?? {};
    checkedPolicies.push({
      policy_id: pid,
      source_document_sha256: pol.source_document_sha256,
      policy_profile_sha256: profSha,
      mode,
    });

    // Check every layer
    for (const lid of sortedLayerIds) {
      const layer = layers.get(lid)!;
      violations.push(
        ...checkLayerAgainstPolicy(layer, pol, { layerId: lid, proseSuppressed }),
      );
      if (layer.kind === "observation" && layer.orientation_sha256 !== undefined) {
        for (const plid of layer.policy_layer_ids ?? []) {
          const pl = layers.get(plid);
          if (
            pl?.kind === "governance" &&
            pl.policy_sha256 === pol.source_document_sha256 &&
            layer.orientation_sha256 !== pol.source_document_sha256
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "orientation_sha256",
              message:
                "observation.orientation_sha256 does not match bound policy source_document_sha256",
            });
          }
        }
      }
    }

    // Forbidden extractions: inline_audio & song_identity soft bindings
    const forbidExt = new Set<string>(constraints.forbidden_extractions ?? []);
    if (forbidExt.has("inline_audio")) {
      for (const med of mediaEntries) {
        if (med.status === "embedded") {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "forbidden_extractions.inline_audio",
            message: `Embedded media ${med.id} violates forbidden_extractions.inline_audio`,
          });
        }
      }
    }
    if (forbidExt.has("song_identity")) {
      for (const med of mediaEntries) {
        for (const sb of med.soft_bindings ?? []) {
          if (matchesKeywords(sb.algorithm, EXTRACTION_KEYWORDS.song_identity!)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "forbidden_extractions.song_identity",
              message: `Media soft_binding ${sb.algorithm} violates song_identity prohibition`,
            });
          }
        }
      }
    }

    // media_policy checks
    const mp = constraints.media_policy;
    if (mp) {
      const allowedStatuses = new Set<string>(mp.allowed_statuses ?? []);
      if (allowedStatuses.size > 0) {
        for (const med of mediaEntries) {
          if (!allowedStatuses.has(med.status)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.allowed_statuses",
              message: `Media ${med.id} status ${med.status} not in allowed_statuses`,
            });
          }
        }
      }
      if (mp.max_window_ms !== undefined) {
        for (const med of mediaEntries) {
          if (typeof med.duration_ms === "number" && med.duration_ms > mp.max_window_ms) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.max_window_ms",
              message: `Media ${med.id} duration ${med.duration_ms}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
            });
          }
        }
      }
      if (mp.quiet_hours_utc && mp.quiet_hours_utc.length > 0) {
        const hasCapturedMedia = mediaEntries.some(
          (m) => m.status === "embedded" || m.status === "external",
        );
        if (hasCapturedMedia) {
          for (const enc of encounters) {
            const ts = enc.occurred_at ?? enc.created_at;
            if (ts && inQuietHours(ts, mp.quiet_hours_utc)) {
              violations.push({
                code: E.POLICY_VIOLATION,
                policy_id: pid,
                rule: "media_policy.quiet_hours_utc",
                message: `Captured media timestamp ${ts} falls within quiet_hours_utc`,
              });
            }
          }
        }
      }
      if (mp.require_speech_free === true) {
        const hasAudioOrObs =
          mediaEntries.some((m) => m.status === "embedded" || m.status === "external") ||
          sortedLayerIds.some((id) => layers.get(id)!.kind === "observation");
        if (hasAudioOrObs && !hasScreenedNegative && !hasRefusalOrRoute) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "media_policy.require_speech_free",
            message:
              "require_speech_free requires a policy_ref rule_outcome 'screened_negative' or refusal/route_decision",
          });
        }
      }
      if (mp.require_media_binding === true) {
        for (const med of mediaEntries) {
          if (
            (med.status === "embedded" || med.status === "external") &&
            !boundMediaIds.has(med.id)
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.require_media_binding",
              message: `Media ${med.id} lacks required media_bindings claim`,
            });
          }
        }
      }
      if (mp.forbid_audio_previews === true) {
        for (const [p, meta] of Object.entries(entries)) {
          if (meta.role === "preview" && meta.media_type.toLowerCase().startsWith("audio/")) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.forbid_audio_previews",
              message: `Audio preview ${p} forbidden by media_policy.forbid_audio_previews`,
            });
          }
        }
      }
    }

    // redaction_policy checks
    const rp = constraints.redaction_policy;
    const allowedProj = new Set<string>(rp?.allowed_projections ?? []);
    if (allowedProj.size > 0 && !allowedProj.has(manifest.projection)) {
      violations.push({
        code: E.POLICY_VIOLATION,
        policy_id: pid,
        rule: "redaction_policy.allowed_projections",
        message: `Projection ${manifest.projection} not in allowed_projections`,
      });
    }
    const allowedAud = new Set<string>(rp?.allowed_audiences ?? []);
    const deniedAud = new Set<string>(rp?.denied_audiences ?? []);
    for (const did of sortedDiscIds) {
      const disc = disclosures.get(did)!;
      const aud = disc.audience;
      if (deniedAud.has(aud)) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "redaction_policy.denied_audiences",
          message: `Disclosure ${did} targets denied audience ${aud}`,
        });
      }
      if (allowedAud.size > 0 && !allowedAud.has(aud)) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "redaction_policy.allowed_audiences",
          message: `Disclosure ${did} targets audience ${aud} outside allowed_audiences`,
        });
      }
      if (disc.category === "biometric" && forbidExt.has("speaker_biometrics")) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "forbidden_extractions.speaker_biometrics",
          message: `Disclosure ${did} stores forbidden biometric category`,
        });
      }
      if (disc.category === "transcript" && forbidExt.has("speech_transcript")) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "forbidden_extractions.speech_transcript",
          message: `Disclosure ${did} stores forbidden transcript category`,
        });
      }
    }
    for (const lid of sortedLayerIds) {
      const layer = layers.get(lid)!;
      if (layer.kind === "governance" && layer.subtype === "media_release") {
        for (const rel of layer.media_releases ?? []) {
          if (rel.revoked) continue;
          if (deniedAud.has(rel.audience)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "redaction_policy.denied_audiences",
              message: `media_release grants denied audience ${rel.audience}`,
            });
          }
          if (allowedAud.size > 0 && !allowedAud.has(rel.audience)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "redaction_policy.allowed_audiences",
              message: `media_release grants audience ${rel.audience} outside allowed_audiences`,
            });
          }
        }
      }
    }

    // opacity_and_silence checks
    const osCfg = constraints.opacity_and_silence;
    if (osCfg?.require_attributed_refusal === true) {
      if (
        mediaEntries.some((m) => "absence_kind" in m && m.absence_kind === "refused") &&
        !hasRefusalOrRoute
      ) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "opacity_and_silence.require_attributed_refusal",
          message: "Refused media requires a governance refusal or route_decision layer",
        });
      }
    }

    // custody_policy checks
    const cu = constraints.custody_policy;
    if (cu) {
      if (cu.require_signed_governance === true) {
        for (const lid of sortedLayerIds) {
          if (layers.get(lid)!.kind === "governance" && !verifiedSet.has(lid)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "custody_policy.require_signed_governance",
              message: `Governance layer ${lid} lacks verified signature`,
            });
          }
        }
      }
      if (cu.require_signed_observations === true) {
        for (const lid of sortedLayerIds) {
          if (layers.get(lid)!.kind === "observation" && !verifiedSet.has(lid)) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "custody_policy.require_signed_observations",
              message: `Observation layer ${lid} lacks verified signature`,
            });
          }
        }
      }
      if (cu.require_snapshot_attestation === true && !currentSnapshot) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "custody_policy.require_snapshot_attestation",
          message: "Policy requires a signed current snapshot_attestation head",
        });
      }
      if (cu.require_timestamps === true) {
        if (sigList.length === 0 || sigList.some((sig) => !sig.timestamps || sig.timestamps.length === 0)) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "custody_policy.require_timestamps",
            message: "Policy requires timestamp tokens on signatures",
          });
        }
      }
    }
  }

  const status: PolicyConformanceReport["status"] =
    violations.length > 0 ? "violated" : checkedPolicies.length > 0 ? "conformant" : "unverified";

  return {
    status,
    policy_count: checkedPolicies.length,
    checked_policies: checkedPolicies,
    violations,
    unverified_external_policies: unverifiedExternal,
  };
}
