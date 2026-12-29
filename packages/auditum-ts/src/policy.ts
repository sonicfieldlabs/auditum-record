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
  GovernanceLayer,
  MediaEntry,
  PolicyCommitmentSpan,
  PolicyConformanceReport,
  PolicyConformanceStatus,
  PolicyViolation,
  QuietHoursWindow,
  RouteDecisionOutcome,
  RuleOutcome,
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
  mediaById?: ReadonlyMap<string, MediaEntry>;
  encounterSampleRateHz?: number;
}

export interface EvaluatePolicyOptions {
  policies?: readonly PolicyInput[];
  verifiedTargets?: Iterable<Sha256Ref>;
  currentSnapshot?: boolean;
}

const UTF8_ENCODER = new TextEncoder();
// Preserve UTF-8 BOM verbatim so byte offsets & source_document_sha256 match Python byte-for-byte.
const UTF8_DECODER_EXACT = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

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

const FENCE_LINE_RE = /^([`~]{3,})([^\r\n]*)$/;
const PRECISE_COORD_RE =
  /(?:^|[^0-9.-])-?(?:[0-8]?[0-9]\.[0-9]{3,}|90\.0+)\s*,\s*-?(?:1?[0-7]?[0-9]\.[0-9]{3,}|180\.0+)/;
const PRECISE_LOC_KEYS = new Set([
  "lat",
  "lon",
  "lng",
  "latitude",
  "longitude",
  "latitude_deg",
  "longitude_deg",
  "gps",
  "coordinates",
  "point",
  "bbox",
  "exact_location",
]);
const COARSEN_KEYS = ["coarsening_km", "grid_km", "radius_km", "precision_km", "uncertainty_km"] as const;
const REFUSAL_ROUTE_OUTCOMES = new Set([
  "refuse",
  "withhold",
  "abstain",
  "defer",
  "forget",
  "do_not_act",
]);
const POLICY_FENCE_MARKER_RE = /```(?:auditum-policy-v1|listening-controls-v1)\b/;
const ABSENT_VALUE_STATUSES = new Set(["unknown", "withheld", "unavailable", "not_applicable"]);

const SPEECH_RULE_IDS = new Set([
  "require_speech_free",
  "require-speech-free",
  "speech_free",
  "speech-free",
  "speech_privacy",
  "speech-privacy",
  "speech_screen",
  "speech-screen",
]);

const STRING_TYPED_YAML_KEYS = new Set([
  "policy_id",
  "id",
  "profile_id",
  "policy_version",
  "version",
  "source_grammar",
  "source_document_sha256",
  "coded_silence_default_outcome",
  "max_reidentification_risk",
]);

const CANONICAL_CONSTRAINT_SECTIONS = new Set([
  "listening_modes",
  "claim_permissions",
  "forbidden_extractions",
  "denied_tier_names",
  "media_policy",
  "feature_policy",
  "redaction_policy",
  "opacity_and_silence",
  "custody_policy",
]);

const SHORTHAND_CONSTRAINT_KEYS = new Set([
  ...CANONICAL_CONSTRAINT_SECTIONS,
  "modes",
  "allow_modes",
  "allowed_modes",
  "deny_modes",
  "denied_modes",
  "claims",
  "forbid",
  "forbidden",
  "never_extract",
  "denied_tiers",
  "media",
  "features",
  "redaction",
  "opacity",
  "custody",
]);

const ALLOWED_TOP_LEVEL_AUDITUM_POLICY = new Set([
  "policy_id",
  "policy_version",
  "constraints",
  "ext",
  ...CANONICAL_CONSTRAINT_SECTIONS,
]);

const ALLOWED_TOP_LEVEL_LISTENING_CONTROLS = new Set([
  "policy_id",
  "id",
  "profile_id",
  "policy_version",
  "version",
  "constraints",
  "ext",
  ...SHORTHAND_CONSTRAINT_KEYS,
]);

const ALLOWED_SECTION_KEYS: Readonly<Record<string, ReadonlySet<string>>> = {
  listening_modes: new Set(["allow", "deny"]),
  claim_permissions: new Set([
    "heard_allowed",
    "measured_allowed",
    "inferred_allowed",
    "interpreted_allowed",
    "speculative_allowed",
    "must_include_undetermined",
  ]),
  media_policy: new Set([
    "allowed_statuses",
    "max_window_ms",
    "quiet_hours_utc",
    "require_speech_free",
    "require_media_binding",
    "forbid_audio_previews",
  ]),
  media_policy_shorthand: new Set([
    "allowed_statuses",
    "max_window_ms",
    "quiet_hours_utc",
    "require_speech_free",
    "require_media_binding",
    "forbid_audio_previews",
    "retain_audio",
    "speech_free",
  ]),
  quiet_hours_item: new Set(["start_hour", "end_hour", "start_minute", "end_minute"]),
  feature_policy: new Set([
    "max_reidentification_risk",
    "denied_feature_kinds",
    "max_embedding_dimensions",
    "allowed_embedding_spaces_sha256",
    "forbid_reconstructable_features",
    "allow_low_res_spectral",
  ]),
  redaction_policy: new Set([
    "forbid_public_prose",
    "isolate_categories",
    "location_coarsening_km",
    "allowed_projections",
    "allowed_audiences",
    "denied_audiences",
  ]),
  redaction_policy_shorthand: new Set([
    "forbid_public_prose",
    "isolate_categories",
    "location_coarsening_km",
    "allowed_projections",
    "allowed_audiences",
    "denied_audiences",
    "no_untyped_prose",
  ]),
  opacity_and_silence: new Set([
    "forbid_policy_prose_in_public_layers",
    "coded_silence_default_outcome",
    "require_attributed_refusal",
    "require_coded_silence_on_violation",
    "forbid_silent_omission",
    "require_policy_layer_binding",
  ]),
  custody_policy: new Set([
    "require_signed_governance",
    "require_signed_observations",
    "require_snapshot_attestation",
    "require_timestamps",
  ]),
};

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
  const stack: string[] = [];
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
        stack.push(ch);
      } else if (ch === "]") {
        if (stack.pop() !== "[") {
          throw new AuditumError(E.POLICY_VIOLATION, "Unmatched ']' in inline policy collection");
        }
      } else if (ch === "}") {
        if (stack.pop() !== "{") {
          throw new AuditumError(E.POLICY_VIOLATION, "Unmatched '}' in inline policy collection");
        }
      } else if (ch === "," && stack.length === 0) {
        const trimmed = buf.trim();
        if (!trimmed) {
          throw new AuditumError(E.POLICY_VIOLATION, "Empty item in inline policy collection");
        }
        parts.push(trimmed);
        buf = "";
        continue;
      }
    }
    buf += ch;
  }
  if (inSingle || inDouble || escaped || stack.length !== 0) {
    throw new AuditumError(E.POLICY_VIOLATION, "Unterminated inline policy collection or quote");
  }
  const trailing = buf.trim();
  if (trailing.length > 0) {
    parts.push(trailing);
  } else if (parts.length > 0) {
    throw new AuditumError(E.POLICY_VIOLATION, "Trailing comma in inline policy collection");
  }
  return parts;
}

function parseStringScalar(raw: string, key: string): string {
  const s = raw.trim();
  if (s === "") {
    throw new AuditumError(E.POLICY_VIOLATION, `Policy string field ${key} must not be empty`);
  }
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated double-quoted string for ${key}`);
    }
    const parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    if (typeof parsed !== "string") {
      throw new AuditumError(E.POLICY_VIOLATION, `Expected string for ${key}`);
    }
    return parsed;
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated single-quoted string for ${key}`);
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("[") || s.startsWith("{")) {
    throw new AuditumError(E.POLICY_VIOLATION, `Policy string field ${key} must be a string scalar`);
  }
  const low = s.toLowerCase();
  if (low === "null" || low === "~") {
    throw new AuditumError(E.POLICY_VIOLATION, `Policy string field ${key} cannot be null`);
  }
  // Preserve exact unquoted source text (e.g., policy_version: 1.0 -> "1.0", never "1").
  return s;
}

function parseScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === "") return "";
  if (s.startsWith('"')) {
    if (!s.endsWith('"') || s.length < 2) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated double-quoted string: ${s}`);
    }
    try {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, `Invalid quoted string: ${s}`, { cause });
    }
  }
  if (s.startsWith("'")) {
    if (!s.endsWith("'") || s.length < 2) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated single-quoted string: ${s}`);
    }
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("[")) {
    if (!s.endsWith("]")) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated inline list: ${s}`);
    }
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    // Validate JSON strictly if it looks like JSON, otherwise split strictly via splitInlineCsv
    try {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    } catch {
      return splitInlineCsv(inner).map((part) => parseScalar(part));
    }
  }
  if (s.startsWith("{")) {
    if (!s.endsWith("}")) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unterminated inline mapping: ${s}`);
    }
    try {
      return parseJsonStrictBytes(UTF8_ENCODER.encode(s));
    } catch (err) {
      if (err instanceof Error && /duplicate/i.test(err.message)) {
        throw new AuditumError(E.POLICY_VIOLATION, err.message, { cause: err });
      }
      const inner = s.slice(1, -1).trim();
      const out: Record<string, unknown> = {};
      if (inner) {
        for (const part of splitInlineCsv(inner)) {
          const colon = part.indexOf(":");
          if (colon < 0) {
            throw new AuditumError(E.POLICY_VIOLATION, `Invalid inline mapping item: ${part}`);
          }
          const k = parseStringScalar(part.slice(0, colon), "key");
          if (Object.hasOwn(out, k)) {
            throw new AuditumError(E.POLICY_VIOLATION, `Duplicate key ${k} in inline mapping`);
          }
          const vRaw = part.slice(colon + 1);
          out[k] = STRING_TYPED_YAML_KEYS.has(k) ? parseStringScalar(vRaw, k) : parseScalar(vRaw);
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
          itemObj[key] = STRING_TYPED_YAML_KEYS.has(key)
            ? parseStringScalar(vraw, key)
            : parseScalar(vraw);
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
          for (const [mk, mv] of Object.entries(more)) {
            if (Object.hasOwn(itemObj, mk)) {
              throw new AuditumError(E.POLICY_VIOLATION, `Duplicate key ${mk} in list item mapping`);
            }
            itemObj[mk] = mv;
          }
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
      mapping[key] = STRING_TYPED_YAML_KEYS.has(key)
        ? parseStringScalar(vraw, key)
        : parseScalar(vraw);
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

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  context: string,
): void {
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new AuditumError(E.POLICY_VIOLATION, `Unknown key "${k}" in ${context}`);
    }
  }
}

function requireArrayField(val: unknown, field: string): unknown[] {
  if (!Array.isArray(val)) {
    throw new AuditumError(E.POLICY_VIOLATION, `Policy field "${field}" must be an array`);
  }
  return [...val];
}

function requireObjectField(val: unknown, field: string): Record<string, unknown> {
  if (!isRecord(val)) {
    throw new AuditumError(E.POLICY_VIOLATION, `Policy field "${field}" must be an object`);
  }
  return val;
}

function pickUniqueAlias(
  src: Record<string, unknown>,
  keys: readonly string[],
  label: string,
): { found: boolean; key?: string; value?: unknown } {
  const present = keys.filter((k) => Object.hasOwn(src, k));
  if (present.length > 1) {
    throw new AuditumError(
      E.POLICY_VIOLATION,
      `Conflicting alias keys for ${label}: ${present.join(", ")}`,
    );
  }
  if (present.length === 0) return { found: false };
  const k = present[0]!;
  return { found: true, key: k, value: src[k] };
}

function normalizeConstraints(
  rawCfg: Record<string, unknown>,
  grammar: string,
): {
  policyId?: string;
  policyVersion?: string;
  constraints: Record<string, unknown>;
  ext?: Record<string, unknown>;
} {
  const isStrictGrammar = grammar === "auditum-policy-v1";
  const allowedTop = isStrictGrammar
    ? ALLOWED_TOP_LEVEL_AUDITUM_POLICY
    : ALLOWED_TOP_LEVEL_LISTENING_CONTROLS;
  assertAllowedKeys(rawCfg, allowedTop, `policy control block (${grammar})`);

  let extVal: Record<string, unknown> | undefined;
  if (Object.hasOwn(rawCfg, "ext") && rawCfg.ext !== undefined) {
    extVal = { ...requireObjectField(rawCfg.ext, "ext") };
  }

  const pidPick = pickUniqueAlias(
    rawCfg,
    isStrictGrammar ? ["policy_id"] : ["policy_id", "id", "profile_id"],
    "policy_id",
  );
  let policyId: string | undefined;
  if (pidPick.found) {
    if (typeof pidPick.value !== "string" || pidPick.value.length === 0) {
      throw new AuditumError(E.POLICY_VIOLATION, `Field "${pidPick.key}" must be a non-empty string`);
    }
    policyId = pidPick.value;
  }

  const pverPick = pickUniqueAlias(
    rawCfg,
    isStrictGrammar ? ["policy_version"] : ["policy_version", "version"],
    "policy_version",
  );
  let policyVersion: string | undefined;
  if (pverPick.found) {
    if (typeof pverPick.value !== "string" || pverPick.value.length === 0) {
      throw new AuditumError(
        E.POLICY_VIOLATION,
        `Field "${pverPick.key}" must be a non-empty string`,
      );
    }
    policyVersion = pverPick.value;
  }

  let src: Record<string, unknown>;
  if (Object.hasOwn(rawCfg, "constraints")) {
    src = requireObjectField(rawCfg.constraints, "constraints");
    // Disallow mixing top-level constraint keys with explicit constraints: {}
    for (const k of Object.keys(rawCfg)) {
      if (SHORTHAND_CONSTRAINT_KEYS.has(k)) {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          `Constraint key "${k}" cannot be combined with top-level "constraints" object`,
        );
      }
    }
    assertAllowedKeys(
      src,
      isStrictGrammar ? CANONICAL_CONSTRAINT_SECTIONS : SHORTHAND_CONSTRAINT_KEYS,
      "constraints",
    );
  } else {
    src = rawCfg;
  }

  const constraints: Record<string, unknown> = {};

  // 1. listening_modes
  const lmPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["listening_modes"] : ["listening_modes", "modes"],
    "listening_modes",
  );
  const allowPick = isStrictGrammar
    ? { found: false }
    : pickUniqueAlias(src, ["allow_modes", "allowed_modes"], "listening_modes.allow");
  const denyPick = isStrictGrammar
    ? { found: false }
    : pickUniqueAlias(src, ["deny_modes", "denied_modes"], "listening_modes.deny");

  const lm: Record<string, unknown> = {};
  if (lmPick.found) {
    if (Array.isArray(lmPick.value)) {
      if (isStrictGrammar) {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          'In auditum-policy-v1, "listening_modes" must be an object with allow/deny arrays',
        );
      }
      lm.allow = requireArrayField(lmPick.value, lmPick.key!);
    } else {
      const lmObj = requireObjectField(lmPick.value, lmPick.key!);
      assertAllowedKeys(lmObj, ALLOWED_SECTION_KEYS.listening_modes!, "listening_modes");
      if (Object.hasOwn(lmObj, "allow")) {
        lm.allow = requireArrayField(lmObj.allow, "listening_modes.allow");
      }
      if (Object.hasOwn(lmObj, "deny")) {
        lm.deny = requireArrayField(lmObj.deny, "listening_modes.deny");
      }
    }
  }
  if (allowPick.found) {
    if (Object.hasOwn(lm, "allow")) {
      throw new AuditumError(E.POLICY_VIOLATION, "Duplicate listening_modes.allow specification");
    }
    lm.allow = requireArrayField(allowPick.value, allowPick.key!);
  }
  if (denyPick.found) {
    if (Object.hasOwn(lm, "deny")) {
      throw new AuditumError(E.POLICY_VIOLATION, "Duplicate listening_modes.deny specification");
    }
    lm.deny = requireArrayField(denyPick.value, denyPick.key!);
  }
  if (Object.keys(lm).length > 0) constraints.listening_modes = lm;

  // 2. claim_permissions
  const cpPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["claim_permissions"] : ["claim_permissions", "claims"],
    "claim_permissions",
  );
  if (cpPick.found) {
    const cpObj = requireObjectField(cpPick.value, cpPick.key!);
    assertAllowedKeys(cpObj, ALLOWED_SECTION_KEYS.claim_permissions!, "claim_permissions");
    for (const [ck, cv] of Object.entries(cpObj)) {
      if (typeof cv !== "boolean") {
        throw new AuditumError(E.POLICY_VIOLATION, `claim_permissions.${ck} must be boolean`);
      }
    }
    constraints.claim_permissions = { ...cpObj };
  }

  // 3. forbidden_extractions
  const fePick = pickUniqueAlias(
    src,
    isStrictGrammar
      ? ["forbidden_extractions"]
      : ["forbidden_extractions", "forbid", "forbidden", "never_extract"],
    "forbidden_extractions",
  );
  if (fePick.found) {
    constraints.forbidden_extractions = requireArrayField(fePick.value, fePick.key!);
  }

  // 4. denied_tier_names
  const dtPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["denied_tier_names"] : ["denied_tier_names", "denied_tiers"],
    "denied_tier_names",
  );
  if (dtPick.found) {
    constraints.denied_tier_names = requireArrayField(dtPick.value, dtPick.key!);
  }

  // 5. media_policy
  const mpPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["media_policy"] : ["media_policy", "media"],
    "media_policy",
  );
  if (mpPick.found) {
    const rawMp = requireObjectField(mpPick.value, mpPick.key!);
    assertAllowedKeys(
      rawMp,
      isStrictGrammar
        ? ALLOWED_SECTION_KEYS.media_policy!
        : ALLOWED_SECTION_KEYS.media_policy_shorthand!,
      "media_policy",
    );
    const mp: Record<string, unknown> = {};
    for (const k of [
      "allowed_statuses",
      "max_window_ms",
      "quiet_hours_utc",
      "require_speech_free",
      "require_media_binding",
      "forbid_audio_previews",
    ]) {
      if (Object.hasOwn(rawMp, k)) {
        if (k === "allowed_statuses") {
          mp[k] = requireArrayField(rawMp[k], `media_policy.${k}`);
        } else if (k === "quiet_hours_utc") {
          const items = requireArrayField(rawMp[k], "media_policy.quiet_hours_utc");
          mp[k] = items.map((item) => {
            const obj = requireObjectField(item, "media_policy.quiet_hours_utc[]");
            assertAllowedKeys(obj, ALLOWED_SECTION_KEYS.quiet_hours_item!, "media_policy.quiet_hours_utc[]");
            return { ...obj };
          });
        } else if (
          k === "require_speech_free" ||
          k === "require_media_binding" ||
          k === "forbid_audio_previews"
        ) {
          if (typeof rawMp[k] !== "boolean") {
            throw new AuditumError(E.POLICY_VIOLATION, `media_policy.${k} must be boolean`);
          }
          mp[k] = rawMp[k];
        } else {
          mp[k] = rawMp[k];
        }
      }
    }
    if (Object.hasOwn(rawMp, "retain_audio")) {
      if (typeof rawMp.retain_audio !== "boolean") {
        throw new AuditumError(E.POLICY_VIOLATION, "media_policy.retain_audio must be boolean");
      }
      if (Object.hasOwn(rawMp, "allowed_statuses")) {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          "Conflicting alias keys in media_policy: allowed_statuses, retain_audio",
        );
      }
      if (rawMp.retain_audio === false) {
        mp.allowed_statuses = ["ephemeral_local", "withheld", "absent"];
      }
    }
    if (Object.hasOwn(rawMp, "speech_free")) {
      if (typeof rawMp.speech_free !== "boolean") {
        throw new AuditumError(E.POLICY_VIOLATION, "media_policy.speech_free must be boolean");
      }
      if (Object.hasOwn(rawMp, "require_speech_free")) {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          "Conflicting alias keys in media_policy: require_speech_free, speech_free",
        );
      }
      mp.require_speech_free = rawMp.speech_free;
    }
    if (Object.keys(mp).length > 0) constraints.media_policy = mp;
  }

  // 6. feature_policy
  const fpPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["feature_policy"] : ["feature_policy", "features"],
    "feature_policy",
  );
  if (fpPick.found) {
    const rawFp = requireObjectField(fpPick.value, fpPick.key!);
    assertAllowedKeys(rawFp, ALLOWED_SECTION_KEYS.feature_policy!, "feature_policy");
    const fp: Record<string, unknown> = {};
    for (const k of [
      "max_reidentification_risk",
      "denied_feature_kinds",
      "max_embedding_dimensions",
      "allowed_embedding_spaces_sha256",
      "forbid_reconstructable_features",
      "allow_low_res_spectral",
    ]) {
      if (Object.hasOwn(rawFp, k)) {
        if (k === "denied_feature_kinds" || k === "allowed_embedding_spaces_sha256") {
          fp[k] = requireArrayField(rawFp[k], `feature_policy.${k}`);
        } else if (k === "forbid_reconstructable_features" || k === "allow_low_res_spectral") {
          if (typeof rawFp[k] !== "boolean") {
            throw new AuditumError(E.POLICY_VIOLATION, `feature_policy.${k} must be boolean`);
          }
          fp[k] = rawFp[k];
        } else {
          fp[k] = rawFp[k];
        }
      }
    }
    if (Object.keys(fp).length > 0) constraints.feature_policy = fp;
  }

  // 7. redaction_policy
  const rpPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["redaction_policy"] : ["redaction_policy", "redaction"],
    "redaction_policy",
  );
  if (rpPick.found) {
    const rawRp = requireObjectField(rpPick.value, rpPick.key!);
    assertAllowedKeys(
      rawRp,
      isStrictGrammar
        ? ALLOWED_SECTION_KEYS.redaction_policy!
        : ALLOWED_SECTION_KEYS.redaction_policy_shorthand!,
      "redaction_policy",
    );
    const rp: Record<string, unknown> = {};
    for (const k of [
      "forbid_public_prose",
      "isolate_categories",
      "location_coarsening_km",
      "allowed_projections",
      "allowed_audiences",
      "denied_audiences",
    ]) {
      if (Object.hasOwn(rawRp, k)) {
        if (
          k === "isolate_categories" ||
          k === "allowed_projections" ||
          k === "allowed_audiences" ||
          k === "denied_audiences"
        ) {
          rp[k] = requireArrayField(rawRp[k], `redaction_policy.${k}`);
        } else if (k === "forbid_public_prose") {
          if (typeof rawRp[k] !== "boolean") {
            throw new AuditumError(E.POLICY_VIOLATION, "redaction_policy.forbid_public_prose must be boolean");
          }
          rp[k] = rawRp[k];
        } else {
          rp[k] = rawRp[k];
        }
      }
    }
    if (Object.hasOwn(rawRp, "no_untyped_prose")) {
      if (typeof rawRp.no_untyped_prose !== "boolean") {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          "redaction_policy.no_untyped_prose must be boolean",
        );
      }
      if (Object.hasOwn(rawRp, "forbid_public_prose")) {
        throw new AuditumError(
          E.POLICY_VIOLATION,
          "Conflicting alias keys in redaction_policy: forbid_public_prose, no_untyped_prose",
        );
      }
      rp.forbid_public_prose = rawRp.no_untyped_prose;
    }
    if (Object.keys(rp).length > 0) constraints.redaction_policy = rp;
  }

  // 8. opacity_and_silence
  const osPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["opacity_and_silence"] : ["opacity_and_silence", "opacity"],
    "opacity_and_silence",
  );
  if (osPick.found) {
    const rawOs = requireObjectField(osPick.value, osPick.key!);
    assertAllowedKeys(rawOs, ALLOWED_SECTION_KEYS.opacity_and_silence!, "opacity_and_silence");
    const osObj: Record<string, unknown> = {};
    for (const k of ALLOWED_SECTION_KEYS.opacity_and_silence!) {
      if (Object.hasOwn(rawOs, k)) {
        if (k !== "coded_silence_default_outcome" && typeof rawOs[k] !== "boolean") {
          throw new AuditumError(E.POLICY_VIOLATION, `opacity_and_silence.${k} must be boolean`);
        }
        osObj[k] = rawOs[k];
      }
    }
    if (Object.keys(osObj).length > 0) constraints.opacity_and_silence = osObj;
  }

  // 9. custody_policy
  const cuPick = pickUniqueAlias(
    src,
    isStrictGrammar ? ["custody_policy"] : ["custody_policy", "custody"],
    "custody_policy",
  );
  if (cuPick.found) {
    const rawCu = requireObjectField(cuPick.value, cuPick.key!);
    assertAllowedKeys(rawCu, ALLOWED_SECTION_KEYS.custody_policy!, "custody_policy");
    const cu: Record<string, unknown> = {};
    for (const k of ALLOWED_SECTION_KEYS.custody_policy!) {
      if (Object.hasOwn(rawCu, k)) {
        if (typeof rawCu[k] !== "boolean") {
          throw new AuditumError(E.POLICY_VIOLATION, `custody_policy.${k} must be boolean`);
        }
        cu[k] = rawCu[k];
      }
    }
    if (Object.keys(cu).length > 0) constraints.custody_policy = cu;
  }

  return {
    ...(policyId !== undefined ? { policyId } : {}),
    ...(policyVersion !== undefined ? { policyVersion } : {}),
    constraints,
    ...(extVal !== undefined ? { ext: extVal } : {}),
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
  ext?: Record<string, unknown>;
} {
  let rawBytes: Uint8Array;
  let text: string;
  if (rawMarkdown instanceof Uint8Array) {
    rawBytes = rawMarkdown;
    try {
      text = UTF8_DECODER_EXACT.decode(rawBytes);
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
  let outerFence: { char: string; len: number } | null = null;
  let activeFence: {
    grammar: string;
    char: string;
    len: number;
    openStart: number;
    bodyLines: string[];
  } | null = null;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx]!;
    const lineBytes = UTF8_ENCODER.encode(line);
    const lineStart = pos;
    const lineEnd = pos + lineBytes.byteLength;
    pos = lineEnd;
    const strippedNl = line.replace(/\r?\n$/, "").replace(/\r$/, "");
    // Strip BOM only when checking whether line 0 opens a fence; preserve exact rawBytes offsets!
    const matchLine =
      lineIdx === 0 && strippedNl.startsWith("\ufeff") ? strippedNl.slice(1) : strippedNl;

    if (activeFence !== null) {
      const cm = FENCE_LINE_RE.exec(matchLine);
      if (
        cm &&
        cm[1]![0] === activeFence.char &&
        cm[1]!.length >= activeFence.len &&
        cm[2]!.trim() === ""
      ) {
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

    if (outerFence !== null) {
      const cm = FENCE_LINE_RE.exec(matchLine);
      if (
        cm &&
        cm[1]![0] === outerFence.char &&
        cm[1]!.length >= outerFence.len &&
        cm[2]!.trim() === ""
      ) {
        outerFence = null;
      }
      continue;
    }

    const fm = FENCE_LINE_RE.exec(matchLine);
    if (fm) {
      const marker = fm[1]!;
      const info = fm[2]!.trim();
      const fchar = marker[0]!;
      const flen = marker.length;
      if (
        fchar === "`" &&
        (SUPPORTED_POLICY_FENCES as readonly string[]).includes(info)
      ) {
        activeFence = { grammar: info, char: fchar, len: flen, openStart: lineStart, bodyLines: [] };
      } else {
        outerFence = { char: fchar, len: flen };
      }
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
  const { policyId, policyVersion, constraints, ext } = normalizeConstraints(parsedCfg, found.grammar);
  return {
    rawBytes,
    grammar: found.grammar,
    fenceStart: found.openStart,
    fenceEnd: found.closeEnd,
    parsedPid: options?.policyId ?? policyId,
    parsedVer: policyVersion,
    constraints,
    ...(ext !== undefined ? { ext } : {}),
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
  if (s.ext !== undefined) policyDoc.ext = s.ext;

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
 * hashes the exact raw document bytes (including any UTF-8 BOM) into source_document_sha256,
 * hashes surrounding prose into commitment_spans[] without ever copying personal prose into
 * the compiled policy, and returns { policy, policy_id, source_document_sha256, policy_profile_sha256 }.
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
  if (s.ext !== undefined) policyDoc.ext = s.ext;

  const validated = validatePolicy(policyDoc);
  const profileSha = (await sha256Jcs(validated)).sha256;
  return {
    policy: validated,
    policy_id: resolvedPid,
    source_document_sha256: sourceSha,
    policy_profile_sha256: profileSha,
  };
}

interface CoercedPolicy {
  pol: CompiledPolicy;
  profSha: Sha256Hex;
  rawProseSpans: string[];
}

function extractRawProseSpans(rawMarkdown: string | Uint8Array, pol: CompiledPolicy): string[] {
  const rawBytes =
    rawMarkdown instanceof Uint8Array ? rawMarkdown : UTF8_ENCODER.encode(rawMarkdown);
  const out: string[] = [];
  for (const span of pol.commitment_spans ?? []) {
    if (span.end_byte <= rawBytes.byteLength && span.end_byte > span.start_byte) {
      const txt = UTF8_DECODER_EXACT.decode(rawBytes.subarray(span.start_byte, span.end_byte)).trim();
      if (txt.length >= 16) out.push(txt);
    }
  }
  return out;
}

function coercePolicySync(item: PolicyInput): CoercedPolicy {
  if (item instanceof Uint8Array) {
    let text: string;
    try {
      text = UTF8_DECODER_EXACT.decode(item);
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy bytes must be valid UTF-8", { cause });
    }
    if (text.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(item);
      return coercePolicySync(parsed as PolicyInput);
    }
    const compiled = compileListeningMarkdownSync(item);
    return {
      pol: compiled.policy,
      profSha: compiled.policy_profile_sha256,
      rawProseSpans: extractRawProseSpans(item, compiled.policy),
    };
  }
  if (typeof item === "string") {
    if (item.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(item));
      return coercePolicySync(parsed as PolicyInput);
    }
    const compiled = compileListeningMarkdownSync(item);
    return {
      pol: compiled.policy,
      profSha: compiled.policy_profile_sha256,
      rawProseSpans: extractRawProseSpans(item, compiled.policy),
    };
  }
  if (isRecord(item)) {
    if (isRecord(item.policy)) {
      const pol = validatePolicy(item.policy);
      return {
        pol,
        profSha: sha256BytesSync(UTF8_ENCODER.encode(canonicalizeJcs(pol))),
        rawProseSpans: [],
      };
    }
    const pol = validatePolicy(item);
    return {
      pol,
      profSha: sha256BytesSync(UTF8_ENCODER.encode(canonicalizeJcs(pol))),
      rawProseSpans: [],
    };
  }
  throw new AuditumError(E.POLICY_VIOLATION, `Unsupported policy input type: ${typeof item}`);
}

export async function coercePolicyInput(item: PolicyInput): Promise<CoercedPolicy> {
  if (item instanceof Uint8Array) {
    let text: string;
    try {
      text = UTF8_DECODER_EXACT.decode(item);
    } catch (cause) {
      throw new AuditumError(E.POLICY_VIOLATION, "Policy bytes must be valid UTF-8", { cause });
    }
    if (text.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(item);
      return coercePolicyInput(parsed as PolicyInput);
    }
    const compiled = await compileListeningMarkdown(item);
    return {
      pol: compiled.policy,
      profSha: compiled.policy_profile_sha256,
      rawProseSpans: extractRawProseSpans(item, compiled.policy),
    };
  }
  if (typeof item === "string") {
    if (item.trimStart().startsWith("{")) {
      const parsed = parseJsonStrictBytes(UTF8_ENCODER.encode(item));
      return coercePolicyInput(parsed as PolicyInput);
    }
    const compiled = await compileListeningMarkdown(item);
    return {
      pol: compiled.policy,
      profSha: compiled.policy_profile_sha256,
      rawProseSpans: extractRawProseSpans(item, compiled.policy),
    };
  }
  if (isRecord(item)) {
    if (isRecord(item.policy)) {
      const pol = validatePolicy(item.policy);
      return {
        pol,
        profSha: (await sha256Jcs(pol)).sha256,
        rawProseSpans: [],
      };
    }
    const pol = validatePolicy(item);
    return {
      pol,
      profSha: (await sha256Jcs(pol)).sha256,
      rawProseSpans: [],
    };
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

function isSpeechScreeningRuleId(ruleId: string): boolean {
  let norm = ruleId.trim().toLowerCase();
  if (norm.startsWith("media_policy.")) {
    norm = norm.slice("media_policy.".length);
  }
  return SPEECH_RULE_IDS.has(norm);
}

function isCoordTooPrecise(val: number, minCoarseningKm: number): boolean {
  if (!Number.isFinite(val)) return true;
  if (minCoarseningKm <= 0) return false;
  const decimals = Math.max(0, Math.min(6, Math.floor(Math.log10(111.32 / minCoarseningKm))));
  const scale = 10 ** decimals;
  return Math.abs(val * scale - Math.round(val * scale)) > 1e-6;
}

function extractCoarseningKm(obj: Record<string, unknown>): number | undefined {
  for (const ck of COARSEN_KEYS) {
    const v = obj[ck];
    if (typeof v === "number" && Number.isFinite(v) && v >= 0) {
      return v;
    }
  }
  return undefined;
}

function hasPreciseCoordValue(
  val: unknown,
  options: {
    allowCoarsened: boolean;
    minCoarseningKm?: number;
    explicitlyCoarsened: boolean;
    meetsKm: boolean;
  },
): boolean {
  if (typeof val === "number") {
    if (!options.allowCoarsened || !options.explicitlyCoarsened || !options.meetsKm) return true;
    if (options.minCoarseningKm !== undefined && options.minCoarseningKm > 0) {
      return isCoordTooPrecise(val, options.minCoarseningKm);
    }
    return false;
  }
  if (typeof val === "string") {
    return PRECISE_COORD_RE.test(val);
  }
  if (Array.isArray(val)) {
    return val.some((item) => hasPreciseCoordValue(item, options));
  }
  if (isRecord(val)) {
    return hasPreciseLocation(val, {
      allowCoarsened: options.allowCoarsened,
      minCoarseningKm: options.minCoarseningKm,
      parentCoarsened: options.explicitlyCoarsened,
      parentMeetsKm: options.meetsKm,
    });
  }
  return false;
}

function hasPreciseLocation(
  obj: unknown,
  options: {
    allowCoarsened?: boolean;
    minCoarseningKm?: number;
    parentCoarsened?: boolean;
    parentMeetsKm?: boolean;
    isCoordRoot?: boolean;
  } = {},
): boolean {
  const allowCoarsened = options.allowCoarsened ?? false;
  const minCoarseningKm = options.minCoarseningKm;
  const parentCoarsened = options.parentCoarsened ?? false;
  const parentMeetsKm = options.parentMeetsKm ?? false;
  const isCoordRoot = options.isCoordRoot ?? false;
  if (typeof obj === "string") {
    return PRECISE_COORD_RE.test(obj);
  }
  if (Array.isArray(obj)) {
    if (isCoordRoot) {
      return hasPreciseCoordValue(obj, {
        allowCoarsened,
        minCoarseningKm,
        explicitlyCoarsened: parentCoarsened,
        meetsKm: parentMeetsKm,
      });
    }
    return obj.some((x) => hasPreciseLocation(x, options));
  }
  if (isRecord(obj)) {
    const coarsenedKm = extractCoarseningKm(obj);
    const explicitlyCoarsened =
      parentCoarsened || obj.coarsened === true || (coarsenedKm !== undefined && coarsenedKm > 0.0);
    const meetsKm =
      minCoarseningKm === undefined ||
      minCoarseningKm === 0 ||
      parentMeetsKm ||
      (coarsenedKm !== undefined && coarsenedKm >= minCoarseningKm);
    for (const [k, v] of Object.entries(obj)) {
      const kl = k.toLowerCase();
      if (PRECISE_LOC_KEYS.has(kl)) {
        if (
          hasPreciseCoordValue(v, {
            allowCoarsened,
            minCoarseningKm,
            explicitlyCoarsened,
            meetsKm,
          })
        ) {
          return true;
        }
      } else if (typeof v === "string" || Array.isArray(v) || isRecord(v)) {
        if (
          hasPreciseLocation(v, {
            allowCoarsened,
            minCoarseningKm,
            parentCoarsened: explicitlyCoarsened,
            parentMeetsKm: meetsKm,
            isCoordRoot,
          })
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

function collectPublicTextStrings(layer: AuditumLayer): string[] {
  const out: string[] = [];
  if (layer.kind === "observation") {
    if (layer.summary) out.push(layer.summary);
    for (const t of layer.tiers) {
      for (const e of t.events) {
        if (e.notes) out.push(e.notes);
      }
    }
  } else if (layer.kind === "annotation") {
    if (layer.title) out.push(layer.title);
    if (layer.note) out.push(layer.note);
  } else if (layer.kind === "governance") {
    if (layer.note) out.push(layer.note);
    if (layer.reason) out.push(layer.reason);
  } else if (layer.kind === "dispute") {
    if (layer.note) out.push(layer.note);
    if (layer.resolution_note) out.push(layer.resolution_note);
  } else if (layer.kind === "derivation") {
    if (layer.note) out.push(layer.note);
  } else if (layer.kind === "encounter") {
    if (layer.subject) out.push(layer.subject);
    if (layer.environment?.notes) out.push(layer.environment.notes);
  }
  return out;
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

  const forbidExt = new Set<string>(constraints.forbidden_extractions ?? []);
  const rp = constraints.redaction_policy;
  const isolateCats = new Set<string>(rp?.isolate_categories ?? []);
  const forbidProse = rp?.forbid_public_prose === true;
  const coarseningKm = rp?.location_coarsening_km;

  // Public-layer exact_location / isolate_categories.location / location_coarsening_km across ALL layers
  if (forbidExt.has("exact_location") || isolateCats.has("location")) {
    if (hasPreciseLocation(layer, { allowCoarsened: false })) {
      add(
        forbidExt.has("exact_location")
          ? "forbidden_extractions.exact_location"
          : "redaction_policy.isolate_categories.location",
        `Public ${layer.kind} layer contains precise geographic coordinates`,
      );
    }
  } else if (coarseningKm !== undefined && coarseningKm > 0) {
    if (hasPreciseLocation(layer, { allowCoarsened: true, minCoarseningKm: coarseningKm })) {
      add(
        "redaction_policy.location_coarsening_km",
        `Public ${layer.kind} layer carries coordinates finer than location_coarsening_km=${coarseningKm}`,
      );
    }
  }

  if (layer.kind === "observation") {
    // listening_modes allow/deny (explicit empty allow: [] denies ALL!)
    const lm = constraints.listening_modes;
    if (lm) {
      const candidates = [
        layer.listening_mode,
        layer.mode_frame?.mode_id,
        layer.mode_frame?.family,
      ].filter((x): x is string => typeof x === "string");
      const denySet = new Set(lm.deny ?? []);
      for (const modeVal of candidates) {
        if (denySet.has(modeVal)) {
          add("listening_modes.deny", `Listening mode ${modeVal} is denied by policy ${pid}`);
        }
      }
      if (lm.allow !== undefined) {
        const allowSet = new Set(lm.allow);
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

    // forbid_public_prose & untyped_prose (never bypassed by Markdown no-untyped-prose!)
    if (layer.summary && layer.summary.trim().length > 0) {
      if (forbidExt.has("untyped_prose")) {
        add("forbidden_extractions.untyped_prose", "Observation summary violates forbidden untyped_prose");
      }
      if (forbidProse) {
        add("redaction_policy.forbid_public_prose", "Public observation summary forbidden by redaction_policy");
      }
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
        if (
          constraints.opacity_and_silence?.forbid_silent_omission === true &&
          ev.value_status !== undefined &&
          ev.value_status !== "known" &&
          (!ev.absence_reason || ev.absence_reason.trim().length === 0)
        ) {
          add(
            "opacity_and_silence.forbid_silent_omission",
            `Event ${ev.label} with value_status=${ev.value_status} lacks absence_reason`,
          );
        }
        if (ev.notes && ev.notes.trim().length > 0) {
          if (forbidExt.has("untyped_prose")) {
            add(
              "forbidden_extractions.untyped_prose",
              `Event ${ev.label} notes violate untyped_prose prohibition`,
            );
          }
          if (forbidProse) {
            add(
              "redaction_policy.forbid_public_prose",
              `Event ${ev.label} notes forbidden by redaction_policy`,
            );
          }
        }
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
          matchesKeywords(elabel, EXTRACTION_KEYWORDS.exact_location!)
        ) {
          add(
            "redaction_policy.isolate_categories.location",
            `Event ${elabel} leaks exact location into public tier`,
          );
        }
      }
    }

    // media_policy.max_window_ms on input_rendition (ms + sample) AND media_sample event intervals!
    const mp = constraints.media_policy;
    const rend = layer.input_rendition;
    const resolveSr = (): number | undefined => {
      const rendSr = rend?.sample_rate_hz;
      if (typeof rendSr === "number" && Number.isFinite(rendSr) && rendSr > 0) return rendSr;
      const mediaSr =
        layer.media_ref !== undefined
          ? options?.mediaById?.get(layer.media_ref)?.sample_rate_hz
          : undefined;
      if (typeof mediaSr === "number" && Number.isFinite(mediaSr) && mediaSr > 0) return mediaSr;
      const encSr = options?.encounterSampleRateHz;
      if (typeof encSr === "number" && Number.isFinite(encSr) && encSr > 0) return encSr;
      return undefined;
    };
    if (mp?.max_window_ms !== undefined) {
      if (rend) {
        if (rend.start_ms !== undefined && rend.end_ms !== undefined) {
          const span = rend.end_ms - rend.start_ms;
          if (span > mp.max_window_ms) {
            add(
              "media_policy.max_window_ms",
              `input_rendition window ${span}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
            );
          }
        }
        if (rend.start_sample !== undefined && rend.end_sample !== undefined) {
          const sr = resolveSr();
          if (sr === undefined) {
            add(
              "media_policy.max_window_ms",
              "Sample-bounded input_rendition cannot be checked against max_window_ms without sample_rate_hz",
            );
          } else {
            const spanMs = ((rend.end_sample - rend.start_sample) / sr) * 1000.0;
            if (spanMs > mp.max_window_ms) {
              add(
                "media_policy.max_window_ms",
                `input_rendition sample window ${spanMs.toFixed(3)}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
              );
            }
          }
        }
      }
      if (layer.time_basis === "media_sample") {
        const sampleEvents = layer.tiers.flatMap((t) =>
          t.events.filter((ev) => ev.start_sample !== undefined && ev.end_sample !== undefined),
        );
        if (sampleEvents.length > 0) {
          const sr = resolveSr();
          if (sr === undefined) {
            add(
              "media_policy.max_window_ms",
              "Cannot verify media_sample event intervals against max_window_ms without sample_rate_hz",
            );
          } else {
            for (const ev of sampleEvents) {
              const evMs = ((ev.end_sample! - ev.start_sample!) / sr) * 1000.0;
              if (evMs > mp.max_window_ms) {
                add(
                  "media_policy.max_window_ms",
                  `Event ${ev.label} sample window ${evMs.toFixed(3)}ms exceeds max_window_ms ${mp.max_window_ms}ms`,
                );
              }
            }
          }
        }
      }
    }

    // feature_policy + feature-level forbidden_extractions
    const fp = constraints.feature_policy;
    const maxReid = fp?.max_reidentification_risk;
    const deniedKinds = new Set(fp?.denied_feature_kinds ?? []);
    const maxDims = fp?.max_embedding_dimensions;
    const hasAllowedSpaces = fp?.allowed_embedding_spaces_sha256 !== undefined;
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
        if (hasAllowedSpaces) {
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
    if (layer.note && layer.note.trim().length > 0) {
      if (forbidExt.has("untyped_prose")) {
        add("forbidden_extractions.untyped_prose", "Annotation note violates untyped_prose prohibition");
      }
      if (forbidProse) {
        add("redaction_policy.forbid_public_prose", "Public annotation note forbidden by redaction_policy");
      }
    }
  }

  return violations;
}

/**
 * Enforce one or more compiled auditum.policy/1 policies on input windows, layers, and archives.
 */
export class PolicyEnforcer {
  private readonly entries: readonly CoercedPolicy[];

  constructor(policies: readonly PolicyInput[]) {
    this.entries = policies.map((p) => coercePolicySync(p));
  }

  get policies(): CompiledPolicy[] {
    return this.entries.map((e) => e.pol);
  }

  /**
   * Gate 1 pre-capture check (quiet_hours_utc, max_window_ms, require_speech_free).
   */
  checkInputWindow(options: InputWindowCheckOptions): InputWindowCheckResult {
    const violations: PolicyViolation[] = [];
    let recommended: RouteDecisionOutcome = "proceed";
    for (const { pol } of this.entries) {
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
      if (mp?.require_speech_free === true) {
        if (options.speechDetected === true) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "media_policy.require_speech_free",
            message: "Speech detected under require_speech_free policy",
          });
          recommended = osCfg?.coded_silence_default_outcome ?? "refuse";
        } else if (options.speechDetected === undefined) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "media_policy.require_speech_free",
            message:
              "Speech screening result (speechDetected=false) is required under require_speech_free policy",
          });
          recommended = osCfg?.coded_silence_default_outcome ?? "refuse";
        }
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
    for (const { pol } of this.entries) {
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
 * Collect all Mode B bound `policy_constraints` policies plus any caller-supplied policies.
 * Used by export authorization and projection to preserve governing constraints even when
 * disclosures are stripped during projection.
 */
export async function collectGoverningPolicies(
  layers: ReadonlyMap<Sha256Ref, AuditumLayer>,
  disclosures: ReadonlyMap<Sha256Ref, AuditumDisclosure>,
  suppliedPolicies: readonly PolicyInput[] = [],
): Promise<CompiledPolicy[]> {
  const byProfile = new Map<Sha256Hex, CompiledPolicy>();
  for (const item of suppliedPolicies) {
    const coerced = await coercePolicyInput(item);
    byProfile.set(coerced.profSha, coerced.pol);
  }
  for (const layer of layers.values()) {
    if (layer.kind !== "governance" || layer.subtype !== "policy_ref") continue;
    for (const did of layer.disclosures ?? []) {
      const disc = disclosures.get(did);
      if (disc && disc.category === "policy_constraints") {
        const pol = validatePolicy(disc.payload);
        const profSha = (await sha256Jcs(pol)).sha256;
        if (
          pol.policy_id === layer.policy_id &&
          pol.source_document_sha256 === layer.policy_sha256 &&
          layer.policy_profile_sha256 !== undefined &&
          profSha === layer.policy_profile_sha256
        ) {
          byProfile.set(profSha, pol);
        }
      }
    }
  }
  return [...byProfile.values()];
}

function getLayerAncestors(
  layers: ReadonlyMap<Sha256Ref, AuditumLayer>,
  lid: Sha256Ref,
): Set<Sha256Ref> {
  const seen = new Set<Sha256Ref>();
  const start = layers.get(lid);
  if (!start) return seen;
  const stack = [...start.parent_ids];
  while (stack.length > 0) {
    const p = stack.pop()!;
    if (!seen.has(p) && layers.has(p)) {
      seen.add(p);
      for (const pp of layers.get(p)!.parent_ids) stack.push(pp);
    }
  }
  return seen;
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

  const violations: PolicyViolation[] = [];
  const unverifiedExternal: UnverifiedExternalPolicy[] = [];

  // 1. Validate all Mode B policy_constraints disclosures upfront (keyed strictly by disclosure ID).
  const policyDisclosures = new Map<Sha256Ref, { pol: CompiledPolicy; profSha: Sha256Hex; bound: boolean }>();
  const policyProseSnippets: string[] = [];
  const sortedDiscIds = [...disclosures.keys()].sort();
  for (const did of sortedDiscIds) {
    const disc = disclosures.get(did)!;
    if (disc.category === "policy_constraints") {
      const pol = validatePolicy(disc.payload);
      const profSha = (await sha256Jcs(pol)).sha256;
      policyDisclosures.set(did, { pol, profSha, bound: false });
    } else if (disc.category === "policy_prose") {
      for (const v of Object.values(disc.payload)) {
        if (typeof v === "string" && v.trim().length >= 16) {
          policyProseSnippets.push(v.trim());
        }
      }
    }
  }

  // 2. Coerce all caller-supplied Mode A external policies.
  const externalEntries: Array<CoercedPolicy & { matched: boolean }> = [];
  for (const item of options?.policies ?? []) {
    const coerced = await coercePolicyInput(item);
    externalEntries.push({ ...coerced, matched: false });
  }

  // 3. Match every policy_ref layer against bound Mode B disclosures and supplied Mode A policies.
  type ActivePolicyEntry = {
    pol: CompiledPolicy;
    profSha: Sha256Hex;
    mode: "external" | "disclosure";
    rawProseSpans: string[];
    governingRefIds: Set<Sha256Ref>;
  };
  const activePolicies = new Map<Sha256Hex, ActivePolicyEntry>();

  const registerActive = (
    pol: CompiledPolicy,
    profSha: Sha256Hex,
    mode: "external" | "disclosure",
    refId: Sha256Ref | null,
    rawProseSpans: string[],
  ): void => {
    let existing = activePolicies.get(profSha);
    if (!existing) {
      existing = {
        pol,
        profSha,
        mode,
        rawProseSpans: [...rawProseSpans],
        governingRefIds: new Set<Sha256Ref>(),
      };
      activePolicies.set(profSha, existing);
    } else {
      if (mode === "external") existing.mode = "external";
      for (const sp of rawProseSpans) {
        if (!existing.rawProseSpans.includes(sp)) existing.rawProseSpans.push(sp);
      }
    }
    if (refId !== null) existing.governingRefIds.add(refId);
  };

  const boundMediaIds = new Set<string>();
  const policyRefLayers = new Map<Sha256Ref, GovernanceLayer>();
  const sortedLayerIds = [...layers.keys()].sort();

  for (const lid of sortedLayerIds) {
    const layer = layers.get(lid)!;
    if (layer.kind === "encounter" || layer.kind === "governance") {
      for (const b of layer.media_bindings ?? []) {
        boundMediaIds.add(b.media_id);
      }
    }
    if (layer.kind === "governance" && layer.subtype === "policy_ref") {
      policyRefLayers.set(lid, layer);
    }
  }

  for (const [lid, layer] of policyRefLayers) {
    const pId = layer.policy_id!;
    const pSha = layer.policy_sha256!;
    const pProf = layer.policy_profile_sha256;
    let matchedRef = false;

    // 3a. Mode B: ONLY disclosures explicitly listed in P.disclosures[] can bind to P!
    for (const did of layer.disclosures ?? []) {
      const discEntry = policyDisclosures.get(did);
      if (!discEntry) continue;
      discEntry.bound = true;
      const { pol, profSha } = discEntry;
      let bindingOk = true;
      if (pol.policy_id !== pId) {
        bindingOk = false;
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pId,
          layer_id: lid,
          rule: "policy_ref.policy_id",
          message: `Bound policy_constraints disclosure policy_id ${pol.policy_id} does not match policy_ref.policy_id ${pId}`,
        });
      }
      if (pol.source_document_sha256 !== pSha) {
        bindingOk = false;
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pId,
          layer_id: lid,
          rule: "policy_ref.policy_sha256",
          message: "Bound policy_constraints disclosure source_document_sha256 does not match policy_ref.policy_sha256",
        });
      }
      if (pProf === undefined || profSha !== pProf) {
        bindingOk = false;
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pId,
          layer_id: lid,
          rule: "policy_ref.policy_profile_sha256",
          message:
            pProf === undefined
              ? "policy_ref referencing a policy_constraints disclosure must pin policy_profile_sha256"
              : "Bound policy_constraints disclosure JCS hash does not match policy_ref.policy_profile_sha256",
        });
      }
      if (
        layer.commitment_count !== undefined &&
        layer.commitment_count !== (pol.commitment_spans?.length ?? 0)
      ) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pId,
          layer_id: lid,
          rule: "policy_ref.commitment_count",
          message: "policy_ref.commitment_count does not match compiled commitment_spans length",
        });
      }
      if (bindingOk) {
        matchedRef = true;
        registerActive(pol, profSha, "disclosure", lid, []);
      }
    }

    // 3b. Mode A: external policies supplied in options.policies[]
    for (const ext of externalEntries) {
      const idMatch = ext.pol.policy_id === pId;
      const srcMatch = ext.pol.source_document_sha256 === pSha;
      const profMatch = pProf === undefined || ext.profSha === pProf;

      if (idMatch && srcMatch && profMatch) {
        ext.matched = true;
        matchedRef = true;
        if (
          layer.commitment_count !== undefined &&
          layer.commitment_count !== (ext.pol.commitment_spans?.length ?? 0)
        ) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pId,
            layer_id: lid,
            rule: "policy_ref.commitment_count",
            message: "policy_ref.commitment_count does not match compiled commitment_spans length",
          });
        }
        registerActive(ext.pol, ext.profSha, "external", lid, ext.rawProseSpans);
      } else if (
        (idMatch && srcMatch && !profMatch) ||
        (pProf !== undefined && ext.profSha === pProf && (!idMatch || !srcMatch))
      ) {
        ext.matched = true;
        matchedRef = true;
        if (!idMatch) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: ext.pol.policy_id,
            layer_id: lid,
            rule: "policy_ref.policy_id",
            message: `policy_ref.policy_id ${pId} does not match supplied policy_id ${ext.pol.policy_id}`,
          });
        }
        if (!srcMatch) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: ext.pol.policy_id,
            layer_id: lid,
            rule: "policy_ref.policy_sha256",
            message: "policy_ref.policy_sha256 does not match compiled source_document_sha256",
          });
        }
        if (!profMatch) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: ext.pol.policy_id,
            layer_id: lid,
            rule: "policy_ref.policy_profile_sha256",
            message: "policy_ref.policy_profile_sha256 does not match compiled policy JCS hash",
          });
        }
        registerActive(ext.pol, ext.profSha, "external", lid, ext.rawProseSpans);
      }
    }

    if (!matchedRef) {
      unverifiedExternal.push({
        layer_id: lid,
        policy_id: pId,
        policy_sha256: pSha,
      });
    }
  }

  // 4. Reject any unbound policy_constraints disclosure (attached to non-policy_ref layer or orphaned).
  for (const [did, discEntry] of policyDisclosures) {
    if (!discEntry.bound) {
      violations.push({
        code: E.POLICY_VIOLATION,
        policy_id: discEntry.pol.policy_id,
        rule: "policy_disclosure.unbound",
        message: `policy_constraints disclosure ${did} is not referenced by any governance policy_ref layer`,
      });
    }
  }

  // 5. Reject any caller-supplied external policy that matched NO policy_ref layer!
  for (const ext of externalEntries) {
    if (!ext.matched) {
      violations.push({
        code: E.POLICY_VIOLATION,
        policy_id: ext.pol.policy_id,
        rule: "policy.unmatched_external",
        message: `Supplied external policy ${ext.pol.policy_id} matches no policy_ref layer in archive`,
      });
      registerActive(ext.pol, ext.profSha, "external", null, ext.rawProseSpans);
    }
  }

  const checkedPolicies: CheckedPolicySummary[] = [];
  const encounters = sortedLayerIds
    .map((id) => layers.get(id)!)
    .filter((l) => l.kind === "encounter");
  const encounterSampleRateHz = encounters.find(
    (e) => e.capture_apparatus?.sample_rate_hz !== undefined,
  )?.capture_apparatus?.sample_rate_hz;
  const mediaEntries = manifest.media;
  const mediaById = new Map(mediaEntries.map((m) => [m.id, m]));
  const entries = manifest.entries;

  const observationLayers = sortedLayerIds
    .map((id) => [id, layers.get(id)!] as const)
    .filter((entry): entry is readonly [Sha256Ref, Extract<AuditumLayer, { kind: "observation" }>] =>
      entry[1].kind === "observation",
    );

  const hasRefusalOrRoute = sortedLayerIds.some((id) => {
    const l = layers.get(id)!;
    if (l.kind !== "governance") return false;
    if (l.subtype === "refusal") return true;
    if (l.subtype === "route_decision") {
      return l.outcome !== undefined && REFUSAL_ROUTE_OUTCOMES.has(l.outcome);
    }
    return false;
  });

  const hasAttributedRefusalOrNonProceedRoute = sortedLayerIds.some((id) => {
    const l = layers.get(id)!;
    if (l.kind !== "governance") return false;
    if (l.subtype === "refusal") return Boolean(l.attributed_to && l.reason);
    if (l.subtype === "route_decision") {
      return l.outcome !== undefined && REFUSAL_ROUTE_OUTCOMES.has(l.outcome);
    }
    return false;
  });

  const hasGovernanceAbsenceAccounting = sortedLayerIds.some((id) => {
    const l = layers.get(id)!;
    if (l.kind === "forgetting") return true;
    if (l.kind !== "governance") return false;
    return (
      l.subtype === "refusal" ||
      l.subtype === "projection_receipt" ||
      (l.subtype === "route_decision" &&
        l.outcome !== undefined &&
        REFUSAL_ROUTE_OUTCOMES.has(l.outcome))
    );
  });

  // 6. Evaluate every active policy against the archive.
  for (const profSha of [...activePolicies.keys()].sort()) {
    const activeEntry = activePolicies.get(profSha)!;
    const { pol, mode, rawProseSpans, governingRefIds } = activeEntry;
    const pid = pol.policy_id;
    const constraints = pol.constraints ?? {};
    if (governingRefIds.size > 0) {
      checkedPolicies.push({
        policy_id: pid,
        source_document_sha256: pol.source_document_sha256,
        policy_profile_sha256: profSha,
        mode,
      });
    }

    // Include linked descendant policy_ref layers sharing this policy's source_document_sha256
    const scopedPolicyRefIds = new Set<Sha256Ref>(governingRefIds);
    for (const [prId, prLayer] of policyRefLayers) {
      if (scopedPolicyRefIds.has(prId)) continue;
      if (prLayer.policy_sha256 !== pol.source_document_sha256) continue;
      if (prLayer.supersedes_policy_layer_id && governingRefIds.has(prLayer.supersedes_policy_layer_id)) {
        scopedPolicyRefIds.add(prId);
        continue;
      }
      const anc = getLayerAncestors(layers, prId);
      for (const gid of governingRefIds) {
        if (anc.has(gid)) {
          scopedPolicyRefIds.add(prId);
          break;
        }
      }
    }

    const violationCountBefore = violations.length;

    // Check every layer
    for (const lid of sortedLayerIds) {
      const layer = layers.get(lid)!;
      violations.push(
        ...checkLayerAgainstPolicy(layer, pol, {
          layerId: lid,
          mediaById,
          encounterSampleRateHz,
        }),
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
      // Explicit empty allowed_statuses: [] denies ALL media entries!
      if (mp.allowed_statuses !== undefined) {
        const allowedStatuses = new Set<string>(mp.allowed_statuses);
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

      // Scoped speech screening (#5): ONLY affirmative rule_outcomes on governing/linked policy_ref
      // with outcome === "screened_negative", gate === "input", speech rule_id, and target_media_ids
      // covering every captured media ID!
      if (mp.require_speech_free === true) {
        const capturedMediaIds = mediaEntries
          .filter((m) => m.status === "embedded" || m.status === "external")
          .map((m) => m.id);
        const qualifyingOutcomes: RuleOutcome[] = [];
        for (const prId of scopedPolicyRefIds) {
          const prLayer = policyRefLayers.get(prId);
          if (!prLayer) continue;
          for (const ro of (prLayer.rule_outcomes ?? []) as RuleOutcome[]) {
            if (
              ro.outcome === "screened_negative" &&
              ro.gate === "input" &&
              isSpeechScreeningRuleId(ro.rule_id)
            ) {
              qualifyingOutcomes.push(ro);
            }
          }
        }
        if (capturedMediaIds.length > 0) {
          const coveredIds = new Set<string>();
          for (const ro of qualifyingOutcomes) {
            for (const mid of ro.target_media_ids ?? []) coveredIds.add(mid);
          }
          const missingIds = capturedMediaIds.filter((mid) => !coveredIds.has(mid)).sort();
          if (missingIds.length > 0) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.require_speech_free",
              message: `require_speech_free requires a governing policy_ref rule_outcome with outcome='screened_negative', gate='input', speech rule_id, and target_media_ids covering [${missingIds.join(", ")}]`,
            });
          }
        } else if (observationLayers.length > 0) {
          const obsMediaRefs = [
            ...new Set(
              observationLayers
                .map(([, obs]) => obs.media_ref)
                .filter((m): m is string => m !== undefined),
            ),
          ];
          if (qualifyingOutcomes.length === 0) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "media_policy.require_speech_free",
              message:
                "require_speech_free requires a governing policy_ref screened_negative input rule_outcome",
            });
          } else if (obsMediaRefs.length > 0) {
            const coveredIds = new Set<string>();
            for (const ro of qualifyingOutcomes) {
              for (const mid of ro.target_media_ids ?? []) coveredIds.add(mid);
            }
            const missingRefs = obsMediaRefs.filter((mid) => !coveredIds.has(mid)).sort();
            if (missingRefs.length > 0) {
              violations.push({
                code: E.POLICY_VIOLATION,
                policy_id: pid,
                rule: "media_policy.require_speech_free",
                message: `require_speech_free target_media_ids missing observed media_refs [${missingRefs.join(", ")}]`,
              });
            }
          }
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

    // redaction_policy checks (explicit empty allowlists deny ALL!)
    const rp = constraints.redaction_policy;
    if (rp?.allowed_projections !== undefined) {
      const allowedProj = new Set<string>(rp.allowed_projections);
      if (!allowedProj.has(manifest.projection)) {
        violations.push({
          code: E.POLICY_VIOLATION,
          policy_id: pid,
          rule: "redaction_policy.allowed_projections",
          message: `Projection ${manifest.projection} not in allowed_projections`,
        });
      }
    }
    const hasAllowedAud = rp?.allowed_audiences !== undefined;
    const allowedAud = new Set<string>(rp?.allowed_audiences ?? []);
    const deniedAud = new Set<string>(rp?.denied_audiences ?? []);
    const coarseningKm = rp?.location_coarsening_km;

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
      if (hasAllowedAud && !allowedAud.has(aud)) {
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
      if (disc.category === "location") {
        if (forbidExt.has("exact_location")) {
          if (
            hasPreciseLocation(disc.payload, {
              allowCoarsened: true,
              minCoarseningKm: coarseningKm ?? 0.001,
              isCoordRoot: true,
            })
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "forbidden_extractions.exact_location",
              message: `Location disclosure ${did} carries un-coarsened precise coordinates`,
            });
          }
        } else if (coarseningKm !== undefined && coarseningKm > 0) {
          if (
            hasPreciseLocation(disc.payload, {
              allowCoarsened: true,
              minCoarseningKm: coarseningKm,
              isCoordRoot: true,
            })
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "redaction_policy.location_coarsening_km",
              message: `Location disclosure ${did} exceeds location_coarsening_km=${coarseningKm} precision`,
            });
          }
        }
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
          if (hasAllowedAud && !allowedAud.has(rel.audience)) {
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

    // opacity_and_silence checks (1-to-1 parity with Python!)
    const osCfg = constraints.opacity_and_silence;
    if (osCfg) {
      if (osCfg.require_attributed_refusal === true) {
        const needsRefusal =
          mediaEntries.some(
            (m) =>
              (m.status === "withheld" || m.status === "absent") &&
              m.absence_kind !== "non_audio",
          ) ||
          encounters.some((e) => e.media_absence?.absence_kind === "refused") ||
          observationLayers.some(([, obs]) =>
            obs.tiers.some((t) => t.events.some((ev) => ev.value_status === "withheld")),
          );
        if (needsRefusal && !hasRefusalOrRoute) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "opacity_and_silence.require_attributed_refusal",
            message:
              "Withheld/absent media or withheld event requires an attributed governance refusal or route_decision layer",
          });
        }
      }

      if (osCfg.forbid_policy_prose_in_public_layers === true) {
        const forbiddenSnippets = [...rawProseSpans, ...policyProseSnippets];
        for (const lid of sortedLayerIds) {
          const layer = layers.get(lid)!;
          if (
            layer.kind === "governance" &&
            layer.subtype === "policy_ref" &&
            layer.note &&
            layer.note.trim().length > 0
          ) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              layer_id: lid,
              rule: "opacity_and_silence.forbid_policy_prose_in_public_layers",
              message:
                "policy_ref.note must not carry policy prose under forbid_policy_prose_in_public_layers",
            });
          }
          for (const txt of collectPublicTextStrings(layer)) {
            if (
              POLICY_FENCE_MARKER_RE.test(txt) ||
              forbiddenSnippets.some((snip) => txt.includes(snip))
            ) {
              violations.push({
                code: E.POLICY_VIOLATION,
                policy_id: pid,
                layer_id: lid,
                rule: "opacity_and_silence.forbid_policy_prose_in_public_layers",
                message: "Public layer embeds policy prose or control block text",
              });
              break;
            }
          }
        }
      }

      if (osCfg.forbid_silent_omission === true) {
        const hasUnaccountedOmission =
          (manifest.projection === "redacted" ||
            manifest.projection === "thin" ||
            manifest.projection === "absent") &&
          mediaEntries.some(
            (m) =>
              m.status === "withheld" ||
              ("absence_kind" in m && m.absence_kind === "unavailable"),
          ) &&
          !hasGovernanceAbsenceAccounting;
        if (hasUnaccountedOmission) {
          violations.push({
            code: E.POLICY_VIOLATION,
            policy_id: pid,
            rule: "opacity_and_silence.forbid_silent_omission",
            message:
              "Projected archive omits media/artifacts without a projection_receipt, forgetting, or refusal layer",
          });
        }
      }

      if (osCfg.require_policy_layer_binding === true) {
        for (const lid of sortedLayerIds) {
          const layer = layers.get(lid)!;
          if (
            layer.kind === "observation" ||
            layer.kind === "derivation" ||
            layer.kind === "annotation"
          ) {
            const plids = layer.policy_layer_ids ?? [];
            const boundToPolicy = plids.some((id) => scopedPolicyRefIds.has(id));
            if (!boundToPolicy) {
              violations.push({
                code: E.POLICY_VIOLATION,
                policy_id: pid,
                layer_id: lid,
                rule: "opacity_and_silence.require_policy_layer_binding",
                message: `${layer.kind} layer ${lid} must declare policy_layer_ids referencing governing policy_ref`,
              });
            }
          }
        }
      }

      if (osCfg.require_coded_silence_on_violation === true) {
        const hasBlockingOutcome = [...scopedPolicyRefIds].some((prId) => {
          const pr = policyRefLayers.get(prId);
          return (pr?.rule_outcomes ?? []).some(
            (ro) => ro.outcome === "refused" || ro.outcome === "withheld",
          );
        });
        const hadViolations = violations.length > violationCountBefore;
        if (hasBlockingOutcome || hadViolations) {
          const hasCodedSilence = hasAttributedRefusalOrNonProceedRoute;
          const hasCapturedMedia = mediaEntries.some(
            (m) => m.status === "embedded" || m.status === "external",
          );
          if (!hasCodedSilence || hasCapturedMedia) {
            violations.push({
              code: E.POLICY_VIOLATION,
              policy_id: pid,
              rule: "opacity_and_silence.require_coded_silence_on_violation",
              message:
                "Policy violation or blocking rule outcome requires coded silence (refusal/non-proceed route_decision) with no captured audio",
            });
          }
        }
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
        if (
          sigList.length === 0 ||
          sigList.some((sig) => !sig.timestamps || sig.timestamps.length === 0)
        ) {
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

  let status: PolicyConformanceStatus;
  if (violations.length > 0) {
    status = "non_conformant";
  } else if (checkedPolicies.length > 0 && unverifiedExternal.length === 0) {
    status = "conformant";
  } else if (checkedPolicies.length > 0 && unverifiedExternal.length > 0) {
    status = "partial";
  } else if (unverifiedExternal.length > 0) {
    status = "unverified_external_policy";
  } else {
    status = "none";
  }

  return {
    status,
    policy_count: checkedPolicies.length,
    checked_policies: checkedPolicies,
    violations,
    unverified_external_policies: unverifiedExternal,
  };
}
