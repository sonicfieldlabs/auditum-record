/**
 * Exact RFC 8785 JSON Canonicalization Scheme (JCS) implementation and SHA-256 helpers.
 * Uses only Web Standards APIs (TextEncoder, TextDecoder, crypto.subtle).
 */

import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import { DEFAULT_PARSER_LIMITS } from "./types.ts";
import type { Sha256Hex, Sha256Ref } from "./types.ts";

const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

export interface JcsOptions {
  maxDepth?: number;
}

/**
 * Compare two JavaScript strings lexicographically by UTF-16 code units (RFC 8785 §3.2.3).
 * Supplementary-plane characters (surrogate pairs 0xD800-0xDFFF) sort before BMP 0xE000-0xFFFF.
 */
export function compareUtf16CodeUnits(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * Serialize a string strictly per RFC 8785 §3.2.2.2 (I-JSON / ES6 string escaping).
 * Rejects lone UTF-16 surrogates so emitted UTF-8 is always well-formed.
 */
function serializeJcsString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code < 0x20) {
      out += "\\u00" + code.toString(16).padStart(2, "0");
    } else if (code >= 0xd800 && code <= 0xdbff) {
      // High surrogate: must be followed by a valid low surrogate
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new AuditumError(
          AUDITUM_ERRORS.JCS_ERROR,
          `Lone high surrogate U+${code.toString(16).toUpperCase()} is invalid in RFC 8785 JCS`,
        );
      }
      out += value[i]! + value[i + 1]!;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new AuditumError(
        AUDITUM_ERRORS.JCS_ERROR,
        `Lone low surrogate U+${code.toString(16).toUpperCase()} is invalid in RFC 8785 JCS`,
      );
    } else {
      out += value[i]!;
    }
  }
  out += '"';
  return out;
}

/**
 * Serialize an IEEE-754 number strictly per RFC 8785 §3.2.2.3 (ECMAScript Number::toString).
 */
function serializeJcsNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new AuditumError(
      AUDITUM_ERRORS.JCS_ERROR,
      `Non-finite number (${String(value)}) cannot be represented in RFC 8785 JCS`,
    );
  }
  if (Object.is(value, -0) || value === 0) {
    return "0";
  }
  return Number.prototype.toString.call(value);
}

function serializeJcsValue(value: unknown, depth: number, maxDepth: number): string {
  if (depth >= maxDepth && value !== null && typeof value === "object") {
    throw new AuditumError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `JSON nesting depth exceeds limit of ${maxDepth}`,
    );
  }

  if (value === null) {
    return "null";
  }

  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    return serializeJcsNumber(value as number);
  }
  if (t === "string") {
    return serializeJcsString(value as string);
  }
  if (t === "object") {
    if (Array.isArray(value)) {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i++) {
        const elem = value[i];
        if (elem === undefined) {
          parts.push("null");
        } else {
          parts.push(serializeJcsValue(elem, depth + 1, maxDepth));
        }
      }
      return "[" + parts.join(",") + "]";
    }

    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      const prop = record[key];
      if (prop === undefined) {
        continue;
      }
      parts.push(serializeJcsString(key) + ":" + serializeJcsValue(prop, depth + 1, maxDepth));
    }
    return "{" + parts.join(",") + "}";
  }

  throw new AuditumError(
    AUDITUM_ERRORS.JCS_ERROR,
    `Unsupported JavaScript value of type "${t}" in RFC 8785 JCS`,
  );
}

/**
 * Canonicalize a JSON-compatible value into an RFC 8785 JCS string (no trailing newline).
 */
export function canonicalizeJcs(value: unknown, options?: JcsOptions): string {
  const maxDepth = options?.maxDepth ?? DEFAULT_PARSER_LIMITS.maxJsonDepth;
  if (value === undefined) {
    throw new AuditumError(
      AUDITUM_ERRORS.JCS_ERROR,
      "Top-level undefined value cannot be canonicalized in RFC 8785 JCS",
    );
  }
  return serializeJcsValue(value, 0, maxDepth);
}

/**
 * Canonicalize a JSON-compatible value into UTF-8 RFC 8785 JCS bytes (no BOM, no trailing newline).
 */
export function canonicalizeJcsBytes(value: unknown, options?: JcsOptions): Uint8Array {
  return utf8Encoder.encode(canonicalizeJcs(value, options));
}

/**
 * Compute lowercase hex SHA-256 over arbitrary bytes via WebCrypto SubtleCrypto.
 */
export async function sha256Hex(bytes: Uint8Array): Promise<Sha256Hex> {
  const normalized = toOwnedBuffer(bytes);
  const digest = await crypto.subtle.digest("SHA-256", normalized);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Canonicalize a JSON value using RFC 8785 JCS and compute its UTF-8 bytes and SHA-256 digest.
 */
export async function sha256Jcs(
  value: unknown,
  options?: JcsOptions,
): Promise<{
  canonical: string;
  bytes: Uint8Array;
  sha256: Sha256Hex;
  ref: Sha256Ref;
}> {
  const canonical = canonicalizeJcs(value, options);
  const bytes = utf8Encoder.encode(canonical);
  const sha256 = await sha256Hex(bytes);
  return {
    canonical,
    bytes,
    sha256,
    ref: `sha256:${sha256}`,
  };
}

/**
 * Check JSON nesting depth of a parsed JS value without allocating recursion frames beyond maxDepth.
 */
export function checkJsonDepth(
  value: unknown,
  maxDepth = DEFAULT_PARSER_LIMITS.maxJsonDepth,
): void {
  const stack: Array<{ val: unknown; depth: number }> = [{ val: value, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth >= maxDepth && current.val !== null && typeof current.val === "object") {
      throw new AuditumError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `JSON nesting depth exceeds limit of ${maxDepth}`,
      );
    }
    const v = current.val;
    if (v !== null && typeof v === "object") {
      if (Array.isArray(v)) {
        for (let i = 0; i < v.length; i++) {
          stack.push({ val: v[i], depth: current.depth + 1 });
        }
      } else {
        for (const child of Object.values(v as Record<string, unknown>)) {
          stack.push({ val: child, depth: current.depth + 1 });
        }
      }
    }
  }
}

/**
 * Decode raw UTF-8 JSON bytes and verify they are byte-for-byte identical to RFC 8785 JCS.
 * Rejects UTF-8 BOM, trailing whitespace/newlines, unsorted keys, duplicate keys, and excess depth.
 */
export function verifyCanonicalJcsBytes(
  rawBytes: Uint8Array,
  options?: { maxDepth?: number; path?: string },
): { value: unknown; canonicalBytes: Uint8Array } {
  const maxDepth = options?.maxDepth ?? DEFAULT_PARSER_LIMITS.maxJsonDepth;
  const path = options?.path;

  // Reject UTF-8 BOM
  if (
    rawBytes.byteLength >= 3 &&
    rawBytes[0] === 0xef &&
    rawBytes[1] === 0xbb &&
    rawBytes[2] === 0xbf
  ) {
    throw new AuditumError(
      AUDITUM_ERRORS.NON_CANONICAL_JCS,
      "UTF-8 BOM is forbidden in RFC 8785 JCS JSON entries",
      { path },
    );
  }

  let text: string;
  try {
    text = utf8DecoderFatal.decode(rawBytes);
  } catch (cause) {
    throw new AuditumError(
      AUDITUM_ERRORS.NON_CANONICAL_JCS,
      "Invalid UTF-8 encoding in JSON entry",
      { path, cause },
    );
  }

  // Quick structural nesting check before JSON.parse to guard against deeply nested payloads
  assertRawJsonNestingBound(text, maxDepth, path);

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw new AuditumError(AUDITUM_ERRORS.NON_CANONICAL_JCS, "Malformed JSON payload", {
      path,
      cause,
    });
  }

  checkJsonDepth(parsed, maxDepth);

  let canonicalBytes: Uint8Array;
  try {
    canonicalBytes = canonicalizeJcsBytes(parsed, { maxDepth });
  } catch (err) {
    if (err instanceof AuditumError) {
      throw new AuditumError(err.code, err.message, { path, cause: err });
    }
    throw err;
  }

  if (!bytesEqual(rawBytes, canonicalBytes)) {
    throw new AuditumError(
      AUDITUM_ERRORS.NON_CANONICAL_JCS,
      "JSON entry bytes are not canonical RFC 8785 JCS",
      { path },
    );
  }

  return { value: parsed, canonicalBytes };
}

function assertRawJsonNestingBound(text: string, maxDepth: number, path?: string): void {
  const keys: Set<string>[] = [];
  let start = 0;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === 0x5c) {
        escaped = true;
      } else if (ch === 0x22) {
        inString = false;
        let j = i + 1;
        while (j < text.length && /[ \t\n\r]/.test(text[j]!)) j++;
        if (text[j] === ":" && keys.length) {
          let key: string;
          try {
            key = JSON.parse(text.slice(start, i + 1));
          } catch {
            throw new AuditumError(AUDITUM_ERRORS.JCS_ERROR, "Invalid JSON key", { path });
          }
          const seen = keys.at(-1)!;
          if (seen.has(key))
            throw new AuditumError(AUDITUM_ERRORS.JCS_ERROR, "Duplicate key", { path });
          seen.add(key);
        }
      }
      continue;
    }
    if (ch === 0x22) {
      start = i;
      inString = true;
    } else if (ch === 0x7b || ch === 0x5b) {
      keys.push(new Set());
      depth++;
      if (depth > maxDepth) {
        throw new AuditumError(
          AUDITUM_ERRORS.LIMIT_EXCEEDED,
          `JSON nesting depth exceeds limit of ${maxDepth}`,
          { path },
        );
      }
    } else if (ch === 0x7d || ch === 0x5d) {
      keys.pop();
      depth--;
    }
  }
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function toOwnedBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}
