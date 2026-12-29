/**
 * Headerless C-contiguous little-endian tensors, binary codes, static SVG,
 * and 5-state reconstructability checks (v1.0-draft3).
 *
 * Zero dependencies, 100% browser-safe & Node-safe.
 */

import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import type {
  BinaryCodeDescriptor,
  FeatureReconstructability,
  FeatureRef,
  NumericTensorDtype,
} from "./types.ts";

export const DEFAULT_MAX_TENSOR_BYTES = 256 * 1024 * 1024;

export interface DtypeSpec {
  readonly byteWidth: number;
  readonly components: 1 | 2;
  readonly isFloat: boolean;
  readonly intBounds: readonly [number, number] | null;
}

export const DTYPE_SPECS: Readonly<Record<NumericTensorDtype, DtypeSpec>> = {
  float16: { byteWidth: 2, components: 1, isFloat: true, intBounds: null },
  float32: { byteWidth: 4, components: 1, isFloat: true, intBounds: null },
  float64: { byteWidth: 8, components: 1, isFloat: true, intBounds: null },
  complex64: { byteWidth: 8, components: 2, isFloat: true, intBounds: null },
  complex128: { byteWidth: 16, components: 2, isFloat: true, intBounds: null },
  int8: { byteWidth: 1, components: 1, isFloat: false, intBounds: [-128, 127] },
  uint8: { byteWidth: 1, components: 1, isFloat: false, intBounds: [0, 255] },
  int16: { byteWidth: 2, components: 1, isFloat: false, intBounds: [-32768, 32767] },
  uint16: { byteWidth: 2, components: 1, isFloat: false, intBounds: [0, 65535] },
  int32: { byteWidth: 4, components: 1, isFloat: false, intBounds: [-2147483648, 2147483647] },
  uint32: { byteWidth: 4, components: 1, isFloat: false, intBounds: [0, 4294967295] },
};

export const NUMERIC_DTYPES: ReadonlySet<string> = new Set(Object.keys(DTYPE_SPECS));
export const COMPLEX_DTYPES: ReadonlySet<string> = new Set(["complex64", "complex128"]);
export const FLOAT_OR_COMPLEX_DTYPES: ReadonlySet<string> = new Set([
  "float16",
  "float32",
  "float64",
  "complex64",
  "complex128",
]);
export const RECONSTRUCTABLE_STATES: ReadonlySet<string> = new Set([
  "reconstructable_spectral",
  "invertible_codec_tokens",
  "unknown",
]);
export const EXPLICIT_RECONSTRUCTABLE_STATES: ReadonlySet<string> = new Set([
  "reconstructable_spectral",
  "invertible_codec_tokens",
]);

export type ComplexTuple = [number, number];
export type ComplexInput = readonly [number, number] | { readonly real: number; readonly imag: number };

const UTF8_DECODER_FATAL = new TextDecoder("utf-8", { fatal: true });
const LOWER_HEX_RE = /^[0-9a-f]+$/;
const JSON_STRUCTURED_MIME_RE =
  /^[a-z0-9][a-z0-9!#$&^_.-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\+json$/;

const FORBIDDEN_SVG_TAGS = new Set([
  "script",
  "foreignobject",
  "iframe",
  "object",
  "embed",
  "applet",
  "audio",
  "video",
  "animate",
  "animatemotion",
  "animatetransform",
  "set",
  "handler",
  "listener",
]);

const DANGEROUS_SVG_URI_RE = /(?:javascript|vbscript|data\s*:\s*(?:text\/html|application\/)):/i;
const CSS_URL_RE = /url\s*\(\s*(['"]?)(.*?)\1\s*\)/gi;

// Reusable 8-byte scratch view for exact IEEE-754 binary64 -> binary16 conversion
const F64_SCRATCH = new ArrayBuffer(8);
const F64_VIEW = new DataView(F64_SCRATCH);

/**
 * Exact IEEE-754 round-to-nearest-even conversion from binary64 number to uint16 binary16 bits.
 * Throws AUDITUM_E_INVALID_LAYER on NaN, Infinity, or overflow beyond max finite float16 (65504).
 */
export function float64ToFloat16Bits(value: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new AuditumError(E.INVALID_LAYER, "Float16 tensor contains non-finite value");
  }
  F64_VIEW.setFloat64(0, value, false);
  const hi = F64_VIEW.getUint32(0, false);
  const lo = F64_VIEW.getUint32(4, false);
  const sign = (hi >>> 31) & 1;
  const exp64 = (hi >>> 20) & 0x7ff;
  const mantHi = hi & 0xfffff;

  if (exp64 === 0 && mantHi === 0 && lo === 0) {
    return sign << 15;
  }
  if (exp64 === 0) {
    // Subnormal binary64 always underflows to signed zero in binary16
    return sign << 15;
  }

  let e = exp64 - 1023;
  const sig = (1n << 52n) | (BigInt(mantHi) << 32n) | BigInt(lo);

  if (e > 15) {
    throw new AuditumError(E.INVALID_LAYER, "Value overflows float16");
  }

  if (e >= -14) {
    // Normal binary16 range
    let q = sig >> 42n;
    const rem = sig & ((1n << 42n) - 1n);
    const half = 1n << 41n;
    if (rem > half || (rem === half && (q & 1n) === 1n)) {
      q += 1n;
    }
    if (q === 2048n) {
      q >>= 1n;
      e += 1;
    }
    if (e > 15) {
      throw new AuditumError(E.INVALID_LAYER, "Value overflows float16");
    }
    const f16Exp = e + 15;
    const f16Frac = Number(q & 0x3ffn);
    return (sign << 15) | (f16Exp << 10) | f16Frac;
  }

  if (e >= -25) {
    // Subnormal binary16 range
    const shift = BigInt(28 - e); // 43 .. 53
    let q = sig >> shift;
    const rem = sig & ((1n << shift) - 1n);
    const half = 1n << (shift - 1n);
    if (rem > half || (rem === half && (q & 1n) === 1n)) {
      q += 1n;
    }
    if (q === 1024n) {
      return (sign << 15) | (1 << 10);
    }
    return (sign << 15) | Number(q);
  }

  // Underflow to signed zero
  return sign << 15;
}

/**
 * Exact IEEE-754 binary16 uint16 bits -> binary64 number.
 */
export function float16BitsToFloat64(bits: number): number {
  const sign = (bits >>> 15) & 1;
  const exp = (bits >>> 10) & 0x1f;
  const frac = bits & 0x3ff;
  const mult = sign ? -1 : 1;
  if (exp === 0) {
    if (frac === 0) return sign ? -0 : 0;
    return mult * 6.103515625e-5 * (frac / 1024); // 2^-14 * (frac / 1024)
  }
  if (exp === 31) {
    return frac === 0 ? mult * Infinity : NaN;
  }
  return mult * Math.pow(2, exp - 15) * (1 + frac / 1024);
}

export function isJsonMime(mime: string): boolean {
  const low = mime.toLowerCase();
  return low === "application/json" || JSON_STRUCTURED_MIME_RE.test(low);
}

export function isNumericDtype(dtype: string): dtype is NumericTensorDtype {
  return Object.hasOwn(DTYPE_SPECS, dtype);
}

export function dtypeByteWidth(dtype: string): number {
  if (!isNumericDtype(dtype)) {
    throw new AuditumError(E.INVALID_LAYER, `Unsupported numeric tensor dtype: ${String(dtype)}`);
  }
  return DTYPE_SPECS[dtype].byteWidth;
}

/**
 * Compute exact C-contiguous byte length with safe-integer & maxBytes guards before allocation.
 */
export function expectedTensorBytes(
  shape: readonly number[],
  dtype: string,
  maxBytes = DEFAULT_MAX_TENSOR_BYTES,
): number {
  if (!isNumericDtype(dtype)) {
    throw new AuditumError(E.INVALID_LAYER, `Unsupported numeric tensor dtype: ${String(dtype)}`);
  }
  if (!Array.isArray(shape) || shape.length < 1 || shape.length > 8) {
    throw new AuditumError(E.INVALID_LAYER, "Tensor shape must have between 1 and 8 dimensions");
  }
  if (typeof maxBytes !== "number" || !Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new AuditumError(E.LIMIT_EXCEEDED, "Invalid maxBytes tensor limit");
  }

  const byteWidth = DTYPE_SPECS[dtype].byteWidth;
  const cap = Math.min(maxBytes, Number.MAX_SAFE_INTEGER);
  let totalElems = 1;
  for (const dim of shape) {
    if (typeof dim !== "number" || !Number.isSafeInteger(dim) || dim < 1) {
      throw new AuditumError(E.INVALID_LAYER, `Invalid tensor dimension: ${String(dim)}`);
    }
    if (totalElems > Math.floor(cap / dim)) {
      throw new AuditumError(
        E.LIMIT_EXCEEDED,
        `Tensor shape [${shape.join(",")}] with dtype ${dtype} exceeds ${maxBytes} byte limit`,
      );
    }
    totalElems *= dim;
  }
  if (totalElems > Math.floor(cap / byteWidth)) {
    throw new AuditumError(
      E.LIMIT_EXCEEDED,
      `Tensor shape [${shape.join(",")}] with dtype ${dtype} exceeds ${maxBytes} byte limit`,
    );
  }
  return totalElems * byteWidth;
}

function isComplexLeaf(item: unknown): item is ComplexInput {
  if (Array.isArray(item)) {
    return (
      item.length === 2 &&
      typeof item[0] === "number" &&
      typeof item[1] === "number"
    );
  }
  if (item !== null && typeof item === "object") {
    const rec = item as Record<string, unknown>;
    return typeof rec.real === "number" && typeof rec.imag === "number";
  }
  return false;
}

function extractComplexPair(item: unknown): [number, number] {
  if (Array.isArray(item) && item.length === 2) {
    const r = item[0];
    const i = item[1];
    if (typeof r === "number" && typeof i === "number") return [r, i];
  } else if (item !== null && typeof item === "object") {
    const rec = item as Record<string, unknown>;
    if (typeof rec.real === "number" && typeof rec.imag === "number") {
      return [rec.real, rec.imag];
    }
  }
  throw new AuditumError(
    E.INVALID_LAYER,
    "Complex tensor element must be a [real, imag] pair or { real, imag } object",
  );
}

function flattenReal(values: unknown): unknown[] {
  if (!Array.isArray(values)) {
    throw new AuditumError(E.INVALID_LAYER, "Tensor values must be an array");
  }
  const out: unknown[] = [];
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) walk(node[i]);
    } else {
      out.push(node);
    }
  };
  walk(values);
  return out;
}

function flattenComplex(values: unknown, shape: readonly number[], elemCount: number): unknown[] {
  if (!Array.isArray(values)) {
    throw new AuditumError(E.INVALID_LAYER, "Tensor values must be an array");
  }
  if (values.length === elemCount && values.every(isComplexLeaf)) {
    return values.slice();
  }
  const out: unknown[] = [];
  const walkNested = (node: unknown, dimIdx: number): void => {
    if (dimIdx === shape.length) {
      out.push(node);
      return;
    }
    const expectedLen = shape[dimIdx]!;
    if (!Array.isArray(node) || node.length !== expectedLen) {
      throw new AuditumError(E.INVALID_LAYER, "Tensor nested shape mismatch");
    }
    for (let i = 0; i < node.length; i++) {
      walkNested(node[i], dimIdx + 1);
    }
  };
  walkNested(values, 0);
  return out;
}

function reshape<T>(flat: T[], shape: readonly number[]): unknown[] {
  if (shape.length === 1) return flat;
  let stride = 1;
  for (let i = 1; i < shape.length; i++) stride *= shape[i]!;
  const dim0 = shape[0]!;
  const rest = shape.slice(1);
  const out: unknown[] = new Array(dim0);
  for (let i = 0; i < dim0; i++) {
    out[i] = reshape(flat.slice(i * stride, (i + 1) * stride), rest);
  }
  return out;
}

/**
 * Encode finite numeric or complex values into headerless C-contiguous little-endian bytes.
 */
export function encodeTensor(
  values: readonly unknown[],
  shape: readonly number[],
  dtype: NumericTensorDtype,
  options?: { maxBytes?: number },
): Uint8Array {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_TENSOR_BYTES;
  const expected = expectedTensorBytes(shape, dtype, maxBytes);
  const spec = DTYPE_SPECS[dtype];
  const elemCount = expected / spec.byteWidth;

  const flat = COMPLEX_DTYPES.has(dtype)
    ? flattenComplex(values, shape, elemCount)
    : flattenReal(values);

  if (flat.length !== elemCount) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `Tensor element count ${flat.length} does not match shape [${shape.join(",")}] (${elemCount})`,
    );
  }

  const out = new Uint8Array(expected);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);

  if (dtype === "complex64" || dtype === "complex128") {
    const is64 = dtype === "complex64";
    const compWidth = is64 ? 4 : 8;
    for (let i = 0; i < elemCount; i++) {
      const [re, im] = extractComplexPair(flat[i]);
      if (!Number.isFinite(re) || !Number.isFinite(im)) {
        throw new AuditumError(E.INVALID_LAYER, "Complex tensor contains non-finite value");
      }
      const base = i * compWidth * 2;
      if (is64) {
        view.setFloat32(base, re, true);
        view.setFloat32(base + 4, im, true);
        if (!Number.isFinite(view.getFloat32(base, true)) || !Number.isFinite(view.getFloat32(base + 4, true))) {
          throw new AuditumError(E.INVALID_LAYER, "Value overflows complex64");
        }
      } else {
        view.setFloat64(base, re, true);
        view.setFloat64(base + 8, im, true);
      }
    }
    return out;
  }

  if (spec.isFloat) {
    for (let i = 0; i < elemCount; i++) {
      const item = flat[i];
      if (typeof item !== "number" || !Number.isFinite(item)) {
        throw new AuditumError(E.INVALID_LAYER, "Float tensor must contain finite numbers");
      }
      if (dtype === "float16") {
        view.setUint16(i * 2, float64ToFloat16Bits(item), true);
      } else if (dtype === "float32") {
        view.setFloat32(i * 4, item, true);
        if (!Number.isFinite(view.getFloat32(i * 4, true))) {
          throw new AuditumError(E.INVALID_LAYER, "Value overflows float32");
        }
      } else {
        view.setFloat64(i * 8, item, true);
      }
    }
    return out;
  }

  const [lo, hi] = spec.intBounds!;
  for (let i = 0; i < elemCount; i++) {
    const item = flat[i];
    if (typeof item !== "number" || !Number.isInteger(item)) {
      throw new AuditumError(E.INVALID_LAYER, `Integer tensor ${dtype} requires integer values`);
    }
    if (item < lo || item > hi) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Integer value ${item} out of range [${lo}, ${hi}] for ${dtype}`,
      );
    }
    if (dtype === "int8") view.setInt8(i, item);
    else if (dtype === "uint8") view.setUint8(i, item);
    else if (dtype === "int16") view.setInt16(i * 2, item, true);
    else if (dtype === "uint16") view.setUint16(i * 2, item, true);
    else if (dtype === "int32") view.setInt32(i * 4, item, true);
    else if (dtype === "uint32") view.setUint32(i * 4, item, true);
  }
  return out;
}

/**
 * Decode and validate headerless C-contiguous little-endian tensor bytes.
 * Returns nested arrays matching `shape` (or flat array when `options.flat === true`).
 * Complex tensors decode each element as a `[real, imag]` tuple.
 */
export function decodeTensor(
  raw: Uint8Array,
  shape: readonly number[],
  dtype: NumericTensorDtype,
  options?: { maxBytes?: number; flat?: boolean },
): unknown[] {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_TENSOR_BYTES;
  const expected = expectedTensorBytes(shape, dtype, maxBytes);
  if (raw.byteLength !== expected) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `Tensor byte length mismatch for ${dtype} [${shape.join(",")}]: expected ${expected}, got ${raw.byteLength}`,
    );
  }
  const spec = DTYPE_SPECS[dtype];
  const elemCount = expected / spec.byteWidth;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);

  if (dtype === "complex64" || dtype === "complex128") {
    const is64 = dtype === "complex64";
    const flatVals: ComplexTuple[] = new Array(elemCount);
    for (let i = 0; i < elemCount; i++) {
      const re = is64 ? view.getFloat32(i * 8, true) : view.getFloat64(i * 16, true);
      const im = is64 ? view.getFloat32(i * 8 + 4, true) : view.getFloat64(i * 16 + 8, true);
      if (!Number.isFinite(re) || !Number.isFinite(im)) {
        throw new AuditumError(E.INVALID_LAYER, `Tensor ${dtype} contains non-finite IEEE-754 value`);
      }
      flatVals[i] = [re, im];
    }
    return options?.flat || shape.length === 1 ? flatVals : reshape(flatVals, shape);
  }

  const flatVals: number[] = new Array(elemCount);
  for (let i = 0; i < elemCount; i++) {
    let v: number;
    if (dtype === "float16") v = float16BitsToFloat64(view.getUint16(i * 2, true));
    else if (dtype === "float32") v = view.getFloat32(i * 4, true);
    else if (dtype === "float64") v = view.getFloat64(i * 8, true);
    else if (dtype === "int8") v = view.getInt8(i);
    else if (dtype === "uint8") v = view.getUint8(i);
    else if (dtype === "int16") v = view.getInt16(i * 2, true);
    else if (dtype === "uint16") v = view.getUint16(i * 2, true);
    else if (dtype === "int32") v = view.getInt32(i * 4, true);
    else v = view.getUint32(i * 4, true);

    if (spec.isFloat && !Number.isFinite(v)) {
      throw new AuditumError(E.INVALID_LAYER, `Tensor ${dtype} contains non-finite IEEE-754 value`);
    }
    flatVals[i] = v;
  }

  return options?.flat || shape.length === 1 ? flatVals : reshape(flatVals, shape);
}

/**
 * Validate exact shape * dtype byte count and IEEE-754 finiteness without allocating reshaped arrays.
 */
export function validateTensorBytes(
  raw: Uint8Array,
  shape: readonly number[],
  dtype: string,
  options?: { maxBytes?: number },
): number {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_TENSOR_BYTES;
  const expected = expectedTensorBytes(shape, dtype, maxBytes);
  if (raw.byteLength !== expected) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `Tensor byte length mismatch for ${dtype} [${shape.join(",")}]: expected ${expected}, got ${raw.byteLength}`,
    );
  }
  const spec = DTYPE_SPECS[dtype as NumericTensorDtype];
  if (spec.isFloat) {
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const elemCount = expected / spec.byteWidth;
    if (dtype === "float16") {
      for (let i = 0; i < elemCount; i++) {
        const bits = view.getUint16(i * 2, true);
        if (((bits >>> 10) & 0x1f) === 31) {
          throw new AuditumError(
            E.INVALID_LAYER,
            "Tensor float16 contains non-finite IEEE-754 value (NaN/Inf)",
          );
        }
      }
    } else if (dtype === "float32" || dtype === "complex64") {
      const count = elemCount * spec.components;
      for (let i = 0; i < count; i++) {
        if (!Number.isFinite(view.getFloat32(i * 4, true))) {
          throw new AuditumError(
            E.INVALID_LAYER,
            `Tensor ${dtype} contains non-finite IEEE-754 value (NaN/Inf)`,
          );
        }
      }
    } else {
      const count = elemCount * spec.components;
      for (let i = 0; i < count; i++) {
        if (!Number.isFinite(view.getFloat64(i * 8, true))) {
          throw new AuditumError(
            E.INVALID_LAYER,
            `Tensor ${dtype} contains non-finite IEEE-754 value (NaN/Inf)`,
          );
        }
      }
    }
  }
  return expected;
}

/**
 * Validate non-executable binary_code feature payload against stride and lowercase hex rules.
 */
export function validateBinaryCodeBytes(
  raw: Uint8Array,
  binaryCode: Partial<BinaryCodeDescriptor> & Record<string, unknown>,
): void {
  if (!binaryCode || typeof binaryCode !== "object" || binaryCode.executable !== false) {
    throw new AuditumError(E.INVALID_LAYER, "binary_code must declare executable: false");
  }
  const encoding = binaryCode.encoding;
  const stride = binaryCode.record_stride_bytes;
  if (stride !== undefined && (typeof stride !== "number" || !Number.isInteger(stride) || stride < 1)) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `binary_code record_stride_bytes must be a positive integer >= 1, got ${String(stride)}`,
    );
  }
  if (raw.byteLength === 0) {
    throw new AuditumError(E.INVALID_LAYER, "binary_code payload must be non-empty");
  }
  if (encoding === "raw_binary") {
    if (stride !== undefined && raw.byteLength % stride !== 0) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `binary_code raw_binary length ${raw.byteLength} is not a multiple of stride ${stride}`,
      );
    }
  } else if (encoding === "hex_utf8") {
    if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
      throw new AuditumError(E.INVALID_LAYER, "binary_code hex_utf8 must not carry a UTF-8 BOM");
    }
    let text: string;
    try {
      text = UTF8_DECODER_FATAL.decode(raw);
    } catch (cause) {
      throw new AuditumError(E.INVALID_LAYER, "binary_code hex_utf8 must be valid UTF-8", { cause });
    }
    if (text.startsWith("\ufeff")) {
      throw new AuditumError(E.INVALID_LAYER, "binary_code hex_utf8 must not carry a UTF-8 BOM");
    }
    if (text.length % 2 !== 0 || !LOWER_HEX_RE.test(text)) {
      throw new AuditumError(
        E.INVALID_LAYER,
        "binary_code hex_utf8 must contain an even count of strict lowercase hex digits",
      );
    }
    const byteLen = text.length / 2;
    if (stride !== undefined && byteLen % stride !== 0) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `binary_code hex_utf8 byte length ${byteLen} is not a multiple of stride ${stride}`,
      );
    }
  } else {
    throw new AuditumError(E.INVALID_LAYER, `Unsupported binary_code encoding: ${String(encoding)}`);
  }
}

function localXmlName(name: string): string {
  const brace = name.lastIndexOf("}");
  if (brace >= 0) return name.slice(brace + 1).toLowerCase();
  const colon = name.lastIndexOf(":");
  if (colon >= 0) return name.slice(colon + 1).toLowerCase();
  return name.toLowerCase();
}

function isValidXmlChar(cp: number): boolean {
  return (
    cp === 0x09 ||
    cp === 0x0a ||
    cp === 0x0d ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

/**
 * Strictly validate and decode XML predefined/numeric entities.
 * Rejects bare '&', unknown entity names, and illegal XML 1.0 character references.
 */
function validateAndDecodeXmlEntities(text: string): string {
  let out = "";
  let pos = 0;
  while (pos < text.length) {
    const amp = text.indexOf("&", pos);
    if (amp < 0) {
      out += text.slice(pos);
      break;
    }
    out += text.slice(pos, amp);
    const semi = text.indexOf(";", amp + 1);
    if (semi < 0) {
      throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unescaped '&'");
    }
    const body = text.slice(amp + 1, semi);
    if (body === "amp") {
      out += "&";
    } else if (body === "lt") {
      out += "<";
    } else if (body === "gt") {
      out += ">";
    } else if (body === "quot") {
      out += '"';
    } else if (body === "apos") {
      out += "'";
    } else if (/^#[0-9]+$/.test(body)) {
      const cp = Number.parseInt(body.slice(1), 10);
      if (!Number.isSafeInteger(cp) || !isValidXmlChar(cp)) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `Malformed SVG XML: invalid numeric character reference &${body};`,
        );
      }
      out += String.fromCodePoint(cp);
    } else if (/^#x[0-9a-fA-F]+$/.test(body)) {
      const cp = Number.parseInt(body.slice(2), 16);
      if (!Number.isSafeInteger(cp) || !isValidXmlChar(cp)) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `Malformed SVG XML: invalid hex character reference &${body};`,
        );
      }
      out += String.fromCodePoint(cp);
    } else {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Malformed SVG XML: unknown or unescaped entity reference &${body};`,
      );
    }
    pos = semi + 1;
  }
  return out;
}

function checkCssStyleText(cssText: string, context: string, decodeEntities: boolean): void {
  const decoded = decodeEntities ? validateAndDecodeXmlEntities(cssText) : cssText;
  if (DANGEROUS_SVG_URI_RE.test(decoded) || decoded.toLowerCase().includes("@import")) {
    throw new AuditumError(E.INVALID_LAYER, `Static SVG ${context} forbids external imports or scripts`);
  }
  CSS_URL_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CSS_URL_RE.exec(decoded)) !== null) {
    const target = (match[2] ?? "").trim();
    if (!target.startsWith("#")) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Static SVG ${context} forbids external url(${target})`,
      );
    }
  }
}

/**
 * Pure-TS strict static-SVG validator rejecting malformed XML, case-mismatched tags,
 * unescaped '&' entities, scripts, event handlers, foreignObject, DOCTYPE/ENTITY,
 * xml-stylesheet, and external href/src/url references.
 */
export function validateStaticSvg(raw: Uint8Array): void {
  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new AuditumError(E.INVALID_LAYER, "SVG visual feature must not carry a UTF-8 BOM");
  }
  let text: string;
  try {
    text = UTF8_DECODER_FATAL.decode(raw);
  } catch (cause) {
    throw new AuditumError(E.INVALID_LAYER, "SVG visual feature must be valid UTF-8", { cause });
  }
  if (text.startsWith("\ufeff")) {
    throw new AuditumError(E.INVALID_LAYER, "SVG visual feature must not carry a UTF-8 BOM");
  }
  const upper = text.toUpperCase();
  if (
    upper.includes("<!DOCTYPE") ||
    upper.includes("<!ENTITY") ||
    upper.includes("<?XML-STYLESHEET")
  ) {
    throw new AuditumError(
      E.INVALID_LAYER,
      "Static SVG must not contain DOCTYPE, ENTITY, or xml-stylesheet directives",
    );
  }

  // Stack stores exact case-sensitive raw tag names for strict XML matching.
  const stack: string[] = [];
  let rootSeen = false;
  let rootClosed = false;
  let pos = 0;
  const n = text.length;

  const skipWs = (): void => {
    while (pos < n && (text[pos] === " " || text[pos] === "\t" || text[pos] === "\n" || text[pos] === "\r")) {
      pos++;
    }
  };

  while (pos < n) {
    const lt = text.indexOf("<", pos);
    if (lt < 0) {
      const trailing = text.slice(pos).trim();
      if (trailing.length > 0) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unexpected trailing text");
      }
      break;
    }

    const between = text.slice(pos, lt);
    if (stack.length === 0) {
      if (between.trim().length > 0) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unexpected text outside root");
      }
    } else if (between.length > 0) {
      if (between.includes("]]>")) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: illegal ']]>' in character data");
      }
      const decodedText = validateAndDecodeXmlEntities(between);
      const curLocal = localXmlName(stack[stack.length - 1]!);
      if (curLocal === "style") {
        checkCssStyleText(decodedText, "<style>", false);
      }
    }

    pos = lt;

    // Comment <!-- ... -->
    if (text.startsWith("<!--", pos)) {
      const end = text.indexOf("-->", pos + 4);
      if (end < 0) throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unclosed comment");
      const commentBody = text.slice(pos + 4, end);
      if (commentBody.includes("--") || commentBody.endsWith("-")) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: illegal '--' inside comment");
      }
      pos = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (text.startsWith("<![CDATA[", pos)) {
      const end = text.indexOf("]]>", pos + 9);
      if (end < 0) throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unclosed CDATA");
      if (stack.length === 0) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: CDATA outside root");
      }
      if (localXmlName(stack[stack.length - 1]!) === "style") {
        checkCssStyleText(text.slice(pos + 9, end), "<style>", false);
      }
      pos = end + 3;
      continue;
    }

    // Processing instruction <? ... ?>
    if (text.startsWith("<?", pos)) {
      const end = text.indexOf("?>", pos + 2);
      if (end < 0) throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: unclosed PI");
      const piBody = text.slice(pos + 2, end).trim();
      const piTarget = piBody.split(/\s/, 1)[0]?.toLowerCase() ?? "";
      if (piTarget !== "xml") {
        throw new AuditumError(
          E.INVALID_LAYER,
          `Static SVG forbids processing instruction <?${piTarget}>`,
        );
      }
      pos = end + 2;
      continue;
    }

    // Any other <! declaration
    if (text.startsWith("<!", pos)) {
      throw new AuditumError(E.INVALID_LAYER, "Malformed or forbidden XML declaration in SVG");
    }

    // Closing tag </name>
    if (text.startsWith("</", pos)) {
      pos += 2;
      const closeMatch = /^([A-Za-z_][\w.:-]*)[ \t\r\n]*>/.exec(text.slice(pos));
      if (!closeMatch) {
        throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML closing tag");
      }
      const closeRaw = closeMatch[1]!;
      if (stack.length === 0 || stack[stack.length - 1] !== closeRaw) {
        throw new AuditumError(E.INVALID_LAYER, `Mismatched SVG closing tag </${closeRaw}>`);
      }
      stack.pop();
      if (stack.length === 0) rootClosed = true;
      pos += closeMatch[0].length;
      continue;
    }

    // Opening tag <name attrs... > or <name attrs... />
    if (rootClosed) {
      throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: multiple root elements");
    }
    pos += 1;
    const tagMatch = /^([A-Za-z_][\w.:-]*)/.exec(text.slice(pos));
    if (!tagMatch) {
      throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML opening tag");
    }
    const rawTag = tagMatch[1]!;
    const exactLocal = rawTag.includes(":") ? rawTag.slice(rawTag.lastIndexOf(":") + 1) : rawTag;
    const lname = localXmlName(rawTag);
    pos += rawTag.length;

    if (!rootSeen) {
      if (exactLocal !== "svg") {
        throw new AuditumError(E.INVALID_LAYER, "Static SVG root element must be <svg>");
      }
      rootSeen = true;
    }
    if (FORBIDDEN_SVG_TAGS.has(lname)) {
      throw new AuditumError(E.INVALID_LAYER, `Static SVG forbids <${lname}> element`);
    }

    const seenAttrs = new Set<string>();
    let selfClosing = false;
    while (true) {
      const beforeWs = pos;
      skipWs();
      if (pos >= n) {
        throw new AuditumError(E.INVALID_LAYER, `Malformed SVG XML: unclosed tag <${rawTag}>`);
      }
      if (text.startsWith("/>", pos)) {
        selfClosing = true;
        pos += 2;
        break;
      }
      if (text[pos] === ">") {
        pos += 1;
        break;
      }
      if (pos === beforeWs) {
        throw new AuditumError(E.INVALID_LAYER, `Malformed SVG XML: missing whitespace before attribute in <${rawTag}>`);
      }
      const attrMatch = /^([A-Za-z_][\w.:-]*)[ \t\r\n]*=[ \t\r\n]*(["'])/.exec(text.slice(pos));
      if (!attrMatch) {
        throw new AuditumError(E.INVALID_LAYER, `Malformed SVG XML attribute in <${rawTag}>`);
      }
      const rawAttr = attrMatch[1]!;
      const quote = attrMatch[2]!;
      if (seenAttrs.has(rawAttr)) {
        throw new AuditumError(E.INVALID_LAYER, `Duplicate SVG attribute ${rawAttr}`);
      }
      seenAttrs.add(rawAttr);
      pos += attrMatch[0].length;
      const valEnd = text.indexOf(quote, pos);
      if (valEnd < 0) {
        throw new AuditumError(E.INVALID_LAYER, `Unterminated SVG attribute value for ${rawAttr}`);
      }
      const rawVal = text.slice(pos, valEnd);
      if (rawVal.includes("<")) {
        throw new AuditumError(E.INVALID_LAYER, `Malformed SVG XML: illegal '<' in attribute ${rawAttr}`);
      }
      pos = valEnd + 1;

      const aname = localXmlName(rawAttr);
      const val = validateAndDecodeXmlEntities(rawVal).trim();
      if (aname.startsWith("on")) {
        throw new AuditumError(E.INVALID_LAYER, `Static SVG forbids event handler attribute ${aname}`);
      }
      if (DANGEROUS_SVG_URI_RE.test(val)) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `Static SVG forbids script/HTML URI in attribute ${aname}`,
        );
      }
      if (aname === "href" || aname === "src" || aname === "action" || aname === "formaction") {
        if (!val.startsWith("#")) {
          throw new AuditumError(
            E.INVALID_LAYER,
            `Static SVG forbids external ${aname} target ${val}`,
          );
        }
      }
      if (aname === "style") {
        checkCssStyleText(val, "style", false);
      }
    }

    if (selfClosing) {
      if (stack.length === 0) rootClosed = true;
    } else {
      stack.push(rawTag);
    }
  }

  if (!rootSeen || stack.length !== 0) {
    throw new AuditumError(E.INVALID_LAYER, "Malformed SVG XML: incomplete or unclosed document");
  }
}

function tensorFrequencyBins(featureRef: Partial<FeatureRef>): number | undefined {
  const tensor = featureRef.tensor;
  if (tensor && Array.isArray(tensor.shape) && tensor.shape.length > 0) {
    const { shape, axes } = tensor;
    if (Array.isArray(axes) && axes.length === shape.length) {
      for (let i = 0; i < axes.length; i++) {
        const ax = String(axes[i]).toLowerCase();
        if (["frequency", "freq", "mel", "bin", "band", "cqt", "chroma"].some((tok) => ax.includes(tok))) {
          return shape[i];
        }
      }
    }
    if (shape.length >= 2) {
      return shape[shape.length - 1];
    }
  }
  return undefined;
}

function spectralFrequencyBins(featureRef: Partial<FeatureRef>): number | undefined {
  const tBins = tensorFrequencyBins(featureRef);
  if (tBins !== undefined) return tBins;
  const spectral = featureRef.spectral;
  if (spectral && typeof spectral.n_bins === "number" && Number.isInteger(spectral.n_bins)) {
    return spectral.n_bins;
  }
  if (spectral && Array.isArray(spectral.bands_hz) && spectral.bands_hz.length > 0) {
    return spectral.bands_hz.length;
  }
  return undefined;
}

function isHighResSpectral(featureRef: Partial<FeatureRef>): boolean {
  const spectral =
    featureRef.spectral && typeof featureRef.spectral === "object" ? featureRef.spectral : undefined;
  if (!spectral) return false;
  const sr = spectral.sample_rate_hz;
  const hop = spectral.hop_samples;
  const nBins = spectralFrequencyBins(featureRef);
  if (
    typeof sr === "number" &&
    Number.isFinite(sr) &&
    sr > 0 &&
    typeof hop === "number" &&
    Number.isInteger(hop) &&
    hop > 0 &&
    nBins !== undefined
  ) {
    const hopMs = (hop / sr) * 1000.0;
    return hopMs <= 30.0 && nBins >= 32;
  }
  return false;
}

/**
 * Resolve effective 5-state reconstructability while keeping v1.0-draft2 embeddings backward compatible.
 * Phase-bearing complex tensors, phase-preserved spectral tensors, public-decoder codec tokens,
 * and high-res spectral tensors NEVER downgrade to non_invertible_summary.
 */
export function effectiveReconstructability(
  featureRef: Partial<FeatureRef> & Record<string, unknown>,
): FeatureReconstructability {
  const dtype = featureRef.dtype;
  const rclass = featureRef.representation_class;
  const spectral =
    featureRef.spectral && typeof featureRef.spectral === "object" ? featureRef.spectral : undefined;
  const codecSpace =
    featureRef.codec_space && typeof featureRef.codec_space === "object"
      ? featureRef.codec_space
      : undefined;

  const declared = featureRef.reconstructability;
  if (typeof declared === "string") {
    return declared as FeatureReconstructability;
  }

  // Never downgrade phase-bearing complex, phase-preserved spectral, or public-decoder codec tokens
  if (typeof dtype === "string" && COMPLEX_DTYPES.has(dtype)) {
    return "reconstructable_spectral";
  }
  if (spectral?.phase_preserved === true) {
    return "reconstructable_spectral";
  }
  if (codecSpace?.decoder_available_publicly === true) {
    return "invertible_codec_tokens";
  }

  const mime = String(featureRef.mime ?? "");
  if (dtype === "json") {
    return "non_invertible_summary";
  }
  if (rclass === "structured_json" && dtype === undefined && isJsonMime(mime)) {
    return "non_invertible_summary";
  }
  if (dtype === undefined && rclass === undefined && isJsonMime(mime)) {
    return "non_invertible_summary";
  }
  if (
    rclass === undefined &&
    featureRef.embedding_space !== null &&
    typeof featureRef.embedding_space === "object" &&
    (typeof dtype !== "string" || !COMPLEX_DTYPES.has(dtype))
  ) {
    return "non_invertible_summary";
  }
  return "unknown";
}

/**
 * Reject contradictory feature metadata and self-contradictory reconstructability labels,
 * returning the effective classification.
 */
export function validateFeatureReconstructability(
  featureRef: Partial<FeatureRef> & Record<string, unknown>,
): FeatureReconstructability {
  const eff = effectiveReconstructability(featureRef);
  const declared = featureRef.reconstructability;
  const dtype = featureRef.dtype;
  const rclass = featureRef.representation_class;
  const mime = String(featureRef.mime ?? "");
  const tensor =
    featureRef.tensor && typeof featureRef.tensor === "object" ? featureRef.tensor : undefined;
  const spectral =
    featureRef.spectral && typeof featureRef.spectral === "object" ? featureRef.spectral : undefined;
  const codecSpace =
    featureRef.codec_space && typeof featureRef.codec_space === "object"
      ? featureRef.codec_space
      : undefined;
  const embeddingSpace =
    featureRef.embedding_space && typeof featureRef.embedding_space === "object"
      ? featureRef.embedding_space
      : undefined;

  // 1. structured_json cannot declare numeric/binary/hex/complex dtype and must use JSON MIME
  if (rclass === "structured_json") {
    if (dtype !== undefined && dtype !== "json") {
      throw new AuditumError(
        E.INVALID_LAYER,
        `structured_json feature contradicts declared dtype ${dtype}`,
      );
    }
    if (!isJsonMime(mime)) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `structured_json feature requires a JSON MIME type, got ${mime}`,
      );
    }
  }

  // 2. embedding_space cannot use complex dtypes or contradict tensor dimensions
  if (embeddingSpace !== undefined) {
    if (typeof dtype === "string" && COMPLEX_DTYPES.has(dtype)) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `embedding_space cannot declare phase-bearing complex dtype ${dtype}`,
      );
    }
    if (tensor !== undefined && Array.isArray(tensor.shape) && tensor.shape.length > 0) {
      let dimSize: number | undefined;
      if (Array.isArray(tensor.axes) && tensor.axes.length === tensor.shape.length) {
        const embAxisNames = new Set([
          "dim",
          "dims",
          "dimension",
          "dimensions",
          "embedding",
          "embed",
          "channel",
          "features",
        ]);
        const idx = tensor.axes.findIndex((a) => embAxisNames.has(String(a).toLowerCase()));
        dimSize = idx >= 0 ? tensor.shape[idx] : tensor.shape[tensor.shape.length - 1];
      } else {
        dimSize = tensor.shape[tensor.shape.length - 1];
      }
      if (dimSize !== embeddingSpace.dimensions) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `embedding_space.dimensions (${embeddingSpace.dimensions}) contradicts tensor shape [${tensor.shape.join(",")}]`,
        );
      }
    }
  }

  // 3. Spectral bin count cross-check against tensor.shape frequency axis
  if (spectral !== undefined && tensor !== undefined) {
    const tBins = tensorFrequencyBins(featureRef);
    if (tBins !== undefined) {
      if (typeof spectral.n_bins === "number" && spectral.n_bins !== tBins) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `spectral.n_bins (${spectral.n_bins}) contradicts tensor frequency dimension (${tBins})`,
        );
      }
      if (Array.isArray(spectral.bands_hz) && spectral.bands_hz.length !== tBins) {
        throw new AuditumError(
          E.INVALID_LAYER,
          `spectral.bands_hz length (${spectral.bands_hz.length}) contradicts tensor frequency dimension (${tBins})`,
        );
      }
    }
  }
  if (
    spectral !== undefined &&
    typeof spectral.n_bins === "number" &&
    Array.isArray(spectral.bands_hz) &&
    spectral.bands_hz.length !== spectral.n_bins
  ) {
    throw new AuditumError(
      E.INVALID_LAYER,
      `spectral.n_bins (${spectral.n_bins}) contradicts spectral.bands_hz length (${spectral.bands_hz.length})`,
    );
  }

  // 4. Self-contradictory reconstructability labels
  if (declared === "non_invertible_summary" || declared === "low_res_spectral") {
    if (typeof dtype === "string" && COMPLEX_DTYPES.has(dtype)) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Phase-bearing ${dtype} feature cannot be labeled ${declared}`,
      );
    }
    if (spectral?.phase_preserved === true) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Phase-preserved spectral feature cannot be labeled ${declared}`,
      );
    }
    if (
      (rclass === "codec_tokens" || codecSpace !== undefined) &&
      codecSpace?.decoder_available_publicly === true
    ) {
      throw new AuditumError(
        E.INVALID_LAYER,
        `Public-decoder codec_tokens feature cannot be labeled ${declared}`,
      );
    }
  }

  if (declared === "non_invertible_summary" && isHighResSpectral(featureRef)) {
    const sr = spectral!.sample_rate_hz;
    const hop = spectral!.hop_samples!;
    const nBins = spectralFrequencyBins(featureRef)!;
    const hopMs = (hop / sr) * 1000.0;
    throw new AuditumError(
      E.INVALID_LAYER,
      `High-resolution spectral feature (hop=${hopMs.toFixed(2)}ms <= 30ms, bins=${nBins} >= 32) cannot be labeled non_invertible_summary`,
    );
  }

  return eff;
}
