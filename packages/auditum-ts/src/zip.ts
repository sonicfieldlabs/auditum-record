/**
 * Strict zero-dependency OCF-ZIP64 reader, deterministic writer, and zero-copy
 * Browser/Node media slice locator for Auditum Record (auditum/1).
 *
 * Uses only Web Standards APIs: CompressionStream / DecompressionStream ("deflate-raw"),
 * TextEncoder / TextDecoder, DataView, Uint8Array, and Blob.slice().
 */

import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import { bytesEqual, toOwnedBuffer } from "./jcs.ts";
import { DEFAULT_PARSER_LIMITS } from "./types.ts";
import type { MediaSlice, ParserLimits, ZipEntryRecord } from "./types.ts";

export const AUDITUM_MIMETYPE = "application/vnd.auditum+zip";
const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });
const MIMETYPE_NAME_BYTES = utf8Encoder.encode("mimetype");
const MIMETYPE_BODY_BYTES = utf8Encoder.encode(AUDITUM_MIMETYPE);

// Fixed DOS timestamp: 1980-01-01 00:00:00 (spec §2.3 & §3.4.5)
export const FIXED_DOS_TIME = 0x0000;
export const FIXED_DOS_DATE = 0x0021;

// Extra field header IDs
const EXTRA_ZIP64 = 0x0001;
const EXTRA_AUDITUM_ALIGN = 0x4155; // "AU" (spec §3.2)

// ZIP signatures
const SIG_LFH = 0x04034b50;
const SIG_CDH = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;

const MAX_UINT32 = 0xffffffff;
const MAX_UINT16 = 0xffff;

// Lazy IEEE 802.3 CRC-32 lookup table
let crcTable: Uint32Array | null = null;
function getCrcTable(): Uint32Array {
  if (crcTable !== null) return crcTable;
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  crcTable = table;
  return table;
}

export function crc32(bytes: Uint8Array): number {
  const table = getCrcTable();
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i++) {
    crc = table[(crc ^ bytes[i]!) & 0xff]! ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Compare two UTF-8 strings lexicographically by raw UTF-8 byte order (spec §3.1).
 */
export function compareUtf8Bytes(a: string, b: string): number {
  const ba = utf8Encoder.encode(a);
  const bb = utf8Encoder.encode(b);
  const len = Math.min(ba.byteLength, bb.byteLength);
  for (let i = 0; i < len; i++) {
    const diff = ba[i]! - bb[i]!;
    if (diff !== 0) return diff;
  }
  return ba.byteLength - bb.byteLength;
}

/**
 * Raw DEFLATE compression using Web Standards CompressionStream("deflate-raw").
 */
export async function deflateRaw(input: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  const writePromise = (async () => {
    try {
      if (input.byteLength > 0) {
        await writer.write(new Uint8Array(toOwnedBuffer(input)));
      }
      await writer.close();
    } catch {
      // Handled by reader failure if stream aborts
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value !== undefined && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
    await writePromise;
  }

  return concatUint8Arrays(chunks, total);
}

/**
 * Raw INFLATE decompression using Web Standards DecompressionStream("deflate-raw")
 * with streaming byte-limit enforcement to prevent zip bombs from exhausting RAM.
 */
export async function inflateRaw(
  compressed: Uint8Array,
  options?: { maxOutputBytes?: number; expectedUncompressedSize?: number; path?: string },
): Promise<Uint8Array> {
  const maxBytes = options?.maxOutputBytes ?? DEFAULT_PARSER_LIMITS.maxMetadataBytes;
  const expected = options?.expectedUncompressedSize;
  const effectiveMax = expected !== undefined ? Math.min(maxBytes, expected) : maxBytes;
  const path = options?.path;

  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    try {
      if (compressed.byteLength > 0) {
        await writer.write(new Uint8Array(toOwnedBuffer(compressed)));
      }
      await writer.close();
    } catch {
      // Expected if reader cancels on limit exceeded or corrupt stream
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value !== undefined && value.byteLength > 0) {
        total += value.byteLength;
        if (total > effectiveMax) {
          await reader.cancel("Output exceeds allowed limit");
          throw new AuditumError(
            AUDITUM_ERRORS.LIMIT_EXCEEDED,
            `Inflated output for "${path ?? "<entry>"}" exceeds bound (${total} > ${effectiveMax} bytes)`,
            { path },
          );
        }
        chunks.push(value);
      }
    }
  } catch (err) {
    if (err instanceof AuditumError) {
      throw err;
    }
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Failed to inflate DEFLATE stream for "${path ?? "<entry>"}"`,
      { path, cause: err },
    );
  } finally {
    reader.releaseLock();
    await writePromise;
  }

  if (expected !== undefined && total !== expected) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Inflated byte length mismatch for "${path ?? "<entry>"}": got ${total}, expected ${expected}`,
      { path },
    );
  }

  return concatUint8Arrays(chunks, total);
}

/**
 * Validate an archive path per spec §3.4.2 and SECURITY.md.
 * Enforces UTF-8, NFC normalization, relative POSIX segments, no traversal,
 * no backslashes, no drive prefixes, no control characters, and max byte length.
 */
export function validateArchivePath(
  pathOrBytes: string | Uint8Array,
  maxPathBytes = DEFAULT_PARSER_LIMITS.maxPathBytes,
): string {
  let path: string;
  let utf8Len: number;

  if (typeof pathOrBytes === "string") {
    path = pathOrBytes;
    utf8Len = utf8Encoder.encode(path).byteLength;
  } else {
    utf8Len = pathOrBytes.byteLength;
    try {
      path = utf8DecoderFatal.decode(pathOrBytes);
    } catch (cause) {
      throw new AuditumError(
        AUDITUM_ERRORS.UNSAFE_PATH,
        "Archive entry filename is not valid UTF-8",
        { cause },
      );
    }
  }

  if (path.length === 0) {
    throw new AuditumError(AUDITUM_ERRORS.UNSAFE_PATH, "Archive entry path must not be empty");
  }

  if (path.startsWith("/") || path.includes("\\")) {
    throw new AuditumError(
      AUDITUM_ERRORS.UNSAFE_PATH,
      `Unsafe archive path "${path}": leading slash or backslash is forbidden`,
      { path },
    );
  }

  if (/^[A-Za-z]:/.test(path)) {
    throw new AuditumError(
      AUDITUM_ERRORS.UNSAFE_PATH,
      `Unsafe archive path "${path}": Windows drive prefix is forbidden`,
      { path },
    );
  }

  for (let i = 0; i < path.length; i++) {
    const code = path.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      throw new AuditumError(
        AUDITUM_ERRORS.UNSAFE_PATH,
        `Unsafe archive path "${path}": control character U+${code.toString(16).padStart(4, "0")} is forbidden`,
        { path },
      );
    }
  }

  const segments = path.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new AuditumError(
        AUDITUM_ERRORS.UNSAFE_PATH,
        `Unsafe archive path "${path}": invalid path segment "${seg}"`,
        { path },
      );
    }
  }

  if (path.normalize("NFC") !== path) {
    throw new AuditumError(
      AUDITUM_ERRORS.UNSAFE_PATH,
      `Unsafe archive path "${path}": path is not Unicode NFC-normalized`,
      { path },
    );
  }

  if (utf8Len > maxPathBytes) {
    throw new AuditumError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `Archive path "${path}" exceeds max length of ${maxPathBytes} UTF-8 bytes`,
      { path },
    );
  }

  return path;
}

export interface ParsedZipArchive {
  entries: Map<string, Uint8Array>;
  records: Map<string, ZipEntryRecord>;
  entryOrder: string[];
  eocdOffset: number;
  cdOffset: number;
  cdSize: number;
}

export interface ZipWriteEntry {
  path: string;
  data: Uint8Array;
  compression?: "stored" | "deflate";
  align64?: boolean;
}

export interface ZipWriteOptions {
  /** Preserve caller order instead of canonical section order (intended for negative tests only). */
  preserveOrder?: boolean;
  /** Override mimetype compression method (intended for negative tests only). */
  mimetypeCompression?: "stored" | "deflate";
  /** Extra bytes inserted into mimetype LFH extra field (intended for negative tests only). */
  mimetypeExtra?: Uint8Array;
  /** Allow unsafe paths when building adversarial test fixtures. */
  allowUnsafePaths?: boolean;
  /** Force ZIP64 records even for small archives (useful for testing ZIP64 reader paths). */
  forceZip64?: boolean;
}

/**
 * Determine canonical section rank per spec §3.1.
 */
export function getCanonicalSectionRank(path: string): number {
  if (path === "mimetype") return 0;
  if (path.startsWith("media/")) return 1;
  if (path.startsWith("features/")) return 2;
  if (path.startsWith("previews/")) return 3;
  if (path.startsWith("disclosures/")) return 4;
  if (path.startsWith("layers/")) return 5;
  if (path.startsWith("signatures/")) return 6;
  if (path === "AUDITUM.md") return 8;
  if (path === "manifest.json") return 9;
  return 7;
}

/**
 * Sort archive paths into canonical Auditum Record section order (UTF-8 byte order within sections).
 */
export function sortCanonicalArchivePaths(paths: Iterable<string>): string[] {
  return [...paths].sort((a, b) => {
    const rankDiff = getCanonicalSectionRank(a) - getCanonicalSectionRank(b);
    if (rankDiff !== 0) return rankDiff;
    return compareUtf8Bytes(a, b);
  });
}

function defaultCompressionForPath(path: string): "stored" | "deflate" {
  if (path === "mimetype") return "stored";
  if (path.startsWith("media/") || path.startsWith("previews/")) return "stored";
  return "deflate";
}

/**
 * Write a deterministic OCF-ZIP64 archive (spec §2.3, §3.1, §3.2, §3.4).
 *
 * - Entry #1 is always `mimetype` (STORED, GPBF=0x0000, extra_len=0).
 * - `media/*` entries are STORED and 64-byte aligned via extra field ID 0x4155 ("AU").
 * - Fixed DOS timestamp 1980-01-01 00:00:00 and Unix mode 0644.
 * - Automatically emits ZIP64 extra fields and ZIP64 EOCD when needed.
 */
export async function writeZipArchive(
  inputEntries: ZipWriteEntry[] | Map<string, Uint8Array>,
  options?: ZipWriteOptions,
): Promise<Uint8Array> {
  const allowUnsafe = options?.allowUnsafePaths === true;
  const rawList: ZipWriteEntry[] = Array.isArray(inputEntries)
    ? [...inputEntries]
    : [...inputEntries.entries()].map(([path, data]) => ({ path, data }));

  // Ensure mimetype exists unless caller explicitly supplied it
  let hasMimetype = false;
  const seen = new Set<string>();
  for (const entry of rawList) {
    if (!allowUnsafe) {
      validateArchivePath(entry.path);
    }
    if (seen.has(entry.path)) {
      throw new AuditumError(
        AUDITUM_ERRORS.DUPLICATE_ENTRY,
        `Duplicate archive entry "${entry.path}"`,
        { path: entry.path },
      );
    }
    seen.add(entry.path);
    if (entry.path === "mimetype") {
      hasMimetype = true;
    }
  }

  if (!hasMimetype) {
    rawList.unshift({
      path: "mimetype",
      data: MIMETYPE_BODY_BYTES,
      compression: "stored",
      align64: false,
    });
  }

  const ordered =
    options?.preserveOrder === true
      ? rawList
      : [...rawList].sort((a, b) => {
          const rankDiff = getCanonicalSectionRank(a.path) - getCanonicalSectionRank(b.path);
          if (rankDiff !== 0) return rankDiff;
          return compareUtf8Bytes(a.path, b.path);
        });

  interface PreparedEntry {
    path: string;
    nameBytes: Uint8Array;
    method: number;
    gpbf: number;
    crc: number;
    compBytes: Uint8Array;
    uncompSize: number;
    localHeaderOffset: number;
    cdZip64Extra: Uint8Array;
    versionNeeded: number;
  }

  const localParts: Uint8Array[] = [];
  const prepared: PreparedEntry[] = [];
  let offset = 0;
  const forceZip64 = options?.forceZip64 === true;

  for (const entry of ordered) {
    const nameBytes = utf8Encoder.encode(entry.path);
    const isMimetype = entry.path === "mimetype";
    const isMedia = entry.path.startsWith("media/");

    const desiredCompression = isMimetype
      ? (options?.mimetypeCompression ?? entry.compression ?? "stored")
      : isMedia
        ? (entry.compression ?? "stored")
        : (entry.compression ?? defaultCompressionForPath(entry.path));

    const method = desiredCompression === "deflate" ? 8 : 0;
    const uncompSize = entry.data.byteLength;
    const crc = crc32(entry.data);
    const compBytes = method === 8 ? await deflateRaw(entry.data) : entry.data;
    const compSize = compBytes.byteLength;

    // Set UTF-8 flag bit 11 ONLY for non-ASCII filenames (never on mimetype per §2.3)
    const isAscii = isPureAscii(nameBytes);
    const gpbf = isMimetype ? 0x0000 : isAscii ? 0x0000 : 0x0800;

    const needsZip64Sizes = !isMimetype && (forceZip64 || compSize >= MAX_UINT32 || uncompSize >= MAX_UINT32);
    const needsZip64Offset = !isMimetype && (forceZip64 || offset >= MAX_UINT32);

    // Build LFH ZIP64 extra if sizes exceed 32-bit
    let lfhZip64Extra = new Uint8Array(0);
    if (needsZip64Sizes) {
      lfhZip64Extra = new Uint8Array(20);
      const v = new DataView(lfhZip64Extra.buffer);
      v.setUint16(0, EXTRA_ZIP64, true);
      v.setUint16(2, 16, true);
      v.setBigUint64(4, BigInt(uncompSize), true);
      v.setBigUint64(12, BigInt(compSize), true);
    }

    // Build alignment extra field for STORED media entries (spec §3.2)
    let extraField: Uint8Array;
    if (isMimetype && options?.mimetypeExtra !== undefined) {
      extraField = options.mimetypeExtra;
    } else if (!isMimetype && method === 0 && (entry.align64 ?? isMedia)) {
      const baseDataStart = offset + 30 + nameBytes.byteLength + lfhZip64Extra.byteLength;
      const rem = baseDataStart % 64;
      if (rem === 0) {
        extraField = lfhZip64Extra;
      } else {
        let padTotal = 64 - rem;
        if (padTotal < 4) {
          padTotal += 64;
        }
        const padDataLen = padTotal - 4;
        const alignExtra = new Uint8Array(padTotal);
        const av = new DataView(alignExtra.buffer);
        av.setUint16(0, EXTRA_AUDITUM_ALIGN, true);
        av.setUint16(2, padDataLen, true);
        extraField = concatUint8Arrays(
          [lfhZip64Extra, alignExtra],
          lfhZip64Extra.byteLength + alignExtra.byteLength,
        );
      }
    } else {
      extraField = lfhZip64Extra;
    }

    const versionNeeded = needsZip64Sizes || needsZip64Offset ? 45 : 20;

    // Local File Header (30 bytes)
    const lfh = new Uint8Array(30);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, SIG_LFH, true);
    lv.setUint16(4, versionNeeded, true);
    lv.setUint16(6, gpbf, true);
    lv.setUint16(8, method, true);
    lv.setUint16(10, FIXED_DOS_TIME, true);
    lv.setUint16(12, FIXED_DOS_DATE, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, needsZip64Sizes ? MAX_UINT32 : compSize, true);
    lv.setUint32(22, needsZip64Sizes ? MAX_UINT32 : uncompSize, true);
    lv.setUint16(26, nameBytes.byteLength, true);
    lv.setUint16(28, extraField.byteLength, true);

    // Central Directory ZIP64 extra field (in PKWARE order: uncomp, comp, offset)
    let cdZip64Extra = new Uint8Array(0);
    if (needsZip64Sizes || needsZip64Offset) {
      const fieldsLen = (needsZip64Sizes ? 16 : 0) + (needsZip64Offset ? 8 : 0);
      cdZip64Extra = new Uint8Array(4 + fieldsLen);
      const cv = new DataView(cdZip64Extra.buffer);
      cv.setUint16(0, EXTRA_ZIP64, true);
      cv.setUint16(2, fieldsLen, true);
      let pos = 4;
      if (needsZip64Sizes) {
        cv.setBigUint64(pos, BigInt(uncompSize), true);
        pos += 8;
        cv.setBigUint64(pos, BigInt(compSize), true);
        pos += 8;
      }
      if (needsZip64Offset) {
        cv.setBigUint64(pos, BigInt(offset), true);
      }
    }

    const localHeaderOffset = offset;
    localParts.push(lfh, nameBytes, extraField, compBytes);
    offset += lfh.byteLength + nameBytes.byteLength + extraField.byteLength + compBytes.byteLength;

    prepared.push({
      path: entry.path,
      nameBytes,
      method,
      gpbf,
      crc,
      compBytes,
      uncompSize,
      localHeaderOffset,
      cdZip64Extra,
      versionNeeded,
    });
  }

  // Central Directory
  const cdOffset = offset;
  const cdParts: Uint8Array[] = [];
  let cdSize = 0;

  for (const item of prepared) {
    const isMimetype = item.path === "mimetype";
    const needsZip64Sizes =
      !isMimetype &&
      (forceZip64 || item.compBytes.byteLength >= MAX_UINT32 || item.uncompSize >= MAX_UINT32);
    const needsZip64Offset = !isMimetype && (forceZip64 || item.localHeaderOffset >= MAX_UINT32);

    const cdh = new Uint8Array(46);
    const cv = new DataView(cdh.buffer);
    const versionMadeBy = (3 << 8) | item.versionNeeded; // Unix + ZIP version
    const externalAttrs = (0o100644 << 16) >>> 0; // Regular file 0644 (spec §3.4.5)

    cv.setUint32(0, SIG_CDH, true);
    cv.setUint16(4, versionMadeBy, true);
    cv.setUint16(6, item.versionNeeded, true);
    cv.setUint16(8, item.gpbf, true);
    cv.setUint16(10, item.method, true);
    cv.setUint16(12, FIXED_DOS_TIME, true);
    cv.setUint16(14, FIXED_DOS_DATE, true);
    cv.setUint32(16, item.crc, true);
    cv.setUint32(20, needsZip64Sizes ? MAX_UINT32 : item.compBytes.byteLength, true);
    cv.setUint32(24, needsZip64Sizes ? MAX_UINT32 : item.uncompSize, true);
    cv.setUint16(28, item.nameBytes.byteLength, true);
    cv.setUint16(30, item.cdZip64Extra.byteLength, true);
    cv.setUint16(32, 0, true); // comment len
    cv.setUint16(34, 0, true); // disk start
    cv.setUint16(36, 0, true); // internal attrs
    cv.setUint32(38, externalAttrs, true);
    cv.setUint32(42, needsZip64Offset ? MAX_UINT32 : item.localHeaderOffset, true);

    cdParts.push(cdh, item.nameBytes, item.cdZip64Extra);
    cdSize += cdh.byteLength + item.nameBytes.byteLength + item.cdZip64Extra.byteLength;
  }

  offset += cdSize;

  const entryCount = prepared.length;
  const needsZip64Eocd =
    forceZip64 || entryCount >= MAX_UINT16 || cdSize >= MAX_UINT32 || cdOffset >= MAX_UINT32;

  const tailParts: Uint8Array[] = [];
  if (needsZip64Eocd) {
    const zip64EocdOffset = offset;
    const z64 = new Uint8Array(56);
    const zv = new DataView(z64.buffer);
    zv.setUint32(0, SIG_ZIP64_EOCD, true);
    zv.setBigUint64(4, 44n, true); // remaining bytes in ZIP64 EOCD record
    zv.setUint16(12, (3 << 8) | 45, true);
    zv.setUint16(14, 45, true);
    zv.setUint32(16, 0, true); // disk number
    zv.setUint32(20, 0, true); // cd start disk
    zv.setBigUint64(24, BigInt(entryCount), true);
    zv.setBigUint64(32, BigInt(entryCount), true);
    zv.setBigUint64(40, BigInt(cdSize), true);
    zv.setBigUint64(48, BigInt(cdOffset), true);

    const loc = new Uint8Array(20);
    const lv = new DataView(loc.buffer);
    lv.setUint32(0, SIG_ZIP64_LOCATOR, true);
    lv.setUint32(4, 0, true); // disk with zip64 eocd
    lv.setBigUint64(8, BigInt(zip64EocdOffset), true);
    lv.setUint32(16, 1, true); // total disks

    tailParts.push(z64, loc);
    offset += z64.byteLength + loc.byteLength;
  }

  // Standard End of Central Directory Record (22 bytes)
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, SIG_EOCD, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entryCount >= MAX_UINT16 || forceZip64 ? MAX_UINT16 : entryCount, true);
  ev.setUint16(10, entryCount >= MAX_UINT16 || forceZip64 ? MAX_UINT16 : entryCount, true);
  ev.setUint32(12, cdSize >= MAX_UINT32 || forceZip64 ? MAX_UINT32 : cdSize, true);
  ev.setUint32(16, cdOffset >= MAX_UINT32 || forceZip64 ? MAX_UINT32 : cdOffset, true);
  ev.setUint16(20, 0, true);
  tailParts.push(eocd);
  offset += eocd.byteLength;

  return concatUint8Arrays([...localParts, ...cdParts, ...tailParts], offset);
}

interface RandomAccessSource {
  readonly size: number;
  readRange(start: number, end: number): Promise<Uint8Array>;
}

function createSource(input: Uint8Array | ArrayBuffer | Blob): RandomAccessSource {
  if (input instanceof Blob) {
    return {
      size: input.size,
      async readRange(start: number, end: number): Promise<Uint8Array> {
        const clampedStart = Math.max(0, start);
        const clampedEnd = Math.min(input.size, end);
        const buf = await input.slice(clampedStart, clampedEnd).arrayBuffer();
        return new Uint8Array(buf);
      },
    };
  }
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  return {
    size: bytes.byteLength,
    async readRange(start: number, end: number): Promise<Uint8Array> {
      return bytes.subarray(Math.max(0, start), Math.min(bytes.byteLength, end));
    },
  };
}

/**
 * Verify Entry #1 `mimetype` magic bytes at fixed offset 0 / 30 / 38 (spec §2.3).
 */
export function verifyMimetypeHeader(headBytes: Uint8Array): void {
  if (headBytes.byteLength < 30) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      "Archive is too small to contain a valid ZIP Local File Header",
    );
  }
  const view = new DataView(headBytes.buffer, headBytes.byteOffset, headBytes.byteLength);
  if (view.getUint32(0, true) !== SIG_LFH) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      "Archive does not start with ZIP Local File Header magic PK\\x03\\x04 at offset 0",
    );
  }

  const gpbf = view.getUint16(6, true);
  const method = view.getUint16(8, true);
  const lfhCrc = view.getUint32(14, true);
  const compSize = view.getUint32(18, true);
  const uncompSize = view.getUint32(22, true);
  const nameLen = view.getUint16(26, true);
  const extraLen = view.getUint16(28, true);

  if (headBytes.byteLength < 30 + nameLen) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      "Truncated Local File Header filename for first entry",
    );
  }

  const nameBytes = headBytes.subarray(30, 30 + nameLen);
  if (!bytesEqual(nameBytes, MIMETYPE_NAME_BYTES)) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      "First ZIP entry MUST be named \"mimetype\" at fixed offset 30",
      { path: "mimetype" },
    );
  }

  if ((gpbf & 0x0001) !== 0 || (gpbf & 0x0040) !== 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.ENCRYPTED_ENTRY,
      "Encrypted mimetype entry is forbidden",
      { path: "mimetype" },
    );
  }

  // Check compression BEFORE extra_len / payload so neg-01 always reports AUDITUM_E_MIMETYPE_COMPRESSED
  if (method !== 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_COMPRESSED,
      `mimetype entry MUST use Method 0 (STORED), found method ${method}`,
      { path: "mimetype", details: { method } },
    );
  }

  // Check extra field length so neg-02 always reports AUDITUM_E_MIMETYPE_EXTRA_FIELD
  if (extraLen !== 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_EXTRA_FIELD,
      `mimetype entry MUST have extra_field_length == 0, found ${extraLen}`,
      { path: "mimetype", details: { extraLen } },
    );
  }

  if (gpbf !== 0x0000) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      `mimetype entry MUST have General Purpose Bit Flag 0x0000, found 0x${gpbf.toString(16)}`,
      { path: "mimetype" },
    );
  }

  if (compSize !== MIMETYPE_BODY_BYTES.byteLength || uncompSize !== MIMETYPE_BODY_BYTES.byteLength) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      `mimetype entry MUST be exactly ${MIMETYPE_BODY_BYTES.byteLength} bytes`,
      { path: "mimetype" },
    );
  }

  if (headBytes.byteLength < 38 + MIMETYPE_BODY_BYTES.byteLength) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      "Truncated mimetype entry payload at fixed offset 38",
      { path: "mimetype" },
    );
  }

  const bodyBytes = headBytes.subarray(38, 38 + MIMETYPE_BODY_BYTES.byteLength);
  if (!bytesEqual(bodyBytes, MIMETYPE_BODY_BYTES)) {
    throw new AuditumError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      `mimetype payload MUST be exact ASCII "${AUDITUM_MIMETYPE}"`,
      { path: "mimetype" },
    );
  }

  if (crc32(bodyBytes) !== lfhCrc) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      "CRC-32 mismatch on mimetype entry",
      { path: "mimetype" },
    );
  }
}

interface EocdInfo {
  eocdOffset: number;
  cdOffset: number;
  cdSize: number;
  totalEntries: number;
  zip64EocdOffset?: number;
}

async function locateEocd(source: RandomAccessSource): Promise<{ eocd: EocdInfo; tailStart: number; tailBytes: Uint8Array }> {
  if (source.size < 22) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Archive smaller than minimum ZIP EOCD size");
  }

  const tailWindow = Math.min(source.size, 65535 + 22);
  const tailStart = source.size - tailWindow;
  const tailBytes = await source.readRange(tailStart, source.size);
  const tv = new DataView(tailBytes.buffer, tailBytes.byteOffset, tailBytes.byteLength);

  let relEocd = -1;
  for (let i = tailBytes.byteLength - 22; i >= 0; i--) {
    if (tv.getUint32(i, true) === SIG_EOCD) {
      const commentLen = tv.getUint16(i + 20, true);
      if (i + 22 + commentLen === tailBytes.byteLength) {
        relEocd = i;
        break;
      }
    }
  }

  if (relEocd < 0) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "ZIP End of Central Directory (EOCD) not found");
  }

  const eocdOffset = tailStart + relEocd;
  const diskNum = tv.getUint16(relEocd + 4, true);
  const cdDisk = tv.getUint16(relEocd + 6, true);
  const entriesOnDisk = tv.getUint16(relEocd + 8, true);
  let totalEntries = tv.getUint16(relEocd + 10, true);
  let cdSize = tv.getUint32(relEocd + 12, true);
  let cdOffset = tv.getUint32(relEocd + 16, true);

  const hasZip64Sentinel =
    diskNum === MAX_UINT16 ||
    cdDisk === MAX_UINT16 ||
    entriesOnDisk === MAX_UINT16 ||
    totalEntries === MAX_UINT16 ||
    cdSize === MAX_UINT32 ||
    cdOffset === MAX_UINT32;

  let zip64EocdOffset: number | undefined;

  if (eocdOffset >= 20) {
    const locStart = eocdOffset - 20;
    const locBytes =
      locStart >= tailStart
        ? tailBytes.subarray(locStart - tailStart, locStart - tailStart + 20)
        : await source.readRange(locStart, eocdOffset);
    const lv = new DataView(locBytes.buffer, locBytes.byteOffset, locBytes.byteLength);

    if (lv.getUint32(0, true) === SIG_ZIP64_LOCATOR) {
      const z64Disk = lv.getUint32(4, true);
      const totalDisks = lv.getUint32(16, true);
      if (z64Disk !== 0 || totalDisks > 1) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          "Multi-disk ZIP64 archives are not supported",
        );
      }
      zip64EocdOffset = u64ToSafeNumber(lv.getBigUint64(8, true), "zip64EocdOffset");
      if (zip64EocdOffset + 56 > locStart) {
        throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "ZIP64 EOCD record out of bounds");
      }

      const z64Bytes =
        zip64EocdOffset >= tailStart
          ? tailBytes.subarray(zip64EocdOffset - tailStart, zip64EocdOffset - tailStart + 56)
          : await source.readRange(zip64EocdOffset, zip64EocdOffset + 56);
      const zv = new DataView(z64Bytes.buffer, z64Bytes.byteOffset, z64Bytes.byteLength);

      if (zv.getUint32(0, true) !== SIG_ZIP64_EOCD) {
        throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid ZIP64 EOCD record signature");
      }
      const z64DiskNum = zv.getUint32(16, true);
      const z64CdDisk = zv.getUint32(20, true);
      if (z64DiskNum !== 0 || z64CdDisk !== 0) {
        throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Multi-disk ZIP64 archives are not supported");
      }
      totalEntries = u64ToSafeNumber(zv.getBigUint64(32, true), "totalEntries");
      cdSize = u64ToSafeNumber(zv.getBigUint64(40, true), "cdSize");
      cdOffset = u64ToSafeNumber(zv.getBigUint64(48, true), "cdOffset");
    } else if (hasZip64Sentinel) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        "EOCD has ZIP64 sentinel values without a valid ZIP64 EOCD Locator",
      );
    }
  } else if (hasZip64Sentinel) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid ZIP64 sentinel in truncated archive");
  }

  if (!hasZip64Sentinel && (diskNum !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries)) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Multi-disk ZIP archives are not supported");
  }

  const cdBoundary = zip64EocdOffset ?? eocdOffset;
  if (cdOffset + cdSize > cdBoundary) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Central Directory extends past EOCD");
  }

  return {
    eocd: { eocdOffset, cdOffset, cdSize, totalEntries, zip64EocdOffset },
    tailStart,
    tailBytes,
  };
}

interface CentralDirEntryMeta {
  path: string;
  versionMadeBy: number;
  gpbf: number;
  method: number;
  dosTime: number;
  dosDate: number;
  crc: number;
  compSize: number;
  uncompSize: number;
  localHeaderOffset: number;
  externalAttrs: number;
}

function parseCentralDirectory(
  cdBytes: Uint8Array,
  totalEntries: number,
  limits: ParserLimits,
): CentralDirEntryMeta[] {
  if (totalEntries > limits.maxEntries) {
    throw new AuditumError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `Archive entry count (${totalEntries}) exceeds limit (${limits.maxEntries})`,
    );
  }

  const view = new DataView(cdBytes.buffer, cdBytes.byteOffset, cdBytes.byteLength);
  const result: CentralDirEntryMeta[] = [];
  const seenPaths = new Set<string>();
  let pos = 0;

  let metadataUncompTotal = 0;
  let tailCompressedTotal = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > cdBytes.byteLength) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated Central Directory entry");
    }
    if (view.getUint32(pos, true) !== SIG_CDH) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid Central Directory header signature");
    }

    const versionMadeBy = view.getUint16(pos + 4, true);
    const gpbf = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const dosTime = view.getUint16(pos + 12, true);
    const dosDate = view.getUint16(pos + 14, true);
    const crc = view.getUint32(pos + 16, true);
    let compSize = view.getUint32(pos + 20, true);
    let uncompSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    let diskStart = view.getUint16(pos + 34, true);
    const externalAttrs = view.getUint32(pos + 38, true);
    let localHeaderOffset = view.getUint32(pos + 42, true);

    const headerEnd = pos + 46 + nameLen + extraLen + commentLen;
    if (headerEnd > cdBytes.byteLength) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Central Directory entry extends past CD bounds");
    }

    const nameBytes = cdBytes.subarray(pos + 46, pos + 46 + nameLen);
    const extraBytes = cdBytes.subarray(pos + 46 + nameLen, pos + 46 + nameLen + extraLen);

    // Parse ZIP64 extra field if any sentinel appears
    if (
      uncompSize === MAX_UINT32 ||
      compSize === MAX_UINT32 ||
      localHeaderOffset === MAX_UINT32 ||
      diskStart === MAX_UINT16
    ) {
      const z64 = parseZip64Extra(extraBytes, {
        needUncomp: uncompSize === MAX_UINT32,
        needComp: compSize === MAX_UINT32,
        needOffset: localHeaderOffset === MAX_UINT32,
        needDisk: diskStart === MAX_UINT16,
      });
      if (z64.uncompSize !== undefined) uncompSize = z64.uncompSize;
      if (z64.compSize !== undefined) compSize = z64.compSize;
      if (z64.localHeaderOffset !== undefined) localHeaderOffset = z64.localHeaderOffset;
      if (z64.diskStart !== undefined) diskStart = z64.diskStart;
    }

    if (diskStart !== 0) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Multi-disk archive entry is not supported");
    }

    // Validate path safety BEFORE duplicate/other checks so neg-07 always yields AUDITUM_E_UNSAFE_PATH
    const path = validateArchivePath(nameBytes, limits.maxPathBytes);

    if (seenPaths.has(path)) {
      throw new AuditumError(
        AUDITUM_ERRORS.DUPLICATE_ENTRY,
        `Duplicate normalized archive path "${path}"`,
        { path },
      );
    }
    seenPaths.add(path);

    // Reject encrypted entries
    if ((gpbf & 0x0001) !== 0 || (gpbf & 0x0040) !== 0) {
      throw new AuditumError(
        AUDITUM_ERRORS.ENCRYPTED_ENTRY,
        `Encrypted archive entry "${path}" is forbidden`,
        { path },
      );
    }

    // Reject Unix symlinks and special files (FIFO, char dev, block dev, socket)
    const hostOS = versionMadeBy >> 8;
    if (hostOS === 3 || hostOS === 19) {
      const fileType = (externalAttrs >>> 16) & 0o170000;
      if (
        fileType === 0o120000 || // S_IFLNK
        fileType === 0o010000 || // S_IFIFO
        fileType === 0o020000 || // S_IFCHR
        fileType === 0o060000 || // S_IFBLK
        fileType === 0o140000 // S_IFSOCK
      ) {
        throw new AuditumError(
          AUDITUM_ERRORS.SYMLINK_ENTRY,
          `Symlink or special file entry "${path}" (mode 0o${fileType.toString(8)}) is forbidden`,
          { path },
        );
      }
    }

    // Check first entry is mimetype
    if (i === 0) {
      if (path !== "mimetype" || localHeaderOffset !== 0) {
        throw new AuditumError(
          AUDITUM_ERRORS.MIMETYPE_MISSING,
          "First Central Directory entry MUST be \"mimetype\" at offset 0",
          { path },
        );
      }
      if (method !== 0) {
        throw new AuditumError(
          AUDITUM_ERRORS.MIMETYPE_COMPRESSED,
          `mimetype entry MUST be STORED (method 0), found method ${method}`,
          { path },
        );
      }
    }

    // Allowed compression methods: ONLY 0 (STORED) and 8 (DEFLATE)
    if (method !== 0 && method !== 8) {
      throw new AuditumError(
        AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
        `Entry "${path}" uses unsupported ZIP compression method ${method}; only 0 (STORED) and 8 (DEFLATE) are allowed`,
        { path, details: { method } },
      );
    }

    // Embedded media MUST be STORED (method 0)
    if (path.startsWith("media/") && method !== 0) {
      throw new AuditumError(
        AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
        `Media entry "${path}" MUST use Method 0 (STORED), found method ${method}`,
        { path, details: { method } },
      );
    }

    // Zip-bomb ratio preflight on DEFLATE entries
    if (method === 8) {
      if (compSize === 0 && uncompSize > 0) {
        throw new AuditumError(
          AUDITUM_ERRORS.LIMIT_EXCEEDED,
          `Entry "${path}" has invalid DEFLATE ratio (${uncompSize}/0)`,
          { path },
        );
      }
      if (compSize > 0 && uncompSize / compSize > limits.maxDeflateRatio) {
        throw new AuditumError(
          AUDITUM_ERRORS.LIMIT_EXCEEDED,
          `Entry "${path}" exceeds maximum DEFLATE expansion ratio ${limits.maxDeflateRatio}:1`,
          { path, details: { compressedSize: compSize, uncompressedSize: uncompSize } },
        );
      }
    }

    // Single JSON entry size bound
    const isJsonMetadata =
      path === "manifest.json" ||
      path.startsWith("layers/") ||
      path.startsWith("disclosures/") ||
      path.startsWith("signatures/");
    if (isJsonMetadata && uncompSize > limits.maxJsonEntryBytes) {
      throw new AuditumError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `JSON entry "${path}" (${uncompSize} bytes) exceeds limit (${limits.maxJsonEntryBytes} bytes)`,
        { path },
      );
    }

    // Combined tail size cap (AUDITUM.md + manifest.json <= 1 MiB)
    if (path === "AUDITUM.md" || path === "manifest.json") {
      tailCompressedTotal += compSize;
      if (tailCompressedTotal > limits.maxTailCompressedBytes) {
        throw new AuditumError(
          AUDITUM_ERRORS.LIMIT_EXCEEDED,
          `Combined compressed tail size (${tailCompressedTotal} bytes) exceeds limit (${limits.maxTailCompressedBytes} bytes)`,
          { path },
        );
      }
    }

    // Total non-media metadata byte bound
    if (!path.startsWith("media/")) {
      metadataUncompTotal += uncompSize;
      if (metadataUncompTotal > limits.maxMetadataBytes) {
        throw new AuditumError(
          AUDITUM_ERRORS.LIMIT_EXCEEDED,
          `Total uncompressed metadata size (${metadataUncompTotal} bytes) exceeds limit (${limits.maxMetadataBytes} bytes)`,
          { path },
        );
      }
    }

    result.push({
      path,
      versionMadeBy,
      gpbf,
      method,
      dosTime,
      dosDate,
      crc,
      compSize,
      uncompSize,
      localHeaderOffset,
      externalAttrs,
    });

    pos = headerEnd;
  }

  return result;
}

function parseZip64Extra(
  extraBytes: Uint8Array,
  flags: { needUncomp: boolean; needComp: boolean; needOffset: boolean; needDisk: boolean },
): { uncompSize?: number; compSize?: number; localHeaderOffset?: number; diskStart?: number } {
  const view = new DataView(extraBytes.buffer, extraBytes.byteOffset, extraBytes.byteLength);
  let pos = 0;
  while (pos + 4 <= extraBytes.byteLength) {
    const headerId = view.getUint16(pos, true);
    const dataSize = view.getUint16(pos + 2, true);
    pos += 4;
    if (pos + dataSize > extraBytes.byteLength) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated ZIP extra field");
    }
    if (headerId === EXTRA_ZIP64) {
      let cur = pos;
      const end = pos + dataSize;
      const out: {
        uncompSize?: number;
        compSize?: number;
        localHeaderOffset?: number;
        diskStart?: number;
      } = {};
      if (flags.needUncomp) {
        if (cur + 8 > end) {
          throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated ZIP64 uncompressed size");
        }
        out.uncompSize = u64ToSafeNumber(view.getBigUint64(cur, true), "uncompSize");
        cur += 8;
      }
      if (flags.needComp) {
        if (cur + 8 > end) {
          throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated ZIP64 compressed size");
        }
        out.compSize = u64ToSafeNumber(view.getBigUint64(cur, true), "compSize");
        cur += 8;
      }
      if (flags.needOffset) {
        if (cur + 8 > end) {
          throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated ZIP64 localHeaderOffset");
        }
        out.localHeaderOffset = u64ToSafeNumber(view.getBigUint64(cur, true), "localHeaderOffset");
        cur += 8;
      }
      if (flags.needDisk) {
        if (cur + 4 > end) {
          throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated ZIP64 diskStart");
        }
        out.diskStart = view.getUint32(cur, true);
      }
      return out;
    }
    pos += dataSize;
  }
  throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Missing required ZIP64 extra field");
}

function u64ToSafeNumber(val: bigint, label: string): number {
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new AuditumError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `ZIP64 field "${label}" exceeds JavaScript safe integer range`,
    );
  }
  return Number(val);
}

/**
 * Strictly parse, preflight, and extract a packed `.auditum` OCF-ZIP64 archive from bytes.
 */
export async function readZipArchive(
  input: Uint8Array | ArrayBuffer,
  limits?: Partial<ParserLimits>,
): Promise<ParsedZipArchive> {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  const resolvedLimits: ParserLimits = { ...DEFAULT_PARSER_LIMITS, ...limits };

  // 1. Verify offset 0 magic bytes and Entry #1 mimetype
  verifyMimetypeHeader(bytes.subarray(0, Math.min(bytes.byteLength, 128)));

  // 2. Locate EOCD (+ ZIP64 EOCD) and read Central Directory
  const source = createSource(bytes);
  const { eocd } = await locateEocd(source);
  const cdBytes = bytes.subarray(eocd.cdOffset, eocd.cdOffset + eocd.cdSize);
  const cdEntries = parseCentralDirectory(cdBytes, eocd.totalEntries, resolvedLimits);

  // 3. Validate every Local File Header and extract entries safely
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = new Map<string, Uint8Array>();
  const records = new Map<string, ZipEntryRecord>();
  const entryOrder: string[] = [];

  for (const cd of cdEntries) {
    if (cd.localHeaderOffset + 30 > eocd.cdOffset) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Local File Header for "${cd.path}" extends past Central Directory`,
        { path: cd.path },
      );
    }

    if (view.getUint32(cd.localHeaderOffset, true) !== SIG_LFH) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Invalid Local File Header signature for "${cd.path}"`,
        { path: cd.path },
      );
    }

    const lfhNameLen = view.getUint16(cd.localHeaderOffset + 26, true);
    const lfhExtraLen = view.getUint16(cd.localHeaderOffset + 28, true);
    const lfhMethod = view.getUint16(cd.localHeaderOffset + 8, true);

    if (lfhMethod !== cd.method) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Compression method mismatch between LFH (${lfhMethod}) and CD (${cd.method}) for "${cd.path}"`,
        { path: cd.path },
      );
    }

    const lfhNameStart = cd.localHeaderOffset + 30;
    const lfhNameEnd = lfhNameStart + lfhNameLen;
    if (lfhNameEnd + lfhExtraLen > eocd.cdOffset) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Local File Header fields for "${cd.path}" exceed archive bounds`,
        { path: cd.path },
      );
    }

    const lfhNameBytes = bytes.subarray(lfhNameStart, lfhNameEnd);
    const lfhPath = validateArchivePath(lfhNameBytes, resolvedLimits.maxPathBytes);
    if (lfhPath !== cd.path) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Filename mismatch between Local File Header ("${lfhPath}") and Central Directory ("${cd.path}")`,
        { path: cd.path },
      );
    }

    const dataStart = lfhNameEnd + lfhExtraLen;
    const dataEnd = dataStart + cd.compSize;
    if (dataEnd > eocd.cdOffset) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Compressed payload for "${cd.path}" extends past Central Directory`,
        { path: cd.path },
      );
    }

    const rawComp = bytes.subarray(dataStart, dataEnd);
    let payload: Uint8Array;
    if (cd.method === 0) {
      if (cd.compSize !== cd.uncompSize) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          `STORED entry "${cd.path}" has mismatched compressed/uncompressed sizes`,
          { path: cd.path },
        );
      }
      payload = rawComp;
    } else {
      const maxOut =
        cd.path.startsWith("layers/") ||
        cd.path.startsWith("disclosures/") ||
        cd.path.startsWith("signatures/") ||
        cd.path === "manifest.json"
          ? resolvedLimits.maxJsonEntryBytes
          : resolvedLimits.maxMetadataBytes;
      payload = await inflateRaw(rawComp, {
        maxOutputBytes: maxOut,
        expectedUncompressedSize: cd.uncompSize,
        path: cd.path,
      });
    }

    const actualCrc = crc32(payload);
    if (actualCrc !== cd.crc) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `CRC-32 mismatch for "${cd.path}": expected 0x${cd.crc.toString(16)}, got 0x${actualCrc.toString(16)}`,
        { path: cd.path },
      );
    }

    entries.set(cd.path, payload);
    entryOrder.push(cd.path);
    records.set(cd.path, {
      path: cd.path,
      compressionMethod: cd.method,
      compressedSize: cd.compSize,
      uncompressedSize: cd.uncompSize,
      crc32: cd.crc,
      localHeaderOffset: cd.localHeaderOffset,
      dataStart,
      dataEnd,
      aligned64: dataStart % 64 === 0,
      gpbf: cd.gpbf,
      dosTime: cd.dosTime,
      dosDate: cd.dosDate,
    });
  }

  return {
    entries,
    records,
    entryOrder,
    eocdOffset: eocd.eocdOffset,
    cdOffset: eocd.cdOffset,
    cdSize: eocd.cdSize,
  };
}

/**
 * Zero-copy browser & Node media slice locator (spec §8 Mode 1).
 *
 * When given a `Blob` (or browser `File` on `file://`), reads ONLY the 65-byte magic header,
 * tail EOCD + Central Directory, target media's 30-byte Local File Header, and `manifest.json` —
 * NEVER reading audio payload bytes into RAM.
 */
export async function locateMediaSlice(
  archive: Uint8Array | ArrayBuffer | Blob,
  mediaSha256: string,
  limits?: Partial<ParserLimits>,
): Promise<MediaSlice> {
  const normalizedHex = mediaSha256.startsWith("sha256:")
    ? mediaSha256.slice(7).toLowerCase()
    : mediaSha256.toLowerCase();

  if (!/^[0-9a-f]{64}$/.test(normalizedHex)) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_MEDIA,
      `Invalid media SHA-256 hex digest "${mediaSha256}"`,
    );
  }

  const resolvedLimits: ParserLimits = { ...DEFAULT_PARSER_LIMITS, ...limits };
  const source = createSource(archive);

  // 1. Read only the first 65 bytes to validate magic header
  const headBytes = await source.readRange(0, Math.min(source.size, 65));
  verifyMimetypeHeader(headBytes);

  // 2. Read tail EOCD and Central Directory
  const { eocd, tailStart, tailBytes } = await locateEocd(source);
  const cdBytes =
    eocd.cdOffset >= tailStart
      ? tailBytes.subarray(eocd.cdOffset - tailStart, eocd.cdOffset - tailStart + eocd.cdSize)
      : await source.readRange(eocd.cdOffset, eocd.cdOffset + eocd.cdSize);
  const cdEntries = parseCentralDirectory(cdBytes, eocd.totalEntries, resolvedLimits);

  // 3. Find matching STORED media entry
  const prefix = `media/sha256/${normalizedHex}.`;
  const mediaCd = cdEntries.find((entry) => entry.path.startsWith(prefix));
  if (mediaCd === undefined) {
    throw new AuditumError(
      AUDITUM_ERRORS.MEDIA_NOT_FOUND,
      `Embedded media entry for sha256:${normalizedHex} not found in archive`,
    );
  }
  if (mediaCd.method !== 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
      `Media entry "${mediaCd.path}" MUST be Method 0 (STORED) for zero-copy playback`,
      { path: mediaCd.path },
    );
  }

  // 4. Read ONLY the media entry's Local File Header to compute exact payload offset
  const lfhBytes = await source.readRange(mediaCd.localHeaderOffset, mediaCd.localHeaderOffset + 30);
  if (lfhBytes.byteLength < 30) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Truncated media Local File Header", {
      path: mediaCd.path,
    });
  }
  const lv = new DataView(lfhBytes.buffer, lfhBytes.byteOffset, lfhBytes.byteLength);
  if (lv.getUint32(0, true) !== SIG_LFH) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid media Local File Header signature", {
      path: mediaCd.path,
    });
  }
  const lfhNameLen = lv.getUint16(26, true);
  const lfhExtraLen = lv.getUint16(28, true);
  const dataStart = mediaCd.localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
  const dataEnd = dataStart + mediaCd.uncompSize;
  if (dataEnd > eocd.cdOffset) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Media payload extends past Central Directory", {
      path: mediaCd.path,
    });
  }

  // 5. Read manifest.json to determine authoritative MIME type (with extension fallback)
  let mimeType = inferMimeFromPath(mediaCd.path);
  const manifestCd = cdEntries.find((entry) => entry.path === "manifest.json");
  if (manifestCd !== undefined) {
    const mlfh = await source.readRange(
      manifestCd.localHeaderOffset,
      manifestCd.localHeaderOffset + 30,
    );
    if (mlfh.byteLength === 30) {
      const mv = new DataView(mlfh.buffer, mlfh.byteOffset, mlfh.byteLength);
      if (mv.getUint32(0, true) === SIG_LFH) {
        const mStart =
          manifestCd.localHeaderOffset + 30 + mv.getUint16(26, true) + mv.getUint16(28, true);
        const mComp =
          mStart >= tailStart
            ? tailBytes.subarray(mStart - tailStart, mStart - tailStart + manifestCd.compSize)
            : await source.readRange(mStart, mStart + manifestCd.compSize);
        const mRaw =
          manifestCd.method === 8
            ? await inflateRaw(mComp, {
                maxOutputBytes: resolvedLimits.maxJsonEntryBytes,
                expectedUncompressedSize: manifestCd.uncompSize,
                path: "manifest.json",
              })
            : mComp;
        try {
          const manifestObj = JSON.parse(utf8DecoderFatal.decode(mRaw)) as {
            media?: Array<{ sha256?: string; mime?: string; path?: string }>;
            entries?: Record<string, { media_type?: string }>;
          };
          const mediaItem = manifestObj.media?.find(
            (m) => m.sha256 === normalizedHex || m.path === mediaCd.path,
          );
          if (typeof mediaItem?.mime === "string" && mediaItem.mime.length > 0) {
            mimeType = mediaItem.mime;
          } else {
            const entryMeta = manifestObj.entries?.[mediaCd.path];
            if (typeof entryMeta?.media_type === "string" && entryMeta.media_type.length > 0) {
              mimeType = entryMeta.media_type;
            }
          }
        } catch {
          // Keep inferred MIME type if manifest JSON cannot be parsed here
        }
      }
    }
  }

  return {
    dataStart,
    dataEnd,
    byteLength: dataEnd - dataStart,
    mimeType,
    path: mediaCd.path,
    sha256: normalizedHex,
    aligned64: dataStart % 64 === 0,
  };
}

/**
 * Zero-copy browser local playback helper: returns a `Blob` view over the exact
 * STORED audio byte range inside a local `.auditum` File/Blob, ready for
 * `URL.createObjectURL()` without a Service Worker (works on `file://`).
 */
export function sliceMediaBlob(
  blob: Blob,
  slice: Pick<MediaSlice, "dataStart" | "dataEnd" | "mimeType">,
): Blob {
  return blob.slice(slice.dataStart, slice.dataEnd, slice.mimeType);
}

function inferMimeFromPath(path: string): string {
  const dot = path.lastIndexOf(".");
  const ext = dot >= 0 ? path.slice(dot + 1).toLowerCase() : "";
  switch (ext) {
    case "wav":
      return "audio/wav";
    case "flac":
      return "audio/flac";
    case "opus":
      return "audio/opus";
    case "ogg":
      return "audio/ogg";
    case "mp3":
      return "audio/mpeg";
    case "m4a":
    case "mp4":
      return "audio/mp4";
    case "aac":
      return "audio/aac";
    case "aiff":
    case "aif":
      return "audio/aiff";
    case "webm":
      return "audio/webm";
    default:
      return "application/octet-stream";
  }
}

function isPureAscii(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i++) {
    if ((bytes[i]! & 0x80) !== 0) return false;
  }
  return true;
}

function concatUint8Arrays(chunks: Uint8Array[], totalLength: number): Uint8Array {
  const out = new Uint8Array(totalLength);
  let pos = 0;
  for (const chunk of chunks) {
    out.set(chunk, pos);
    pos += chunk.byteLength;
  }
  return out;
}
