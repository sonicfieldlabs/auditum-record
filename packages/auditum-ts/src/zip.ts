/**
 * Strict zero-dependency OCF-ZIP64 reader, deterministic writer, and zero-copy
 * Browser/Node media slice locator for Auditum Record (auditum/1).
 *
 * Uses only Web Standards APIs: CompressionStream / DecompressionStream ("deflate-raw"),
 * TextEncoder / TextDecoder, DataView, Uint8Array, and Blob.slice().
 */

import { AUDITUM_ERRORS, AuditumError, type AuditumErrorCode } from "./errors.ts";
import { bytesEqual, toOwnedBuffer, verifyCanonicalJcsBytes } from "./jcs.ts";
import { DEFAULT_PARSER_LIMITS } from "./types.ts";
import type { MediaSlice, ParserLimits, ZipEntryRecord } from "./types.ts";

export const AUDITUM_MIMETYPE = "application/vnd.auditum+zip";
const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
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

  if (path.length === 0 || /[\ud800-\udfff]/u.test(path)) {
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
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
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
  limits?: Partial<ParserLimits>;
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

export function defaultCompressionForPath(path: string): "stored" | "deflate" {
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
  const limits = resolveLimits(options?.limits);
  limit(
    (Array.isArray(inputEntries) ? inputEntries.length : inputEntries.size) <= limits.maxEntries,
  );
  const rawList: ZipWriteEntry[] = Array.isArray(inputEntries)
    ? [...inputEntries]
    : [...inputEntries.entries()].map(([path, data]) => ({ path, data }));

  // Ensure mimetype exists unless caller explicitly supplied it
  let hasMimetype = false;
  const seen = new Set<string>();
  for (const entry of rawList) {
    validateArchivePath(entry.path, limits.maxPathBytes);
    if (seen.has(entry.path)) {
      throw new AuditumError(
        AUDITUM_ERRORS.DUPLICATE_ENTRY,
        `Duplicate archive entry "${entry.path}"`,
        { path: entry.path },
      );
    }
    seen.add(entry.path);
    if (entry.path === "mimetype") {
      check(bytesEqual(entry.data, MIMETYPE_BODY_BYTES), E.MIMETYPE_MISSING);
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

  check(seen.has("manifest.json"), E.MANIFEST_MISSING);
  const ordered = [...rawList].sort((a, b) => {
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

  checkLogicalLimits(ordered, limits);
  let tailBytes = 0;
  const localParts: Uint8Array[] = [];
  const prepared: PreparedEntry[] = [];
  let offset = 0;
  const forceZip64 = options?.forceZip64 === true;

  for (const entry of ordered) {
    const nameBytes = utf8Encoder.encode(entry.path);
    const isMimetype = entry.path === "mimetype";
    const isMedia = entry.path.startsWith("media/");

    const desiredCompression = isMimetype
      ? (entry.compression ?? "stored")
      : isMedia
        ? (entry.compression ?? "stored")
        : (entry.compression ?? defaultCompressionForPath(entry.path));

    let method = desiredCompression === "deflate" ? 8 : 0;
    const sec = getCanonicalSectionRank(entry.path);
    check(
      [2, 7].includes(sec) || desiredCompression === defaultCompressionForPath(entry.path),
      E.UNSUPPORTED_COMPRESSION,
    );
    const uncompSize = entry.data.byteLength;
    const crc = crc32(entry.data);
    let compBytes = method === 8 ? await deflateRaw(entry.data) : entry.data;
    if (
      entry.compression === undefined &&
      (sec === 2 || sec === 7) &&
      uncompSize > compBytes.byteLength * limits.maxDeflateRatio
    ) {
      method = 0;
      compBytes = entry.data;
    }
    const compSize = compBytes.byteLength;
    if (method === 8) limit(uncompSize <= compSize * limits.maxDeflateRatio);
    if (sec >= 8) tailBytes += compSize;
    check(tailBytes <= limits.maxTailCompressedBytes, E.TAIL_TOO_LARGE);

    // Set UTF-8 flag bit 11 ONLY for non-ASCII filenames (never on mimetype per §2.3)
    const isAscii = isPureAscii(nameBytes);
    const gpbf = isMimetype ? 0x0000 : isAscii ? 0x0000 : 0x0800;

    const needsZip64Sizes =
      !isMimetype && (forceZip64 || compSize >= MAX_UINT32 || uncompSize >= MAX_UINT32);
    const needsZip64Offset = !isMimetype && (forceZip64 || offset >= MAX_UINT32);

    // Preserve a negative alignment claim even at a naturally aligned offset.
    // The optional LFH sizes block can be switched independently of the CD.
    let localWide = needsZip64Sizes;
    if (
      isMedia &&
      entry.align64 === false &&
      Math.max(uncompSize, compSize) < MAX_UINT32 &&
      (offset + 30 + nameBytes.byteLength + (localWide ? 20 : 0)) % 64 === 0
    )
      localWide = !localWide;
    let lfhZip64Extra = new Uint8Array(0);
    if (localWide) {
      lfhZip64Extra = new Uint8Array(20);
      const v = new DataView(lfhZip64Extra.buffer);
      v.setUint16(0, EXTRA_ZIP64, true);
      v.setUint16(2, 16, true);
      v.setBigUint64(4, BigInt(uncompSize), true);
      v.setBigUint64(12, BigInt(compSize), true);
    }

    // Build alignment extra field for STORED media entries (spec §3.2)
    let extraField: Uint8Array;
    if (isMedia && method === 0 && (entry.align64 ?? true)) {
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

    const versionNeeded = localWide || needsZip64Sizes || needsZip64Offset ? 45 : 20;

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
    lv.setUint32(18, localWide ? MAX_UINT32 : compSize, true);
    lv.setUint32(22, localWide ? MAX_UINT32 : uncompSize, true);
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
  limit(
    prepared.reduce((n, r) => n + 46 + r.nameBytes.length + r.cdZip64Extra.length, 0) <=
      limits.maxDirectoryBytes,
  );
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
    forceZip64 ||
    prepared.some((e) => e.versionNeeded === 45) ||
    entryCount >= MAX_UINT16 ||
    cdSize >= MAX_UINT32 ||
    cdOffset >= MAX_UINT32;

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

  limit(offset <= limits.maxMemoryBytes && cdSize <= limits.maxDirectoryBytes);
  return concatUint8Arrays([...localParts, ...cdParts, ...tailParts], offset);
}

export interface RandomAccessSource {
  readonly size: number;
  readRange(start: number, end: number): Promise<Uint8Array>;
}

export type ArchiveInput = Uint8Array | ArrayBuffer | Blob | RandomAccessSource;

function isRandomAccessSource(input: ArchiveInput): input is RandomAccessSource {
  return (
    !(input instanceof Uint8Array) &&
    !(input instanceof ArrayBuffer) &&
    !(input instanceof Blob) &&
    typeof input === "object" &&
    input !== null &&
    typeof input.size === "number" &&
    typeof input.readRange === "function"
  );
}

function createSource(input: ArchiveInput): RandomAccessSource {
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
  if (isRandomAccessSource(input)) {
    if (!Number.isSafeInteger(input.size) || input.size < 0) {
      throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid random-access source size");
    }
    return {
      size: input.size,
      async readRange(start: number, end: number): Promise<Uint8Array> {
        const clampedStart = Math.max(0, Math.min(input.size, start));
        const clampedEnd = Math.max(clampedStart, Math.min(input.size, end));
        const expected = clampedEnd - clampedStart;
        if (expected === 0) {
          return new Uint8Array(0);
        }
        const chunk = await input.readRange(clampedStart, clampedEnd);
        if (!(chunk instanceof Uint8Array) || chunk.byteLength !== expected) {
          throw new AuditumError(
            AUDITUM_ERRORS.INVALID_ZIP,
            `Range read returned ${chunk instanceof Uint8Array ? chunk.byteLength : "invalid"} bytes, expected ${expected}`,
          );
        }
        return chunk;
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
      'First ZIP entry MUST be named "mimetype" at fixed offset 30',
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

  if (
    compSize !== MIMETYPE_BODY_BYTES.byteLength ||
    uncompSize !== MIMETYPE_BODY_BYTES.byteLength
  ) {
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
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "CRC-32 mismatch on mimetype entry", {
      path: "mimetype",
    });
  }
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

const E = AUDITUM_ERRORS;
function check(ok: unknown, code: AuditumErrorCode = E.INVALID_ZIP): asserts ok {
  if (!ok) throw new AuditumError(code, "Invalid archive structure or entry");
}
function limit(ok: boolean) {
  check(ok, E.LIMIT_EXCEEDED);
}
export function resolveLimits(overrides?: Partial<ParserLimits>) {
  const limits = { ...DEFAULT_PARSER_LIMITS, ...overrides };
  for (const [key, v] of Object.entries(limits))
    limit(v >= 0 && Number.isFinite(v) && (key === "maxDeflateRatio" || Number.isSafeInteger(v)));
  limits.maxTailCompressedBytes = Math.min(1048576, limits.maxTailCompressedBytes);
  return limits;
}
export function checkLogicalLimits(list: ZipWriteEntry[], limits: ParserLimits) {
  limit(list.length <= limits.maxEntries);
  let media = 0,
    metadata = 0;
  for (const { path, data } of list) {
    const size = data.byteLength;
    if (path.startsWith("media/")) media += size;
    else metadata += size;
    if ([4, 5, 6, 9].includes(getCanonicalSectionRank(path)))
      limit(size <= limits.maxJsonEntryBytes);
  }
  limit(
    media <= limits.maxMediaBytes &&
      metadata <= limits.maxMetadataBytes &&
      media + metadata <= limits.maxMemoryBytes,
  );
}
function view(b: Uint8Array) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  return {
    u16: (p: number) => v.getUint16(p, true),
    u32: (p: number) => v.getUint32(p, true),
    u64: (p: number) => {
      const n = Number(v.getBigUint64(p, true));
      check(Number.isSafeInteger(n));
      return n;
    },
  };
}
function resolve(extra: Uint8Array, fields: number[]) {
  const n = fields.filter((x) => x === MAX_UINT32).length;
  if (!n) return extra;
  const v = view(extra);
  check(extra.length >= 4 + 8 * n && v.u16(0) === 1 && v.u16(2) === n * 8);
  let i = 4;
  for (const [j, value] of fields.entries())
    if (value === MAX_UINT32) {
      fields[j] = v.u64(i);
      i += 8;
    }
  return extra.subarray(i);
}
async function payload(source: RandomAccessSource, r: ZipEntryRecord, l: ParserLimits) {
  limit(r.compressedSize <= l.maxMemoryBytes && r.uncompressedSize <= l.maxMemoryBytes);
  const b = await source.readRange(r.dataStart, r.dataEnd);
  check(b.length === r.compressedSize);
  const raw =
    r.compressionMethod === 0
      ? Uint8Array.from(b)
      : await inflateRaw(b, {
          expectedUncompressedSize: r.uncompressedSize,
          maxOutputBytes: l.maxMetadataBytes,
          path: r.path,
        });
  check(crc32(raw) === r.crc32);
  return raw;
}

// All byte consumers use the same index preflight before fetching a payload.
async function index(source: RandomAccessSource, l: ParserLimits, playback = false) {
  const read = async (start: number, n: number) => {
    check(start >= 0 && start + n <= source.size && Number.isSafeInteger(start + n));
    limit(n <= l.maxMemoryBytes);
    const b = await source.readRange(start, start + n);
    check(b.length === n);
    return b;
  };
  const eocdOffset = source.size - 22;
  verifyMimetypeHeader(await read(0, 65));
  const e = view(await read(eocdOffset, 22));
  check(e.u32(0) === SIG_EOCD && !e.u32(4) && !e.u16(20));
  let n = e.u16(8),
    count = e.u16(10),
    cdSize = e.u32(12),
    cdOffset = e.u32(16),
    end = eocdOffset;
  const wide =
    cdOffset + cdSize !== end ||
    n === 65535 ||
    count === 65535 ||
    cdSize === MAX_UINT32 ||
    cdOffset === MAX_UINT32;
  if (wide) {
    end -= 76;
    const z = view(await read(end, 76));
    check(z.u32(56) === SIG_ZIP64_LOCATOR && !z.u32(60) && z.u64(64) === end && z.u32(72) === 1);
    check(
      z.u32(0) === SIG_ZIP64_EOCD &&
        z.u64(4) === 44 &&
        z.u16(14) === 45 &&
        !z.u32(16) &&
        !z.u32(20),
    );
    check(
      [65535, z.u64(24)].includes(n) &&
        [65535, z.u64(32)].includes(count) &&
        [MAX_UINT32, z.u64(40)].includes(cdSize) &&
        [MAX_UINT32, z.u64(48)].includes(cdOffset),
    );
    n = z.u64(24);
    count = z.u64(32);
    cdSize = z.u64(40);
    cdOffset = z.u64(48);
  }
  check(n === count && count > 0 && cdOffset + cdSize === end);
  limit(
    count <= l.maxEntries && cdSize <= Math.min(l.maxDirectoryBytes, count * (74 + l.maxPathBytes)),
  );
  const cd = await read(cdOffset, cdSize),
    v = view(cd);
  const records = new Map<string, ZipEntryRecord>();
  let p = 0,
    next = 0,
    metadata = 0,
    media = 0,
    tail = 0;
  for (let i = 0; i < count; i++) {
    check(p + 46 <= cdSize && v.u32(p) === SIG_CDH && !v.u16(p + 32) && !v.u16(p + 34));
    const version = v.u16(p + 6),
      flags = v.u16(p + 8),
      method = v.u16(p + 10),
      crc = v.u32(p + 16),
      nl = v.u16(p + 28),
      xl = v.u16(p + 30),
      attrs = v.u32(p + 38);
    check(p + 46 + nl + xl <= cdSize);
    const name = cd.subarray(p + 46, p + 46 + nl),
      path = validateArchivePath(name, l.maxPathBytes);
    check(!records.has(path), E.DUPLICATE_ENTRY);
    const fields = [v.u32(p + 24), v.u32(p + 20), v.u32(p + 42)];
    check(!resolve(cd.subarray(p + 46 + nl, p + 46 + nl + xl), fields).length);
    const u = fields[0]!,
      c = fields[1]!,
      local = fields[2]!;
    check(!(flags & 1), E.ENCRYPTED_ENTRY);
    check((flags === 0 || flags === 2048) && (flags || isPureAscii(name)));
    check([0o644, 0o100644].includes(attrs >>> 16) && !(attrs & 16), E.SYMLINK_ENTRY);
    check(method === 0 || method === 8, E.UNSUPPORTED_COMPRESSION);
    const sec = getCanonicalSectionRank(path);
    if (sec === 1) {
      check(method === 0, E.MEDIA_COMPRESSED);
      media += u;
    } else metadata += u;
    if ([0, 3, 4, 5, 6, 8, 9].includes(sec))
      check(
        method === (defaultCompressionForPath(path) === "stored" ? 0 : 8),
        E.UNSUPPORTED_COMPRESSION,
      );
    if (sec >= 8) tail += c;
    limit(
      media <= l.maxMediaBytes &&
        metadata <= l.maxMetadataBytes &&
        (![4, 5, 6, 9].includes(sec) || u <= l.maxJsonEntryBytes) &&
        (!method || u <= c * l.maxDeflateRatio),
    );
    if (!playback) limit(media + metadata <= l.maxMemoryBytes);
    check((method || u === c) && local === next && !v.u16(p + 12) && v.u16(p + 14) === 33);
    const h = view(await read(local, 30)),
      lx = h.u16(28);
    check(
      h.u32(0) === SIG_LFH &&
        h.u16(4) === version &&
        h.u16(6) === flags &&
        h.u16(8) === method &&
        !h.u16(10) &&
        h.u16(12) === 33 &&
        h.u32(14) === crc &&
        h.u16(26) === nl &&
        lx <= 89,
    );
    const raw = await read(local + 30, nl + lx);
    check(bytesEqual(raw.subarray(0, nl), name));
    const sizes = [h.u32(22), h.u32(18)],
      lw = sizes[0] === MAX_UINT32;
    check(
      lw === (sizes[1] === MAX_UINT32) &&
        version === (xl || lw ? 45 : 20) &&
        (wide || version === 20),
    );
    check(i || (!xl && version === 20 && path === "mimetype"));
    const pad = resolve(raw.subarray(nl), sizes);
    check(sizes[0] === u && sizes[1] === c);
    const dataStart = local + 30 + nl + lx;
    if (pad.length) {
      check(sec === 1 && pad.length >= 4);
      const a = view(pad),
        android = a.u16(0) === 0xd935;
      check(android ? pad.length >= 6 && a.u16(4) === 64 : a.u16(0) === EXTRA_AUDITUM_ALIGN);
      const min = android ? 6 : 4;
      let expected = (64 - ((dataStart - pad.length) % 64)) % 64;
      if (expected && expected < min) expected += 64;
      check(
        expected === pad.length && a.u16(2) + 4 === expected && !pad.subarray(min).some(Boolean),
      );
    }
    next = dataStart + c;
    check(next <= cdOffset);
    records.set(path, {
      path,
      centralExtraLength: xl,
      archiveSize: source.size,
      compressionMethod: method,
      compressedSize: c,
      uncompressedSize: u,
      crc32: crc,
      localHeaderOffset: local,
      dataStart,
      dataEnd: next,
      aligned64: dataStart % 64 === 0,
      gpbf: flags,
      dosTime: 0,
      dosDate: 33,
    });
    p += 46 + nl + xl;
  }
  check(p === cdSize && next === cdOffset);
  const entryOrder = [...records.keys()];
  for (const path of entryOrder)
    for (let i = path.indexOf("/"); i >= 0; i = path.indexOf("/", i + 1))
      check(!records.has(path.slice(0, i)), E.UNSAFE_PATH);
  check(records.has("manifest.json"), E.MANIFEST_MISSING);
  check(entryOrder.at(-1) === "manifest.json", E.MANIFEST_NOT_LAST);
  check(tail <= l.maxTailCompressedBytes, E.TAIL_TOO_LARGE);
  return { records, entryOrder, cdOffset, cdSize, eocdOffset };
}
export async function readZipArchive(
  input: ArchiveInput,
  limits?: Partial<ParserLimits>,
): Promise<ParsedZipArchive> {
  const source = createSource(input),
    l = resolveLimits(limits);
  limit(source.size <= l.maxMemoryBytes);
  const info = await index(source, l);
  const entries = new Map<string, Uint8Array>();
  const manifest = await payload(source, info.records.get("manifest.json")!, l);
  const m = verifyCanonicalJcsBytes(manifest, { maxDepth: l.maxJsonDepth }).value as {
    entries?: object;
  };
  check(
    m?.entries && typeof m.entries === "object" && !Array.isArray(m.entries),
    E.INVALID_MANIFEST,
  );
  for (const path of info.records.keys())
    check(
      path === "mimetype" || path === "manifest.json" || Object.hasOwn(m.entries, path),
      E.UNDECLARED_ENTRY,
    );
  const sorted = sortCanonicalArchivePaths(info.records.keys());
  check(info.entryOrder.every((p, i) => p === sorted[i]));
  for (const [path, r] of info.records)
    entries.set(path, path === "manifest.json" ? manifest : await payload(source, r, l));
  return { ...info, entries };
}
/** Bounded header, directory and manifest reads. A slice is not a payload integrity check. */
export async function locateMediaSlice(
  archive: ArchiveInput,
  mediaSha256: string,
  limits?: Partial<ParserLimits>,
  supportedProfiles?: Iterable<string>,
): Promise<MediaSlice> {
  const source = createSource(archive),
    l = resolveLimits(limits);
  const { records } = await index(source, l, true);
  const raw = await payload(source, records.get("manifest.json")!, l);
  const { validateManifest } = await import("./manifest.ts");
  const manifest = validateManifest(
    verifyCanonicalJcsBytes(raw, { maxDepth: l.maxJsonDepth }).value,
    records,
    l,
    supportedProfiles,
  );
  const digest = mediaSha256.replace(/^sha256:/, "");
  for (const m of manifest.media)
    if (m.status === "embedded" && m.sha256 === digest) {
      const r = records.get(m.path)!;
      return {
        integrity: "unverified",
        dataStart: r.dataStart,
        dataEnd: r.dataEnd,
        byteLength: r.uncompressedSize,
        mimeType: m.mime,
        path: m.path,
        sha256: digest,
        aligned64: r.aligned64,
      };
    }
  throw new AuditumError(E.MEDIA_NOT_FOUND, "No matching embedded media descriptor");
}
