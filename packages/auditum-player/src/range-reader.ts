/**
 * Bounded HTTP Range random-access reader for remote `.auditum` archives.
 *
 * Uses RFC 9110 Range requests (`206 Partial Content`, `Content-Range`, and strong
 * `ETag` / `If-Range` representation validation) with bounded head/tail/window
 * caching so manifest/layer inspection stays progressive and multi-entry reads
 * coalesce cleanly into minimal HTTP requests.
 */

import {
  AUDITUM_ERRORS,
  AuditumError,
  DEFAULT_PARSER_LIMITS,
  sha256Hex,
  type MediaSlice,
  type ParserLimits,
  type RandomAccessSource,
} from "../../auditum-ts/src/index.ts";

export interface HttpRangeOptions {
  fetchImpl?: typeof fetch;
  headers?: Record<string, string>;
  limits?: Partial<ParserLimits>;
  tailPrefetchBytes?: number;
  windowBytes?: number;
  maxCachedBytes?: number;
}

export interface HttpRangeStats {
  readonly url: string;
  readonly totalSize: number;
  readonly rangeSupported: boolean;
  readonly strongEtag: string | null;
  readonly lastModified: string | null;
  requestsIssued: number;
  bytesTransferred: number;
  cacheHits: number;
}

export interface HttpRangeSource extends RandomAccessSource {
  readonly url: string;
  readonly rangeSupported: boolean;
  getStats(): HttpRangeStats;
}

interface CachedBlock {
  readonly start: number;
  readonly end: number;
  readonly bytes: Uint8Array;
}

const CONTENT_RANGE_RE = /^bytes\s+(\d+)-(\d+)\/(\d+)$/i;
const STRICT_DEC_RE = /^\d+$/;

function assertAllowedHttpUrl(rawUrl: string | URL): URL {
  let parsed: URL;
  try {
    parsed = rawUrl instanceof URL ? new URL(rawUrl.toString()) : new URL(rawUrl);
  } catch {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Invalid remote archive URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Remote archive URL must use http: or https:, got ${parsed.protocol}`,
    );
  }
  return parsed;
}

export function parseContentRange(
  headerValue: string | null,
): { start: number; endInclusive: number; total: number } | null {
  if (!headerValue) {
    return null;
  }
  const match = CONTENT_RANGE_RE.exec(headerValue.trim());
  if (!match) {
    return null;
  }
  const start = Number(match[1]);
  const endInclusive = Number(match[2]);
  const total = Number(match[3]);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(endInclusive) ||
    !Number.isSafeInteger(total) ||
    start < 0 ||
    endInclusive < start ||
    endInclusive >= total
  ) {
    return null;
  }
  return { start, endInclusive, total };
}

function parseStrictContentLength(headerValue: string | null): number | null {
  if (headerValue === null) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (!STRICT_DEC_RE.test(trimmed)) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Malformed Content-Length header: ${headerValue}`,
    );
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Out-of-range Content-Length header: ${headerValue}`,
    );
  }
  return value;
}

function parseStrongEtag(headerValue: string | null): string | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (trimmed.startsWith("W/") || trimmed.startsWith("w/")) {
    return null;
  }
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed;
  }
  return null;
}

async function readResponseBounded(
  response: Response,
  maxBytes: number,
  expectedLength?: number,
): Promise<Uint8Array> {
  const effectiveCap =
    expectedLength !== undefined ? Math.min(maxBytes, expectedLength) : maxBytes;

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          total += value.byteLength;
          if (total > effectiveCap) {
            await reader.cancel();
            if (expectedLength !== undefined && total <= maxBytes) {
              throw new AuditumError(
                AUDITUM_ERRORS.INVALID_ZIP,
                `Remote range exceeded expected length (${expectedLength} bytes)`,
              );
            }
            throw new AuditumError(
              AUDITUM_ERRORS.LIMIT_EXCEEDED,
              `Remote response exceeded byte budget (${maxBytes} bytes)`,
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    if (expectedLength !== undefined && merged.byteLength !== expectedLength) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `Remote range returned ${merged.byteLength} bytes, expected ${expectedLength}`,
      );
    }
    return merged;
  }

  const buf = new Uint8Array(await response.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new AuditumError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `Remote response exceeded byte budget (${maxBytes} bytes)`,
    );
  }
  if (expectedLength !== undefined && buf.byteLength !== expectedLength) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Remote range returned ${buf.byteLength} bytes, expected ${expectedLength}`,
    );
  }
  return buf;
}

export async function createHttpRangeSource(
  rawUrl: string | URL,
  options: HttpRangeOptions = {},
): Promise<HttpRangeSource> {
  const url = assertAllowedHttpUrl(rawUrl);
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_ZIP, "Fetch API is unavailable");
  }

  const maxMemoryBytes = options.limits?.maxMemoryBytes ?? DEFAULT_PARSER_LIMITS.maxMemoryBytes;
  const maxCachedBytes = options.maxCachedBytes ?? Math.min(maxMemoryBytes, 32 * 1024 * 1024);
  const tailPrefetchBytes = Math.min(
    options.tailPrefetchBytes ?? 65536,
    DEFAULT_PARSER_LIMITS.maxTailCompressedBytes,
  );
  const windowBytes = Math.max(4096, Math.min(options.windowBytes ?? 65536, maxCachedBytes));
  const baseHeaders = { ...(options.headers ?? {}) };

  const stats = {
    requestsIssued: 0,
    bytesTransferred: 0,
    cacheHits: 0,
  };

  // Dedicated non-evictable buffer for full 200 OK fallback responses (up to maxMemoryBytes).
  let fullBody: Uint8Array | null = null;
  const blocks: CachedBlock[] = [];
  let cachedByteTotal = 0;

  function cacheBlock(start: number, bytes: Uint8Array): void {
    if (bytes.byteLength === 0 || bytes.byteLength > maxCachedBytes) {
      return;
    }
    while (blocks.length > 0 && cachedByteTotal + bytes.byteLength > maxCachedBytes) {
      const removed = blocks.shift();
      if (removed) {
        cachedByteTotal -= removed.bytes.byteLength;
      }
    }
    blocks.push({ start, end: start + bytes.byteLength, bytes });
    cachedByteTotal += bytes.byteLength;
  }

  function readFromCache(start: number, end: number): Uint8Array | null {
    if (fullBody !== null) {
      stats.cacheHits += 1;
      return fullBody.slice(start, end);
    }
    for (const block of blocks) {
      if (start >= block.start && end <= block.end) {
        stats.cacheHits += 1;
        return block.bytes.slice(start - block.start, end - block.start);
      }
    }
    return null;
  }

  // Probe up to the first 4 KiB with Range: bytes=0-4095.
  const headProbeEnd = 4095;
  stats.requestsIssued += 1;
  const probe = await fetchFn(url.toString(), {
    method: "GET",
    headers: { ...baseHeaders, Range: `bytes=0-${headProbeEnd}` },
  });

  let totalSize: number;
  let rangeSupported: boolean;
  let probeBytesLen = 0;
  let strongEtag = parseStrongEtag(probe.headers.get("etag"));
  let rawEtag = probe.headers.get("etag")?.trim() || null;
  let lastModified = probe.headers.get("last-modified")?.trim() || null;

  if (probe.status === 206) {
    const parsed = parseContentRange(probe.headers.get("content-range"));
    if (
      !parsed ||
      parsed.start !== 0 ||
      parsed.endInclusive > Math.min(headProbeEnd, parsed.total - 1)
    ) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        "Server returned 206 with an invalid or out-of-bounds Content-Range header",
      );
    }
    totalSize = parsed.total;
    if (totalSize > maxMemoryBytes) {
      throw new AuditumError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `Remote archive size ${totalSize} exceeds limit ${maxMemoryBytes}`,
      );
    }
    const expectedLen = parsed.endInclusive - parsed.start + 1;
    const declaredLen = parseStrictContentLength(probe.headers.get("content-length"));
    if (declaredLen !== null && declaredLen !== expectedLen) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        `206 Content-Length (${declaredLen}) disagrees with Content-Range (${expectedLen})`,
      );
    }
    const bytes = await readResponseBounded(probe, maxMemoryBytes, expectedLen);
    stats.bytesTransferred += bytes.byteLength;
    probeBytesLen = bytes.byteLength;
    rangeSupported = true;
    if (probeBytesLen === totalSize) {
      fullBody = bytes;
    } else {
      cacheBlock(0, bytes);
    }
  } else if (probe.status === 200) {
    const declaredLen = parseStrictContentLength(probe.headers.get("content-length"));
    if (declaredLen !== null && declaredLen > maxMemoryBytes) {
      throw new AuditumError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `Remote archive size ${declaredLen} exceeds limit ${maxMemoryBytes}`,
      );
    }
    const bodyBytes = await readResponseBounded(probe, maxMemoryBytes, declaredLen ?? undefined);
    stats.bytesTransferred += bodyBytes.byteLength;
    probeBytesLen = bodyBytes.byteLength;
    totalSize = bodyBytes.byteLength;
    rangeSupported = false;
    fullBody = bodyBytes;
  } else {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Remote archive request failed with HTTP ${probe.status}`,
    );
  }

  let tailPrefetched = !rangeSupported || fullBody !== null || totalSize <= probeBytesLen;

  function validateRepresentationHeaders(response: Response): void {
    const nextRawEtag = response.headers.get("etag")?.trim() || null;
    const nextStrongEtag = parseStrongEtag(nextRawEtag);
    const nextLastModified = response.headers.get("last-modified")?.trim() || null;

    if (strongEtag !== null) {
      if (nextStrongEtag !== strongEtag) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          "Remote archive ETag changed or disappeared between Range requests",
        );
      }
    } else if (rawEtag !== null) {
      if (nextRawEtag !== rawEtag) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          "Remote archive ETag validator changed between Range requests",
        );
      }
    } else if (nextRawEtag !== null) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        "Remote archive validator appeared inconsistently across Range requests",
      );
    }

    if (lastModified !== null && nextLastModified !== lastModified) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        "Remote archive Last-Modified changed between Range requests",
      );
    }
  }

  async function fetchExactRange(start: number, end: number): Promise<Uint8Array> {
    const expected = end - start;
    if (expected <= 0) {
      return new Uint8Array(0);
    }
    const cached = readFromCache(start, end);
    if (cached) {
      return cached;
    }
    if (!rangeSupported) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_ZIP,
        "Range read requested on a non-Range source outside cached full body",
      );
    }

    let reqStart = start;
    let reqEnd = end;
    if (!tailPrefetched && start >= Math.max(0, totalSize - tailPrefetchBytes)) {
      // Single tail fetch covering EOCD, ZIP64 locator, Central Directory, and manifest.json.
      reqStart = Math.max(0, totalSize - tailPrefetchBytes);
      reqEnd = totalSize;
      tailPrefetched = true;
    } else if (expected < windowBytes) {
      // Coalesce small sequential reads (such as multi-layer verification) into bounded windows.
      reqEnd = Math.min(totalSize, Math.max(end, start + windowBytes));
    }

    const reqLen = reqEnd - reqStart;
    if (reqLen > maxMemoryBytes) {
      throw new AuditumError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `Requested range ${reqLen} exceeds memory limit ${maxMemoryBytes}`,
      );
    }

    const reqHeaders: Record<string, string> = {
      ...baseHeaders,
      Range: `bytes=${reqStart}-${reqEnd - 1}`,
    };
    if (strongEtag !== null) {
      reqHeaders["If-Range"] = strongEtag;
    } else if (lastModified !== null) {
      reqHeaders["If-Range"] = lastModified;
    }

    stats.requestsIssued += 1;
    const response = await fetchFn(url.toString(), {
      method: "GET",
      headers: reqHeaders,
    });

    if (response.status === 206) {
      validateRepresentationHeaders(response);
      const parsed = parseContentRange(response.headers.get("content-range"));
      if (
        !parsed ||
        parsed.total !== totalSize ||
        parsed.start !== reqStart ||
        parsed.endInclusive !== reqEnd - 1
      ) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          "Remote server returned mismatched Content-Range boundaries or archive size changed",
        );
      }
      const declaredLen = parseStrictContentLength(response.headers.get("content-length"));
      if (declaredLen !== null && declaredLen !== reqLen) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          `206 Content-Length (${declaredLen}) disagrees with Content-Range (${reqLen})`,
        );
      }
      const bytes = await readResponseBounded(response, maxMemoryBytes, reqLen);
      stats.bytesTransferred += bytes.byteLength;
      cacheBlock(reqStart, bytes);
      return bytes.slice(start - reqStart, end - reqStart);
    }

    if (response.status === 200) {
      // If-Range mismatch or server switched to full representation: reject if
      // validator changed from initial probe so mixed versions are never combined.
      validateRepresentationHeaders(response);
      const declaredLen = parseStrictContentLength(response.headers.get("content-length"));
      if (declaredLen !== null && declaredLen !== totalSize) {
        throw new AuditumError(
          AUDITUM_ERRORS.INVALID_ZIP,
          "Remote archive size changed during fallback response",
        );
      }
      const bodyBytes = await readResponseBounded(response, maxMemoryBytes, totalSize);
      stats.bytesTransferred += bodyBytes.byteLength;
      fullBody = bodyBytes;
      return bodyBytes.slice(start, end);
    }

    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Remote range request failed with HTTP ${response.status}`,
    );
  }

  return {
    url: url.toString(),
    size: totalSize,
    rangeSupported,
    async readRange(start: number, end: number): Promise<Uint8Array> {
      const clampedStart = Math.max(0, Math.min(totalSize, start));
      const clampedEnd = Math.max(clampedStart, Math.min(totalSize, end));
      return fetchExactRange(clampedStart, clampedEnd);
    },
    getStats(): HttpRangeStats {
      return {
        url: url.toString(),
        totalSize,
        rangeSupported,
        strongEtag,
        lastModified,
        requestsIssued: stats.requestsIssued,
        bytesTransferred: stats.bytesTransferred,
        cacheHits: stats.cacheHits,
      };
    },
  };
}

/**
 * Fetch and cryptographically verify a single STORED media byte range over an
 * HttpRangeSource (or any RandomAccessSource).
 */
export async function fetchVerifiedMediaSlice(
  source: RandomAccessSource,
  slice: Pick<MediaSlice, "dataStart" | "dataEnd" | "byteLength" | "sha256">,
): Promise<Uint8Array> {
  const bytes = await source.readRange(slice.dataStart, slice.dataEnd);
  if (bytes.byteLength !== slice.byteLength) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_ZIP,
      `Media slice length ${bytes.byteLength} does not match declared ${slice.byteLength}`,
    );
  }
  const actualSha = await sha256Hex(bytes);
  if (actualSha !== slice.sha256) {
    throw new AuditumError(
      AUDITUM_ERRORS.DIGEST_MISMATCH,
      `Media slice SHA-256 mismatch: expected ${slice.sha256}, got ${actualSha}`,
    );
  }
  return bytes;
}
