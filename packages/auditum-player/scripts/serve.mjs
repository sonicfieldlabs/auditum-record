#!/usr/bin/env node
/**
 * Local zero-dependency HTTP server for @auditum/player with strict RFC 9110
 * HTTP 206 Range, strong ETag / If-Range, symlink-safe path confinement, and
 * CORS support for showcase `demos/` and conformance `vectors/`.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(pkgDir, "../..");
const webDir = path.join(pkgDir, "dist/web");
const vectorsDir = path.join(repoRoot, "conformance/vectors");
const demosDir = path.join(repoRoot, "demos");

const MIME_BY_EXT = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".auditum": "application/vnd.auditum+zip",
};

const STRICT_RANGE_RE = /^bytes=(\d*)-(\d*)$/;

/**
 * Parse a single RFC 9110 §14.1.2 byte range (`bytes=start-end`, `bytes=start-`,
 * or `bytes=-suffix`) with strict ASCII decimal digits.
 *
 * Per RFC 9110 §14.1.2, an explicit `end` >= `totalLength` is valid and clamped
 * to `totalLength - 1` (required so fixed-window probes such as `bytes=0-4095`
 * succeed on smaller archives), while non-safe-integer bounds, `start >= totalLength`,
 * `end < start`, or any range against a 0-byte representation return `{ invalid: true }` (416).
 */
export function parseHttpRangeHeader(header, totalLength) {
  if (!header || typeof header !== "string") {
    return null;
  }
  if (!Number.isSafeInteger(totalLength) || totalLength <= 0) {
    return { invalid: true };
  }
  const match = STRICT_RANGE_RE.exec(header.trim());
  if (!match) {
    return { invalid: true };
  }
  const [, rawStart, rawEnd] = match;
  if (rawStart === "" && rawEnd === "") {
    return { invalid: true };
  }
  if (rawStart === "") {
    const suffix = Number(rawEnd);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) {
      return { invalid: true };
    }
    const len = Math.min(suffix, totalLength);
    return { start: totalLength - len, end: totalLength - 1 };
  }
  const start = Number(rawStart);
  if (!Number.isSafeInteger(start) || start < 0 || start >= totalLength) {
    return { invalid: true };
  }
  let end;
  if (rawEnd === "") {
    end = totalLength - 1;
  } else {
    const parsedEnd = Number(rawEnd);
    if (!Number.isSafeInteger(parsedEnd) || parsedEnd < start) {
      return { invalid: true };
    }
    end = Math.min(parsedEnd, totalLength - 1);
  }
  return { start, end };
}

function safeResolve(baseDir, rawRelPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(rawRelPath);
  } catch {
    return { errorStatus: 400 };
  }
  if (decoded.includes("\0") || decoded.includes("\\")) {
    return { errorStatus: 400 };
  }
  const rel = decoded.replace(/^\/+/, "");
  let realBase;
  try {
    realBase = fs.realpathSync(baseDir);
  } catch {
    return { errorStatus: 404 };
  }
  const candidate = path.resolve(realBase, rel);
  if (candidate !== realBase && !candidate.startsWith(realBase + path.sep)) {
    return { errorStatus: 404 };
  }
  let realTarget;
  try {
    realTarget = fs.realpathSync(candidate);
  } catch {
    return { errorStatus: 404 };
  }
  if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) {
    return { errorStatus: 404 };
  }
  let stat;
  try {
    stat = fs.statSync(realTarget);
  } catch {
    return { errorStatus: 404 };
  }
  if (!stat.isFile()) {
    return { errorStatus: 404 };
  }
  return { filePath: realTarget, stat };
}

export function createPlayerServer({
  staticDir = webDir,
  vectorsRoot = vectorsDir,
  demosRoot = demosDir,
  allowCorsOrigin = "*",
} = {}) {
  return http.createServer((req, res) => {
    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": allowCorsOrigin,
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Range, If-Range",
        "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified",
      });
      res.end();
      return;
    }
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    let url;
    try {
      url = new URL(req.url ?? "/", "http://127.0.0.1");
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    let resolved;
    if (url.pathname.startsWith("/vectors/")) {
      resolved = safeResolve(vectorsRoot, url.pathname.slice("/vectors/".length));
    } else if (url.pathname.startsWith("/demos/")) {
      const fromStatic = safeResolve(staticDir, url.pathname);
      resolved =
        "errorStatus" in fromStatic && fromStatic.errorStatus === 404
          ? safeResolve(demosRoot, url.pathname.slice("/demos/".length))
          : fromStatic;
    } else {
      resolved = safeResolve(staticDir, url.pathname === "/" ? "index.html" : url.pathname);
    }

    if ("errorStatus" in resolved) {
      res.writeHead(resolved.errorStatus, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(resolved.errorStatus === 400 ? "Bad Request" : "Not Found");
      return;
    }

    const { filePath, stat } = resolved;
    let bodyBytes;
    try {
      bodyBytes = fs.readFileSync(filePath);
    } catch {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_BY_EXT[ext] ?? "application/octet-stream";
    // Compute strong ETag directly from the exact snapshot bytes being served so
    // same-size/same-mtime replacements never collide under a stale validator.
    const strongEtag = `"${crypto.createHash("sha256").update(bodyBytes).digest("hex")}"`;
    const lastModified = stat.mtime.toUTCString();
    const totalLen = bodyBytes.byteLength;
    const baseHeaders = {
      "Content-Type": contentType,
      "Accept-Ranges": "bytes",
      ETag: strongEtag,
      "Last-Modified": lastModified,
      "Access-Control-Allow-Origin": allowCorsOrigin,
      "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    };

    const rangeHeader = req.headers.range;
    const ifRange = typeof req.headers["if-range"] === "string" ? req.headers["if-range"].trim() : null;
    const ifRangeMatches =
      ifRange === null || ifRange === strongEtag || ifRange === lastModified;

    if (rangeHeader && ifRangeMatches) {
      const parsed = parseHttpRangeHeader(rangeHeader, totalLen);
      if (!parsed || parsed.invalid) {
        res.writeHead(416, {
          ...baseHeaders,
          "Content-Range": `bytes */${totalLen}`,
        });
        res.end();
        return;
      }
      const slice = bodyBytes.subarray(parsed.start, parsed.end + 1);
      res.writeHead(206, {
        ...baseHeaders,
        "Content-Range": `bytes ${parsed.start}-${parsed.end}/${totalLen}`,
        "Content-Length": String(slice.byteLength),
      });
      if (method === "HEAD") {
        res.end();
        return;
      }
      res.end(slice);
      return;
    }

    res.writeHead(200, {
      ...baseHeaders,
      "Content-Length": String(totalLen),
    });
    if (method === "HEAD") {
      res.end();
      return;
    }
    res.end(bodyBytes);
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!fs.existsSync(path.join(webDir, "index.html"))) {
    console.error("Missing dist/web/index.html. Run `node scripts/build.mjs` first.");
    process.exit(1);
  }
  const host = process.env.HOST ?? "127.0.0.1";
  const port = Number(process.env.PORT ?? "8741");
  const server = createPlayerServer();
  server.listen(port, host, () => {
    console.log(`Auditum Player serving http://${host}:${port}/ (HTTP 206 Range + strong ETag + /demos/ enabled)`);
  });
}
