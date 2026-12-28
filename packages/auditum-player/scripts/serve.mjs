#!/usr/bin/env node
/**
 * Local zero-dependency HTTP server for @auditum/player with strict RFC 9110
 * HTTP 206 Range, strong ETag / If-Range, symlink-safe path confinement, and
 * CORS support for conformance `.auditum` vectors.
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

const MIME_BY_EXT = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".auditum": "application/vnd.auditum+zip",
};

const STRICT_RANGE_RE = /^bytes=(\d*)-(\d*)$/;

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
  allowCorsOrigin = "*",
} = {}) {
  const etagCache = new Map();

  function computeStrongEtag(filePath, stat) {
    const key = `${filePath}:${stat.size}:${stat.mtimeMs}`;
    const cached = etagCache.get(key);
    if (cached) {
      return cached;
    }
    const digest = crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
    const etag = `"${digest}"`;
    if (etagCache.size > 256) {
      etagCache.clear();
    }
    etagCache.set(key, etag);
    return etag;
  }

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

    const resolved = url.pathname.startsWith("/vectors/")
      ? safeResolve(vectorsRoot, url.pathname.slice("/vectors/".length))
      : safeResolve(staticDir, url.pathname === "/" ? "index.html" : url.pathname);

    if ("errorStatus" in resolved) {
      res.writeHead(resolved.errorStatus, { "Content-Type": "text/plain; charset=utf-8" });
      res.end(resolved.errorStatus === 400 ? "Bad Request" : "Not Found");
      return;
    }

    const { filePath, stat } = resolved;
    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_BY_EXT[ext] ?? "application/octet-stream";
    const strongEtag = computeStrongEtag(filePath, stat);
    const lastModified = stat.mtime.toUTCString();
    const baseHeaders = {
      "Content-Type": contentType,
      "Accept-Ranges": "bytes",
      ETag: strongEtag,
      "Last-Modified": lastModified,
      "Access-Control-Allow-Origin": allowCorsOrigin,
      "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges, ETag, Last-Modified",
      "X-Content-Type-Options": "nosniff",
    };

    const rangeHeader = req.headers.range;
    const ifRange = typeof req.headers["if-range"] === "string" ? req.headers["if-range"].trim() : null;
    const ifRangeMatches =
      ifRange === null || ifRange === strongEtag || ifRange === lastModified;

    if (rangeHeader && ifRangeMatches) {
      const parsed = parseHttpRangeHeader(rangeHeader, stat.size);
      if (!parsed || parsed.invalid) {
        res.writeHead(416, {
          ...baseHeaders,
          "Content-Range": `bytes */${stat.size}`,
        });
        res.end();
        return;
      }
      const chunkLen = parsed.end - parsed.start + 1;
      res.writeHead(206, {
        ...baseHeaders,
        "Content-Range": `bytes ${parsed.start}-${parsed.end}/${stat.size}`,
        "Content-Length": String(chunkLen),
      });
      if (method === "HEAD") {
        res.end();
        return;
      }
      fs.createReadStream(filePath, { start: parsed.start, end: parsed.end }).pipe(res);
      return;
    }

    res.writeHead(200, {
      ...baseHeaders,
      "Content-Length": String(stat.size),
    });
    if (method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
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
    console.log(`Auditum Player serving http://${host}:${port}/ (HTTP 206 Range + strong ETag enabled)`);
  });
}
