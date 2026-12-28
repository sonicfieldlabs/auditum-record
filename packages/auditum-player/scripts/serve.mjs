#!/usr/bin/env node
/**
 * Local zero-dependency HTTP server for @auditum/player with strict RFC 9110
 * HTTP 206 Range + CORS support for conformance `.auditum` vectors.
 */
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
  const end = rawEnd === "" ? totalLength - 1 : Math.min(Number(rawEnd), totalLength - 1);
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(end) ||
    start < 0 ||
    start >= totalLength ||
    end < start
  ) {
    return { invalid: true };
  }
  return { start, end };
}

function safeResolve(baseDir, relPath) {
  const decoded = decodeURIComponent(relPath).replace(/^\/+/, "");
  const full = path.resolve(baseDir, decoded);
  if (full !== baseDir && !full.startsWith(baseDir + path.sep)) {
    return null;
  }
  return full;
}

export function createPlayerServer({
  staticDir = webDir,
  vectorsRoot = vectorsDir,
  allowCorsOrigin = "*",
} = {}) {
  return http.createServer((req, res) => {
    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": allowCorsOrigin,
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "Range",
        "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges",
      });
      res.end();
      return;
    }
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    let filePath = null;
    if (url.pathname.startsWith("/vectors/")) {
      filePath = safeResolve(vectorsRoot, url.pathname.slice("/vectors/".length));
    } else {
      const target = url.pathname === "/" ? "index.html" : url.pathname;
      filePath = safeResolve(staticDir, target);
    }

    if (!filePath || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const stat = fs.statSync(filePath);
    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_BY_EXT[ext] ?? "application/octet-stream";
    const baseHeaders = {
      "Content-Type": contentType,
      "Accept-Ranges": "bytes",
      "Access-Control-Allow-Origin": allowCorsOrigin,
      "Access-Control-Expose-Headers": "Content-Range, Content-Length, Accept-Ranges",
      "X-Content-Type-Options": "nosniff",
    };

    const rangeHeader = req.headers.range;
    if (rangeHeader) {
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
    console.log(`Auditum Player serving http://${host}:${port}/ (HTTP 206 Range enabled)`);
  });
}
