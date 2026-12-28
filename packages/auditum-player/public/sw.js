// Offline app-shell Service Worker for @auditum/player.
// Caches ONLY static shell assets — never caches user .auditum archives or Range responses,
// and cleans up ONLY caches owned by the `auditum-player-shell-` prefix.
const CACHE_PREFIX = "auditum-player-shell-";
const CACHE_NAME = `${CACHE_PREFIX}v1`;
const SHELL_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./manifest.webmanifest",
  "./icon.svg",
  "./dist/auditum-player/src/ui.js",
  "./dist/auditum-player/src/engine.js",
  "./dist/auditum-player/src/range-reader.js",
  "./dist/auditum-player/src/index.js",
  "./dist/auditum-ts/src/index.js",
  "./dist/auditum-ts/src/errors.js",
  "./dist/auditum-ts/src/jcs.js",
  "./dist/auditum-ts/src/crypto.js",
  "./dist/auditum-ts/src/zip.js",
  "./dist/auditum-ts/src/verify.js",
  "./dist/auditum-ts/src/graph.js",
  "./dist/auditum-ts/src/manifest.js",
  "./dist/auditum-ts/src/schema.js",
  "./dist/auditum-ts/src/markdown.js",
  "./dist/auditum-ts/src/project.js",
  "./dist/auditum-ts/src/types.js",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET" || req.headers.has("range")) {
    return;
  }
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.endsWith(".auditum")) {
    return;
  }
  event.respondWith(
    caches.match(req).then((cached) => cached || fetch(req)),
  );
});
