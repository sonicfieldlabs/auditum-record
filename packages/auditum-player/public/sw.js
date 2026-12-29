// Offline app-shell Service Worker for @auditum/player.
// Caches ONLY static shell assets, never user .auditum archives, collections, or Range responses,
// and cleans up ONLY caches owned by the player's cache prefixes.
const CACHE_PREFIX = "auditum-player-shell-";
const CACHE_NAME = "auditum-player-v5";
const SHELL_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./manifest.webmanifest",
  "./icon.svg",
  "./fonts/bricolage-grotesque-LICENSE.txt",
  "./fonts/bricolage-grotesque-latin-ext.woff2",
  "./fonts/bricolage-grotesque.woff2",
  "./fonts/geist-mono-LICENSE.txt",
  "./fonts/geist-mono.woff2",
  "./dist/engine.js",
  "./dist/index.js",
  "./dist/range-reader.js",
  "./dist/ui.js",
  "./dist/waveform.js",
  "./vendor/auditum-core/index.js",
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
            .filter(
              (k) =>
                (k.startsWith(CACHE_PREFIX) || k.startsWith("auditum-player-v")) &&
                k !== CACHE_NAME,
            )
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
  if (
    url.origin !== self.location.origin ||
    url.pathname.endsWith(".auditum") ||
    url.pathname.endsWith(".collection.json")
  ) {
    return;
  }
  event.respondWith(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.match(req))
      .then((cached) => cached || fetch(req)),
  );
});
