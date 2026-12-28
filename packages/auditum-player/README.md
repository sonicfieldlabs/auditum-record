# `@auditum/player` — Four-Mode `.auditum` Browser & PWA Instrument

Zero-dependency, zero-WASM browser and Progressive Web App player and inspector built directly on [`@auditum/core`](../auditum-ts/).

## Four modes

1. **`01 · Audio & Apertures`** — Zero-copy `Blob.slice()` local playback (`File.slice()` -> `URL.createObjectURL()`, no Service Worker required) and verified HTTP `206 Partial Content` Range playback for remote `.auditum` archives, with clickable time-aligned observation apertures, loop toggle, playback rate control, and 64-byte alignment telemetry.
2. **`02 · Listening Trajectory`** — Interactive SVG Merkle DAG explorer (`genesis_id`, causal `parent_ids`, plural `head_ids`, disputes, pruned tombstones), canonical layer JSON inspector, Ed25519 detached signature assurance cards, isolated disclosures, and deterministic `AUDITUM.md` rendering.
3. **`03 · Trans-Register Inscription`** — Non-audio encounter inspector, `features/` artifact viewer with SVG sparklines for numeric vectors, claim-basis distribution bars, capture apparatus/environment metadata, and reverse-DNS profile extensions.
4. **`04 · Playing Absence`** — Silent score clock and attributed absence ledger for pre-capture refusals, withheld speech (`content_included: false`, prose suppression), `ephemeral_local`/`withheld`/`absent` media slots, stripped disclosures, and forgetting tombstones (`declared_pruned` / `authorized_pruned`) without fabricating audio.

## Security invariants

- Every `.auditum` string, actor label, Markdown line, disclosure, and error diagnostic is rendered via DOM `textContent` (never `innerHTML`).
- Unreviewed external media resolver URIs are displayed inertly and never fetched automatically.
- The offline app-shell Service Worker (`public/sw.js`) caches only static UI files and never caches `.auditum` archives or `Range` responses.

## Build, test, and run locally

```sh
# Run unit, conformance, and live HTTP 206 Range integration tests (Node >= 22)
node --test packages/auditum-player/test/*.test.ts

# Build static browser/PWA bundle into packages/auditum-player/dist/web/
node packages/auditum-player/scripts/build.mjs

# Serve the PWA and conformance vectors with CORS HTTP 206 Range support
node packages/auditum-player/scripts/serve.mjs
```
