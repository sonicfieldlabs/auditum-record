# `@auditum/player` (`0.3.0`) — Four-Mode `.auditum` Browser & PWA Instrument

Zero-dependency, zero-WASM browser and Progressive Web App player and inspector for **Auditum Record (`auditum/1`, `v1.0-draft3`)**, built directly on [`@auditum/core`](https://github.com/sonicfieldlabs/auditum-record/tree/main/packages/auditum-ts).

- **GitHub Pages workflow target**: `https://sonicfieldlabs.github.io/auditum-record/` (built from `packages/auditum-player/dist/web` with public showcase demos via [`.github/workflows/pages.yml`](https://github.com/sonicfieldlabs/auditum-record/blob/main/.github/workflows/pages.yml) when GitHub Pages is enabled for the repository).

## Four modes

1. **`01 · Audio & Apertures`** — Zero-copy `Blob.slice()` local playback (`File.slice()` → `URL.createObjectURL()`, no Service Worker required) and verified HTTP `206 Partial Content` Range playback for remote `.auditum` archives, with clickable time-aligned observation apertures, loop toggle, playback rate control, and 64-byte alignment telemetry.
2. **`02 · Listening Trajectory`** — Interactive SVG Merkle DAG explorer (`genesis_id`, causal `parent_ids`, plural `head_ids`, disputes, pruned tombstones, `policy_layer_ids`), canonical layer JSON inspector, Ed25519 detached signature assurance cards (including `timestamps[]` metadata), isolated disclosures (`policy_constraints`, `location`, etc.), and deterministic `AUDITUM.md` rendering.
3. **`03 · Trans-Register Inscription`** — Non-audio encounter inspector, multimodal `features/` artifact viewer (512d `.f32` embeddings, quantized spectral tensors, non-executable `binary_code`, static SVG, and JSON summaries with SVG sparklines), claim-basis distribution bars, capture apparatus/environment metadata, and reverse-DNS profiles including `auditum.acoulogy/1`.
4. **`04 · Playing Absence`** — Silent score clock and attributed absence ledger for pre-capture refusals, `route_decision` coded silence, withheld speech (`content_included: false`, prose suppression), `ephemeral_local`/`withheld`/`absent` media slots, stripped disclosures, and forgetting tombstones (`declared_pruned` / `authorized_pruned`) without fabricating audio.

## Showcase demos

Try the five curated `v1.0-draft3` showcase archives in [`demos/`](https://github.com/sonicfieldlabs/auditum-record/tree/main/demos):

- `demo-01-bioacoustics-redacted.auditum` — 10s dawn chorus with model-vs-human dispute and stripped GPS disclosure.
- `demo-02-multi-mode-acoulogy.auditum` — 10s metallic strike & harmonic wash with `[120, 48]` `uint8` spectral tensor, `binary_code` listening state stream, `auditum.acoulogy/1` morphology, and causal `ear_swarm`.
- `demo-03-clap-embedding-kinship.auditum` — 8s pentatonic bells with L2-normalized 512d `.f32` embedding (`non_invertible_summary`).
- `demo-04-signed-policy-custody.auditum` — 8s calibration & cadence sequence with 5 verified Ed25519 signatures, public `media_release`, `timestamps[]`, Mode B `auditum.policy/1` disclosure, and signed sole-head `snapshot_attestation`.
- `demo-05-playing-absence-refusal.auditum` — Zero-audio pre-capture refusal and coded silence under quiet-hours speech-privacy policy.

## Security invariants

- Every `.auditum` string, actor label, Markdown line, disclosure, and error diagnostic is rendered via DOM `textContent` (never `innerHTML`).
- Unreviewed external media resolver URIs and TSA URLs are displayed inertly and never fetched automatically.
- The offline app-shell Service Worker (`public/sw.js`) caches only static UI files and never caches `.auditum` archives or `Range` responses.

## Build, test, and run locally

```sh
# 1. Install TypeScript compiler (shared devDependency in @auditum/core)
npm --prefix packages/auditum-ts install

# 2. Build @auditum/core first (emits packages/auditum-ts/dist/)
npm --prefix packages/auditum-ts run build

# 3. Build static browser/PWA bundle into packages/auditum-player/dist/web/
npm --prefix packages/auditum-player run build

# 4. Run unit, conformance, and live HTTP 206 Range integration tests (Node >= 22)
npm --prefix packages/auditum-player test

# 5. Serve the PWA and showcase demos with CORS HTTP 206 Range support
npm --prefix packages/auditum-player run serve
```

## Documentation & links

- [Repository overview & quickstart](https://github.com/sonicfieldlabs/auditum-record#readme)
- [Specification (`1.0.0-draft3`)](https://github.com/sonicfieldlabs/auditum-record/blob/main/spec/auditum-1.0-draft.md)
- [Security policy & parser limits](https://github.com/sonicfieldlabs/auditum-record/blob/main/SECURITY.md)
- [Changelog](https://github.com/sonicfieldlabs/auditum-record/blob/main/CHANGELOG.md)
- [License (Apache-2.0)](https://github.com/sonicfieldlabs/auditum-record/blob/main/LICENSE)
