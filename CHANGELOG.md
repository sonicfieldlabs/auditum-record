# Changelog

All notable changes to the Auditum Record (`auditum/1`) specification, schemas, conformance fixtures, showcase demos, and reference packages are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses pre-1.0 semantic versions aligned across the reference packages (`auditum`, `@auditum/core`, `@auditum/player`).

## [0.3.0] — 2026-12-28 (`1.0.0-draft3`)

### Added
- **Enforceable listening policies (`auditum.policy/1`)**: Added `schemas/v1/policy.schema.json`, deterministic Markdown compiler (`auditum-policy-v1` and `listening-controls-v1` fences) with prose-free UTF-8 `commitment_spans[]`, Merklized ancestor binding (`policy_layer_ids`, `orientation_sha256`), dual-mode conformance evaluation (Mode A external policy + Mode B self-contained `policy_constraints` disclosure), `PolicyEnforcer` Gate 1 input-window checks, and `AUDITUM_E_POLICY_VIOLATION` enforcement.
- **Multimodal `features/` & 5-state reconstructability gate**: Added headerless C-contiguous little-endian tensor codecs (`float16`, `float32`, `float64`, `complex64`, `complex128`, `int8`–`uint32`) with preflight overflow/size guards and IEEE-754 finiteness checks, non-executable `binary_code` validation, strict static-SVG sanitization, self-contradiction rejection, audio-release parity for reconstructable features, and forgetting-cascade enforcement (`pruned_feature_sha256`).
- **Organized acoulogical modes & Tier 2 `auditum.acoulogy/1`**: Added optional Core `observation.mode_frame` (5 vendor-neutral families), 16 `tier.category` values, `route_decision` coded-silence governance subtype, and `schemas/v1/acoulogy.schema.json` (multi-clock regimes, apertures, 6-axis mediations and risks, spectromorphology, causal `ear_swarm` ensembles verified against DAG ancestry, cross-scale relations, and `human_projections[]`).
- **Legal, institutional archive, and hardware recorder workflows**: Added `actor.role`, `media_sample` `start_sample`/`end_sample`, `derivation.preserves_timeline_of` and `redacted_ranges_ms[]`, detached signature `timestamps[]`, `media[].role` and `time_reference_samples`, `capture_apparatus` bit depth/sample format/clock source, pure-stdlib BWF/RF64/FLAC header probing (`probe_audio_headers`), multi-media vault manifest sidecars (`create_sidecar_from_manifest`), sibling `<audio>.auditum` naming, 2-phase crash-safe live capture (`begin_live_capture`, `append_live_marker`, `seal_live_capture`), hierarchical `auditum.collection/1` (`child_collections[]`, `policy_ref`, detached `signature`), and normative persistent citation URNs (`urn:auditum:sha256:...`).
- **CLI subcommands (`auditum` 0.3.0)**: Added `--version`, `verify --policy`, `forget`, `embeddings`, `similarity`, `verify-sidecar`, `eval-score`, `keygen` (`0600`), `cite`, and `probe-audio`.
- **Showcase demos (`demos/`)**: Added deterministic pure-stdlib DSP generator `demos/generate_demos.py`, five showcase `.auditum` archives (`demo-01` through `demo-05`), `demos/quiet-hours.listening.md`, two Tier 2 collections (`demo-06-listening-score.collection.json`, `demo-07-session-weave.collection.json`), and `demos/demos-index.json`.
- **CI, GitHub Pages, & governance (`.github/`)**: Added SHA-pinned `.github/workflows/ci.yml` and `.github/workflows/pages.yml`, `.github/CODEOWNERS`, and `.github/dependabot.yml`.

### Changed
- Updated specification (`spec/auditum-1.0-draft.md`), embedded offline schemas (`conformance/embed_schemas.py`), `SECURITY.md`, `CITATION.cff`, and root + package READMEs to `1.0.0-draft3` / `0.3.0`.
- Replaced relative `../` links in package READMEs with absolute GitHub URLs for registry compatibility.

## [0.2.0] — 2026-12-28 (`1.0.0-draft2`)

### Added
- **Model-native observation semantics**: Added `input_rendition`, `apparatus` model/provider/runtime attribution, `listening_mode`, `reading_convention`, `orientation_sha256`, `context_policy`/`context_layer_ids`, `target_kind`/`report_of_layer_ids`, `claim_permissions`, typed `value_status`/`unit`/`absence_reason`/`confidence_kind`, and `telemetry`.
- **Standardized dense `float32` embeddings**: Added `features/sha256/<sha256>.f32` support, canonical JCS `embedding_space` identity matching, and same-space cosine similarity comparison in Python and TypeScript.
- **Zero-duplication sidecars**: Added `create_sidecar` / `materialize_sidecar` / `verify_sidecar_media` (`cas:sha256:<hex>` external binding) and CLI commands `sidecar`, `materialize`, and `validate-collection`.
- **Tier 2 composable collections (`auditum.collection/1`)**: Added `schemas/v1/collection.schema.json` and validators/evaluators for `corpus`, `constellation`, `session_weave`, and `listening_score` with `coded_silence` override and `surface_absence` handling.

### Fixed
- Hardened strict Ajv Draft 2020-12 schema checks, legacy `.f32` scalar handling, numeric MIME/dtype preview checks, TypeScript lone-surrogate handling, structured `+json` MIME matching, and sidecar error propagation.

## [0.1.0] — 2026-12-27 (`1.0.0-draft`)

### Added
- Initial `auditum/1` (`1.0.0-draft`) specification covering Tier 0 (`auditum.core/1`) and Tier 1 (`auditum.governance/1`), four Draft 2020-12 JSON Schemas (`manifest`, `layer`, `signature`, `disclosure`), RFC 8785 JCS vectors, 19 positive + 40 negative + 9 host-context conformance vectors, and the 82-line zero-dependency `examples/minimal_emitter.py`.
- Zero-dependency Python (`auditum`) and TypeScript (`@auditum/core`) reference codecs with cross-language interoperability tests and optional Ed25519 signing/verification.
- Zero-dependency four-mode browser/PWA player (`@auditum/player`) with local zero-copy `Blob.slice()` playback, HTTP `206 Partial Content` Range reader with strong ETag validation, and OS/IANA MIME artifacts (`standards/`).
