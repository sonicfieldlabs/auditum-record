# Auditum Record (`.auditum`)

An **Auditum Record** is an open, self-contained, vendor-neutral file format for bounded acts of listening. A field recorder can register candidate species, a human listener can dispute a model pass without overwriting it, and an archive can strip GPS coordinates or speech on export while preserving every prior content hash and Ed25519 signature. The same container can carry audio, quantized spectral tensors, dense embeddings, a non-audio inscription, or a zero-audio pre-capture refusal. **Audio is optional.**

*Un **Auditum Record** conserva un acto de escucha, lo que se atendió, quién o qué escuchó, qué se midió o infirió, qué quedó incierto y bajo qué condiciones puede circular. Puede incluir audio o documentar su ausencia.*

Read the [guide](docs/guide.md), [normative draft (`1.0.0-draft3`)](spec/auditum-1.0-draft.md), [profiles guide](docs/profiles.md), [security limits](SECURITY.md), and [changelog](CHANGELOG.md).

## Try it in 30 seconds

### 1. Open the browser & PWA instrument

Launch the zero-dependency four-mode player deployed from this repository via GitHub Pages (configured by [`.github/workflows/pages.yml`](.github/workflows/pages.yml)):

**[https://sonicfieldlabs.github.io/auditum-record/](https://sonicfieldlabs.github.io/auditum-record/)**

Drop any local `.auditum` archive for zero-copy `File.slice()` playback and offline verification, or inspect the showcase demos and conformance specimens over HTTP `206 Partial Content` Range requests.

### 2. Five-command Python CLI quickstart

```bash
pip install -e "packages/auditum-py[crypto]"
auditum verify demos/demo-04-signed-policy-custody.auditum
auditum verify demos/demo-05-playing-absence-refusal.auditum --policy demos/quiet-hours.listening.md
auditum inspect demos/demo-01-bioacoustics-redacted.auditum
auditum embeddings demos/demo-03-clap-embedding-kinship.auditum
```

### 3. The 82-line zero-dependency challenge

Tier 0 (`auditum.core/1`) requires no vendor SDK, database, audio codec, or third-party package. Reproduce the 984-byte bare encounter (`conformance/vectors/pos-01-minimal-tier0-bare.auditum`) with Python's standard library alone:

```bash
python3 -I examples/minimal_emitter.py example.auditum
```

```text
encounter.auditum.d/
├── mimetype                        # Exact 27 ASCII bytes: application/vnd.auditum+zip (STORED, offset 30/38)
├── layers/sha256/<genesis-hex>.json # Canonical RFC 8785 JCS encounter layer
└── manifest.json                   # Exact coverage map, profiles, media[] & projection (final ZIP entry)
```

## Who it's for

- **Field recordists & sound artists.** Bind uncompressed WAV/FLAC recordings (embedded or zero-duplication `<audio>.auditum` sidecars) to listening notes, acoulogical spectromorphology, multi-track listening scores with coded silence, and strippable GPS disclosures.
- **Audio AI & MIR researchers.** Record exact `input_rendition` downmixes, `claim_permissions` (`heard_allowed: false` for machine passes), blind vs. informed `context_policy`, headerless C-contiguous tensors, 512d `.f32` embeddings with canonical `embedding_space` identity, and non-destructive disputes between models and humans.
- **Archives & libraries.** Author multi-media preservation/proxy sidecars from pre-computed fixity manifests, probe BWF/RF64/FLAC headers without rewriting audio, compose hierarchical `auditum.collection/1` corpora with honest `surface_absence` tracking, and cite exact layers or millisecond/sample spans via `urn:auditum:sha256:...`.
- **Legal & civic witnesses.** Seal chains of custody with detached Ed25519 signatures, optional `timestamps[]` attestation tokens, sample-accurate `media_sample` markers, timeline-preserving `redacted_ranges_ms` exhibits, and prose-free compiled `auditum.policy/1` constraints verified offline.

## `v1.0-draft3` capabilities (`0.3.0`)

| Capability | Normative surface | What it solves |
| :--- | :--- | :--- |
| **Enforceable listening policies** | `auditum.policy/1` ([schema](schemas/v1/policy.schema.json)), `policy_layer_ids`, `AUDITUM_E_POLICY_VIOLATION` | Deterministically compiles `auditum-policy-v1` / `listening-controls-v1` fences from [`LISTENING.md`](https://listening.md) without copying personal prose (hash-committed via `commitment_spans[]`). Supports **Mode A** external verification and **Mode B** self-contained `policy_constraints` disclosures. |
| **Multimodal `features/` & 5-state reconstructability gate** | `features/sha256/*`, `representation_class`, `reconstructability`, `pruned_feature_sha256` | Carries headerless C-contiguous little-endian tensors (`float16`–`complex128`, `int8`–`uint32`), classic 1D `.f32` embeddings, non-executable `binary_code`, static SVG, symbolic & spatial streams, and codec tokens. Rejects self-contradictory labels, gates reconstructable features identically to embedded audio, and cascades forgetting receipts. |
| **Acoulogical modes & `auditum.acoulogy/1`** | `observation.mode_frame`, 16 `tier.category` values, [`auditum.acoulogy/1`](schemas/v1/acoulogy.schema.json) | Organizes listening across five vendor-neutral mode families, multi-clock regimes, apertures, 6-axis mediations and epistemic risks, spectromorphology, explicit `human_projections[]` disclaimers, and causal `ear_swarm` ensembles verified against DAG ancestry. |
| **Sidecars, live capture, collections & citations** | [`auditum.collection/1`](schemas/v1/collection.schema.json), `cas:sha256:...`, `urn:auditum:sha256:...` | Zero-duplication external sidecars (`<audio>.auditum`) with lossless materialization, pure-stdlib BWF/RF64/FLAC probing, 2-phase crash-safe live capture, multi-encounter `corpus`/`constellation`/`session_weave`/`listening_score` with `coded_silence` & `surface_absence`, and persistent citation URNs. |
| **Core container & Tier 1 governance** | `auditum.core/1`, `auditum.governance/1`, RFC 8785 JCS, OCF-ZIP64 | Lossless `.auditum` ↔ `.auditum.d/` dual form, 64-byte aligned `STORED` media for zero-copy `Blob.slice()` and HTTP `206` Range playback, Merkle-isolated `disclosures/`, decoupled `media_releases[]`, `forgetting` tombstones, deterministic `AUDITUM.md`, and detached Ed25519 `signatures/` with `timestamps[]`. |

## Showcase demos (`demos/`)

All five showcase `.auditum` archives (each `< 455 KiB`, synthesized with pure-stdlib DSP at 22.05 kHz 16-bit mono PCM) and two Tier 2 collections are deterministically generated and verified by [`demos/generate_demos.py`](demos/generate_demos.py) and indexed in [`demos/demos-index.json`](demos/demos-index.json):

| Demo | Contents & `v1.0-draft3` features exercised | Size |
| :--- | :--- | ---: |
| [`demo-01-bioacoustics-redacted.auditum`](demos/demo-01-bioacoustics-redacted.auditum) | 10s synthesized dawn chorus; BirdNET-style `model` pass (`heard_allowed: false`, 16 kHz `input_rendition`) vs. human ornithologist `observation`, open `dispute`, `mode_frame`, `tier.category`, and GPS `location` disclosure stripped via `projection_receipt`. | ~438 KiB |
| [`demo-02-multi-mode-acoulogy.auditum`](demos/demo-02-multi-mode-acoulogy.auditum) | 10s resonant metallic strike & harmonic wash; 3-pass DAG with `[120, 48]` `uint8` `spectral_tensor`, 8B/frame `binary_code` listening-state stream, `auditum.acoulogy/1` spectromorphology, and causal `ear_swarm` synthesis. | ~444 KiB |
| [`demo-03-clap-embedding-kinship.auditum`](demos/demo-03-clap-embedding-kinship.auditum) | 8s warm pentatonic bell sequence; L2-normalized 512d `features/sha256/*.f32` embedding with canonical `embedding_space`, `reconstructability: "non_invertible_summary"`, `mode_frame`, and verified `input_rendition`. | ~352 KiB |
| [`demo-04-signed-policy-custody.auditum`](demos/demo-04-signed-policy-custody.auditum) | 8s acoustic calibration & speech-free cadence pulses; 4 verified Ed25519 signatures (RFC 8032 public test vector) with `timestamps[]`, Mode B `policy_constraints` disclosure, `policy_layer_ids` ancestor proof, and signed sole-head `snapshot_attestation`. | ~354 KiB |
| [`demo-05-playing-absence-refusal.auditum`](demos/demo-05-playing-absence-refusal.auditum) | Zero audio bytes (`projection: "absent"`); pre-capture `governance` `refusal` + `route_decision` coded silence verified in Mode A against [`demos/quiet-hours.listening.md`](demos/quiet-hours.listening.md). | 4.0 KiB |
| [`demo-06-listening-score.collection.json`](demos/demo-06-listening-score.collection.json) | Tier 2 `listening_score` combining sound, listening, text, and `coded_silence` override tracks with `missing_member_policy: "surface_absence"` for a withheld take. | 7.1 KiB |
| [`demo-07-session-weave.collection.json`](demos/demo-07-session-weave.collection.json) | Tier 2 `session_weave` linking showcase encounters alongside `forgotten` and `withheld` members across `moves[]` and `ties[]`. | 7.7 KiB |

## Playing, reading, multiplying and altering a record

- **Play.** Readers locate `STORED` media using bounded directory and local-header reads. Browsers can expose a validated byte range as a zero-copy `Blob.slice()` playback slice where supported, or fetch remote media over HTTP `206 Partial Content` Range requests. An audio-absent record renders its timeline and attributed absences without fabricating audio.
- **Read.** `manifest.json` indexes canonical JCS layers. Optional `AUDITUM.md` has one deterministic rendering with explicit prose-suppression support (`no-untyped-prose`).
- **Multiply.** Immutable packed snapshots (`.auditum`) and working directories (`.auditum.d/`) preserve identical logical entry bytes.
- **Alter.** Observations, annotations, disputes, derivations, and governance decisions append as new content-addressed layers. Projections strip targeted disclosures, media, or reconstructable features without mutating earlier public layer hashes; forgetting leaves a scoped tombstone receipt.

## Repository and evidence

| Resource | Scope |
| :--- | :--- |
| [Specification](spec/auditum-1.0-draft.md) | Draft `1.0.0-draft3`: normative Tier 0 (`auditum.core/1`), Tier 1 (`auditum.governance/1`), Tier 2 (`auditum.collection/1`, `auditum.acoulogy/1`), and `auditum.policy/1` |
| [Seven schemas](schemas/v1/) | Draft 2020-12: `manifest`, `layer`, `signature`, `disclosure`, `collection`, `policy`, and `acoulogy` |
| [Showcase demos](demos/) | Deterministic stdlib generator, 5 showcase `.auditum` archives, external `quiet-hours.listening.md`, 2 collections, and `demos-index.json` |
| [Canonicalization](conformance/jcs-vectors.json) | 11 positive RFC 8785 byte-level vectors and 9 rejection inputs |
| [Conformance matrix](conformance/matrix.json) | 19 positive, 40 negative, and 9 host-context definitions, with separate runtime checks |
| [Fixture index](conformance/vectors/vectors-index.json) | Materialized files, byte lengths, and SHA-256 digests |
| [Python (`auditum` 0.3.0)](packages/auditum-py/) | Zero-dependency reference codec, verifier, policy enforcer, and CLI (optional `[crypto]` extra for Ed25519) |
| [TypeScript (`@auditum/core` 0.3.0)](packages/auditum-ts/) | Zero-dependency Web Standards codec (`RandomAccessSource`, WebCrypto, browser & Node 22+) |
| [Player (`@auditum/player` 0.3.0)](packages/auditum-player/) | Zero-dependency four-mode browser/PWA player and HTTP `206` Range inspector |
| [Standards](standards/) | Draft IANA RFC 6838 template, `libmagic` rules, Freedesktop MIME XML, and macOS UTI snippet |
| [CI & Pages](.github/workflows/) | SHA-pinned GitHub Actions CI ([`ci.yml`](.github/workflows/ci.yml)) and GitHub Pages deployment ([`pages.yml`](.github/workflows/pages.yml)) |

## Companion tools & ecosystem

- **[`LISTENING.md`](https://listening.md)** — Prospective listening orientation format. Auditum Record works independently of `LISTENING.md` and binds active orientation documents strictly by digest (`policy_sha256` / `orientation_sha256`, `content_included: false`) or prose-free compiled `auditum.policy/1` rules.
- **[`sonicfieldlabs/skills` (`auditum-record`)](https://github.com/sonicfieldlabs/skills/tree/main/auditum-record)** — Portable agent skill for inspecting, verifying, authoring, querying, and composing `.auditum` records and `auditum.collection/1` collections.

## Status and what does not exist yet

`[draft-spec]` `[source]` `[unit-tested]` apply to the `1.0.0-draft3` specification, seven Draft 2020-12 schemas, Python and TypeScript reference codecs, four-mode browser/PWA player, five showcase demos, two showcase collections, and `libmagic` fixture rules. The Freedesktop XML and macOS UTI plist definitions under [standards/](standards/) are syntax-validated (`xmllint`, `plutil`) and have not been installed into desktop OS registries. Local loopback runtime qualification (`[runtime-qualified]` for the exercised loopback scope only) verified `@auditum/player` in headless Chrome over HTTP `206 Partial Content` Range requests. Both codec suites require exact byte lengths and digests for the 19 positive, 40 negative, and companion conformance fixtures plus all nine host-context cases, and exchange signed, projected, and ZIP64 archives across Python and TypeScript. See [CONTRIBUTING.md](CONTRIBUTING.md) for verification commands.

The following remain planned or unqualified:

- A frozen `v1.0.0` specification, published PyPI (`auditum`) and npm (`@auditum/core`, `@auditum/player`) registry releases, and formal IANA, Freedesktop, and `file(1)` upstream registration submissions for `application/vnd.auditum+zip`.
- Cross-browser runtime qualification in Safari and Firefox, mobile PWA installation verification, and physical archive testing exceeding 4 GiB.
- Production institutional archive qualification, operational third-party pipelines, and domain-specific third-party adapters.
- Tier 3 (`auditum.sync/1`) federated network synchronization and CARv2 bulk graph transport.

## Origin and licensing

Sonic Field Labs initiated Auditum Record as an independent, vendor-neutral complement to [`LISTENING.md`](https://listening.md). Any listening pipeline can adopt Core without vendor lock-in; domain vocabularies belong in opt-in reverse-DNS profiles.

Code, schemas, demos, and conformance vectors use [Apache-2.0](LICENSE). Specification and guide prose under `spec/` and `docs/` is available under Apache-2.0 or CC-BY-4.0 at your option. See [NOTICE](NOTICE).
