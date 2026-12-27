# Auditum Record (`.auditum`)

An **Auditum Record** is an open, self-contained file format for a registered act of listening, storing what was attended to alongside who or what listened, through which sensor or model, what was measured versus inferred or left uncertain, and what rules governed capture and sharing. Unlike an audio file or a fragile metadata sidecar, the listening account itself is the primary artifact: audio is an optional, revocable payload, so the same format cleanly holds field recordings, multi-model analyses, human notes, non-audio inscriptions, or a documented refusal to record. Every file is built to be played back across its audio and timeline layers, read directly by humans and machines, safely copied or redacted for sharing, and extended through non-destructive re-listening without overwriting earlier evidence.

*(Español: Un **Auditum Record** es un formato de archivo abierto y autocontenido para registrar un acto de escucha: conserva aquello a lo que se atendió junto con quién o qué escuchó, a través de qué sensor o modelo, qué se midió frente a lo que se infirió o quedó indeterminado, y qué reglas rigieron la captura y la circulación. Véase [`docs/guide.md`](docs/guide.md).)*

## Design Goals

- **Vendor-agnostic Tier 0 Core**: Any operational listening pipeline (bioacoustics and passive acoustic monitoring, field recording and oral-history archives, ASR and audio-LLM inference, radio/environmental sensing, DAWs, assistive audio, or sound art) can emit a valid `.auditum` file with **zero third-party ecosystem lock-in**.
- **Small and easy to implement**: A bare audio-absent or thin Tier 0 `.auditum` file fits in **~950 bytes** (3 ZIP entries: `mimetype`, one canonical layer JSON, `manifest.json`) and can be produced in **~60 lines of standard-library Python, JavaScript, Go, or Rust**.
- **Lossless dual form**: Every packed immutable snapshot (`example.auditum`, MIME `application/vnd.auditum+zip`) maps 1-to-1 with an inspectable, Git-friendly unpacked directory bundle (`example.auditum.d/`).
- **Zero-copy streaming playback**: Embedded audio entries are stored uncompressed (`Method 0 STORED`) and 64-byte aligned, enabling O(1) byte-range seeking via `File.slice()` locally in browsers and HTTP `Range` remotely without extracting the archive.
- **Non-destructive append-only history**: Layers form a content-addressed **RFC 8785 (JCS)** SHA-256 Merkle DAG. Prior receipts and observations are never rewritten; re-listening, annotations, disputes, derivations, redactions, and content-free forgetting receipts attach as new immutable layers.
- **Privacy by structure**: Sensitive or consent-scoped data (exact GPS coordinates, personal identifiers, private notes, owner-local policy prose) lives in Merkle-isolated `disclosures/` blobs that can be stripped on export without invalidating public layer hashes or Ed25519 signatures.

## Minimal `.auditum` Container Structure

```text
encounter.auditum (ZIP64; Method 0 STORED & Method 8 DEFLATE only; immutable snapshot)
├── mimetype                          [Entry #1, STORED, extra_len=0] "application/vnd.auditum+zip"
├── media/sha256/<64-hex>.<ext>       [Optional, STORED, 64B-aligned] 0..N audio payloads
├── features/sha256/<64-hex>.<ext>    [Optional] dense DSP / spectrogram / embedding arrays
├── previews/                         [Optional, STORED] waveform.svg, preview.opus
├── disclosures/sha256/<64-hex>.json  [Optional] Merkle-isolated consent-scoped payloads
├── layers/sha256/<64-hex>.json       [Required] immutable RFC 8785 JCS Merkle DAG nodes
├── signatures/<hex>.<fp>.sig.json    [Optional] detached Ed25519 signatures over JCS layer bytes
├── AUDITUM.md                        [Recommended, tail-adjacent] projection-safe human summary
└── manifest.json                     [Required final entry before Central Directory]
```

A minimal audio-absent or external-media Tier 0 archive requires only `mimetype`, one genesis `encounter` file under `layers/sha256/`, and `manifest.json` (~950–1,350 bytes packed).

## Repository Map

```text
spec/
  auditum-1.0-draft.md        Normative RFC 2119/8174 specification (Tier 0 & Tier 1; Tier 2/3 draft)
schemas/v1/
  manifest.schema.json        JSON Schema Draft 2020-12 for manifest.json
  layer.schema.json           JSON Schema Draft 2020-12 for the 7 core layer kinds
  signature.schema.json       JSON Schema Draft 2020-12 for detached Ed25519 signatures
  disclosure.schema.json      JSON Schema Draft 2020-12 for Merkle-isolated disclosure blobs
  collection.schema.json      Draft JSON Schema Draft 2020-12 for multi-encounter collections
conformance/
  jcs-vectors.json            Byte-level RFC 8785 JCS + SHA-256 cross-language test vectors
  matrix.json                 Positive golden and negative adversarial conformance matrix
  vectors/                    Generated deterministic binary .auditum & .auditum.d/ fixtures (8 positive, 10 negative)
packages/
  auditum-py/                 Zero-dependency Python reference library & CLI (optional cryptography extra for Ed25519)
  auditum-ts/                 Zero-dependency, zero-WASM browser- and Node-safe TypeScript reference package (@auditum/core)
docs/
  guide.md                    Plain-language conceptual and engineering primer
  profiles.md                 Profiles and cross-domain interoperability guide
```

## Status and What Does Not Exist Yet

**Current status: `[draft-spec]` `[source]` `[unit-tested]` (`auditum/1`, `1.0.0-draft`).**

What currently exists and is locally unit-tested in this repository:
- The normative draft specification (`spec/auditum-1.0-draft.md`) covering Tier 0 (`auditum.core/1`) and Tier 1 (`auditum.governance/1`), plus draft outlines for Tier 2 and Tier 3.
- Five strict JSON Schema Draft 2020-12 contracts under `schemas/v1/`.
- Seven byte-level RFC 8785 JCS test vectors (`conformance/jcs-vectors.json`) and 18 deterministic binary `.auditum` conformance fixtures (`conformance/vectors/`: 8 positive including a 984-byte bare Tier 0 archive, plus 10 negative adversarial fixtures).
- Two vendor-neutral reference codecs (`packages/auditum-py/` using Python stdlib with an optional Ed25519 extra, and `packages/auditum-ts/` using Web Standards / WebCrypto `SubtleCrypto` with zero runtime dependencies or WASM), verified against the conformance matrix and bidirectional Python/TypeScript Ed25519 and redaction interoperability tests.

**What does not exist yet:**
- A frozen `v1.0.0` specification release or published PyPI/npm package releases.
- A browser/PWA or desktop 4-mode reference player.
- Completed IANA Vendor Tree media type registration for `application/vnd.auditum+zip`, upstream `libmagic` / Freedesktop `shared-mime-info` magic definitions, or macOS UTI / Quick Look extensions.
- Live runtime qualification across external operational pipelines, production archives, or hosted public registries.
- Finalized normative specifications for Tier 2 (`auditum.acoulogy/1`, `auditum.collection/1`) and Tier 3 (`auditum.sync/1`).
- Third-party or ecosystem-specific profile packages (which live in their respective project repositories).

## Governance and Origin

The Auditum Record open standard was initiated by **Sonic Field Labs** as a vendor-neutral complement to [`LISTENING.md`](https://listening.md) (`LISTENING.md` declares prospective listening orientation; `.auditum` records a bounded listening encounter). Core conformance never depends on Sonic Field Labs software, protocols, or terminology; domain-specific vocabularies attach via reverse-DNS `profiles[]` and `ext` namespaces.

## License

- Code, JSON Schemas, and conformance vectors are licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).
- Specification prose and documentation are available under **Apache License 2.0** or **CC-BY-4.0**, at your option.
