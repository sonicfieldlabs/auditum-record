# Auditum Record (`.auditum`)

An **Auditum Record** carries a bounded act of listening. A wildlife recorder can register candidate species, a person can dispute an identification, and an archive can share both accounts while withholding a nesting location. The same format can carry speech-recognition results after audio was discarded, a non-audio inscription, or a refusal before capture. Audio is optional.

*Un **Auditum Record** conserva un acto de escucha, lo que se atendió, quién o qué escuchó, qué se midió o infirió, qué quedó incierto y bajo qué condiciones puede circular. Puede incluir audio o documentar su ausencia.*

Read the [guide](docs/guide.md), [normative draft](spec/auditum-1.0-draft.md), [profiles guide](docs/profiles.md) and [security limits](SECURITY.md).

## Start with Core

Tier 0 (`auditum.core/1`) has no vendor, database, codec or vocabulary dependency. The minimal [unpacked example](conformance/vectors/unpacked/pos-01-minimal-tier0-bare.auditum.d/) contains three files. Its [packed example](conformance/vectors/pos-01-minimal-tier0-bare.auditum) occupies 984 bytes. Run the [82-line standalone emitter](examples/minimal_emitter.py) with `python3 -I examples/minimal_emitter.py example.auditum` to reproduce it using the standard library.

```text
encounter.auditum.d/
├── mimetype
├── layers/sha256/<genesis-hex>.json
└── manifest.json
```

1. Write the exact 27 ASCII bytes `application/vnd.auditum+zip` to `mimetype`.
2. Serialize one `encounter` with a subject, UTC timestamp and empty `parent_ids` using [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html). Its SHA-256 hex names the layer file. Prefix that hex with `sha256:` for `genesis_id` and the sole `head_ids` value.
3. Write the canonical manifest. Declare the layer's uncompressed size, digest, role and MIME. Use empty `profiles`, `required_profiles`, `logical_ids` and `media` arrays and projection `absent` for a bare encounter.
4. Pack `mimetype` first with no compression or extra bytes, then the DEFLATE layer and final DEFLATE manifest. Follow §§2–3 of the specification for flags, timestamps, modes, ordering and validation. An archival or human-exchange pack also includes `AUDITUM.md`.

## Playing, reading, multiplying and altering a record

- **Play.** A reader locates STORED media using bounded directory and local-header reads. A browser can expose the validated byte range as a zero-copy playback slice where supported. Full verification, seeking and decoding have their own costs. An empty record can display a timeline and attributed absences.
- **Read.** The manifest indexes canonical JSON layers. The optional human summary has one deterministic rendering. A suppression rule limits what it may contain.
- **Multiply.** An immutable packed snapshot (`.auditum`) and its working directory (`.auditum.d/`) preserve the same logical entry bytes. Different DEFLATE implementations can produce different ZIP bytes. Reproducibility of a given encoder is separate from cross-codec entry identity.
- **Alter.** Add observations, annotations, disputes and derivations as new layers. A new projection can remove isolated disclosures while preserving earlier public layer bytes. A governed removal leaves a scoped forgetting receipt.

Tier 1 (`auditum.governance/1`) adds disclosure, release, removal and signature rules. A signature covers a layer. Media and snapshot claims require explicit bindings. A host must independently authorize export and any persistent forgetting decision. Review the entire derivative before sharing, including previews, features and extensions.

## Repository and evidence

| Resource | Scope |
|---|---|
| [Specification](spec/auditum-1.0-draft.md) | Draft `1.0.0-draft2`: normative Tier 0, Tier 1, and Tier 2 `auditum.collection/1` + model-native observations, float32 embeddings, and sidecars |
| [Five schemas](schemas/v1/) | Draft 2020-12 manifest, layer, disclosure, signature, and Tier 2 collection |
| [Canonicalization](conformance/jcs-vectors.json) | 11 positive byte-level vectors and 9 rejection inputs |
| [Conformance matrix](conformance/matrix.json) | 19 positive, 40 negative and 9 host-context definitions, with separate runtime checks |
| [Shared validation cases](conformance/validation-cases.json) | Public text, media isolation, URI syntax and canonical signature encoding |
| [Fixture index](conformance/vectors/vectors-index.json) | Materialized files, sizes and SHA-256 digests |
| [Python](packages/auditum-py/) | Reference source and CLI, optional `cryptography` for Ed25519 |
| [TypeScript](packages/auditum-ts/) | Reference source using Web Standards APIs, `RandomAccessSource` and WebCrypto |
| [Player](packages/auditum-player/) | Zero-dependency four-mode browser/PWA player and HTTP 206 Range inspector built on `@auditum/core` |
| [Standards](standards/) | Draft IANA RFC 6838 template, `libmagic` rules, Freedesktop MIME XML and macOS UTI snippet |

## Status and what does not exist yet

`[draft-spec]` `[source]` `[unit-tested]` apply to the draft, reference codecs, four-mode player and `libmagic` fixture rules; the Freedesktop XML and macOS UTI plist definitions under [standards/](standards/) are syntax-validated (`xmllint`, `plutil`) and have not been installed into desktop OS registries. Local loopback runtime qualification (`[runtime-qualified]` for the exercised loopback scope only) verified `@auditum/player` in headless Google Chrome over HTTP `206 Partial Content` Range requests (verified media-slice Blob playback, WebCrypto Ed25519 verification, SVG Merkle DAG rendering, feature inspection and absence modes; zero-copy `Blob.slice()` playback applies to local `File`/`Blob` inputs). The [matrix](conformance/matrix.json) separates offline validity, host decisions and runtime qualification. Both codec suites require the exact inventory of 19 positives, 40 negatives and one companion with byte lengths and digests from the [index](conformance/vectors/vectors-index.json). Each suite evaluates all nine host cases.

TypeScript verifies Python-generated fixtures and compares uncompressed entries after repacking. Python verifies independently signed, projected and ZIP64 archives produced by the [TypeScript harness](packages/auditum-ts/test/emit-interop.ts). Both readers check the standalone emitter. See [CONTRIBUTING.md](CONTRIBUTING.md) for verification commands and [the Python guide](packages/auditum-py/README.md) for the host policy inputs.

The following remain planned or unqualified.

- A frozen v1.0.0, published PyPI/npm releases and formal IANA, Freedesktop and `file(1)` upstream registration submissions for `application/vnd.auditum+zip`.
- Cross-browser qualification in Safari and Firefox, mobile PWA install verification and physical archives exceeding 4 GiB.
- Production archive qualification, operational third-party pipelines and ecosystem-specific adapters.
- Normative `auditum.acoulogy/1` spatial descriptors and Tier 3 (`auditum.sync/1`) network synchronization profiles.

## Origin and licensing

Sonic Field Labs initiated Auditum Record as an independent complement to [LISTENING.md](https://listening.md). Any operational listening pipeline can use Core. Domain vocabularies belong in opt-in profiles.

Code, schemas and conformance vectors use [Apache-2.0](LICENSE). Specification and guide prose under `spec/` and `docs/` is available under Apache-2.0 or CC-BY-4.0 at your option. See [NOTICE](NOTICE).
