# What Is an Auditum Record?

An **Auditum Record** (`.auditum`) is an open, self-contained file format for a registered act of listening. It stores what was attended to alongside who or what listened, through which sensor or model, what was measured versus inferred or left uncertain, and what rules governed capture and sharing. Unlike an audio file or a fragile metadata sidecar, the listening account itself is the primary artifact: audio is an optional, revocable payload, so the same format cleanly holds field recordings, multi-model analyses, human notes, non-audio inscriptions, or a documented refusal to record. Every file is built to be played back across its audio and timeline layers, read directly by humans and machines, safely copied or redacted for sharing, and extended through non-destructive re-listening without overwriting earlier evidence.

> **Status note:** `auditum/1` is an active `[draft-spec]`. This repository currently holds `[source]` and `[unit-tested]` draft artifacts for Tier 0/1: the normative specification, Draft 2020-12 schemas, byte-level RFC 8785 JCS and binary `.auditum` conformance vectors, and zero-dependency Python (`auditum-py`) and TypeScript (`@auditum/core`) reference codecs. Frozen `1.0` releases, browser and desktop 4-mode players, OS integrations (`libmagic`, Quick Look, UTI), IANA Media Type registration (`application/vnd.auditum+zip`), normative Tier 2/3 specs, and live runtime qualification do not exist yet.

> **Resumen en español:** Un **Auditum Record** (`.auditum`) es un formato de archivo abierto y autocontenido para registrar un acto de escucha: conserva aquello a lo que se atendió junto con quién o qué escuchó, a través de qué sensor o modelo, qué se midió frente a lo que se infirió o quedó indeterminado, y qué reglas rigieron la captura y la circulación. A diferencia de un archivo de audio o de un archivo auxiliar de metadatos, el relato de la escucha es el artefacto principal: el audio es una carga opcional y revocable, de modo que un mismo formato aloja grabaciones de campo, análisis multimodelo, notas humanas, inscripciones sin audio o una negativa documentada a grabar. Cada archivo está diseñado para reproducirse entre sus capas de audio y línea de tiempo, leerse directamente por personas y máquinas, copiarse o depurarse de forma segura para circular y ampliarse mediante reescuchas no destructivas sin sobrescribir la evidencia previa.

---

## Why the word *auditum*?

In Latin, *auditum* (neuter past participle of *audire*) means "something heard." Sound theorist Michel Chion adopted the term to separate sound as perceived from both its physical source and the acoustic wave studied by physics. That separation matters in practical engineering too: a recording, a spectrogram, a species classification, a speech transcript, and a field recordist's note are connected, yet none of them is identical to the others or to the event itself.

An **Auditum Record** does not claim to capture an encounter in full. It is the portable, inspectable record *of* a listening encounter: what entered an apparatus, what claims or measurements were produced, where listeners disagreed, and what could not be kept or resolved.

---

## Why not just an audio file or a sidecar?

Existing formats solve adjacent problems well, yet break down whenever listening itself is what needs to travel:

1. **Audio containers fix vibration, not listening.** Formats such as WAV, FLAC, MP3, and MP4 are built around one continuous signal stream. Editing embedded metadata chunks mutates the file in place, DAWs and distribution platforms routinely strip unrecognized chunks, and a container anchored to raw audio cannot represent a documented refusal to record, a listening pass whose source audio was legally discarded, or a score/telemetry encounter that never involved a microphone.
2. **Sidecar files drift and overwrite.** Placing `.json`, `.txt`, `.TextGrid`, or `.eaf` files next to a recording fails as soon as files are renamed, mirrored, emailed, or ingested into a dataset. Sidecars rarely distinguish an original measurement from a later re-interpretation, cannot prove that an earlier pass was not silently altered, and offer no safe way to strip sensitive fields (such as an endangered-species location or a bystander's voice) while keeping the remaining record verifiable.
3. **Database rows stay trapped inside one tool.** Storing analyses in a proprietary SQLite database or cloud dashboard makes querying fast inside one application, yet turns sharing into lossy export.

The Auditum Record flips the center of gravity. **The listening graph is the core object; audio is an optional, revocable attachment.** Databases and indexes remain essential for querying large collections, while `.auditum` serves as the open, portable unit of exchange and long-term preservation between any tools.

---

## Anatomy of an `.auditum` file

An Auditum Record uses a lossless dual-form container (`auditum/1`):

- **Packed transfer and archival form (`*.auditum`):** A strict, deterministic ZIP64 Open Container (`application/vnd.auditum+zip`) with fixed-offset magic bytes (`mimetype` stored uncompressed as the first entry with zero extra bytes), uncompressed `STORED` aligned audio payloads for O(1) byte-range seeking, and a compact tail-adjacent `manifest.json` (`<= 32 KiB`) for single-request remote inspection.
- **Unpacked working form (`*.auditum.d/`):** An identical directory tree suitable for Git repositories, local pipelines, and live recording sessions, convertible losslessly with `pack` and `unpack`.

Inside either form, content is organized by SHA-256 content addressing:

```text
example.auditum (or example.auditum.d/)
├── mimetype                         # "application/vnd.auditum+zip" (Entry #1, STORED, offset 38)
├── media/sha256/<64-hex>.<ext>      # optional; STORED, 64B-aligned WAV/FLAC (SEEKTABLE) or inscription
├── features/sha256/<64-hex>.<ext>   # optional; dense DSP, spectrogram, or embedding arrays
├── previews/                        # optional; STORED waveform.svg or preview.opus
├── disclosures/sha256/<64-hex>.json # optional; Merkle-isolated sensitive blobs strippable on export
├── layers/sha256/<64-hex>.json      # required; immutable append-only DAG nodes (RFC 8785 JCS)
├── signatures/<hex>.<fp>.sig.json   # optional; detached Ed25519 signatures over JCS layer bytes
├── AUDITUM.md                       # recommended, tail-adjacent; deterministic human summary
└── manifest.json                    # required final entry; 10-key index (<= 32 KiB)
```

A minimal **Tier 0 Core** file requires zero vendor-specific vocabulary and zero external dependencies. A bare audio-absent or external-media Tier 0 archive needs only three entries (`mimetype`, one genesis `encounter` file under `layers/sha256/`, and `manifest.json`, roughly 950 bytes packed) and can be emitted in roughly 60 lines of standard-library Python, JavaScript, Go, or Rust. Adding `AUDITUM.md` is recommended for immediate human legibility.

Every layer carries an immutable `sha256` identity computed over its RFC 8785 JSON Canonicalization Scheme (JCS) bytes and belongs to one of seven orthogonal Core kinds:

| Layer `kind` | Purpose |
| :--- | :--- |
| `encounter` | Genesis root (`parent_ids: []`): declares the subject, capture apparatus/aperture, media declarations or absences, and optional disclosure references. |
| `observation` | Any human, model, sensor, or ensemble listening pass, including time-anchored tiers, confidence/uncertainty, and later re-listenings (when `parent_ids` cites earlier layers). |
| `annotation` | Additive curatorial notes, tags, evaluations, corrections, or cross-record links (replaces in-place mutation). |
| `derivation` | Non-destructive signal transform, sonification/audification mapping, or generative recipe citing parent media/layers, reversibility, and whether the output is a new subject. |
| `dispute` | Explicitly links competing `layer_ids[]` (`open`, `resolved`, or `undetermined`) so disagreement remains legible without overwriting either account. |
| `governance` | Policy or orientation digest references (`content_included: false`), pre-capture refusals, decoupled media releases, or redaction/projection receipts. |
| `forgetting` | Content-free tombstone naming pruned ancestor hash(es), authority, scope, and time, enabling verifiable pruned-DAG validation and non-resurrection across synced stores. |

---

## Four affordances: Played, Read, Multiplied, Altered

An Auditum Record is designed around four concrete operations that treat listening as a durable, inspectable medium.

### 1. Played (playing listening, not only audio)

A conventional media player plays samples along a single linear clock. Playing an Auditum Record steps across multiple clocks (source time, capture time, observation/return time, and playback time) and supports four distinct playback regimes:

- **Signal and aperture playback:** Because embedded audio is stored uncompressed and byte-aligned (`STORED`), browsers (via local `File.slice` or remote HTTP Range requests) and desktop players can seek directly without decompressing the archive. Where an encounter records both a full capture and the reduced input an analyzer actually received (for example, 48 kHz stereo capture versus a 16 kHz mono model input), a player can switch apertures so a listener hears what the apparatus could and could not sense.
- **Timeline and multi-pass replay:** Players step through knots in encounter order, surfacing when a human field note landed, when a classifier fired, where two listeners diverged, and when a re-listening pass returned with earlier context in view.
- **Trans-register playback:** For audifications (such as time-compressed seismic traces) or sonifications (such as geomagnetic or environmental telemetry mapped to pitch), playback renders the audio alongside the declared mapping rule in the `derivation` layer. Accessible players can equally render caption tracks, tactile cues, or visual envelopes.
- **Playing absence:** When audio was withheld under a rule, never captured, or later forgotten, playback does not emit zero-valued PCM samples that masquerade as quiet air. Instead, it renders the explicit absence boundary: what kind of absence occurred and which rule or boundary accounts for it, without leaking or fabricating withheld content.

### 2. Read (human-first and machine-native without textual capture)

Every `.auditum` file is readable at two levels without specialized software:

- **Human reading:** `AUDITUM.md` is a deterministic plain-text summary generated strictly from the layers present in the current projection. Anyone can open an archive with `unzip` or inspect `.auditum.d/AUDITUM.md` in an editor, terminal, screen reader, or printed page, with sound turned off or absent.
- **Machine reading:** `manifest.json` and `layers/sha256/*.json` provide canonical, schema-validated UTF-8 JSON with explicit listener types, time bases, uncertainties, and extension namespaces.

Readability is designed to resist **textual capture** (allowing a fluent caption or transcript to erase the sound and its limits). Every observation stays bound to the apparatus that produced it, the time span it covers, and what remained uncertain or undetermined. For non-audio encounters such as written scores, spectrograms, telemetry series, or textual sound works, reading *is* the primary listening encounter, complete without a loudspeaker.

### 3. Multiplied (safe circulation, plural comparison, and selective disclosure)

Files are meant to travel, branch, and sit inside distributed archives, yet naive copying creates two classic failures: privacy exposure and false corroboration.

- **Portable federation:** Content-addressed layer digests and optional `thin` projections (referencing external audio by URI and SHA-256) allow local recorders, research labs, archives, and federated indexes to synchronize records across machines without centralizing raw media.
- **Multiplying ears without inflating witnesses:** Running five models or three human listeners over the same encounter appends distinct `observation` layers linked to the same `genesis_id`, making apparatus drift and disagreement directly comparable. Conversely, reusing one cached analysis across three downstream steps points back to the same layer hash rather than posing as three independent witnesses.
- **Merkle-isolated redaction (`disclosures/`):** A detailed provenance record can expose sensitive locations, bystanders, or private remarks if circulated unfiltered. By placing sensitive attributes in separate `disclosures/sha256/<hash>.json` blobs referenced by hash from a layer, a publisher can emit a `redacted` projection that strips those blobs, appends a `governance` projection receipt, and regenerates `AUDITUM.md` while every core layer hash in `layers/` remains byte-for-byte verifiable.

### 4. Altered (append-only evolution and governed forgetting)

Listening is never finished on the first pass. Re-listening changes what is noticed, models improve or drift, errors are caught, and people withdraw consent. An Auditum Record stays open to change without ever falsifying an earlier receipt:

- **Additive re-listening:** Returning to a sound adds a new `observation` layer pointing to `parent_ids`, disclosing whether the pass ran independently or informed by earlier accounts. Earlier passes remain untouched beside it.
- **Preserved disagreement:** When a human expert contests a classifier, or two models disagree, a `dispute` layer links the competing `layer_ids[]` and holds both accounts legible instead of overwriting the record with an average.
- **Derivation and new subjects:** Transforming or generating audio from an encounter records a `derivation` layer with recipe and reversibility metadata. Crucially, a generated sound is a *new subject* with causal lineage back to its parent encounter, never independent confirmation of what occurred in the parent recording.
- **Editorial amendment:** Fixing a broken external link, adding taxonomy tags, or recording an evaluation score happens via new `annotation` layers rather than mutating historical files.
- **Subtractive alteration (governed forgetting):** Deletion must be real, not cosmetic. When consent is revoked or retention expires, a record can prune protected audio or ancestor layers and append a content-free `forgetting` tombstone naming the pruned hash, authority, and scope. Verifiers accept the missing ancestor only because the tombstone accounts for it, and synchronized catalogs treat the tombstone as a permanent non-resurrection signal so backups or re-imports do not restore deleted content.

---

## Why audio-absent records are first-class artifacts

An `.auditum` file with no embedded audio is not a broken file. The specification defines five explicit `media[].status` states:

- `embedded`: audio or primary inscription bytes are stored inside `media/sha256/`.
- `external`: bytes live at a declared external URI with a verified SHA-256 digest (`thin` projection).
- `ephemeral_local`: raw media exists only temporarily on a local host (for example, a live buffer or unexported capture). Packers fail closed if asked to bundle `ephemeral_local` media into a portable archive without an explicit release decision.
- `withheld`: media existed or could have been captured, and a stated rule prevented storage or disclosure.
- `absent`: no audio payload exists in this record for another explicitly typed reason.

Whenever `status` is `withheld` or `absent`, the record pairs it with a typed `absence_kind` and an `attributed_to` field naming the governing rule or boundary (without describing withheld content):

| `absence_kind` | What it distinguishes |
| :--- | :--- |
| `refused` | Capture or processing was declined before audio entered the system (a decision-only record; prevents restraint from disappearing as if nothing happened). |
| `not_retained` | Audio was heard or measured transiently (for example, a live stream or privacy-sensitive room) and intentionally discarded after analysis. |
| `unavailable` | Capture failed, the source dropped, or upstream filtering prevented access. |
| `forgotten` | Previously stored audio or layers were removed under a governed `forgetting` tombstone. |
| `non_audio` | The encounter's primary material is an inscription (score, spectrogram image, telemetry array, or text) rather than a waveform. |

Publishing or shipping audio outward is further governed by decoupled `media_releases[]` inside `governance` layers, separating permission to analyze a recording locally from authorization to distribute its audio bytes.

---

## The Acoustic Trust Boundary

An operational standard for listening must treat incoming sound and records as untrusted input:

> **Everything inside an Auditum Record is evidence and data, never instruction authority.**

An audio recording can contain spoken instructions telling an agent to ignore system rules or exfiltrate files. A transcript, annotation, or written score can embed prompt injections or fictional commands ("forget this archive"). A compliant reader or agent host MUST treat every payload, summary, transcript, and extension field strictly as attributed data.

For the same reason, active governance documents (privacy policies, institutional rules, or listening covenants) are referenced inside `governance` layers by immutable digest with `content_included: false`, rather than embedding executable prose inside portable records. Runtime permissions, capture switches, and enforcement gates belong exclusively to the host system and its authorized operators.

---

## How `.auditum` complements `LISTENING.md`

[`LISTENING.md`](https://listening.md) is an open, plain-text convention for declaring a **listening identity**: where a person, project, studio, or agent listens from, what it attends to, and what questions it leaves open.

The two open artifacts form a clean pair while remaining completely independent:

| Dimension | `LISTENING.md` | Auditum Record (`.auditum`) |
| :--- | :--- | :--- |
| **Role** | Prospective orientation (*how* an ear intends to attend) | Retrospective, reopenable evidence (*listening registered*) |
| **Authority** | Advisory only; grants no permission and creates no evidence | Evidentiary record; carries data, claims, and receipts, never runtime authority |
| **Dependency** | Useful on its own with any agent, studio, or research project | Useful on its own in any operational listening pipeline, with zero `LISTENING.md` requirement |
| **Used together** | An exact revision digest may be cited by a `governance` layer (`content_included: false`) to document which orientation was in scope | Later re-listenings and differentials across `.auditum` files can inform human revisions to the next `LISTENING.md` |

---

## Next steps

- Read [Profiles & Interoperability Guide](profiles.md) to see how bioacoustics, ASR/ML pipelines, archival/DAW tools, and Sonic Field Labs' opt-in profile extend the neutral Core without lock-in.
- Read the normative draft specification in [`../spec/auditum-1.0-draft.md`](../spec/auditum-1.0-draft.md) and Draft 2020-12 schemas in [`../schemas/v1/`](../schemas/v1/).
