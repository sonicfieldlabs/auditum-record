# What Is an Auditum Record?

An **Auditum Record** (`.auditum`) holds one listening encounter. It can preserve a listener's observation, a model's confidence, the apparatus used, competing interpretations and the reasons certain material could not be shared. Audio is optional. A refusal to record can be complete evidence on its own.

> **Draft status.** The [README](../README.md) lists source, existing fixture coverage and work still awaiting qualification. Tier 0, Tier 1, and Tier 2 `auditum.collection/1` are draft normative contracts (`1.0.0-draft2`). Sketches of `auditum.acoulogy/1`, Tier 3 synchronization, and external application profiles describe planned or proposed behavior.

> **Resumen en español.** Un **Auditum Record** conserva un acto de escucha. Puede registrar lo observado, los instrumentos usados, las discrepancias entre oyentes y los límites de la captura o la circulación. El audio es opcional. Una negativa a grabar también puede constituir un registro completo.

---

## Why the word *auditum*?

In Latin, *auditum* (neuter past participle of *audire*) means "something heard." Sound theorist Michel Chion adopted the term to separate sound as perceived from both its physical source and the acoustic wave studied by physics. That separation matters in practical engineering too: a recording, a spectrogram, a species classification, a speech transcript, and a field recordist's note are connected, yet none of them is identical to the others or to the event itself.

An **Auditum Record** does not claim to capture an encounter in full. It is the portable, inspectable record *of* a listening encounter: what entered an apparatus, what claims or measurements were produced, where listeners disagreed, and what could not be kept or resolved.

---

## What travels with the encounter?

A field recorder might keep a WAV, a model's species detections and a human correction in three separate tools. An archive receiving just the WAV would miss both interpretations. A directory of sidecars can preserve them if the receiver also knows which versions belong together, which material may circulate and how to check a later correction.

An Auditum Record gives those relationships a portable form. The listening graph can remain available after audio has been discarded, and each new observation identifies the earlier layers it builds on. A database can index many such encounters while each record remains independently inspectable.

---

## Anatomy of an `.auditum` file

An Auditum Record uses a lossless dual-form container (`auditum/1`):

- **Packed transfer and archival form (`*.auditum`).** An immutable ZIP or ZIP64 snapshot begins with the uncompressed `mimetype` entry. Embedded media uses STORED payloads, preferably aligned to 64 bytes. A 64 KiB suffix request retrieves inspection metadata in one round only when both final metadata entries, their local headers, the complete directory and ZIP footer all fit. The recommended 32 KiB budget and 1 MiB cap cover only compressed summary and manifest payloads. If the directory fits but metadata starts earlier, fetch the missing prefix. A larger directory can require a bounded second request or separate directory and metadata requests. See [§3.3](../spec/auditum-1.0-draft.md#33-complete-tail-span-and-http-range-inspection).
- **Unpacked working form (`*.auditum.d/`).** A directory for local authoring, versioning and live append. Pack and unpack preserve logical entry bytes, including canonical JSON. DEFLATE output may vary between encoders.

Inside either form, content is organized by SHA-256 content addressing:

```text
example.auditum (or example.auditum.d/)
├── mimetype                         # "application/vnd.auditum+zip" (Entry #1, STORED, offset 38)
├── media/sha256/<64-hex>.<ext>      # optional STORED media, preferably aligned
├── features/sha256/<64-hex>.<ext>   # optional; dense DSP, spectrogram, or embedding arrays
├── previews/                        # optional; STORED waveform.svg or preview.opus
├── disclosures/sha256/<64-hex>.json # optional; Merkle-isolated sensitive blobs strippable on export
├── layers/sha256/<64-hex>.json      # required; immutable append-only DAG nodes (RFC 8785 JCS)
├── signatures/<hex>.<fp>.sig.json   # optional signatures over individual layers
├── extensions/<profile-id>/<path>  # optional profile-owned artifacts
├── AUDITUM.md                       # recommended, tail-adjacent; deterministic human summary
└── manifest.json                    # final entry, nine required keys and optional revision
```

The [bare Tier 0 example](../conformance/vectors/unpacked/pos-01-minimal-tier0-bare.auditum.d/) contains only `mimetype`, one encounter and `manifest.json`. It packs to 984 bytes. The optional `AUDITUM.md` becomes mandatory for human exchange and archival packs. Tier 0 requires no vendor library or domain vocabulary.

Every layer has an immutable SHA-256 identity computed over canonical JCS bytes. These are the seven Core kinds. Profiles can add their own kinds with the same parent and timestamp rules.

| Layer `kind` | Purpose |
| :--- | :--- |
| `encounter` | Genesis root (`parent_ids: []`): declares the subject, capture apparatus/aperture, media declarations or absences, and optional disclosure references. |
| `observation` | Any human, model, sensor, or ensemble listening pass, including time-anchored tiers, confidence/uncertainty, and later re-listenings (when `parent_ids` cites earlier layers). |
| `annotation` | Additive curatorial notes, tags, evaluations, corrections, or cross-record links (replaces in-place mutation). |
| `derivation` | Non-destructive signal transform, sonification/audification mapping, or generative recipe citing parent media/layers, reversibility, and whether the output is a new subject. |
| `dispute` | Links competing `target_layer_ids` with status `open`, `resolved` or `undetermined`. Resolution adds an attributable note. |
| `governance` | Policy or orientation digest references (`content_included: false`), pre-capture refusals, decoupled media releases, or projection receipts or snapshot attestations. |
| `forgetting` | Reports removed digests and a claimed authority. Applying it in a store requires independent authorization. |

---

## Four affordances: Played, Read, Multiplied, Altered

An Auditum Record is designed around four concrete operations that treat listening as a durable, inspectable medium.

### 1. Played

A conventional media player plays samples along a single linear clock. Playing an Auditum Record steps across multiple clocks (source time, capture time, observation/return time, and playback time) and supports four distinct playback regimes:

- **Signal and aperture playback.** A reader can locate an embedded payload with bounded metadata reads and slice it directly for playback. Media decoding and time seeking depend on the codec and available indexes. When both the capture and the reduced model input are available, a player can switch between them.
- **Timeline and multi-pass replay.** Follow a sequence of field observations and model detections, comparing timestamps, confidence and uncertainty. A derivation layer can document sonification of seismic or environmental telemetry.
- **Plural replay.** Compare competing observations and dispute branches side by side without merging them into a consensus.
- **Playing absence.** Show the attribution and available timeline without inventing silence or a missing-file error. With no descriptors, encounter absence or refusal, display “No media attached. No absence reason recorded.”

### 2. Read (human-first and machine-native without textual capture)

An unpacked record exposes the canonical JSON directly. A summary, when included, provides another way to read it.

- **Human reading.** A verified `AUDITUM.md` contains a typed header and counts. The exact `no-untyped-prose` rule suppresses the subject, titles and summaries. Treat received Markdown as untrusted. Use a validating reader before extracting unfamiliar archives.
- **Machine reading:** `manifest.json` and `layers/sha256/*.json` provide canonical, schema-validated UTF-8 JSON with explicit listener types, time bases, uncertainties, and extension namespaces.

Observations may include apparatus, time basis and limits. An absent field makes no claim. For a score, spectrogram or telemetry series the reading can itself be the encounter.

### 3. Multiplied (safe circulation, plural comparison, and selective disclosure)

Files are meant to travel, branch, and sit inside distributed archives, yet naive copying creates two classic failures: privacy exposure and false corroboration.

- **Portable copies.** A `thin` projection can name externally held audio by a permitted HTTPS or CAS resolver and digest. Offline inspection never fetches it. Networked synchronization is a planned higher tier.
- **Multiplying ears without inflating witnesses:** Running five models or three human listeners over the same encounter appends distinct `observation` layers linked to the same `genesis_id`, making apparatus drift and disagreement directly comparable. Conversely, reusing one cached analysis across three downstream steps points back to the same layer hash rather than posing as three independent witnesses.
- **Selective disclosure.** Place private material in separate disclosure files before signing public layers. Default redaction drops these files and adds a receipt naming the removed digests. Check the entire projected tree, including features, previews and profile metadata. Summary suppression cannot remove private text already inside a layer.

### 4. Altered (append-only evolution and governed forgetting)

Listening is never finished on the first pass. Re-listening changes what is noticed, models improve or drift, errors are caught, and people withdraw consent. An Auditum Record stays open to change without ever falsifying an earlier receipt:

- **Additive re-listening:** Returning to a sound adds a new `observation` layer pointing to `parent_ids`, disclosing whether the pass ran independently or informed by earlier accounts. Earlier passes remain untouched beside it.
- **Preserved disagreement.** A `dispute` references the competing `target_layer_ids`. Later evidence can resolve it without erasing either account.
- **Derivation and new subjects:** Transforming or generating audio from an encounter records a `derivation` layer with recipe and reversibility metadata. Crucially, a generated sound is a *new subject* with causal lineage back to its parent encounter, never independent confirmation of what occurred in the parent recording.
- **Editorial amendment:** Fixing a broken external link, adding taxonomy tags, or recording an evaluation score happens via new `annotation` layers rather than mutating historical files.
- **Governed forgetting.** Each cut leaves the surviving tips visible. `declared_pruned` explains a gap. `authorized_pruned` also records independent host acceptance. Effective tombstones apply to the encounter unless a separate local decision authorizes store-wide scope. Already distributed copies remain outside the host's control.

---

## Why audio-absent records are first-class artifacts

An `.auditum` file with no embedded audio is not a broken file. The specification defines five explicit `media[].status` states:

- `embedded` stores a playable payload under `media/sha256/`.
- `external` declares resolvers, length and digest. Verify the bytes separately after an authorized retrieval.
- `ephemeral_local` represents a host-local lease. Only a sanitized descriptor may travel. Paths, resolvers and payloads cannot accompany it.
- `withheld` records a restriction on media that exists or existed.
- `absent`: no audio payload exists in this record for another explicitly typed reason.

Each `ephemeral_local`, `withheld` or `absent` descriptor pairs a typed `absence_kind` with an `attributed_to` field naming the rule, authority or cause.

| `absence_kind` | What it distinguishes |
| :--- | :--- |
| `refused` | Recording was declined before capture. The decision itself can be preserved. |
| `not_retained` | Audio was heard or measured transiently (for example, a live stream or privacy-sensitive room) and intentionally discarded after analysis. |
| `unavailable` | Acquisition failed or the material is inaccessible to this audience, including a withheld disclosure. |
| `forgotten` | Previously stored audio or layers were removed under a governed `forgetting` tombstone. |
| `non_audio` | The encounter's primary material is an inscription (score, spectrogram image, telemetry array, or text) rather than a waveform. |

Before shipping embedded audio, including a `full` copy, the host must evaluate trusted `media_releases` for the exact audience and instant. A concurrent revocation prevails for that audience. A preview requires its own release unless the host has verified the exact bytes as non-audio and the declared type agrees. Review each external descriptor with all its destinations. Changing a resolver requires fresh approval. An offline validity result grants no permission. A detached signature covers the layer's bytes. Use `media_bindings` for a specific payload and `snapshot_attestation` for the selected manifest state. See [§§6–7](../spec/auditum-1.0-draft.md#65-media-release-and-export-authorization).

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
