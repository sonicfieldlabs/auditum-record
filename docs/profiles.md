# Profiles & Interoperability Guide

The Auditum Record specification (`auditum/1`) is intentionally split into a small, vendor-agnostic **Core** and an open **Profile** extension mechanism. An unattended wildlife recorder, speech-recognition benchmark or field-recording archive can emit Tier 0 `.auditum` files using its own tools and vocabulary.

> **Draft status.** Domain profiles in this guide are illustrative. The opt-in `org.sonicfieldlabs.akousma/1` profile is planned for Earworm. No deployed integration or external endorsement is implied.

---

## 1. Specification tiers and the Core boundary

To keep basic adoption effortless while allowing strict governance and rich domain semantics where needed, `auditum/1` separates capabilities into four tiers:

| Tier | Profile / Identifier | Status | Scope |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `auditum.core/1` (implicit) | Draft normative | Dual-form ZIP/ZIP64 container, manifest, recommended summary, JCS layers, five media states and preservation of unknown extensions. |
| **Tier 1** | `auditum.governance/1` | Draft normative | Merkle-isolated `disclosures/`, digest-only policy references (`content_included: false`), decoupled `media_releases[]`, pruned-ancestor `forgetting` tombstones, detached Ed25519 `signatures/<hex>.<fp>.sig.json`. |
| **Tier 2** | `auditum.collection/1` | Draft normative (`1.0.0-draft2`) | Composable multi-encounter collections (`corpus`, `constellation`, `session_weave`, `listening_score` with coded silence and honest absences) and standardized dense binary `features/sha256/*.f32` embedding conventions. |
| **Tier 2 (ext)** | `auditum.acoulogy/1` *(planned)* | Planned / draft | Multi-scale aperture & bandwidth descriptors and ADM spatial trajectories. |
| **Tier 3** | `auditum.sync/1` *(planned)* | Planned | Thin lazy-resolution manifests, HTTP Range remote playback, CAS object synchronization, catalog indexing. |

A bare Tier 0 file sets `profiles` and `required_profiles` to empty arrays. Readers can inspect its canonical layers independently of a domain profile. Playback depends on the available payload and decoder.

---

## 2. How profiles work (`profiles[]`, `required_profiles[]`, `ext`, `logical_ids[]`)

Domain extensions attach through four clean mechanisms:

1. **Profile IDs.** Use lowercase reverse-DNS labels under a domain you control followed by `/<major>` or `/<major>.<minor>`, for example `org.example.hydrophone/1`. Names are compared literally. No global registry is required.
2. **Advisory vs. fail-closed declaration in `manifest.json`:**
   - `profiles[]` declares all extension profiles present in the file. Generic readers that do not recognize an entry in `profiles[]` still open, verify, read, and play the Core record normally.
   - `required_profiles` is a subset of `profiles` and may equal it. List a profile here when ignoring its semantics would be unsafe or invalid. Readers MUST refuse unsupported required IDs. An advisory profile never grants authority.
3. **Per-layer namespaced `ext` objects:** Each layer in `layers/sha256/<hash>.json` may include an `ext` map keyed by profile ID:
   ```json
   {
     "ext": {
       "org.birdnet.bioacoustics/1": {
         "device_model": "AudioMoth 1.2.0",
         "firmware": "1.10.1",
         "gain_setting": "medium",
         "ambient_temp_c": 14.2
       }
     }
   }
   ```
4. **Neutral external identifiers (`logical_ids[]`):** External record URIs, DOIs, sensor deployment IDs, dataset keys, or application-specific IDs travel in `manifest.json`'s `logical_ids[]` array rather than replacing the content-addressed `genesis_id` (`sha256:<hex>`).

### Forward-compatibility preservation law

- **Local round trips.** Preserve unknown `ext` values, extension layer bytes and artifacts verbatim. A custom kind such as `org.example.hydrophone/calibration` needs a declared profile with the same domain, at least one parent and a UTC creation time. Store opaque profile files at `extensions/org.example.hydrophone/1/<relative-path>`.
- **Public projection.** Put private extension values inside `disclosures/` at authoring time. Keep only approved public metadata and digest references in layers. Review every retained field with the destination audience in mind. If restricted text or an unreviewed extension is already inside an immutable layer, refuse the export. Removing an `ext` key would change that layer's identity and invalidate existing signatures.
- **Artifact release.** A local `full` copy remains under host control. A cross-boundary `full` copy requires approval for all material. A `thin` derivative carries external media references, a `redacted` derivative strips disclosures by default, and `absent` carries no playable payload or resolvers. Opaque artifacts, features and previews need independent review. The [projection table](../spec/auditum-1.0-draft.md#71-disclosures-and-projection-policy) defines the permitted classes. Unknown required profiles cannot be dropped to make sharing possible.

---

## 3. Walkthrough: Bioacoustics & passive acoustic monitoring

*Illustrative example using `org.birdnet.bioacoustics/1` + Tier 1 governance.*

Consider a cloud-forest conservation team deploying AudioMoth recorders, running BirdNET for automated species detection, having an ornithologist audit uncertain detections, and publishing an open dataset without revealing the exact nesting site of an endangered bird.

### Step 1: Capture (`encounter` + isolated GPS disclosure)

The ingestion script writes a single `.auditum.d/` bundle containing:
- `media/sha256/<wav-hash>.wav`: 48 kHz mono AudioMoth WAV (packed `STORED` and aligned).
- `disclosures/sha256/<gps-hash>.json`: exact latitude/longitude of the nest (`audience: "conservation_stewards"`), kept outside the core layer so it can be stripped later without breaking hashes.
- `layers/sha256/<L0>.json` (`kind: "encounter"`, `parent_ids: []`): records sensor aperture, hardware gain/temperature under `ext["org.birdnet.bioacoustics/1"]`, and references `<gps-hash>` in `disclosures[]`.

### Step 2: Automated model pass (`observation`)

BirdNET runs offline over the WAV and appends an observation. The sample parent digest below references the [JCS encounter example](../conformance/jcs-vectors.json). A real producer uses its own encounter digest.

```json
{
  "schema": "auditum.layer/1",
  "kind": "observation",
  "parent_ids": ["sha256:69f9bb556d4bd2f32db161b655c2474a95923c53348b35a9f26e79bac0829f1a"],
  "created_at": "2026-12-27T11:05:12Z",
  "listener": {
    "type": "model",
    "id": "birdnet-analyzer-2.4",
    "label": "BirdNET Analyzer v2.4"
  },
  "time_basis": "media_offset_ms",
  "media_ref": "m0",
  "tiers": [
    {
      "name": "species_detections",
      "events": [
        {
          "start_ms": 12000,
          "end_ms": 15000,
          "label": "Grallaria urraoensis",
          "confidence": 0.87,
          "uncertainty": "Classifier score; not an expert visual or field confirmation."
        }
      ]
    }
  ],
  "ext": {
    "org.birdnet.bioacoustics/1": {
      "sensitivity": 1.0,
      "min_confidence": 0.25,
      "taxon_rank": "species"
    }
  }
}
```

### Step 3: Human expert review and preserved dispute (`observation` + `dispute`)

An ornithologist opens the `.auditum` file, hears the `12.0–15.0 s` window, and concludes the call is likely a juvenile vocalization of a closely related species with ambiguous harmonics. Instead of deleting or overwriting BirdNET's score, the reviewer appends:
- `layers/sha256/<L2>.json` (`kind: "observation"`, `parent_ids: ["sha256:<L1>"]`, `listener.type: "human"`, `listener.id: "reviewer-02"`) records the expert note on 12000–15000 ms. Keep private identity details in a disclosure.
- `layers/sha256/<L3>.json` (`kind: "dispute"`, `parent_ids: ["sha256:<L1>", "sha256:<L2>"]`): links `<L1>` and `<L2>` with `status: "open"`, leaving both accounts available for future ecological audits or model training reviews.

### Step 4: Public projection without nest GPS (`governance`)

The steward appends a `media_release` naming the WAV digest, encounter genesis, audience `public_bioacoustics`, authorizing identity and basis. The host independently checks the issuer and release for that audience at the evaluation instant. It reviews the public layer fields, strips the GPS disclosure by default, and appends a `projection_receipt` identifying the omitted digest as `disclosure:sha256:<hex>` with `absence_kind: "unavailable"` and the governing authority. It updates the projection and heads, then regenerates `AUDITUM.md`. Earlier layers keep their exact bytes. If audio permission fails, omit the WAV in a separately authorized derivative or refuse the export.

---

## 4. Walkthrough: ML, ASR & audio-LLM inference pipelines

*Illustrative example using `org.speech.asr/1`.*

Speech and audio-language model (LALM) pipelines routinely suffer from hidden preprocessing cuts (resampling stereo to 16 kHz mono before inference), unversioned model swaps, and privacy risks when retaining raw human speech.

A conforming ML pipeline maps directly onto Core + `org.speech.asr/1`:

- **Explicit aperture capture (`encounter`):** Declares both the raw recording format and the effective model input (for example, 16 kHz mono downmix), preventing downstream readers from mistaking a mono model's spatial guess for stereo evidence.
- **Model observations.** Put only approved word-level or segment-level transcriptions and diarization turns in public `tiers`. Isolate sensitive speech and identities in disclosures. Reviewed decoding parameters, prompt digests, model checkpoint digests and hardware class can live in the ASR extension.
- **Non-destructive model comparisons:** Re-evaluating the same encounter with a new model checkpoint appends a sibling `observation` layer citing `genesis_id`, making model drift and hallucination regressions inspectable across time without mutating baseline results.
- **Speech privacy.** A pipeline can process `ephemeral_local` audio and emit a `withheld` descriptor with `absence_kind: "not_retained"` and `attributed_to: "speech-non-retention-policy"` after discarding it. Reserve `refused` for pre-capture decisions. Strip ungranted summaries from the derivative by dropping their disclosure blobs. Check all entries. The separate `no-untyped-prose` rule controls only the human summary.

---

## 5. Archival field recording, DAWs & provenance bridges

Auditum Records are designed to coexist with established audio, archival, and content-authenticity standards rather than replace them:

- **DAWs & broadcast audio (BWF, FLAC, ADM, `.dawproject`; illustrative `org.daw.timeline/1`):** Hardware recorders and DAWs require native `.wav`, `.flac`, `.mka`, or `.dawproject` streams. Export tools can project playable audio streams out of an `.auditum` archive while writing the record's `genesis_id` into standard container metadata (`iXML`, `aXML`, Vorbis comments) so studio edits stay traceable back to the encounter record.
- **Content authenticity & soft binding (C2PA; illustrative `org.c2pa.softbinding/1`):** Inside `.auditum`, SHA-256 hashes provide cryptographic hard binding over exact bytes. When audio leaves the container for broadcast or streaming platforms that transcode and strip metadata, an optional `org.c2pa.softbinding/1` extension can store perceptual audio fingerprints or C2PA manifest references so listeners can still resolve a stripped MP3 back to its originating Auditum Record.
- **Linguistics, MIR, and research archives (Praat TextGrid, ELAN `.eaf`, JAMS, RO-Crate, BagIt):** Core `observation` layers organize time-anchored events into named `tiers[]`, enabling straightforward bidirectional conversion with TextGrid tiers, ELAN annotations, and JAMS namespaces, while the ZIP container with ZIP64 support and SHA-256 `entries` table align cleanly with BagIt/RO-Crate archival preservation workflows.

---

## 6. Sonic Field Labs' opt-in profile (`org.sonicfieldlabs.akousma/1`)

Sonic Field Labs initiated `auditum/1` as an open, vendor-agnostic standard so that listening records can circulate freely across disciplines and toolchains. Inside Sonic Field Labs' own open-source ecosystem, richer concepts from algorithmic acoulogy attach strictly as an **opt-in profile**, never as a requirement on Core implementers.

The planned mapping keeps four roles distinct.

1. The *auditum* is Michel Chion's heard object, situated in a particular act of perception.
2. **Auditum Record** (`.auditum`) is the open file format. Its Core carries the encounter independently of Sonic Field Labs software or vocabulary.
3. An **akousma** is one bounded sonic-memory knot in the Listening Stack. Earworm would own the profile and map it through three existing extension points.
   - `logical_ids` would carry `urn:sfl:akousma:akm_<ULID>` alongside the content-addressed `genesis_id`.
   - `ext["org.sonicfieldlabs.akousma/1"]` would carry approved claim categories, covenant digest bindings, Earworm state and MASA operation references.
   - `legacy_digests` would preserve historical digest and canonicalization information without rewriting the original receipt.
4. Beyond Core (`auditum.core/1`), Tier 1 (`auditum.governance/1`), and Tier 2 (`auditum.collection/1`) implemented in this repository, the following external application profile designs illustrate how companion Sonic Field Labs projects would layer domain semantics onto `.auditum` without altering Core:
   - **`org.sonicfieldlabs.akouo/1` (planned external profile for `AKOÚŌ`):** Would map listening modes, structured agent reports, representation routes, and `LISTENING.md` profile digests (`orientation_sha256`) onto model-native `observation` layers with `claim_permissions` (`heard_allowed: false` for machine passes), typed `value_status`, and second-order `report_of_layer_ids`.
   - **`org.sonicfieldlabs.cesta/1` (planned external profile for `Cesta`):** Would export field-recording items as self-contained `.auditum` archives or lightweight external sidecars (separating sounds, listening accounts, reversible edit `derivation` layers, and GPS `disclosures/`) and time-based listening scores with coded silence as `auditum.collection/1` (`collection_kind: "listening_score"`).
   - **Oída** would emit profiled records with input-rendition provenance and append observations on re-listening.
   - **Khipu** would orchestrate human and model listening passes (`context_policy: "independent" | "informed"`) and compose multi-role runs as `auditum.collection/1` (`collection_kind: "session_weave"`).
   - **Akousmata** would index and play both plain third-party Core records and profiled records, compute model-free kinship over standardized `features/sha256/*.f32` embeddings, and export curated constellations as `auditum.collection/1` (`collection_kind: "constellation"`). Network synchronization remains a planned Tier 3 capability.
   - **GERM** would record generative derivations (`new_subject: true`, `source_genesis_ids`, `conditioning_layer_ids`, `prompt_sha256`). **Algophony** and **AuditumSWE** would consume records for evaluation. AuditumSWE remains a separate machine-listening benchmark suite.

A recorder, archive or research pipeline can implement the Core without adopting any of these mappings.

---

## 7. Checklist for authors defining a new profile

If your organization, lab, or software project wants to define an interoperable profile over `auditum/1`:

1. **Choose a stable reverse-DNS identifier** (`<reverse-domain>.<name>/<major>`, e.g., `org.example.hydrophone/1`) and keep breaking changes in a new major version.
2. **Keep Core meaningful on its own.** Include public timestamps, attributable listener IDs, media declarations and basic uncertainty. Review any human-readable text before committing it to a layer.
3. **Isolate sensitive payloads.** Private GPS coordinates, identities, confidential notes and restricted extension fields belong in `disclosures/` from the start.
4. **Reference policies by digest, never inline prose.** Follow Tier 1's `content_included: false` rule for institutional policies, consent forms, and covenants so governance stays auditable without leaking private terms.
5. **Reserve `required_profiles[]` for fail-closed invariants.** List your profile in `profiles[]` by default; add it to `required_profiles[]` only if a reader ignoring your extension would misinterpret a safety, cryptographic, or governance constraint.
6. **Publish a Draft 2020-12 JSON Schema and golden test vector.** Ship at least one valid example `.auditum` bundle and one redacted projection example so third-party validators can verify round-trip preservation cleanly.
