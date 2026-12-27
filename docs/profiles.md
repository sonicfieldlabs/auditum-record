# Profiles & Interoperability Guide

The Auditum Record specification (`auditum/1`) is intentionally split into a small, vendor-agnostic **Core** and an open **Profile** extension mechanism. Any operational listening pipeline, from an unattended wildlife recorder to a speech-recognition benchmark or a field-recording archive, can emit valid Tier 0 `.auditum` files with zero external dependencies and zero terminology imported from any single institution or software stack.

> **Status note:** `auditum/1` is an active draft specification. Domain profiles shown below (`org.birdnet.bioacoustics/1`, `org.speech.asr/1`, `org.daw.timeline/1`, `org.c2pa.softbinding/1`) are **illustrative examples** demonstrating the extension pattern. Sonic Field Labs' `org.sonicfieldlabs.akousma/1` profile is a **planned opt-in profile** to be defined in Sonic Field Labs' Earworm repository against the frozen `auditum/1` Core.

---

## 1. Specification tiers and the Core boundary

To keep basic adoption effortless while allowing strict governance and rich domain semantics where needed, `auditum/1` separates capabilities into four tiers:

| Tier | Profile / Identifier | Status | Scope |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `auditum.core/1` *(implicit baseline)* | Draft normative | Dual-form `.auditum` ↔ `.auditum.d/` container, `mimetype`, `manifest.json`, recommended `AUDITUM.md`, RFC 8785 JCS `layers/`, `STORED` aligned media, explicit 5-state media status & absence taxonomy, verbatim `ext` preservation. |
| **Tier 1** | `auditum.governance/1` | Draft normative | Merkle-isolated `disclosures/`, digest-only policy references (`content_included: false`), decoupled `media_releases[]`, pruned-ancestor `forgetting` tombstones, detached Ed25519 `signatures/<hex>.<fp>.sig.json`. |
| **Tier 2** | `auditum.acoulogy/1`, `auditum.collection/1` | Planned / draft | Multi-scale aperture & bandwidth descriptors, ADM spatial trajectories, choreographed multi-mode playback cues, binary `features/` blobs, composable multi-encounter collections and session weaves. |
| **Tier 3** | `auditum.sync/1` *(planned)* | Planned | Thin lazy-resolution manifests, HTTP Range remote playback, CAS object synchronization, catalog indexing. |

A bare Tier 0 file sets `"profiles": []` and `"required_profiles": []` in `manifest.json`. Every conforming reader can inspect its metadata, read `AUDITUM.md`, verify every layer hash, and play any embedded media without knowing a single domain profile.

---

## 2. How profiles work (`profiles[]`, `required_profiles[]`, `ext`, `logical_ids[]`)

Domain extensions attach through four clean mechanisms:

1. **Reverse-DNS profile IDs:** Every profile is named `<reverse-domain>.<profile>/<major>`, such as `org.birdnet.bioacoustics/1` or `org.speech.asr/1`. Reverse-DNS naming eliminates global collisions without a central registry gatekeeper.
2. **Advisory vs. fail-closed declaration in `manifest.json`:**
   - `profiles[]` declares all extension profiles present in the file. Generic readers that do not recognize an entry in `profiles[]` still open, verify, read, and play the Core record normally.
   - `required_profiles[]` is a strict subset of `profiles[]` reserved for cases where ignoring a profile would be unsafe or invalid (for example, a custom post-quantum signature scheme or a mandatory institutional governance gate). Readers that do not implement a listed `required_profiles` entry MUST fail closed rather than silently skipping it.
3. **Per-layer namespaced `ext` objects:** Each layer in `layers/sha256/<hash>.json` may include an `ext` map keyed by profile ID:
   ```json
   "ext": {
     "org.birdnet.bioacoustics/1": {
       "device_model": "AudioMoth 1.2.0",
       "firmware": "1.10.1",
       "gain_setting": "medium",
       "ambient_temp_c": 14.2
     }
   }
   ```
4. **Neutral external identifiers (`logical_ids[]`):** External record URIs, DOIs, sensor deployment IDs, dataset keys, or application-specific IDs travel in `manifest.json`'s `logical_ids[]` array rather than replacing the content-addressed `genesis_id` (`sha256:<hex>`).

### Forward-compatibility preservation law

- **Local round-trip preservation:** Readers and tools that append layers or re-pack an archive MUST preserve unknown `ext` keys and unknown layer `kind` values verbatim.
- **Public projection hygiene:** When producing a `redacted` or public projection from a private working record, projection tools SHOULD exclude unreviewed `ext` namespaces unless explicitly allowlisted, preventing private application metadata from leaking unintentionally.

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

BirdNET runs offline over the WAV and appends `layers/sha256/<L1>.json` (`kind: "observation"`, `parent_ids: ["sha256:<L0>"]`):

```json
{
  "schema": "auditum.layer/1",
  "kind": "observation",
  "parent_ids": ["sha256:0000...L0"],
  "created_at": "2026-12-27T11:05:12Z",
  "listener": {
    "type": "model",
    "id": "birdnet-analyzer-2.4",
    "label": "BirdNET Analyzer v2.4"
  },
  "time_basis": "media_offset_ms",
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
- `layers/sha256/<L2>.json` (`kind: "observation"`, `parent_ids: ["sha256:<L1>"]`, `listener.type: "human"`, `listener.id: "orcid:0000-0002-0000-0000"`): records the expert note on `12000–15000 ms`.
- `layers/sha256/<L3>.json` (`kind: "dispute"`, `parent_ids: ["sha256:<L1>", "sha256:<L2>"]`): links `<L1>` and `<L2>` with `status: "open"`, leaving both accounts available for future ecological audits or model training reviews.

### Step 4: Public projection without nest GPS (`governance`)

Before sharing the record publicly, the team runs a projection that omits `disclosures/sha256/<gps-hash>.json`, appends `layers/sha256/<L4>.json` (`kind: "governance"`, recording the withheld location attributed to `"endangered-species-protection-policy"`), updates `manifest.json` (`projection: "redacted"`), and regenerates `AUDITUM.md`. Every hash from `L0` through `L3` stays byte-for-byte valid. Any third-party tool, whether an archive catalog or a plain Python script, can verify the chain, play the 48 kHz audio, inspect the `12–15 s` disagreement, and see why exact coordinates were withheld, without ever installing a bioacoustics library or any vendor-specific stack.

---

## 4. Walkthrough: ML, ASR & audio-LLM inference pipelines

*Illustrative example using `org.speech.asr/1`.*

Speech and audio-language model (LALM) pipelines routinely suffer from hidden preprocessing cuts (resampling stereo to 16 kHz mono before inference), unversioned model swaps, and privacy risks when retaining raw human speech.

A conforming ML pipeline maps directly onto Core + `org.speech.asr/1`:

- **Explicit aperture capture (`encounter`):** Declares both the raw recording format and the effective model input (for example, 16 kHz mono downmix), preventing downstream readers from mistaking a mono model's spatial guess for stereo evidence.
- **Reproducible model observations (`observation`):** Stores word-level or segment-level transcriptions and diarization turns in Core `tiers[]`, while placing decoding parameters, prompt template digest, model checkpoint SHA-256, and runtime hardware class inside `ext["org.speech.asr/1"]`.
- **Non-destructive model comparisons:** Re-evaluating the same encounter with a new model checkpoint appends a sibling `observation` layer citing `genesis_id`, making model drift and hallucination regressions inspectable across time without mutating baseline results.
- **Privacy-preserving speech workflows:** If policy forbids retaining raw speech after evaluation, the pipeline keeps raw audio strictly as `ephemeral_local` during inference (which fails closed on archive packing) and emits a portable `.auditum` with `media[].status: "withheld"`, `absence_kind: "not_retained"`, and `attributed_to: "speech-non-retention-policy"`, preserving metrics, timestamps, and redacted summaries without leaking recordings.

---

## 5. Archival field recording, DAWs & provenance bridges

Auditum Records are designed to coexist with established audio, archival, and content-authenticity standards rather than replace them:

- **DAWs & broadcast audio (BWF, FLAC, ADM, `.dawproject`; illustrative `org.daw.timeline/1`):** Hardware recorders and DAWs require native `.wav`, `.flac`, `.mka`, or `.dawproject` streams. Export tools can project playable audio streams out of an `.auditum` archive while writing the record's `genesis_id` into standard container metadata (`iXML`, `aXML`, Vorbis comments) so studio edits stay traceable back to the encounter record.
- **Content authenticity & soft binding (C2PA; illustrative `org.c2pa.softbinding/1`):** Inside `.auditum`, SHA-256 hashes provide cryptographic hard binding over exact bytes. When audio leaves the container for broadcast or streaming platforms that transcode and strip metadata, an optional `org.c2pa.softbinding/1` extension can store perceptual audio fingerprints or C2PA manifest references so listeners can still resolve a stripped MP3 back to its originating Auditum Record.
- **Linguistics, MIR, and research archives (Praat TextGrid, ELAN `.eaf`, JAMS, RO-Crate, BagIt):** Core `observation` layers organize time-anchored events into named `tiers[]`, enabling straightforward bidirectional conversion with TextGrid tiers, ELAN annotations, and JAMS namespaces, while the OCF-ZIP64 container and SHA-256 `entries` table align cleanly with BagIt/RO-Crate archival preservation workflows.

---

## 6. Sonic Field Labs' opt-in profile (`org.sonicfieldlabs.akousma/1`)

Sonic Field Labs initiated `auditum/1` as an open, vendor-agnostic standard so that listening records can circulate freely across disciplines and toolchains. Inside Sonic Field Labs' own open-source ecosystem, richer concepts from algorithmic acoulogy attach strictly as an **opt-in profile**, never as a requirement on Core implementers.

Keeping the four public layers distinct prevents conceptual and technical lock-in:

1. **Philosophical concepts (not file formats):** *auditum* (Michel Chion's "something heard") and *digital auditum* (a situated human-machine auditory event) name perceptual and relational phenomena. No file exhausts them.
2. **`Auditum Record` (`.auditum`, this neutral open standard):** The universal, cross-vendor container and append-only layer format for registered listening. Requires zero Sonic Field Labs libraries, schemas, or vocabulary.
3. **`akousma` (Sonic Field Labs' bounded memory knot, Earworm / `org.sonicfieldlabs.akousma/1`):** Inside Sonic Field Labs' Listening Stack, an *akousma* is one bounded sonic-memory knot in a relational memory graph. When Sonic Field Labs tools emit or exchange records as `.auditum` files, they attach their stack-specific semantics cleanly via:
   - `logical_ids[]`: carries `urn:sfl:akousma:akm_<ULID>` alongside content-addressed `genesis_id`.
   - `ext["org.sonicfieldlabs.akousma/1"]`: carries AKOÚŌ's six-level claim taxonomy (`heard`, `measured`, `inferred`, `interpreted`, `speculative`, `undetermined`, where `heard` is reserved for attributable human reports), Listening Covenant digest bindings (`content_included: false`), Earworm listening-circuit state, and MASA sound-matter / `OperationReceipt` crosswalks.
   - `legacy_digests[]`: preserves historical pre-JCS SHA-256 receipts when wrapping older records.
4. **Sonic Field Labs applications (consumers and producers of `.auditum`):**
   - **Oída** (listening harness) emits `.auditum` files with `org.sonicfieldlabs.akousma/1` metadata and re-listens to existing `.auditum` files by appending new `observation` layers.
   - **Khipu** (agentic listening system) orchestrates multi-pass, multi-model, and human-in-the-loop sessions, weaving encounters into composable `.auditum` records and planned `auditum.collection/1` weaves.
   - **Akousmata** (local library and federated network) indexes, queries, plays, and synchronizes **both** SFL-profiled `.auditum` files *and* plain third-party Tier 0 `.auditum` files (such as AudioMoth+BirdNET or Whisper records with zero SFL extensions) side by side.
   - **GERM** (cultivation/generation) writes lineage-bearing `derivation` layers marking generated sounds as new subjects; **Algophony** and **AuditumSWE** consume records for evaluation while keeping benchmark scoring units distinct from live encounter records.

In short: **an Auditum Record is the portable cross-vendor file; an `akousma` is Sonic Field Labs' opt-in memory knot inside it; `Akousmata` is one library and network that reads both.**

---

## 7. Checklist for authors defining a new profile

If your organization, lab, or software project wants to define an interoperable profile over `auditum/1`:

1. **Choose a stable reverse-DNS identifier** (`<reverse-domain>.<name>/<major>`, e.g., `org.example.hydrophone/1`) and keep breaking changes in a new major version.
2. **Keep Tier 0 meaningful without your profile.** Put human-readable summaries, standard timestamps, listener identities, media declarations, and basic uncertainty in Core fields so generic players and readers work out of the box.
3. **Isolate sensitive payloads in `disclosures/`.** Never place private GPS coordinates, personal identifiers, or confidential notes directly inside `ext` if the record may later be projected for sharing.
4. **Reference policies by digest, never inline prose.** Follow Tier 1's `content_included: false` rule for institutional policies, consent forms, and covenants so governance stays auditable without leaking private terms.
5. **Reserve `required_profiles[]` for fail-closed invariants.** List your profile in `profiles[]` by default; add it to `required_profiles[]` only if a reader ignoring your extension would misinterpret a safety, cryptographic, or governance constraint.
6. **Publish a Draft 2020-12 JSON Schema and golden test vector.** Ship at least one valid example `.auditum` bundle and one redacted projection example so third-party validators can verify round-trip preservation cleanly.
