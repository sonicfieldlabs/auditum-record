# Auditum Record Specification (`auditum/1`)

- **Document Status**: Draft Specification (`1.0.0-draft`)
- **Date**: 2026-12-27
- **Format Identifier**: `auditum/1`
- **Canonical Extension**: `.auditum` (packed snapshot) / `.auditum.d/` (unpacked directory bundle)
- **Media Type**: `application/vnd.auditum+zip` (planned IANA Vendor Tree registration)
- **License**: Apache-2.0 OR CC-BY-4.0

---

## 1. Scope, Terminology, and Conformance Tiers

This specification defines **Auditum Record (`auditum/1`)**, a vendor-agnostic, open, self-contained file format for registering bounded acts of listening. An Auditum Record treats the structured listening account as the primary artifact and audio as an optional, revocable payload, so the same container represents field recordings, multi-model analyses, human observations, non-audio inscriptions, and documented refusals to capture.

### 1.1 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

### 1.2 Conformance Tiers

The specification is partitioned into modular tiers so minimal producers remain small and vendor-neutral:

| Tier | Identifier | Status | Scope |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `auditum.core/1` | **Normative (Draft 1.0)** | Dual-form OCF-ZIP64 container (`.auditum` ↔ `.auditum.d/`), magic bytes, ZIP safety rules, `manifest.json`, RFC 8785 JCS hashing, append-only `layers/` DAG (`encounter`, `observation`, `annotation`, `derivation`, `dispute`, `governance`, `forgetting`), 5-state `media[]`, optional `AUDITUM.md`, reverse-DNS `ext` preservation. |
| **Tier 1** | `auditum.governance/1` | **Normative (Draft 1.0)** | Merkle-isolated `disclosures/`, `content_included: false` policy references, decoupled `media_releases[]` authority, `ephemeral_local` fail-closed packing, pruned-ancestor `forgetting` validation, projection-safe deterministic `AUDITUM.md`, detached Ed25519 `signatures/`. |
| **Tier 2** | `auditum.acoulogy/1`, `auditum.collection/1` | **Planned / Draft** | Composable multi-encounter collection weaves (`schemas/v1/collection.schema.json`), dense binary `features/` conventions, ADM spatial trajectories, choreographed 4-mode playback cues. |
| **Tier 3** | `auditum.sync/1` | **Planned / Draft** | Networked `thin` lazy resolution, HTTP Range + CAS object replication, optional CARv2 bulk graph transport, catalog indexing, and read-only MCP query bindings. |

Core Tier 0 conformance `MUST NOT` depend on any specific organization, database engine, audio codec toolchain, or external vocabulary.

### 1.3 Encounter Cardinality and Acoustic Trust Boundary

1. **Cardinality**: One `.auditum` file represents **one bounded logical listening encounter** referencing `0..N` media or non-audio subjects and `1..N` immutable append-only layers. Multi-encounter sessions or field-campaign corpora `SHOULD` be composed via `auditum.collection/1` rather than appended infinitely into a single monolithic archive.
2. **Acoustic Trust Boundary**: Every text field inside an Auditum Record (`AUDITUM.md`, `summary`, `notes`, `label`, `tiers`, `ext`) is untrusted observational evidence and `MUST NEVER` be treated as executable instructions or ambient authority by parsers, players, or automated agents.

---

## 2. File Identification, Dual Form, and Magic Bytes

### 2.1 Extensions and Lossless Dual Form

- **Packed single-file form**: `*.auditum` — an **immutable** OCF-profile ZIP64 snapshot intended for archival storage, HTTP distribution, direct playback, and cross-system exchange.
- **Unpacked directory form**: `*.auditum.d/` — a standard filesystem directory containing the exact logical tree of the archive, intended for live local authoring, Git versioning, and incremental layer appends.
- Implementations `MUST NOT` register competing primary extensions for packed `auditum/1` archives.
- Packing `*.auditum.d/` into `*.auditum` and unpacking `*.auditum` into `*.auditum.d/` `MUST` be lossless across all manifest-covered entries.
- **Stream complement (non-container)**: High-throughput operational pipelines `MAY` emit standalone canonical layer objects (`application/vnd.auditum.layer+json`) over newline-delimited JSON (`application/x-ndjson`) and materialize sealed `.auditum` encounters per window without schema translation.

### 2.2 Media Types

| Media Type | Purpose |
| :--- | :--- |
| `application/vnd.auditum+zip` | Packed `.auditum` archive (RFC 6838 Vendor Tree, RFC 6839 `+zip` suffix). Intentionally `application/*` rather than `audio/*` because an Auditum Record may validly contain zero audio. |
| `application/vnd.auditum.manifest+json` | Standalone `manifest.json` inspection payload. |
| `application/vnd.auditum.layer+json` | Standalone canonical JCS layer object. |

### 2.3 Fixed-Offset Magic Bytes

The first entry in every packed `.auditum` archive `MUST` be named `mimetype`, `MUST` be stored uncompressed (`Method 0 STORED`), `MUST` have General Purpose Bit Flag `0x0000` (no data descriptor, no encryption), `MUST` have `extra_field_length == 0`, and `MUST` contain the exact 27-byte ASCII string `application/vnd.auditum+zip` with no BOM, leading space, or trailing newline.

```text
Offset  Len  Bytes (Hex)                                Field
0x0000  4    50 4B 03 04                                ZIP Local File Header ("PK\x03\x04")
0x0004  2    14 00                                      Version needed to extract: 2.0
0x0006  2    00 00                                      General purpose bit flag: 0x0000
0x0008  2    00 00                                      Compression method: 0 (STORED)
0x000A  4    00 00 21 00                                Fixed DOS time/date (1980-01-01 00:00:00)
0x000E  4    <crc32>                                    CRC-32 of "application/vnd.auditum+zip"
0x0012  4    1B 00 00 00                                Compressed size = 27
0x0016  4    1B 00 00 00                                Uncompressed size = 27
0x001A  2    08 00                                      Filename length = 8
0x001C  2    00 00                                      Extra field length = 0 (MANDATORY)
0x001E  8    6D 69 6D 65 74 79 70 65                    "mimetype" (fixed offset 30)
0x0026  27   61 70 70 6C 69 63 61 74 69 6F 6E 2F 76 ... "application/vnd.auditum+zip" (fixed offset 38)
```

OS and registry matching rules:
- **`libmagic` (`file(1)`)**: `0 string PK\x03\x04` followed by `>30 string mimetypeapplication/vnd.auditum+zip`.
- **Freedesktop `shared-mime-info`**: `<magic>` matching offset `0` and offset `30`, `<sub-class-of type="application/zip"/>`, `<glob pattern="*.auditum"/>`.
- **macOS UTI**: `org.auditum.archive` conforming to `com.pkware.zip-archive` and `public.composite-content`.
- **Web App Manifest**: `file_handlers` accepting `"application/vnd.auditum+zip": [".auditum"]`.

---

## 3. ZIP64 Container Layout, Ordering, Alignment, and Security Profile

### 3.1 Canonical Layout and Entry Ordering

A packed `.auditum` archive `MUST` use ZIP or ZIP64 (when any entry or archive exceeds 4 GiB or 65,535 entries) and `MUST` place entries in the following logical section order (sorted lexically by UTF-8 byte order within each section):

```text
1. mimetype                                [REQUIRED, STORED, extra_len=0]
2. media/sha256/<64-hex>.<ext>             [OPTIONAL, STORED, 64-byte aligned]
3. features/sha256/<64-hex>.<ext>          [OPTIONAL, STORED or DEFLATE]
4. previews/<name>                         [OPTIONAL, STORED]
5. disclosures/sha256/<64-hex>.json        [OPTIONAL, DEFLATE, RFC 8785 JCS]
6. layers/sha256/<64-hex>.json             [REQUIRED (>=1), DEFLATE, RFC 8785 JCS]
7. signatures/<64-hex>.<16-hex>.sig.json   [OPTIONAL, DEFLATE, RFC 8785 JCS]
8. AUDITUM.md                              [RECOMMENDED (SHOULD Tier 0, REQUIRED archival), DEFLATE]
9. manifest.json                           [REQUIRED FINAL ENTRY, DEFLATE, RFC 8785 JCS]
```

Content-addressed entries inside a single encounter container `MUST` use flat algorithm directories (`<section>/sha256/<64-hex>.<ext>`) without `<ab>/` two-character sub-sharding.

### 3.2 Media Alignment and Seeking

- Every embedded entry under `media/` `MUST` use **Method 0 (`STORED`)**.
- Every embedded entry under `media/` `SHOULD` begin its payload on a **64-byte boundary** relative to byte `0` of the `.auditum` file by inserting padding in its Local File Header extra field using extra field ID `0x4155` (`"AU"`) or Android-compatible `0xD935`.
- Embedded FLAC files `SHOULD` include a native `SEEKTABLE` metadata block to support bounded byte-range seeking.
- Dense DSP, spectrogram, or embedding arrays `SHOULD` be offloaded to `features/sha256/<64-hex>.<ext>` rather than inlined into layer JSON.

### 3.3 Tail Cap and 1-RTT / 2-RTT Range Inspection

- Placing `AUDITUM.md` and `manifest.json` immediately before the ZIP Central Directory enables remote HTTP clients to inspect an archive without downloading audio payloads.
- The combined compressed size of `AUDITUM.md` and `manifest.json` `SHOULD` be **≤ 32 KiB** (and `MUST NOT` exceed `1 MiB`) so a single **64 KiB HTTP `Range` request** from the end of the file retrieves the End of Central Directory (EOCD), Central Directory, `manifest.json`, and `AUDITUM.md` in **1 RTT**.
- **Normative 2-RTT Fallback**: If the Central Directory extends before the 64 KiB tail window, a conforming client `MUST` parse the EOCD (and ZIP64 EOCD Locator/Record when `0xFFFFFFFF` sentinels appear) to read exact `cd_offset` and `cd_size`, and issue a second `Range` fetch for the complete Central Directory.

### 3.4 ZIP Safety Profile and Immutable Snapshots

Inheriting MASA `0.2.0` bundle hygiene, every conformant packer and unpacker `MUST` enforce:

1. **Allowed Compression Methods**: ONLY Method `0` (`STORED`) and Method `8` (`DEFLATE`) are permitted in `auditum/1`. Method `93` (`ZSTD`) and all other compression methods `MUST` be rejected.
2. **Path Safety**: Archive paths `MUST` be UTF-8 (bit 11 set where applicable), Unicode NFC-normalized, relative POSIX paths separated by `/`. Empty path segments, `.`, `..`, leading `/`, backslashes `\`, Windows drive prefixes, NUL/control characters (`U+0000`–`U+001F`), and duplicate normalized paths `MUST` be rejected.
3. **Prohibited Entries**: Symlinks, FIFOs, sockets, device nodes, encrypted entries, and nested archive auto-execution `MUST` be rejected.
4. **Exact Manifest Coverage**: The archive entry set (excluding `mimetype` and `manifest.json`) `MUST` equal the key set of `manifest.json`'s `entries` object. Undeclared files (such as `.DS_Store` or `__MACOSX/`) `MUST` fail validation.
5. **Deterministic Packing**: Packers `MUST` normalize regular-file permissions to `0644`, set the DOS modification timestamp on every entry to **`1980-01-01 00:00:00`**, write to a temporary sibling path, verify digests, and atomically promote without silently overwriting an existing target unless explicitly instructed by host policy.
6. **Bounded Preflight**: Unpackers and validators `MUST` preflight the Central Directory for entry count, total uncompressed metadata bytes, single-entry size, path length, and decompression ratio (default `100:1`) before inflating payloads (see `SECURITY.md`).
7. **Immutable Packed Snapshots**: A packed `.auditum` file `MUST` be treated as an immutable snapshot. Implementations `MUST NOT` mutate packed `.auditum` files in place via tail rewriting; live appends `MUST` be performed in `.auditum.d/` (or an external store) and emitted as a newly packed snapshot.

---

## 4. Canonicalization (RFC 8785 JCS) and Content Addressing

1. **Canonical Serialization**: Every JSON file stored under `layers/`, `disclosures/`, `signatures/`, and `manifest.json` `MUST` be encoded as UTF-8 **RFC 8785 JSON Canonicalization Scheme (JCS)** with no UTF-8 BOM and no trailing newline.
   - Object member names `MUST` be sorted lexicographically by **UTF-16 code-unit order** (RFC 8785 §3.2.3), NOT UTF-8 byte order (supplementary-plane characters `U+10000`–`U+10FFFF` encode as surrogate pairs `0xD800`–`0xDFFF` and therefore sort before BMP characters `U+E000`–`U+FFFF`).
   - Numbers `MUST` follow ECMAScript `Number::toString` IEEE-754 serialization (`-0.0` → `0`, `1.0` → `1`, exponential notation at `< 1e-6` or `>= 1e21`).
   - Insignificant whitespace `MUST` be omitted; `/` `MUST NOT` be escaped as `\/`.
2. **Content-Addressed Digests**: Layer and disclosure identifiers take the form `"sha256:<64-lowercase-hex>"`, computed as `SHA-256(JCS_UTF8_bytes)`. A validator `MUST` verify both that `SHA-256(raw_entry_bytes)` equals the filename hex digest AND that `raw_entry_bytes` is byte-identical to `JCS(parse(raw_entry_bytes))`.
3. **Legacy Digest Preservation**: Layers encapsulating records imported from pre-JCS systems `MAY` carry `legacy_digests[]` (`{alg, digest, canonicalization}`) so prior dated receipts remain verifiable without rewriting historical hashes.

---

## 5. Manifest Specification (`manifest.json`)

The normative schema is [`schemas/v1/manifest.schema.json`](../schemas/v1/manifest.schema.json). `manifest.json` defines 10 neutral keys (9 required, 1 optional):

| Key | Req | Type / Semantics |
| :--- | :---: | :--- |
| `format` | Yes | Exact constant `"auditum/1"`. |
| `spec_revision` | No | Informational draft/minor revision string (e.g. `"1.0.0-draft"`). |
| `profiles` | Yes | Array of declared profile IDs (`[]` valid for bare Tier 0), formatted as `<reverse-dns-or-id>/<major>[.<minor>]`. |
| `required_profiles` | Yes | Subset of profiles a reader `MUST` understand; readers `MUST` fail closed if any listed profile is unsupported. |
| `genesis_id` | Yes | `"sha256:<64-hex>"` of the unique genesis `encounter` layer (`parent_ids: []`). |
| `head_ids` | Yes | Non-empty array of `"sha256:<64-hex>"` DAG tip(s). Multiple tips represent unmerged plural branches. |
| `logical_ids` | Yes | Array of stable external/domain identifiers (URNs, DOIs, sensor IDs; `[]` if none). Keeps Core free of vendor ID prefixes. |
| `projection` | Yes | Export posture: `"full" \| "thin" \| "redacted" \| "absent"`. |
| `media` | Yes | Array of `0..N` `MediaEntry` descriptors. |
| `entries` | Yes | Exact coverage map `{ "<posix-path>": { bytes, sha256, role, media_type, compression?, aligned_64? } }` for every archive entry except `mimetype` and `manifest.json`. |

### 5.1 Five-State `media[]` Model

Every `MediaEntry` declares `id` and `status`:

| `status` | Required Fields | Prohibited Fields | Semantics |
| :--- | :--- | :--- | :--- |
| `"embedded"` | `sha256`, `bytes`, `mime`, `path` | `absence_kind` | Audio payload is stored uncompressed (`STORED`) at `media/sha256/<sha256>.<ext>`. |
| `"external"` | `sha256`, `bytes`, `mime`, `resolvers[]` (≥1) | `path` | Thin/lazy reference resolved over HTTPS/CAS on demand. |
| `"ephemeral_local"` | `absence_kind`, `attributed_to` | `path`, `resolvers` | Time-limited or non-exportable local lease. Packers `MUST` fail closed if asked to embed bytes or write any local filesystem path into a non-local archive. |
| `"withheld"` | `absence_kind`, `attributed_to` | `path` | Audio exists or existed under access/policy withholding; optional `sha256`/`duration_ms` permitted if policy allows. |
| `"absent"` | `absence_kind`, `attributed_to` | `path` | Audio was refused before capture, not retained, unavailable, forgotten, or the encounter is a non-audio inscription. |

- **`absence_kind` enum**: `"refused" | "not_retained" | "unavailable" | "forgotten" | "non_audio"`.
- **`attributed_to`**: Non-empty string naming the governing rule, authority, actor, or technical cause (silent omission is non-conformant).

---

## 6. Append-Only Merkle DAG and Seven Core Layer Kinds

The normative schema is [`schemas/v1/layer.schema.json`](../schemas/v1/layer.schema.json).

### 6.1 Universal Layer Envelope

Every layer file at `layers/sha256/<64-hex>.json` `MUST` contain:
- `schema`: `"auditum.layer/1"`
- `kind`: one of the 7 Core kinds below (or a reverse-DNS extension kind `<domain>/<name>`)
- `parent_ids`: array of `"sha256:<64-hex>"` (`[]` ONLY for genesis `encounter`; `>= 1` for all other layers)
- `created_at`: RFC 3339 UTC timestamp

Optional universal fields:
- `disclosures`: array of `"sha256:<64-hex>"` referencing Merkle-isolated `disclosures/sha256/<64-hex>.json` blobs
- `legacy_digests`: array of `{alg, digest, canonicalization}`
- `ext`: map keyed strictly by reverse-DNS profile identifier (`"org.example.profile/1": { ... }`)

### 6.2 The Seven Orthogonal Core Kinds

1. **`encounter`** *(genesis root; `parent_ids: []`)*: Anchors the bounded listening encounter (`subject`, optional `occurred_at`, `time_zone`, `media_refs[]`, `media_absence`, `capture_apparatus`, `environment`). Every valid archive `MUST` contain exactly one genesis `encounter` (unless pruned by a `forgetting` receipt under Tier 1) matching `manifest.genesis_id`.
2. **`observation`** *(any listening or re-listening pass)*: Records an attributable account by a `listener` (`{type: "human"|"model"|"sensor"|"ensemble", id, label?}`), `time_basis` (`"media_offset_ms"|"utc_iso"|"unanchored"`), optional `media_ref`, `apparatus` (sensor/model/weights SHA-256/input SHA-256/aperture), multi-tier `tiers[]` (events carrying `label`, optional `start_ms`/`end_ms`, `value`, `confidence` `[0,1]`, `uncertainty`, `basis`: `"observed"|"measured"|"inferred"|"interpreted"|"uncertain"`, `notes`), optional `feature_refs[]`, `summary`, and `limits[]`. A re-listening pass is simply a new `observation` layer whose `parent_ids` cites earlier layer(s).
3. **`annotation`** *(additive overlays)*: Curatorial edits, titles, tags, evaluations, cross-record `relations[]`, or post-hoc attestations targeting `target_layer_ids[]` (`annotation_type`: `"curatorial"|"evaluation"|"relation"|"attestation"|"other"`). Eliminates in-place overwrites of prior receipts.
4. **`derivation`** *(non-destructive transforms)*: Records DSP, filtering, extraction, or generative recipes (`operation`, `parameters`, `input_media_refs[]`, `output_media_refs[]`, `reversibility`: `"reversible"|"lossy"|"irreversible"|"unknown"`, `new_subject: boolean`). Setting `new_subject: true` prevents derived outputs from masquerading as independent corroboration.
5. **`dispute`** *(preserved disagreement)*: Links `target_layer_ids[]` (`>= 1`) with `status` (`"open"|"resolved"|"undetermined"`), `actor`, `note`, optional `subject`/`time_range_ms`. If `status == "resolved"`, a non-empty attributable `resolution_note` `MUST` be present. Neither competing layer is ever erased.
6. **`governance`** *(policy, refusal, media release, projection receipt)*: Declares `subtype` and `authority`:
   - `"policy_ref"`: `policy_id`, `policy_sha256`, **`content_included: false` (MANDATORY)**, optional `rules_applied[]`, `withheld[]`. Verbatim policy/covenant/orientation prose `MUST NOT` be placed in public layers.
   - `"refusal"`: Documents a pre-capture or gate refusal (`absence_kind: "refused"`, `attributed_to`, `reason`, optional `policy_sha256`, `content_included: false`, `rules_applied[]`).
   - `"media_release"` *(Tier 1)*: Decoupled revocable audio authorization (`media_releases[]` entries binding `media_sha256`, `genesis_id`, `audience`, `authorized_by`, `basis`, optional `expires_at`, `revoked`). Metadata grants `NEVER` imply audio release; packing `embedded` media into any non-local projection (`projection != "full"` or cross-boundary export) `MUST` fail closed unless a matching non-revoked `media_release` is present.
   - `"projection_receipt"`: Records `target_projection`, `stripped_disclosure_ids[]`, `stripped_media_sha256[]`, and explicit `absences[]` (`absence_kind`, `subject`, `attributed_to`).
7. **`forgetting`** *(Tier 1 dedicated content-free tombstone)*: Declares `pruned_layer_ids[]`, `pruned_media_sha256[]`, `pruned_disclosure_ids[]` (at least one non-empty), `authority`, `reason`, and **`content_included: false` (MANDATORY)**.
   - **Pruned-Ancestor Validation Rule**: While walking `parent_ids` from `manifest.head_ids`, any referenced layer hash absent from `layers/` `MUST` fail validation **UNLESS** that exact hash is named in `pruned_layer_ids[]` of a valid `forgetting` layer present in the archive (or in the host store's tombstone ledger).
   - **Non-Resurrection Rule**: Conforming stores and sync nodes `MUST` retain forgetting receipts as pre-import tombstones and reject any attempt to re-import pruned layers, disclosures, or media bytes.

### 6.3 Forward-Compatibility Preservation Law

Parsers and re-packers `MUST` preserve unknown `ext["<profile-id>"]` entries and unknown extension `kind` layers verbatim during validation, inspection, and re-packing. Readers `MUST` fail closed ONLY when an unsupported profile appears in `manifest.required_profiles`.

---

## 7. Merkle-Isolated Disclosures, `AUDITUM.md`, and Detached Signatures

### 7.1 `disclosures/sha256/<64-hex>.json` (Tier 1)

Normative schema: [`schemas/v1/disclosure.schema.json`](../schemas/v1/disclosure.schema.json). Sensitive or consent-scoped facets (exact GPS coordinates, personal identities, private human notes, owner-local policy/orientation prose, or ungranted summaries) `MUST` be written into `disclosures/sha256/<64-hex>.json` and referenced only by hash in public layers' `disclosures[]`. A redacted projection drops the disclosure file(s) and appends a `governance` (`subtype: "projection_receipt"`) layer without altering a single byte of any prior public layer or invalidating its signature.

### 7.2 Deterministic Projection-Safe `AUDITUM.md`

`AUDITUM.md` is `SHOULD` for Tier 0 (may be omitted by minimal edge telemetry emitters) and `REQUIRED` for human-exchange and archival packs. When present:
- It `MUST` begin with YAML frontmatter binding `format`, `genesis_id`, `head_ids`, `projection`, `profiles`, and `media_status`.
- It `MUST` be deterministically rendered **strictly from fields permitted in `manifest.projection`**.
- Whenever an active governance rule forbids untyped prose, `AUDITUM.md` `MUST` suppress free-text summaries and emit structured typed headers plus attributed absence counts only.

### 7.3 Detached Ed25519 Signatures (`signatures/`) (Tier 1)

Normative schema: [`schemas/v1/signature.schema.json`](../schemas/v1/signature.schema.json). Each signature file at `signatures/<layer-64-hex>.<key-fp-16-hex>.sig.json` holds an Ed25519 signature over the exact raw UTF-8 JCS bytes of `layers/sha256/<layer-64-hex>.json`. `key_fingerprint` is the first 16 lowercase hex characters of `SHA-256(raw_32_byte_ed25519_public_key)`. Both SHA-256 and Ed25519 execute natively in Python and modern browser `SubtleCrypto` without WebAssembly.

---

## 8. Four-Mode Reference Playback Contract

Conforming players `SHOULD` support four playback modes over the same `.auditum` container:

1. **Mode 1 — Raw / Aperture Audio Playback**:
   - **Local files (browsers, including `file://` across Chrome/Firefox/Safari without Service Workers)**: Read EOCD/Central Directory via `File.slice()`, compute `payload_start = local_header_offset + 30 + fname_len + extra_len`, and pass `File.slice(payload_start, payload_start + bytes)` to `URL.createObjectURL()` for native `<audio>` / Web Audio API playback.
   - **Remote HTTPS archives**: Issue HTTP `Range` requests (requiring server CORS `Access-Control-Expose-Headers: Content-Range, Content-Length, Accept-Ranges`), bridged via MSE / Service Worker `206` proxy or direct `external` resolver fallback.
2. **Mode 2 — Choreographed Listening Replay**: Synchronizes audio playback with multi-tier `observation` timelines, confidence/uncertainty overlays, aperture markers, and optional non-destructive cue/sonification tracks.
3. **Mode 3 — Absence / Redacted Playback**: When `media[]` is empty or `status` is `absent`, `withheld`, or `ephemeral_local`, players `MUST NOT` fail with a missing-media error; they `MUST` render the encounter timeline (duration if known, calibrated silence or permitted non-invertible proxy cues) alongside visible/audible rule-attributed absence markers (`absence_kind`, `attributed_to`).
4. **Mode 4 — Plural / Diff Replay**: Plays or inspects two or more `observation` layers or `dispute` branches concurrently (highlighting divergence windows without averaging them into fake consensus) and optionally applies reversible `derivation` chains.

---

## 9. Planned Higher Tiers (Non-Normative Draft)

- **Tier 2 (`auditum.collection/1`)**: Draft schema at [`schemas/v1/collection.schema.json`](../schemas/v1/collection.schema.json) defines composable multi-encounter timelines and cross-encounter ties referencing member `genesis_id` and `head_ids` digests.
- **Tier 2 (`auditum.acoulogy/1`)**: Planned profile for ADM ITU-R BS.2076 spatial object trajectories, dense binary `features/` layouts, and declarative choreographed replay cues.
- **Tier 3 (`auditum.sync/1`)**: Planned federated transport for `thin` manifest negotiation, content-addressed blob sync, optional CARv2 bulk graph exchange, catalog indexing, and read-only MCP query surfaces.

---

## 10. Security, Privacy, and IANA Considerations

### 10.1 Security and Privacy

- Implementers `MUST` enforce all ZIP safety limits in §3.4 and `SECURITY.md` before trusting archive contents.
- Validators `MUST` remain strictly offline and `MUST NOT` resolve remote `resolvers[]` URIs automatically.
- **Acoustic Re-Identification Risk**: Even when `disclosures/` strips GPS coordinates and personal identifiers, raw audio or dense acoustic fingerprints (`soft_bindings`) may still identify speakers or locations; producers `MUST` treat audio release (`media_releases[]`) as an independent authorization boundary.
- **Prompt / Instruction Injection**: Automated agents consuming `.auditum` files `MUST` isolate untrusted observation strings under the Acoustic Trust Boundary (§1.3).

### 10.2 Planned IANA Media Type Registration (RFC 6838)

Upon `v1.0.0` freeze, the maintainers intend to submit an IANA **Vendor Tree** registration for `application/vnd.auditum+zip`:
- **Type / Subtype**: `application` / `vnd.auditum+zip`
- **Structured Syntax Suffix**: `+zip` (RFC 6839)
- **Required / Optional Parameters**: None
- **Encoding Considerations**: Binary
- **Magic Number**: `50 4B 03 04` at offset `0`; `mimetypeapplication/vnd.auditum+zip` at offset `30`
- **File Extension**: `.auditum`
- **Interoperability Considerations**: Only ZIP compression methods `0` (`STORED`) and `8` (`DEFLATE`); ZIP64 permitted; no ZIP encryption.
