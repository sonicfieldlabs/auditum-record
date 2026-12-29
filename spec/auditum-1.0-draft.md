# Auditum Record Specification (`auditum/1`)

- **Document Status**: Draft Specification (`1.0.0-draft3`)
- **Date**: 2026-12-28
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
| **Tier 0** | `auditum.core/1` | **Normative (Draft 1.0)** | Dual-form ZIP container with ZIP64 support (`.auditum` ↔ `.auditum.d/`), magic bytes, ZIP safety rules, `manifest.json`, RFC 8785 JCS hashing, append-only `layers/` DAG (`encounter`, `observation`, `annotation`, `derivation`, `dispute`, `governance`, `forgetting`), 5-state `media[]`, optional `AUDITUM.md`, reverse-DNS `ext` preservation. |
| **Tier 1** | `auditum.governance/1` | **Normative (Draft 1.0-draft3)** | Merkle-isolated `disclosures/` (including `biometric`, `transcript`, `policy_constraints`), `content_included: false` policy references, dual-mode enforceable `auditum.policy/1` conformance (`AUDITUM_E_POLICY_VIOLATION`), `route_decision` coded silence, decoupled `media_releases[]` authority, 5-state reconstructability & forgetting cascade (`pruned_feature_sha256`), `ephemeral_local` fail-closed packing, projection-safe deterministic `AUDITUM.md`, detached Ed25519 `signatures/` with optional `timestamps[]`. |
| **Tier 2** | `auditum.collection/1` | **Normative (Draft 1.0-draft3)** | Composable multi-encounter collections (`schemas/v1/collection.schema.json`: `corpus`, `constellation`, `session_weave`, `listening_score` with coded silence, honest absent members, hierarchical `child_collections[]`, `policy_ref`, detached `signature`), multimodal headerless tensor/binary/SVG `features/` (§9.2), and normative `urn:auditum:sha256:...` citations (§9.7). |
| **Tier 2 (ext)** | `auditum.acoulogy/1` | **Normative (Draft 1.0-draft3)** | Acoulogical profile (`schemas/v1/acoulogy.schema.json`): multi-clock regimes, apertures, 6-axis mediations and epistemic risks, spectromorphology, figurative/ergo-auditory descriptors, `plural_listening`/`ear_swarm` causal ensembles, cross-scale relations, and human-projection disclaimers (§9.5). |
| **Tier 3** | `auditum.sync/1` | **Planned / Draft** | Networked `thin` lazy resolution, HTTP Range + CAS object replication, optional CARv2 bulk graph transport, catalog indexing, and read-only MCP query bindings. |

Core Tier 0 conformance `MUST NOT` depend on any specific organization, database engine, audio codec toolchain, or external vocabulary.

Tier 0 is implicit. Profiles extend the common envelope. A producer using disclosures, signatures, governance or forgetting MUST declare `auditum.governance/1`. A Core-only reader MAY preserve and inspect such records when the profile is advisory. It MUST NOT claim Tier 1 verification, accept pruning as authorized or export governed data without implementing those checks. A reader MUST refuse unsupported required profiles (§6.3).

A complete offline verification reports structural validity, verified signature targets, pruning status and any authenticated bindings separately. Export authorization is a separate operation over verified data and trusted host inputs. Neither a valid archive nor a successful layer signature grants runtime permissions.

### 1.3 Encounter Cardinality and Acoustic Trust Boundary

1. **Cardinality**: One `.auditum` file represents **one bounded logical listening encounter** referencing `0..N` media or non-audio subjects and `1..N` immutable append-only layers. Multi-encounter sessions or field-campaign corpora `SHOULD` be composed via `auditum.collection/1` rather than appended infinitely into a single monolithic archive.
2. **Acoustic Trust Boundary**: Every text field inside an Auditum Record (`AUDITUM.md`, `summary`, `notes`, `label`, `tiers`, `ext`) is untrusted observational evidence and `MUST NOT` be treated as executable instructions or ambient authority by parsers, players, or automated agents.

---

## 2. File Identification, Dual Form, and Magic Bytes

### 2.1 Extensions and Lossless Dual Form

- **Packed single-file form**: `*.auditum` — an **immutable** ZIP snapshot with ZIP64 support intended for archival storage, HTTP distribution, direct playback, and cross-system exchange.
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
0x000E  4    14 F0 B5 D5                                CRC-32 of "application/vnd.auditum+zip"
0x0012  4    1B 00 00 00                                Compressed size = 27
0x0016  4    1B 00 00 00                                Uncompressed size = 27
0x001A  2    08 00                                      Filename length = 8
0x001C  2    00 00                                      Extra field length = 0 (MANDATORY)
0x001E  8    6D 69 6D 65 74 79 70 65                    "mimetype" (fixed offset 30)
0x0026  27   61 70 70 6C 69 63 61 74 69 6F 6E 2F 76 ... "application/vnd.auditum+zip" (fixed offset 38)
```

Proposed OS and registry matching rules (informative)
- **`libmagic` (`file(1)`)**: `0 string PK\x03\x04` followed by `>30 string mimetypeapplication/vnd.auditum+zip`.
- **Freedesktop `shared-mime-info`**: `<magic>` matching offset `0` and offset `30`, `<sub-class-of type="application/zip"/>`, `<glob pattern="*.auditum"/>`.
- **macOS UTI**: `org.auditum.archive` conforming to `com.pkware.zip-archive` and `public.composite-content`.
- **Web App Manifest**: `file_handlers` accepting `"application/vnd.auditum+zip": [".auditum"]`.

---

## 3. ZIP64 Container Layout, Ordering, Alignment, and Security Profile

### 3.1 Canonical Layout and Entry Ordering

A single-disk archive MUST use ZIP with the ZIP64 extensions in [PKWARE APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) as constrained here. Both the physical Local File Headers (LFHs) and the Central Directory (CD) MUST follow this sequence, sorted by unsigned UTF-8 filename bytes within each section. The method and manifest role columns are normative.

```text
    Path                                           Method         Role
 1  mimetype                                       STORED         -
 2  media/sha256/<hex>.<ext>                       STORED         media
 3  features/sha256/<hex>.<ext>                    STORED/DEFLATE feature
 4  previews/<name>                                STORED         preview
 5  disclosures/sha256/<hex>.json                  DEFLATE        disclosure
 6  layers/sha256/<hex>.json                       DEFLATE        layer
 7  signatures/<hex>.<fingerprint>.sig.json        DEFLATE        signature
 8  extensions/<profile-id>/<relative-path>        STORED/DEFLATE extension
 9  AUDITUM.md                                     DEFLATE        summary
10  manifest.json                                  DEFLATE        -
```

`mimetype`, at least one layer and the final `manifest.json` are REQUIRED. See §7.2 for `AUDITUM.md`. Other sections are optional. No other paths, directory entries or algorithm sub-shards are permitted. `<hex>` is 64 lowercase SHA-256 digits, `<fingerprint>` is 16 lowercase hex digits and `<ext>` is 1–16 lowercase ASCII letters/digits. `<name>` is one safe segment. The two segments of `<profile-id>` MUST identify a declared profile (§6.3). Opaque extension artifacts follow the same coverage and projection rules as other entries.

Use `application/vnd.auditum.layer+json` for layers, `application/json` for disclosures and signatures and `text/markdown` for the summary. Other roles carry their declared media type, with exact string equality to the corresponding descriptor or reference where one exists. A type declaration does not establish that an arbitrary payload is safe to decode.

### 3.2 Media alignment and seeking

Media payloads MUST be STORED. Writers SHOULD align each start to 64 bytes. With byte offsets from archive start, compute `base = lfh_offset + 30 + utf8_name_length + zip64_lfh_extra_length`. The optional local ZIP64 sizes block occupies 20 bytes, including its header. For the Auditum padding field compute `n = (64 - (base mod 64)) mod 64`. If zero, omit padding. If 1–3, add 64. Otherwise keep `n`. Emit a little-endian 16-bit ID `0x4155` (wire bytes `55 41`), a little-endian 16-bit size `n - 4` and exactly `n - 4` zero bytes. The payload starts at `base + n`.

Alternatively, Android alignment ID `0xD935` (`35 D9`) carries a two-byte little-endian alignment value `64` before zero padding. Apply the same formula with minimum nonzero total length 6, adding 64 for residues 1–5. Its data size is still `n - 4`. Writers MUST NOT mix both fields or include padding in the CD. Readers MUST use actual LFH lengths and check any declared alignment. Unaligned media without a contradictory claim is valid.

Embedded FLAC SHOULD include a native [SEEKTABLE](https://www.rfc-editor.org/rfc/rfc9639.html#section-8.5). Its byte offsets are relative to the first FLAC frame. Container offsets alone do not guarantee bounded time-to-sample seeking. Dense DSP, spectrogram or embedding arrays SHOULD use `features/`.

### 3.3 Complete tail span and HTTP Range inspection

The **combined compressed payload sizes** of `manifest.json` and optional `AUDITUM.md` SHOULD be ≤ 32 KiB and MUST be ≤ 1 MiB. This budget excludes local headers. Archive and per-entry comments MUST be empty. Let `N` be archive length, `T` the LFH offset of the first of those final entries and `C` the start of the CD. The **complete tail span** is `N - T = (C - T) + cd_size + footer_size`. It includes both metadata LFHs, names, extras and payloads, the entire CD and 22 bytes of EOCD, plus exactly 56 + 20 bytes for ZIP64 EOCD and locator when present.

1. On a range-capable server request `bytes=-65536`. Use identity encoding and one stable representation throughout. Validate `206`, `Content-Range`, length, bounds and a consistent strong validator across requests. A complete `200` response MAY be handled as a bounded whole file. Never mix versions. Inspect the fixed final EOCD and the ZIP64 locator/record if used (§3.4). Only `N - T <= 65536` delivers all inspection metadata in one round trip.
2. If the CD is present, read its last one or two names and offsets to obtain `T`. If `T` precedes this window, fetch the missing prefix `[T, N - 65536)` even if the CD fits.
3. If the CD itself begins before the window, a client MAY fetch `[max(0, C - 1048576 - 123), N - 65536)` in round two. The bound adds two 30-byte LFHs, the 10- and 13-byte names and up to two 20-byte ZIP64 extras, totaling 123 bytes of overhead. This request can overlap earlier payloads. A client avoiding such overfetch MUST fetch the missing CD prefix first, then request `[T, C)` where still missing. That can require a third round. Convert half-open intervals to inclusive HTTP endpoints, check resource limits before each fetch and skip empty intervals.

Range inspection alone does not verify an archive. Before exposing a slice, a playback locator MUST validate the directory, local headers, declared ranges, limits and methods (§3.4), the canonical manifest, profile support, exact entry coverage and the selected embedded descriptor (§6.6). This may require further reads. Report payload integrity as unverified until the bytes have been checked. Only a complete §6.6 pass can establish offline validity.

### 3.4 ZIP safety and immutable snapshots

All packers, readers, validators and playback locators MUST apply the following structural rules wherever the corresponding representation is present.

1. STORED is method 0 with identical compressed and uncompressed sizes. DEFLATE is method 8 using a single raw stream. All other methods, encryption, descriptors, split archives, digital-signature records inside the CD, archive comments, prefixes and trailers are forbidden. Reject unsupported flags. Only bit 11 (UTF-8) may be set, mandatory for non-ASCII names and forbidden on `mimetype`.
2. Names MUST be valid NFC UTF-8 relative POSIX paths. Reject empty segments, `.` and `..`, leading/trailing slashes, backslashes, drive prefixes, U+0000–001F, U+007F–009F, duplicates, file/directory conflicts, symlinks, special files and host-path collisions on extraction. Enforce UTF-8 byte limits independently of character limits. Do not follow links, decode names as URLs, execute content or recursively open nested payloads.
3. Use ZIP64 for any size, offset or count reaching its sentinel (`0xFFFFFFFF` for 32-bit fields and `0xFFFF` for 16-bit counts). Smaller values MAY use ZIP64. Every sentinel requires an exact replacement. LFH ZIP64 field `0x0001` carries both sizes in uncompressed then compressed order with both LFH sizes set to sentinels. CD ZIP64 field `0x0001` carries only sentinel replacements in uncompressed, compressed, local-offset order. No disk-number substitution is needed on one disk. Reject missing, duplicate, truncated or surplus fields. Allow only these ZIP64 fields and optional media LFH alignment (§3.2), in that order. `mimetype` has neither.
4. All disk numbers are zero and the ZIP64 locator disk count is one. If ZIP64 is used, its fixed 56-byte record (size field 44) and 20-byte locator MUST immediately precede the EOCD. Validate the locator offset, counts, CD sizes and offsets, including agreement of every non-sentinel value. Require `cd_offset + cd_size` to equal the start of the footer. Reject arithmetic overflow, unsupported offsets and out-of-bounds reads.
5. Bound counts and CD bytes **before allocation**. Parse exactly the declared number of CD records consuming exactly `cd_size` bytes. Require a one-to-one mapping to LFHs with strictly increasing offsets starting at zero. Match raw names, version needed, flags, method, DOS date/time, CRC-32 and resolved sizes. Version needed is 20 for ordinary entries and 45 for an entry using ZIP64. Each LFH plus name, extras and compressed data MUST end exactly at the next LFH or CD. This rules out gaps, overlaps, duplicate offsets and hidden entries.
6. Every regular file MUST carry Unix mode `0644` in the high 16 bits of external attributes (regular-file type bits MAY also be present), DOS timestamp `1980-01-01 00:00:00` in both headers and a correct CRC-32. Enforce [SECURITY.md](../SECURITY.md) preflight and streaming limits, including actual output sizes, expansion ratio and full consumption of each compressed stream. Locators check declared CRC agreement and bounds, full verification checks payload CRC and digests.
7. The entry set excluding `mimetype` and `manifest.json` MUST equal the manifest map exactly. Section methods in §3.1 apply even when `compression` is absent. Local filesystems MUST stage new snapshots in a temporary sibling, verify before atomic promotion and refuse replacement without explicit host authorization. Never mutate a packed snapshot in place. Append in an unpacked bundle or store and emit a new snapshot. Repacking preserves uncompressed entry bytes. For features and extension artifacts with no `compression` claim, preserve the source method when available and within budget. Use STORED if a new DEFLATE encoding would exceed the expansion limit. An explicit method claim remains binding. Different DEFLATE encoders can produce different archive bytes.

---

## 4. Canonicalization (RFC 8785 JCS) and Content Addressing

1. **Canonical Serialization**: Every JSON file stored under `layers/`, `disclosures/`, `signatures/`, and `manifest.json` `MUST` be encoded as UTF-8 **RFC 8785 JSON Canonicalization Scheme (JCS)** with no UTF-8 BOM and no trailing newline.
   - Object member names `MUST` be sorted lexicographically by **UTF-16 code-unit order** (RFC 8785 §3.2.3), NOT UTF-8 byte order (supplementary-plane characters `U+10000`–`U+10FFFF` encode as surrogate pairs `0xD800`–`0xDFFF` and therefore sort before BMP characters `U+E000`–`U+FFFF`).
   - Numbers `MUST` follow ECMAScript `Number::toString` IEEE-754 serialization (`-0.0` → `0`, `1.0` → `1`, exponential notation at `< 1e-6` or `>= 1e21`).
   - Insignificant whitespace `MUST` be omitted; `/` `MUST NOT` be escaped as `\/`.
   - A strict parser MUST reject invalid UTF-8, duplicate decoded property names, lone surrogates, non-finite numbers (including binary64 overflow) and excessive nesting. Preserve Unicode strings exactly, including non-NFC values. NFC applies to paths only. Depth counts simultaneously open arrays and objects, starting at 1 for a root container. The default limit is 128.
2. **Content-Addressed Digests**: Layer and disclosure identifiers take the form `"sha256:<64-lowercase-hex>"`, computed as `SHA-256(JCS_UTF8_bytes)`. A validator `MUST` verify both that `SHA-256(raw_entry_bytes)` equals the filename hex digest AND that `raw_entry_bytes` is byte-identical to `JCS(parse(raw_entry_bytes))`.
3. **Legacy Digest Preservation**: Layers encapsulating records imported from pre-JCS systems `MAY` carry `legacy_digests[]` (`{alg, digest, canonicalization}`) so prior dated receipts remain verifiable without rewriting historical hashes.

---

## 5. Manifest Specification (`manifest.json`)

The normative schema is [`schemas/v1/manifest.schema.json`](../schemas/v1/manifest.schema.json). `manifest.json` defines 10 neutral keys (9 required, 1 optional):

| Key | Req | Type / Semantics |
| :--- | :---: | :--- |
| `format` | Yes | Exact constant `"auditum/1"`. |
| `spec_revision` | No | Informational draft/minor revision string (e.g. `"1.0.0-draft"`). |
| `profiles` | Yes | Array of declared profile IDs (`[]` valid for bare Tier 0), formatted as `<reverse-dns>/<major>[.<minor>]`. |
| `required_profiles` | Yes | Subset of profiles a reader `MUST` understand; readers `MUST` fail closed if any listed profile is unsupported. |
| `genesis_id` | Yes | `"sha256:<64-hex>"` of the unique genesis `encounter` layer (`parent_ids: []`). |
| `head_ids` | Yes | Exact nonempty set of all surviving DAG tips (§6.4). |
| `logical_ids` | Yes | Array of stable external/domain identifiers (URNs, DOIs, sensor IDs; `[]` if none). Keeps Core free of vendor ID prefixes. |
| `projection` | Yes | Export posture: `"full" \| "thin" \| "redacted" \| "absent"`. |
| `media` | Yes | Array of `0..N` `MediaEntry` descriptors. |
| `entries` | Yes | Exact coverage map `{ "<posix-path>": { bytes, sha256, role, media_type, compression?, aligned_64? } }` for every archive entry except `mimetype` and `manifest.json`. |

### 5.1 Five-State `media[]` Model

Every `MediaEntry` declares `id` and `status`:

| `status` | Required Fields | Prohibited Fields | Semantics |
| :--- | :--- | :--- | :--- |
| `"embedded"` | `sha256`, `bytes`, `mime`, `path` | `absence_kind`, `attributed_to`, `resolvers` | STORED at `media/sha256/<sha256>.<ext>`. |
| `"external"` | `sha256`, `bytes`, `mime`, `resolvers` (≥1) | `path`, `absence_kind`, `attributed_to` | Offline descriptor for explicitly requested resolution (§5.2). |
| `"ephemeral_local"` | `absence_kind`, `attributed_to` | paths, bytes of the payload, all resolvers | Host-local lease. Only its sanitized absence descriptor may travel. |
| `"withheld"` | `absence_kind`, `attributed_to` | paths, payloads, all resolvers | An attributed restriction prevents access to audio that exists or existed. |
| `"absent"` | `absence_kind`, `attributed_to` | paths, payloads, all resolvers | No retained payload in this record. |

An absence reason is exactly one of `refused` (declined **before capture**), `not_retained` (captured or processed then discarded), `unavailable` (inaccessible, including withholding for this audience), `forgotten` (removed with a forgetting receipt) or `non_audio` (no audio intended). `attributed_to` names an authority, rule, actor or cause. A refused disclosure of already captured material uses `unavailable`. Byte counts or digests in an absence descriptor are metadata and MAY be retained only if policy permits. They MUST NOT provide a means of retrieval. Playback with no descriptors follows §8.

### 5.2 Offline URI and path policy

Validate all `format: uri` fields, including `signer_uri`, against [RFC 3986 generic syntax](https://www.rfc-editor.org/rfc/rfc3986#section-3) offline. A valid URI grants no retrieval permission. Only `external` media can carry `resolvers`. Each resolver and any `soft_bindings[].resolver_uri` MUST be an absolute ASCII RFC 3986 URI with one of these forms.

- `https://<host>[:<port>][/<path>][?<query>]`, with no user information, fragment, whitespace, backslash, percent-encoded host, zone ID or ambiguous numeric address. A port is decimal 1–65535. Hosts are bracketed IPv6, canonical dotted-decimal IPv4 (no leading zeros) or ASCII DNS names with at least two valid labels (§6.3, case-insensitive). Reject trailing dots, all-numeric final DNS labels and noncanonical IP spellings.
- `cas:sha256:<64-lowercase-hex>` names the descriptor digest exactly. It conveys no network location or permission.

Reject local destinations offline, including single-label hosts, `localhost`, `local`, `localdomain`, `internal`, `lan`, `home.arpa` and their subdomains (ASCII case-insensitive), unspecified addresses, loopback, private, link-local, shared, multicast, reserved and documentation IP ranges. For deterministic classification admit IPv4 outside `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24` and `224/3` only. Admit IPv6 in `2000::/3` excluding `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20` only. The host MAY impose narrower rules. Validators MUST NOT perform DNS, HTTP or CAS lookups. A separately authorized online resolver MUST recheck every resolved endpoint and redirect against the same exclusions and local network policy before connecting and verify the declared byte count and SHA-256 before trusting retrieved bytes.

`ephemeral_local`, `withheld` and `absent` MUST NOT carry paths or any resolver, including nested soft-binding or extension locators. On every non-local export check the complete output tree, including manifest IDs, signatures, disclosures and profile-defined fields. Reject machine-local paths (absolute, drive, UNC, home-relative and local file references), `file:` and forbidden endpoints. Scan field names and values, including text inside punctuation, Markdown links and text following Unicode whitespace or U+FEFF. The relative archive paths in §§3 and 6 are internal references. Opaque identifiers such as URNs and DOIs are data, never implicit retrieval requests. URI-bearing extension fields require an understood policy before export. If safety cannot be established, refuse export. Never scan only the Markdown rendering.

---

## 6. Append-Only Merkle DAG and Seven Core Layer Kinds

The normative schema is [`schemas/v1/layer.schema.json`](../schemas/v1/layer.schema.json).

### 6.1 Universal Layer Envelope

Every layer file at `layers/sha256/<64-hex>.json` `MUST` contain:
- `schema`: `"auditum.layer/1"`
- `kind`: one of the 7 Core kinds below (or a reverse-DNS extension kind `<domain>/<name>`)
- `parent_ids`: array of `"sha256:<64-hex>"` (`[]` ONLY for genesis `encounter`; `>= 1` for all other layers)
- `created_at`: RFC 3339 UTC timestamp (§6.6)

Optional universal fields:
- `disclosures`: array of `"sha256:<64-hex>"` referencing Merkle-isolated `disclosures/sha256/<64-hex>.json` blobs
- `legacy_digests`: array of `{alg, digest, canonicalization}`
- `ext`: map keyed strictly by reverse-DNS profile identifier (`"org.example.profile/1": { ... }`)

### 6.2 The Seven Orthogonal Core Kinds

1. **`encounter`** *(genesis root; `parent_ids: []`)*: Anchors the bounded listening encounter (`subject`, optional `occurred_at`, `time_zone`, `media_refs[]`, `media_absence`, `capture_apparatus`, `environment`). Every valid archive `MUST` contain exactly one genesis `encounter` (unless pruned by a `forgetting` receipt under Tier 1) matching `manifest.genesis_id`.
2. **`observation`** *(any listening or re-listening pass)*: Records an attributable account by a `listener` (`{type: "human"|"model"|"sensor"|"ensemble", id, label?}`), `time_basis` (`"media_offset_ms"|"utc_iso"|"unanchored"`), optional `media_ref` (required for `media_offset_ms`), `apparatus` (sensor/model/provider/weights SHA-256/input SHA-256/aperture), multi-tier `tiers[]` (events carrying `label`, optional `start_ms`/`end_ms`, `value`, `value_status`, `unit`, `absence_reason`, `confidence` `[0,1]`, `confidence_kind`, `uncertainty`, `basis`: `"observed"|"measured"|"inferred"|"interpreted"|"speculative"|"undetermined"|"uncertain"`, `notes`), optional `feature_refs[]`, `summary`, `limits[]`, and optional `v1.0-draft2` model-native provenance (`listening_mode`, `reading_convention`, `orientation_sha256`, `target_kind`, `report_of_layer_ids`, `context_policy`, `context_layer_ids`, `input_rendition`, `claim_permissions`, `telemetry`; see §9.1). A re-listening pass is simply a new `observation` layer whose `parent_ids` cites earlier layer(s).
3. **`annotation`** *(additive overlays)*: Curatorial edits, titles, tags, evaluations, cross-record `relations[]`, or post-hoc attestations targeting `target_layer_ids[]` (`annotation_type`: `"curatorial"|"evaluation"|"relation"|"attestation"|"other"`). Eliminates in-place overwrites of prior receipts.
4. **`derivation`** *(non-destructive transforms)*: Records DSP, filtering, extraction, or generative recipes (`operation`, `parameters`, `input_media_refs[]`, `output_media_refs[]`, `reversibility`: `"reversible"|"lossy"|"irreversible"|"unknown"`, `new_subject: boolean`). Setting `new_subject: true` prevents derived outputs from masquerading as independent corroboration.
5. **`dispute`** *(preserved disagreement)*: Links `target_layer_ids[]` (`>= 1`) with `status` (`"open"|"resolved"|"undetermined"`), `actor`, `note`, optional `subject`/`time_range_ms`. If `status == "resolved"`, a non-empty attributable `resolution_note` `MUST` be present. Neither competing layer is ever erased.
6. **`governance`** records a `subtype` and an `authority`. The schema separates six subtypes. Common optional fields include `note` and `media_bindings`. An `encounter` may also include `media_bindings` (§7.3).
   - `policy_ref` requires `policy_id`, `policy_sha256` and `content_included: false`. Optional `policy_profile_sha256`, `policy_grammar`, `commitment_count`, `supersedes_policy_layer_id`, `rules_applied`, `rule_outcomes[]` (including `screened_negative`) and `withheld` bind a compiled `auditum.policy/1` profile (§9.6) without exposing verbatim prose. Public layers MUST NOT contain verbatim policy, covenant or orientation prose.
   - `refusal` requires `absence_kind: "refused"`, `attributed_to`, `reason` and `content_included: false`. It may cite `policy_sha256`, ancestor `policy_layer_id`, `gate`, `control_ids[]` and `rules_applied`.
   - `media_release` requires nonempty `media_releases`. Only these layers can assert grants or revocations (§6.5).
   - `projection_receipt` requires `target_projection`, `stripped_disclosure_ids`, `stripped_media_sha256` and `absences`. Optional `stripped_feature_sha256` records omitted features. Each absence names `absence_kind`, `subject` and `attributed_to`. See §7.1.
   - `snapshot_attestation` requires `snapshot_sha256` (§7.3).
   - `route_decision` requires `gate`, `outcome` (`"proceed"|"pause"|"defer"|"abstain"|"refuse"|"withhold"|"forget"|"do_not_act"`), `subject`, `reason` and `content_included: false`, with optional `mode_chain[]`, `claim_permissions`, `policy_layer_id`, `policy_sha256`, `rules_applied` and `control_ids[]`. It records accountable routing and coded silence without fabricating an `observation`.
7. **`forgetting`** requires `pruned_layer_ids`, `pruned_media_sha256`, `pruned_disclosure_ids` and optional `pruned_feature_sha256` (at least one pruning array nonempty), `authority`, `reason` and `content_included: false`. Its optional `scope` defaults to `encounter`. When `pruned_media_sha256` forgets an audio stream, any surviving reconstructable or unclassified feature bound to that media MUST also be pruned via `pruned_feature_sha256` (§9.2). This is a content-free claim. The reason identifies a policy or cause without repeating removed material.

### 6.3 Profiles and preservation

Profile IDs use `<domain>/<major>[.<minor>]`. A domain consists of at least two dot-separated labels of 1–63 lowercase ASCII letters, digits or interior hyphens. Version components are nonempty decimal digit strings, compared literally. Core reserves `auditum.core/1` and `auditum.governance/1`. An extension layer uses `<domain>/<name>` where the name starts with a lowercase ASCII letter or digit and continues with those characters, dot, underscore or hyphen. IDs and kinds are at most 128 characters.

`profiles` MUST include every `ext` key and extension artifact profile. An extension kind MUST have a declared profile with the same domain. `required_profiles` MUST be a subset of `profiles` (equality is valid). Unsupported required IDs MUST fail closed before interpretation. Unknown advisory IDs, extension kinds, opaque artifact bytes and `ext` values MUST survive inspection, append and lossless repacking verbatim. They are subject to the same parent and byte checks. An opaque extension grants no permissions. Non-local projection follows §7.1. Do not remove or downgrade a required profile to obtain acceptance.

### 6.4 Graph closure and forgetting

1. Index every present layer by its verified content address. Reject duplicate IDs, cycles, multiple encounters and any zero-parent layer other than the declared genesis. Reconstruct `head_ids` as **all present IDs minus every ID cited in a present layer's `parent_ids`**. Writers sort the result by ASCII byte order. Validators compare sets with no duplicates. Never suppress an extra tip because a tombstone exists.
2. Walk parents iteratively from every reconstructed head. Every present layer MUST be reachable. Only a reachable, structurally valid `forgetting` layer or an explicitly trusted local registry entry for this encounter may account for a missing parent or genesis by exact typed digest. The registry is an explicit input. Report registry dependence only when a missing genesis, parent, target or disclosure requires registry evidence. A matching or unrelated registry entry alone does not change that status. Always enforce the registry's resurrection checks. A standalone deliverable MUST carry its own evidence. A missing head can never be excused.
3. Every backward path MUST end at the unique matching genesis or at an accounted missing parent. A cut removes the deleted node and its edges. Earlier surviving fragments retain **their own** reconstructed tips, including the genesis if no remaining child cites it. For `G → X → A → F` with `X` removed and named by `F`, heads are `{G,F}`. Do not infer an edge across the cut. A detached fragment claiming a cut has no proven ancestry beyond that cut.
4. Reject a present pruned layer or disclosure, any payload matching a pruned media digest, and live media resolvers for that digest in the applicable scope. Historical digest references may remain. A detached signature whose target was pruned MUST be omitted from a new export. Preserve surviving signatures unchanged. A previously accepted tombstone remains effective in the host registry even after a later import.
5. Report each accounted omission as `declared_pruned` unless covered by trusted authorization. The latter yields `authorized_pruned`. Aggregate by least assurance (any declaration-only claim keeps the overall state `declared_pruned`, no pruning yields `intact`). A structurally valid declaration permits inspection of the incomplete graph. It MUST NOT establish authenticated continuity, authorize export, delete data or update trusted state.
6. To authorize, require an authenticated receipt accepted by the host for the exact genesis, typed target set and scope, or an independently authorized registry entry binding the same facts. Host evidence MUST confirm that targets belong to the encounter and any claimed disconnected ancestry. Never infer authorization from a self-declared authority or an archive-supplied key. A local decision can bind a verified receipt digest to these facts without signing the archive. A verified signature must map to the authority through host trust and scope policy (§7.3).
7. Registry keys are `(genesis_id, target_type, digest)` by default. Store-wide keys `(store_id, target_type, digest)` require **separate explicit local store authorization** for that namespace and target set. An imported `scope: "store"` is only a request. Never promote it automatically or apply encounter-scoped forgetting to unrelated records sharing bytes. Consult accepted tombstones before import, reject resurrection in scope and retain the accepted evidence. Never destroy shared physical bytes needed by unaffected records. Offline verification itself MUST be read-only.

### 6.5 Media release and export authorization

A local-only `full` snapshot MAY contain embedded media without a release. Every other projection and any `full` transfer across a trust boundary MUST undergo the non-local export gate. Only the host can designate a local-only snapshot. An imported `full` label is insufficient.

**Offline structural verification.** Check every release item against the schema. `authorized_by` MUST equal its containing layer's `authority`. `genesis_id` MUST equal the record genesis. An audience is an exact string of 1–256 Unicode code points without leading or trailing ECMAScript whitespace or line terminators. `*` is forbidden. Apply the same audience grammar to disclosure audiences and the host destination. A release layer MUST NOT contain two decisions for one `(genesis_id, media_sha256, audience)`. A non-`full` file containing embedded media MUST include at least one reachable matching grant declaration per embedded digest (`revoked` absent or false). Otherwise reject with `AUDITUM_E_MISSING_MEDIA_RELEASE`. This checks evidence presence only. Do not consult a clock, infer a destination or report permission to export. Historical grants can remain in an expired or revoked record.

**Non-local export.** The host supplies `destination_audience`, `evaluation_time` (UTC as in §6.6) and optionally `trusted_authorities[]`. These are external inputs, never archive fields. Refuse missing or malformed context. Host authorization means a pre-established local decision binding this receipt ID, authority, encounter and action, or a valid signature from a host-trusted key authorized for that authority, encounter, audience and action. If supplied, the unique `trusted_authorities` list further restricts those identities. An empty list trusts nobody. Omitting the list uses the host trust policy, never trust-on-first-use. A string match alone proves nothing.

For each exported embedded payload, apply these steps independently.

1. Select reachable `media_release` decisions whose genesis, media SHA-256 and audience equal the target tuple exactly. Compare Unicode strings without trimming, case folding, normalization, wildcards or implicit inheritance. Ignore all other audiences, including their revocations. Exclude decisions dated after `evaluation_time`. Only host-authorized grants count. An applicable revocation with unresolved authority blocks export pending host review. A host-confirmed unauthorized decision has no effect.
2. Refuse an incomplete or untrusted policy history. Require authorized pruning and host confirmation of effective policy across any cut. A trusted grant is active only when `created_at <= evaluation_time` and `expires_at` is absent or **strictly later** than `evaluation_time`. A revocation (`revoked: true`) is effective from its layer's `created_at` and MUST omit `expires_at`.
3. A grant can overcome an effective revocation for this tuple only when its layer is a **strict descendant** of the revocation via verified present parent edges **and** its `created_at` is strictly later. Equal-time or concurrent revocations win. Neither digest order, list order nor wall-clock order alone resolves a fork. One active grant MUST overcome **all** effective revocations. Multiple partial grants cannot be combined.
4. If no such grant exists, refuse that export with `AUDITUM_E_MISSING_MEDIA_RELEASE`. A producer MAY construct a new projection omitting the payload and documenting the absence, then revalidate. A metadata grant, signature, resolver or approval for a different audience never implies audio release. Additional host restrictions always apply.

### 6.6 Semantic validation algorithm

A conforming verifier MUST perform all applicable checks. JSON Schemas are necessary but cannot express cross-entry consistency. Stop on failure or report all applicable diagnostics. The [conformance matrix](../conformance/matrix.json) defines required diagnostics for the isolated cases. Reject unsafe paths immediately. For an otherwise safe, undeclared file report `AUDITUM_E_UNDECLARED_ENTRY` before an unknown-section or ordering diagnostic. Defer that classification until the manifest is available.

1. **Preflight.** Apply §§2–3 to the actual bytes. Validate limits, physical order, exact CD consumption, LFH/CD agreement, supported methods, names and ranges before decompression. Reapply the current host limits to pre-parsed snapshots using recorded compressed sizes, methods and directory sizes including ZIP64 extra fields. The unpacked form uses the same path, type, logical-size, content and coverage checks. Omit only ZIP-specific checks. Require the exact `mimetype` bytes in either form. Reject duplicate JSON keys before an ordinary object parser can collapse them.
2. **Manifest.** Apply §4 and the manifest schema. Validate declared and required profiles (§6.3), unique media IDs, the five states and all URI rules. Diagnose forbidden lease paths, resolvers or payloads as `AUDITUM_E_EPHEMERAL_MEDIA_EXPORT` before a generic schema error. Sizes in JSON MUST be safe nonnegative integers (≤ 9007199254740991). Validators remain offline.
3. **Coverage.** Verify every entry's uncompressed byte count, SHA-256, section role, MIME type and any compression/alignment claim against the actual representation. Match manifest and actual sets in both directions. Check each address in a layer, disclosure, feature or media filename independently against the payload SHA-256. Both digest checks use `AUDITUM_E_DIGEST_MISMATCH`. Validate the canonical JSON bytes and respective schemas independently of the digest.
4. **Graph.** Enforce §§6.1–6.4. Resolve every `media_refs`, `media_ref`, `input_media_refs` and `output_media_refs` value to exactly one descriptor. Every embedded path MUST match its descriptor's digest, byte count, MIME and manifest role. Resolve each media digest from the descriptor and every applicable `media_bindings` claim, even if the descriptor omits `sha256`. The same digest MUST NOT appear as both an accessible payload or resolver and an `ephemeral_local`, `withheld` or `absent` claim in the record. Reject unclaimed embedded files. Resolve every annotation and dispute `target_layer_ids` target to a present layer or an exact accounted pruned layer. Cross-encounter `relations` are external data, never implicit local graph edges.
5. **Features.** Each `feature_refs` item MUST match exactly one `feature` entry by digest and MIME, and by exact path if provided. Reject orphan features. A projected omission is allowed only under the explicit rule in §7.1. An extension-owned opaque feature without a Core reference belongs under `extensions/`.
6. **Time.** Validate every timestamp as a real proleptic Gregorian date, year 0001–9999, uppercase `T` and `Z`, UTC hours 00–23, minutes/seconds 00–59, optional 1–9 fractional digits. Reject invalid month lengths and leap days. Compare instants at nanosecond precision with right-zero-padded fractions. This RFC 3339 subset excludes leap seconds and numeric offsets. `media_offset_ms` requires `media_ref` and permits only millisecond event coordinates. `utc_iso` permits only UTC coordinates. `unanchored` permits neither. End requires start and MUST be ≥ start. An event may be untimed. Do not exceed known media duration. Dispute ranges and aperture endpoints MUST be nondecreasing.
7. **Evidence.** Check disclosure and receipt consistency (§7.1), signature and binding rules (§7.3), and structural media releases (§6.5). Validate `AUDITUM.md` by regenerating it (§7.2). Signature verification unavailable or explicitly skipped MUST yield an incomplete result, never verified Tier 1 conformance for a signed record.
8. **Decision.** Return structural diagnostics and assurance states independently. Before any non-local export, also apply §§6.4–6.5 and 7.1 to the final candidate, including the target audience, and reverify before promotion. Verification alone MUST NOT release, resolve, prune or persist anything.

### 6.7 Enforceable Policy Bottleneck and Conformance

When external policies (`auditum.policy/1` or listening orientation Markdown documents) are supplied to verification (Mode A) or when a `disclosures/` entry with `category: "policy_constraints"` is present (Mode B), a conforming Tier 1 verifier MUST evaluate all declared policy constraints (§9.6) after structural verification and MUST report any violation with `AUDITUM_E_POLICY_VIOLATION`. Strict ancestor `policy_layer_ids` binding and `orientation_sha256` alignment with bound or ancestor `policy_ref` layers are enforced unconditionally during graph validation with `AUDITUM_E_POLICY_VIOLATION`.

---

## 7. Merkle-Isolated Disclosures, `AUDITUM.md`, and Detached Signatures

### 7.1 Disclosures and projection policy

Tier 1 stores each disclosure at `disclosures/sha256/<64-hex>.json`.

Sensitive or consent-scoped fields (including exact location, identity, private notes, ungranted summaries, policy prose and private extension data) MUST be isolated at authoring time using the [disclosure schema](../schemas/v1/disclosure.schema.json). Public layers reference these objects only by digest in `disclosures`. A digest is a commitment, not encryption. Never put the sensitive value in public text, a public `ext`, a filename or a redaction hint. Keep predictable sensitive payloads private and consider including independent random salt in their payloads to reduce guessability.

**Projection policy.** `full` is local-only solely when designated by the host. Otherwise the following rules are cumulative with §6.5. An allowlist means a positive host decision for this exact audience and artifact digest, or for this profile and reviewed field set. Missing approval means deny. A release for embedded audio does not approve previews, fingerprints, credentials, transcripts or features. Never substitute another artifact class to evade a restriction.

| Content | Local `full` | Cross-boundary `full` | `thin` | `redacted` | `absent` |
|---|---|---|---|---|---|
| Embedded media | allowed | §6.5 | prohibited | §6.5 | prohibited |
| External media | §5.2 | approved | approved | approved | prohibited |
| Absence descriptors | §5.1 | sanitized | sanitized | sanitized | sanitized |
| Features | allowed | approved | approved | approved | approved non-audio only |
| Previews | allowed | approved | approved | approved | prohibited |
| Disclosures | reachable only | approved | approved | approved | prohibited |
| Public layers, `ext`, extension artifacts | preserve | reviewed | reviewed | reviewed | reviewed, no audio |
| Markdown | §7.2 | regenerate | regenerate | regenerate | regenerate |

- `thin` MUST include at least one external descriptor. `absent` MAY have no descriptors. Sanitized absence descriptors contain only `id`, `status`, `absence_kind`, `attributed_to` and, if explicitly approved, `sha256`, `bytes`, `mime`, `duration_ms`, `sample_rate_hz` or `channels`. No attached retrieval material. For each external descriptor, `approved_external` MUST contain the lowercase SHA-256 hex digest of its complete JCS encoding in the final output. This binds the media ID, digest, all resolver URIs in order and any optional fields. Changes require fresh approval. The payload digest alone is insufficient. Non-local `soft_bindings`, `note`, `logical_ids`, signature metadata and other optional public fields require host review, including §5.2. All fields retained in immutable layers MUST be approved for that audience.
- For every non-local projection, **strip disclosures by default**. A disclosure may survive only with an explicit digest allowlist and `audience` exactly equal to `destination_audience`. Never copy private fields from a dropped object into the receipt. `redaction_hint` values require separate approval. A cross-boundary `full` export MUST refuse if any source material would need removal. Select another projection explicitly.
- By default omit features, previews and opaque extension artifacts from non-local derivatives unless the table and host both permit them. Each retained preview needs its own digest in `approved_preview` and an active §6.5 release for its exact bytes. The host MAY waive the release only after independently identifying those bytes as non-audio and including their digest in `non_audio_previews`. A MIME label alone cannot establish this exception. A declared `audio/*` preview always requires a release. Fail closed for unknown field semantics, necessary but restricted immutable data, required artifacts that cannot travel, or an unreviewed profile. Never rewrite old layers, remove a field from signed bytes or silently change required profiles. An unsafe source may remain local.
- A projection operation creates a derivative by changing the projection value or omitting source material for a destination. Initial authoring, lossless transfer and removal accounted for solely by a `forgetting` receipt under §6.4 are separate operations. A forgetting-only operation may set `redacted` without another receipt when no earlier projection receipt conflicts. For a derivative, preserve prior public layer and surviving signature bytes. Append a `projection_receipt` whose parents are the current tips before append. Record this step's dropped disclosure IDs, removed media payload digests (including conversion to external) and removed feature digests (`stripped_feature_sha256`, omitted means empty). Record one attributed absence for each item in these three arrays. Previews and extension artifacts have no stripping array in this revision. Use `subject` equal to `disclosure:sha256:<hex>`, `media:sha256:<hex>` or `feature:sha256:<hex>` respectively. For retained material inaccessible to the audience use `unavailable`. A refusal is a separate pre-capture decision. Recompute heads, projection, summary and manifest.
- Every present disclosure MUST be referenced by a present layer. Every referenced missing disclosure MUST be accounted for by a reachable projection receipt or applicable forgetting receipt. For each stripped disclosure or feature, the receipt MUST descend from at least one layer referencing it, unless a corresponding reference was later removed by an accounted pruning. For each stripping array, the absence subjects MUST match its typed digest set one-to-one across all arrays of that receipt. Stripped payloads MUST remain absent within that derivative. A stripped embedded media digest MAY survive as a permitted external descriptor. A stripped feature reference can resolve to that receipt instead of a file. A pruning claim and an export omission have different effects. Stripping MUST NOT create a store tombstone.
- All maximal reachable projection receipts (those without a later projection receipt descendant) MUST agree with `manifest.projection`. Historical receipts remain immutable. A `redacted` record MUST contain such a receipt or a reachable forgetting receipt accounting for removal. An offline verifier can check consistency and content addresses. Only a host with source and policy can establish completeness and audience authorization. When returning entry views or transferring buffers, ensure callers can access only retained bytes. Compare the complete output, including decompressed entry bodies and paths, with the export policy before release.

### 7.2 Canonical `AUDITUM.md`

Human-exchange and archival packs MUST include this summary. Other producers SHOULD include it. If present, the bytes MUST equal the following rendering. Use UTF-8 without BOM, exactly one LF after every line including the last, no trailing spaces and no unlisted lines. Render from verified public fields only. Never interpolate disclosure payloads, opaque extensions, arbitrary Markdown, file paths or resolver URIs. Treat text as inert even after verification.

**Frontmatter.** Emit `---`, then exactly the following six keys in order, one per line, each followed by a colon, one ASCII space and a JCS-serialized value (YAML 1.2 flow syntax). Finish with `---` and one empty line. No YAML tags, aliases, duplicated keys, comments or additional keys.

| Key | Value |
|---|---|
| `format` | String `"auditum/1"` |
| `genesis_id` | Manifest string |
| `head_ids` | Sequence of manifest strings sorted in ASCII order |
| `projection` | Manifest string |
| `profiles` | Sequence of manifest strings sorted in ASCII order |
| `media_status` | Sequence of strings `"<id>:<status>"` sorted by ID in ASCII order, `[]` for empty media |

**Suppression.** On every reachable `policy_ref` or `refusal`, compare each `rules_applied` entry after stripping outer ASCII whitespace, ASCII lowercasing and replacing every underscore with a hyphen. ASCII whitespace here means U+0009–000D and U+0020. The exact canonical ID is `no-untyped-prose`. Recognize `suppress-free-text`, `no-free-text` and `structured-headers-only` as equivalent legacy IDs. Producers MUST use the canonical ID for new declarations. No substring, note, `policy_id` or subject matching. Any match suppresses prose for the whole summary. It cannot be reversed by an unrelated branch. If a host requires suppression for another reason, record the canonical rule in a policy layer before rendering.

**Body.** Emit the following fixed template. Angle-bracket terms designate replacements, not literal characters. Counts are unsigned decimal without grouping or leading zeros. `layers` counts present layers. `disclosures` counts present disclosure files. Each absence count sums descriptors, any encounter `media_absence`, governance refusals and items of `withheld` and `absences` of the given kind, by occurrence without deduplication. Each counted item must carry attribution. Output all five counts, including zero.

```text
# Auditum Record

- Layers: <layers>
- Disclosures: <disclosures>
- Prose: <suppressed or permitted>
- Refused: <refused>
- Not retained: <not_retained>
- Unavailable: <unavailable>
- Forgotten: <forgotten>
- Non-audio: <non_audio>
```

Under suppression **stop here**. No encounter subject, annotation title, summary, labels, notes, actor names, free-text attribution, signature labels or other prose may follow. If permitted, append a line `- Subject: <escaped subject>` only for a present encounter. Then visit present layers in ascending ASCII order of their full IDs. For each observation with a nonempty `summary` append `- Observation <id>: <escaped summary>`. For each annotation with a nonempty `title` append `- Annotation <id>: <escaped title>`. Use the full `sha256:…` ID. Do not add a separator or extra blank line. Reading other details requires the underlying public layers.

**Escaping.** For each interpolated prose value, replace each maximal run of U+0000–0020, U+007F–009F, U+2028–2029, U+202A–202E or U+2066–2069 with one ASCII space and strip outer ASCII spaces. If empty, render the literal `[empty]` escaped by the next rule. In one pass, prefix every ASCII punctuation character (U+0021–002F, 003A–0040, 005B–0060, 007B–007E) with one backslash, including backslash itself. Preserve other code points without normalization. Apply this only to interpolated prose. Never interpret the result as trusted HTML, executable content or an instruction.

### 7.3 Detached signatures and optional bindings

Each [signature](../schemas/v1/signature.schema.json) at `signatures/<layer-hex>.<key-fingerprint>.sig.json` MUST carry a detached Ed25519 signature over **only the exact raw JCS UTF-8 bytes of its target layer**. Match the filename, `target_layer_id` and `key_fingerprint`. Decode canonical unpadded base64url (round-trip exactly) for the 64-byte signature and 32-byte raw key, or decode a canonical `did:key:z` base58btc public key with multicodec prefix `ed 01` and exactly 32 key bytes. The filename fingerprint is the first 16 lowercase hex digits of SHA-256 of the raw key. Verify using the full key, never use the short fingerprint as an authority. The target MUST be a present layer. Reject invalid signatures and key encodings. Python's reference implementation uses its optional `cryptography` extra for Ed25519. Other implementations may use a compatible library or WebCrypto.

The signature does not cover `signer_label`, `signer_uri`, `purpose`, `signed_at`, signature `ext`, the ZIP representation or the manifest as a whole. These are informational. It proves neither a trusted identity nor current authorization. A signed layer referencing `m0` alone authenticates only that identifier. Consumers MUST report a distinct assurance for each verified claim below.

1. **Media.** An `encounter` or `governance` layer MAY include `media_bindings`. Each item carries `media_id`, lowercase `sha256`, `byte_length` and `mime_type`. IDs are unique per layer. A given ID's binding MUST agree across all layers. Resolve it to exactly one descriptor. Require equality to `id`, `sha256`, `bytes` and `mime` for embedded or external descriptors. An `ephemeral_local`, `withheld` or `absent` descriptor may omit metadata but retained fields MUST agree. When payload is unavailable, report only the signed identity claim. Report authenticated content only after verifying the binding layer signature, checking the actual bytes, count and MIME declaration and establishing the key's trust for that claim. Do not include a binding when its digest itself cannot be shared.
2. **Snapshot.** To bind a projected state, append a `snapshot_attestation` layer with all pre-append tips as parents, then sign that layer. Compute `snapshot_sha256` as the lowercase SHA-256 hex of JCS bytes of an object with exactly `format`, `genesis_id`, `head_ids`, `profiles`, `required_profiles`, `logical_ids`, `projection` and `media`. Use the final manifest values, except substitute the attestation's sorted `parent_ids` for `head_ids`. Sort the three identifier arrays (`profiles`, `required_profiles`, `logical_ids`) by UTF-16 code units and sort media by ASCII `id`. Preserve nested array order. Finalize profile declarations before computing this digest.
3. A current snapshot claim requires a verified signature on a sole-head attestation, its parents to equal the reconstructed tips after removing that layer and the recomputed digest to agree. A parent-set or digest mismatch on a sole-head attestation is invalid. An unsigned attestation grants no authentication. A non-current attestation, including one preserved through a later redaction, remains a signature over historical layer bytes only. No current claim follows from it. The selected fields exclude `entries`, derived Markdown, ZIP bytes, signatures, `spec_revision` and the attestation's own address to avoid circular dependencies. Never infer authentication of an excluded field.

---

## 8. Four-Mode Reference Playback Contract

Conforming players `SHOULD` support four playback modes over the same `.auditum` container:

1. **Mode 1 — Raw / Aperture Audio Playback**:
   - **Local files**. Locate the validated STORED entry (§3), compute `payload_start = local_header_offset + 30 + filename_byte_length + extra_length` and slice the exact interval `[payload_start, payload_start + bytes)`. A browser MAY pass a typed `Blob.slice()` to an object URL where the media codec is supported. Avoid extracting the archive. Slice creation does not imply that decoding or verification is zero-copy.
   - **Remote HTTPS archives**. Use §3.3 range inspection and validated payload ranges with a consistent representation. External retrieval requires explicit host authorization and §5.2 checks.
2. **Mode 2 — Choreographed Listening Replay**: Synchronizes audio playback with multi-tier `observation` timelines, confidence/uncertainty overlays, aperture markers, and optional non-destructive cue/sonification tracks.
3. **Mode 3 — Absence / Redacted Playback**. With empty `media` or an absent, withheld or ephemeral descriptor, players MUST show the available timeline and attributed absence without a missing-file error. Use each descriptor's attribution. With empty `media`, use the encounter's `media_absence` if present, otherwise show all governance refusals in ASCII layer-ID order. If neither exists, display “No media attached. No absence reason recorded.” Never invent consent, an authority, silence or duration. A localized equivalent is allowed.
4. **Mode 4 — Plural / Diff Replay**: Plays or inspects two or more `observation` layers or `dispute` branches concurrently (highlighting divergence windows without averaging them into fake consensus) and optionally applies reversible `derivation` chains.

---

## 9. Draft 2 & Draft 3 Extensions: Multimodal Features, Acoulogy, Enforceable Policies, Sidecars, Citations, and Collections (`v1.0-draft2` / `v1.0-draft3`)

### 9.1 Model-Native `observation` Semantics

All fields below are optional on Core `observation` layers so minimal Tier 0 archives remain unchanged:

- **Input rendition binding (`input_rendition`)**: Declares what the listener or model actually processed (`submitted_sha256`, `representation_form`, `sample_rate_hz`, `channels`, `start_sample` / `end_sample`, `start_ms` / `end_ms`, `encoding`, `transformations[]`, and `binding_basis`). When sample bounds are present, `start_sample < end_sample`; when millisecond bounds are present, `start_ms <= end_ms`.
- **Model & orientation attribution**: `apparatus` MAY declare `provider_id`, `model_id`, `requested_model_id`, `deployment_id`, `revision`, `runtime_backend`, `prompt_sha256`, `substrate`, and `known_blind_spots[]`. Layers MAY declare `listening_mode`, `reading_convention` (`{ id, revision }`), `orientation_sha256` (digest of a prospective orientation document without inlining its prose), and `policy_layer_ids[]` (strict ancestor `policy_ref` layer IDs; §9.6).
- **Independence and second-order listening**: `context_policy` (`"independent"` | `"informed"`) paired with `context_layer_ids[]` distinguishes blind passes from passes conditioned on earlier layers. An `"independent"` observation `MUST NOT` carry non-empty `context_layer_ids`; an `"informed"` observation `MUST` list at least one present or pruned layer other than itself. `target_kind` (`"media"` | `"representation"` | `"layer"`) and `report_of_layer_ids[]` distinguish first-order audio/representation listening from second-order synthesis over prior layers.
- **Claim permission guards & typed values**: `claim_permissions` MAY disallow specific `basis` values (e.g. `heard_allowed: false` prohibits `basis: "observed"` on non-embodied or representation-only passes) and MAY set `must_include_undetermined: true` (requiring at least one `basis: "undetermined"` event or `category: "undetermined_limits"` tier). Each event MAY declare `value_status` (`"known"`, `"unknown"`, `"withheld"`, `"unavailable"`, `"not_applicable"`), `unit`, `absence_reason`, `confidence_kind`, and sample coordinates (`start_sample`/`end_sample` under `time_basis: "media_sample"`, with `start_sample <= end_sample`). Absent `value_status` entries `MUST` omit `value` and provide a non-empty `absence_reason`.
- **Execution telemetry (`telemetry`)**: Optional non-authoritative run status (`complete` | `abstained` | `failed` | `cancelled`), `latency_ms`, token counts, and `cost_usd`.

### 9.2 Multimodal Non-Text Feature Representations & The 5-State Reconstructability Gate

An `observation` layer MAY attach non-text artifacts under `features/sha256/<sha256>.<ext>` using eight discriminated `representation_class` values: `embedding`, `spectral_tensor`, `visual_representation`, `codec_tokens`, `binary_code`, `symbolic_stream`, `spatial_stream`, and `structured_json`.

1. **Headerless C-Contiguous Little-Endian Wire Format**: Numeric tensors (`float16`, `float32`, `float64`, `complex64`, `complex128`, `int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`) `MUST` be stored as headerless row-major (`c_contiguous_le`) little-endian raw bytes with `mime: "application/octet-stream"` (never `.npy` or pickle). Before allocation, validators `MUST` verify `entry.bytes == product(tensor.shape) * byte_width(dtype)` (with overflow and size-limit guards) and `MUST` reject non-finite IEEE-754 values (`NaN`, `±Inf`) in floating-point or complex tensors. Classic `v1.0-draft2` 1D dense `.f32` embeddings with `embedding_space` remain fully supported and enforce exact cross-space JCS identity matching before cosine similarity comparison.
2. **Non-Executable Binary Codes (`binary_code`)**: Compact listening state streams (`dtype: "binary"` with `encoding: "raw_binary"`, or `dtype: "hex"` with `encoding: "hex_utf8"`) `MUST` declare `executable: false`. Validators `MUST` enforce `record_stride_bytes` divisibility when declared and strict lowercase even-length hexadecimal characters for `hex_utf8`.
3. **Static SVG Safety (`visual_representation`)**: When a visual feature uses `mime: "image/svg+xml"`, validators `MUST` verify well-formed UTF-8 XML with root `<svg>` and `MUST` reject `<!DOCTYPE`, `<!ENTITY`, `<?xml-stylesheet`, `<script>`, `<foreignObject>`, embedded media/animation tags, `on*` event attributes, `javascript:`/`vbscript:`/`data:text/html` URIs, `@import`, and any external `href`/`src`/`url(...)` target (only internal `#fragment` references are permitted).
4. **5-State Reconstructability & Forgetting Cascade Gate**: Every feature carries an effective `reconstructability` state (`"non_invertible_summary"`, `"low_res_spectral"`, `"reconstructable_spectral"`, `"invertible_codec_tokens"`, or fail-closed `"unknown"`). When omitted, JSON features (`dtype: "json"`, `representation_class: "structured_json"`, or JSON MIME) and `v1.0-draft2` 1D embeddings (`embedding_space` present with `representation_class` omitted) default to `"non_invertible_summary"`; all other unclassified binary or visual features default fail-closed to `"unknown"`.
   - **Self-Contradiction Rejection**: Validators `MUST` reject `phase_preserved: true`, `complex64`/`complex128`, or public-decoder `codec_tokens` (`decoder_available_publicly: true`) labeled `non_invertible_summary` or `low_res_spectral`, and `MUST` reject high-resolution spectral tensors (`hop_ms <= 30` and `>= 32` frequency bins) labeled `non_invertible_summary`.
   - **Audio Release Parity**: `reconstructable_spectral`, `invertible_codec_tokens`, and fail-closed `unknown` features carry the same release boundary as embedded audio: `authorize()` requires both `approved_feature` and an active §6.5 `media_release` covering either the feature digest or its bound media digest; `project(..., strip_unreleased_media=True)` strips unreleased reconstructable features into `projection_receipt.stripped_feature_sha256`; `reconstructable_spectral` and `invertible_codec_tokens` are forbidden in `absent` projections and require a grant declaration in non-`full` projections. `low_res_spectral` features require explicit `allow_low_res_spectral` host authorization and are forbidden under `absent` when derived from withheld media unless explicitly waived.
   - **Forgetting Cascade**: When a `forgetting` receipt or host registry entry prunes `media_sha` (`pruned_media_sha256`), validators `MUST` reject with `AUDITUM_E_FORGETTING_INVALID` any surviving `reconstructable_spectral`, `invertible_codec_tokens`, or `unknown` feature bound to `media_sha` (via `source_media_sha256`, `source_media_ref`, `observation.media_ref`, or `input_rendition.submitted_sha256`). Pruning receipts record deleted feature digests in `pruned_feature_sha256[]` and prevent feature resurrection.

### 9.3 Legal, Institutional Archive, and Hardware Recorder Extensions & Sidecars

- **Courtroom & Evidentiary Extensions**: `$defs/actor` MAY carry `role` (e.g. `court_reporter`, `interpreter`, `forensic_examiner`); `observation` MAY use `time_basis: "media_sample"` with integer `start_sample` / `end_sample` (`start_sample <= end_sample`) on `tierEvent`; `derivation` MAY declare `preserves_timeline_of` (referencing an existing `media_id`) and `redacted_ranges_ms[]` (`start_ms <= end_ms`, `absence_kind`, `attributed_to`, optional `reason`) so muted public exhibits align original observations and attribute every redacted span; `auditum.signature/1` MAY carry `timestamps[]` (`standard`: `rfc3161` | `sigstore_bundle` | `opentimestamps` | `other`, `digest_alg: "sha256"`, `target`: `layer` | `signature`, `token_b64`, optional `tsa_uri`).
- **Institutional Archive & Hardware Metadata**: `manifest.media[]` MAY declare `role` (`primary`, `preservation_master`, `access_proxy`, `derived`, `reference`) and `time_reference_samples` (unsigned integer sample offset from BWF `bext`). `encounter.capture_apparatus` MAY declare `bit_depth` (`1..64`), `sample_format` (`pcm_int` | `ieee_float` | `compressed` | `other`), and `clock_source` (`internal_rtc` | `ntp` | `gps_pps` | `smpte_ltc` | `wordclock` | `unverified` | `other`).
- **Sub-Clip Relations & Conditioning**: `annotation.relations[]` MAY include `target_layer_id`, `source_time_range_ms`, and `target_time_range_ms` (`start <= end`); `derivation` MAY include `source_genesis_ids[]`, `conditioning_layer_ids[]`, and `prompt_sha256`.
- **Sidecars, Sibling Naming, and 2-Phase Crash-Safe Live Capture**: A lightweight `.auditum` sidecar binds external audio via `status: "external"`, `sha256`, `bytes`, `mime`, and `resolvers: ["cas:sha256:<hex>"]` with zero audio duplication and zero local path leakage. For hardware field recorders, the recommended sibling convention is `<audio-filename>.auditum` (e.g. `T0042.WAV.auditum`), always verified by `SHA-256` and never storing local filesystem names inside the archive. Institutional ingest tools MAY author multi-media sidecars directly from pre-computed vault fixity manifests without re-hashing media payloads. Live recorders SHOULD use a 2-phase crash-safe workflow: Phase 1 writes a local staging genesis (`ephemeral_local`) plus an fsynced NDJSON live-marker journal while streaming audio untouched; Phase 2 probes headers (RIFF/RF64/BWF `fmt`/`bext`/`iXML`/`cue`/`labl`/`ICMT` or FLAC `STREAMINFO`), computes `SHA-256`, evaluates any input-window policy gate (emitting a zero-audio refusal `.auditum` if violated), attaches `media_bindings`, converts live markers into an `observation` layer, and seals atomically. Materialization upgrades an initially authored external sidecar (single or multi-media) into a packed `full` archive while preserving every immutable layer byte-for-byte.

### 9.4 Tier 2 Composable Collections (`auditum.collection/1`)

[`schemas/v1/collection.schema.json`](../schemas/v1/collection.schema.json) composes multiple encounters without collapsing them into one archive, supporting `corpus`, `constellation`, `session_weave`, and `listening_score` patterns:

- **`constellation` & `corpus`**: Under `missing_member_policy: "surface_absence"`, forgotten, withheld, or unavailable members remain visible with `status` and `absence_reason` rather than vanishing silently (`"fail_closed"` rejects non-present members). Collections MAY declare `orientation_sha256`, `policy_ref` (`content_included: false`), optional detached `signature` (`auditum.signature/1`), and hierarchical `child_collections[]` (`collection_id`, optional `sha256`, `member_count`, safe `resolver_uri`, `relative_path`). When `child_collections` contains at least one entry, `members` MAY be empty (`[]`); otherwise `members` requires at least one entry. When `signature` is present on an `auditum.collection/1` document, `signature.target_layer_id` `MUST` equal `sha256:<hex>` of the RFC 8785 JCS UTF-8 bytes of the collection object with the `signature` property omitted, and the Ed25519 signature `MUST` verify over those exact JCS UTF-8 bytes; unrelated layer signatures `MUST` be rejected with `AUDITUM_E_INVALID_SIGNATURE`.
- **`session_weave`**: Multi-role runs recording ordered `moves[]` across `listening`, `reasoning`, `sounding`, `decision`, and `evaluation`.
- **`listening_score`**: Multi-track time-based scores (`score_tracks[]` with `sound`, `listening`, `text`, and `coded_silence` tracks, cues, and gain/pan automation). Active `coded_silence` cues with `overrides_sound !== false` suppress overlapping sound cues on the continuous playhead without skipping time. Sound cues referencing non-present (`forgotten`, `withheld`, or `unavailable`) members `MUST NOT` be returned as audible and `MUST` be surfaced separately with their recorded absence status and reason.

### 9.5 Organized Acoulogical Modes (`mode_frame` & Tier 2 `auditum.acoulogy/1`)

1. **Optional Core Fields on `observation` and `$defs/tier`**: `observation` MAY declare `mode_frame` (`family` from five vendor-neutral acoulogical families: `perceptual_morphological`, `signal_material_machine`, `semantic_vocal_symbolic`, `ecological_mediated_lineage`, `critical_evidentiary_sovereign`; optional `mode_id`, `submodes[]`, `role`, `causal_situation`, `tradition`, `skill_ref`), `sonic_register`, `auditory_scales[]`, `clock_domain`, and `evidence_level`. Each tier MAY declare `category` (from 16 canonical values: `signal_measurement`, `spectral_morphology`, `temporal_rhythm`, `pitch_harmony`, `source_causality`, `voice_speech`, `spatial_field`, `affect_embodiment`, `mediation_apparatus`, `ecology_context`, `semantic_symbolic`, `aesthetic_evaluation`, `memory_lineage`, `governance_absence`, `undetermined_limits`, `other`), `submode`, `auditory_scale`, and `feature_ref_sha256` (verified against current or ancestor `observation.feature_refs`).
2. **Tier 2 Profile `auditum.acoulogy/1`**: [`schemas/v1/acoulogy.schema.json`](../schemas/v1/acoulogy.schema.json) MAY be carried under `layer.ext["auditum.acoulogy/1"]` (with `auditum.acoulogy/1` declared in `manifest.profiles`) to declare `clocks[]`, `apertures[]`, 6-axis `mediations` and `risks`, `alternative_readings[]`, spectromorphological `morphology`, `figurative`, `ergo_auditory`, `ensemble` (`plural_listening` vs. `ear_swarm`), `cross_scale_relations[]`, and `human_projections[]` (marking audifications, sonifications, and visual plots so they are never conflated with direct human hearing). When `ensemble.kind == "ear_swarm"`, validators `MUST` verify at least one `influence_edges[]` item whose `from_layer_id` is a strict DAG ancestor of `to_layer_id`.

### 9.6 Enforceable Listening Policies (`auditum.policy/1`)

[`schemas/v1/policy.schema.json`](../schemas/v1/policy.schema.json) defines a prose-free machine-checkable policy object compiled deterministically from a listening orientation Markdown document carrying a single top-level ```` ```auditum-policy-v1 ```` or ```` ```listening-controls-v1 ```` fence. Personal or narrative prose outside the control fence is hashed by UTF-8 byte range into `commitment_spans[]` and `MUST NOT` be copied into the compiled policy or any public layer.

1. **Merklized Temporal Binding**: `observation`, `annotation`, and `derivation` layers MAY declare `policy_layer_ids[]`. Each ID `MUST` resolve to a strict DAG ancestor `governance` (`policy_ref`) layer (or an accounted pruned layer), proving the policy predated the listening act; non-ancestor or non-`policy_ref` bindings `MUST` fail with `AUDITUM_E_POLICY_VIOLATION`. When `observation.orientation_sha256` is present alongside bound or ancestor `policy_ref` layers, it `MUST` equal the referenced `policy_ref.policy_sha256` (otherwise `AUDITUM_E_POLICY_VIOLATION`).
2. **Dual-Mode Conformance Verification**:
   - **Mode A (High-Opacity External Policy)**: The archive carries only `policy_sha256` and optional `policy_profile_sha256` (`content_included: false`); an auditor supplies external orientation Markdown or compiled `auditum.policy/1` JSON to `verify(..., policies=[...])`. An external policy matches a `policy_ref` layer `P` only when `policy_id == P.policy_id`, `source_document_sha256 == P.policy_sha256`, and (if present) `policy_profile_sha256 == P.policy_profile_sha256`. Any caller-supplied policy matching no `policy_ref` layer in the archive `MUST` report `AUDITUM_E_POLICY_VIOLATION`.
   - **Mode B (Self-Contained Audit Capsule)**: A prose-free compiled `auditum.policy/1` JSON is stored as a Merkle-isolated disclosure (`disclosures/sha256/<hex>.json`, `category: "policy_constraints"`). A `policy_constraints` disclosure matches `P` only when `P.disclosures[]` explicitly references that disclosure ID, `sha256_jcs(payload) == P.policy_profile_sha256`, `payload.source_document_sha256 == P.policy_sha256`, and `payload.policy_id == P.policy_id`. Stripping the disclosure during projection MUST preserve and enforce all governing source policies across export authorization and projection re-verification.
   - **Conformance Verdict**: Verifiers report exact policy status: `"non_conformant"` (any violation), `"conformant"` (at least one policy checked, zero unverified `policy_ref` layers, zero violations), `"partial"` (some checked, some unverified, zero violations), `"unverified_external_policy"` (zero checked, at least one unverified `policy_ref`), or `"none"`.
3. **Normative Constraint Enforcement**: Any violation of `listening_modes`, `claim_permissions`, `forbidden_extractions`, `denied_tier_names`, `media_policy` (`allowed_statuses`, `max_window_ms` across both millisecond and sample-based ranges, `quiet_hours_utc`, `require_speech_free` satisfied only by a governing `policy_ref` `rule_outcomes[]` entry with `outcome: "screened_negative"`, `gate: "input"`, speech-screening `rule_id`, and `target_media_ids[]` covering every captured media ID, `require_media_binding`, `forbid_audio_previews`), `feature_policy` (`max_reidentification_risk`, `denied_feature_kinds`, `max_embedding_dimensions`, `allowed_embedding_spaces_sha256`, `forbid_reconstructable_features`, `allow_low_res_spectral`), `redaction_policy` (`forbid_public_prose`, `location_coarsening_km`, `allowed_projections`, `allowed_audiences`, `denied_audiences`), `opacity_and_silence` (`require_attributed_refusal`, `forbid_silent_omission`, `require_policy_layer_binding`), or `custody_policy` `MUST` be reported with `AUDITUM_E_POLICY_VIOLATION`. Explicit empty allowlists (`[]`) deny all targets fail-closed.

### 9.7 Normative Persistent Citation URN (`urn:auditum:sha256:...`)

Persistent archival and evidentiary citations targeting an encounter, layer, media stream, or bounded interval use the following canonical URN grammar (opaque data, never an implicit network locator):

```text
urn:auditum:sha256:<64-lowercase-hex>[;layer=sha256:<64-lowercase-hex>][;media=<media-id>][;t=<start_ms>-<end_ms>][;s=<start_sample>-<end_sample>]
```

Millisecond endpoints (`t=`) `MUST` be formatted as lossless fixed-point decimal numbers without exponential notation (`(?:0|[1-9][0-9]*)(?:\.[0-9]+)?`). Validators parsing a citation `MUST` reject whitespace, duplicate or unknown parameters, invalid SHA-256 hex or media IDs, non-finite numbers, and reversed ranges (`start > end`).

### 9.8 Planned Higher Tiers (Non-Normative Draft)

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
