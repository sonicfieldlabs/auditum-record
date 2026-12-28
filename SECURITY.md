# Security policy

Treat every archive, directory, entry, claim, feature artifact, policy document, media stream, and resolver as untrusted. This policy covers the active `1.0.0-draft3` specification. The [specification](spec/auditum-1.0-draft.md) §§3–9 defines the normative verification, policy conformance, reconstructability, and export algorithms.

## Trust boundaries

1. **Offline inspection.** Validators MUST NOT contact a resolver, dereference a schema ID, contact a TSA endpoint (`timestamps[].tsa_uri`), execute a payload, render active content, or interpret embedded text or speech as instructions. Keep range acquisition separate from offline validation. An online resolver requires independent host approval and address checks (§5.2).
2. **Safe input.** Apply §3.4 to both headers, all ranges, compression, and the complete directory before inflation or playback slicing. Reject traversal, duplicates, nonregular entries, symlinks, path collisions, and unexpected files. Enforce actual output limits while streaming and validate before atomic promotion. No nested archive processing.
3. **Authenticity.** Verify detached Ed25519 signatures against the target layer bytes using the full public key. The embedded key, label, purpose, signed timestamp, and optional `timestamps[]` tokens do not establish trust by themselves. Report signed layer identity, bound media, current snapshot coverage, and export permission separately (§7.3). A truncated fingerprint is a filename aid.
4. **Authorization.** A local-only `full` snapshot can contain unreleased bytes. Crossing a boundary, including with `full`, requires the host's explicit destination audience and evaluation instant. Enforce trusted grants, expiry, and causal revocation rules in §6.5. No network, local clock, or implicit trust during offline verification.
5. **Forgetting & reconstructability cascade.** Report `declared_pruned` for structurally explained cuts until the host approves the exact genesis, targets, scope, and authority. Only `authorized_pruned` can inform an authorized store action. Never update a ledger, delete data, or deny another encounter's shared media on the authority of an imported receipt alone. Store-wide scope requires its own local decision. Retain accepted tombstones and consult them before importing, including during recovery. No receipt can recall copies already distributed. When media is pruned (`pruned_media_sha256`), any surviving `reconstructable_spectral`, `invertible_codec_tokens`, or fail-closed `unknown` feature bound to that media MUST fail verification (`AUDITUM_E_FORGETTING_INVALID`) unless also pruned (`pruned_feature_sha256`).
6. **Privacy & enforceable policies.** Keep ungranted text, precise location, identity, biometrics, transcripts, and policy prose in consent-scoped disclosures at creation. `content_included: false` is mandatory for policy references, refusals, `route_decision`, and forgetting. Compiled `auditum.policy/1` objects MUST remain prose-free: personal orientation narrative stays outside the compiled object and is committed solely by UTF-8 byte-range SHA-256 `commitment_spans[]`. Check every projected entry and metadata field. Keep removed bytes out of the backing storage of transferable entry buffers. Bind external approval to the full canonical descriptor, including all resolver destinations. Treat an ambiguous preview as audio until the host verifies its exact bytes. Treat `reconstructable_spectral`, `invertible_codec_tokens`, and fail-closed `unknown` features at the same release boundary as embedded audio (§9.2). By default strip disclosures, features, previews, and extension artifacts from non-local derivatives. Fail closed for unsafe immutable content or unreviewed fields. A cross-boundary `full` export MUST refuse rather than silently remove restricted data. Verify canonical `AUDITUM.md` independently. The suppression rule (`no-untyped-prose`) limits the summary only.
7. **Media isolation & multimodal feature safety.** An `ephemeral_local`, `withheld`, or `absent` descriptor cannot carry paths, payloads, or direct or indirect resolvers. Never expose machine-local URIs through optional fields. Media, identifiers, acoustic fingerprints, spectral tensors, codec tokens, and even short previews may identify people and places; treat every permitted artifact class independently under §7.1 and §9.2. Numeric tensors MUST be headerless C-contiguous little-endian bytes (`entry.bytes == product(shape) * byte_width(dtype)`, finite IEEE-754 values only, no `.npy`/pickle). `binary_code` artifacts MUST declare `executable: false`. Visual `image/svg+xml` features MUST pass static-SVG sanitization rejecting `<!DOCTYPE`, `<!ENTITY`, `<?xml-stylesheet`, `<script>`, `<foreignObject>`, animation/media tags, `on*` handlers, script/HTML URIs, `@import`, and external `href`/`src`/`url(...)` targets.

## Default parser limits

Apply limits uniformly to packed inputs, logical maps, directory bundles, packing, projection, verification, and playback locators wherever applicable. Hosts MAY lower defaults. Raising a configurable bound requires explicit host policy. Format constraints remain mandatory.

| Resource | Default bound |
|---|---|
| Entries | 10,000 |
| Central directory | 16 MiB and at most `entry_count × (46 + max_path_bytes + 28)` bytes |
| Uncompressed non-media bytes, including binary features and previews | 256 MiB combined |
| Each Core JSON entry, including manifest and signatures | 16 MiB |
| Compressed `manifest.json` plus optional `AUDITUM.md` payloads | 1 MiB hard limit, 32 KiB recommended |
| DEFLATE expansion | Reject if uncompressed bytes exceed 100 × compressed bytes |
| Path | 1,024 UTF-8 bytes |
| JSON nesting | 128 simultaneously open arrays/objects |
| Numeric tensor allocation preflight | 256 MiB combined non-media ceiling, checked before allocation |
| STORED media | Explicit host storage and streaming budget |

Bound CD size and counts before allocation. Check additions, multiplications, offsets, advertised sizes, and actual decoded bytes against limits. Reject unrepresentable integers. Use bounded graph traversal, including long chains. Do not buffer arbitrary media for slicing or verification. A memory-only API MUST enforce a host input ceiling and report unsupported sizes instead of silently allocating beyond it. Verifying a locator alone never proves payload integrity.

## Reporting

Report the revision, diagnostic, and a minimal synthetic reproducer through a private maintainer channel. Do not include recordings, identifiers, personal paths, credentials, or protected disclosure payloads.
