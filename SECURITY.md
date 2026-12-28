# Security policy

Treat every archive, directory, entry, claim, media stream and resolver as untrusted. This policy covers the active `1.0.0-draft`. The [specification](spec/auditum-1.0-draft.md) §§3–7 defines the normative verification and export algorithms.

## Trust boundaries

1. **Offline inspection.** Validators MUST NOT contact a resolver, dereference a schema ID, execute a payload, render active content or interpret embedded text or speech as instructions. Keep range acquisition separate from offline validation. An online resolver requires independent host approval and address checks (§5.2).
2. **Safe input.** Apply §3.4 to both headers, all ranges, compression and the complete directory before inflation or playback slicing. Reject traversal, duplicates, nonregular entries, symlinks, path collisions and unexpected files. Enforce actual output limits while streaming and validate before atomic promotion. No nested archive processing.
3. **Authenticity.** Verify detached signatures against the target layer bytes using the full public key. The embedded key, label, purpose and time do not establish trust. Report signed layer identity, bound media, current snapshot coverage and export permission separately (§7.3). A truncated fingerprint is a filename aid.
4. **Authorization.** A local-only `full` snapshot can contain unreleased bytes. Crossing a boundary, including with `full`, requires the host's explicit destination audience and evaluation instant. Enforce trusted grants, expiry and causal revocation rules in §6.5. No network, local clock or implicit trust during offline verification.
5. **Forgetting.** Report `declared_pruned` for structurally explained cuts until the host approves the exact genesis, targets, scope and authority. Only `authorized_pruned` can inform an authorized store action. Never update a ledger, delete data or deny another encounter's shared media on the authority of an imported receipt alone. Store-wide scope requires its own local decision. Retain accepted tombstones and consult them before importing, including during recovery. No receipt can recall copies already distributed.
6. **Privacy.** Keep ungranted text, precise location, identity and policy prose in consent-scoped disclosures at creation. `content_included: false` is mandatory for policy references, refusal and forgetting. It cannot prove the absence of restricted text. Check every projected entry and metadata field. Keep removed bytes out of the backing storage of transferable entry buffers. Bind external approval to the full canonical descriptor, including all resolver destinations. Treat an ambiguous preview as audio until the host verifies its exact bytes. By default strip disclosures, features, previews and extension artifacts from non-local derivatives. Fail closed for unsafe immutable content or unreviewed fields. A cross-boundary `full` export MUST refuse rather than silently remove restricted data. Verify the canonical summary independently. The suppression rule limits the summary only.
7. **Media isolation.** An `ephemeral_local`, `withheld` or `absent` descriptor cannot carry paths, payloads or direct or indirect resolvers. Never expose machine-local URIs through optional fields. Media, identifiers, acoustic fingerprints and even short previews may identify people and places. Treat every permitted artifact class independently under §7.1.

## Default parser limits

Apply limits uniformly to packed inputs, logical maps, directory bundles, packing, projection, verification and playback locators wherever applicable. Hosts MAY lower defaults. Raising a configurable bound requires explicit host policy. Format constraints remain mandatory.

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
| STORED media | Explicit host storage and streaming budget |

Bound CD size and counts before allocation. Check additions, multiplications, offsets, advertised sizes and actual decoded bytes against limits. Reject unrepresentable integers. Use bounded graph traversal, including long chains. Do not buffer arbitrary media for slicing or verification. A memory-only API MUST enforce a host input ceiling and report unsupported sizes instead of silently allocating beyond it. Verifying a locator alone never proves payload integrity.

## Reporting

Report the revision, diagnostic and a minimal synthetic reproducer through a private maintainer channel. Do not include recordings, identifiers, personal paths, credentials or protected disclosure payloads.
