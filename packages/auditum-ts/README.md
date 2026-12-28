# `@auditum/core`

Zero-dependency, zero-WASM, browser-safe and Node-safe TypeScript reference codec for **Auditum Record (`auditum/1`)**.

Uses only Web Standards APIs (`crypto.subtle` for SHA-256 & Ed25519, `CompressionStream`/`DecompressionStream` for raw DEFLATE/INFLATE, `TextEncoder`/`TextDecoder`, `Blob.slice()`), targeting compatible modern browsers and Node 22+. Browser codec and file-origin support require separate qualification.

## Capabilities

- **RFC 8785 JCS (`canonicalizeJcs`, `sha256Jcs`, `verifyCanonicalJcsBytes`)**: Exact UTF-16 code-unit sorting and ECMAScript IEEE-754 serialization.
- **Strict OCF-ZIP64 Container (`readZipArchive`, `writeZipArchive`)**: Enforces fixed-offset `mimetype` magic bytes (`0` / `30` / `38`), 64-byte aligned `STORED` media, fixed DOS timestamps (`1980-01-01 00:00:00`), ZIP64 extra fields & EOCD, NFC UTF-8 POSIX path safety, symlink/encryption/ZSTD rejection, and streaming zip-bomb limits.
- **Zero-Copy Browser Local Playback (`locateMediaSlice`, `sliceMediaBlob`)**: The locator checks bounded header, directory and manifest ranges before exposing offsets. `sliceMediaBlob` returns the exact playback slice for `URL.createObjectURL()`. The locator reports `integrity: "unverified"`. Payload verification and media decoding require separate work.
- **Tier 0 & Tier 1 Verification (`verifyAuditumBytes`, `verifyAuditumEntries`)**: Validates manifest structure, exact entry coverage, layer JCS hashes, DAG parents + `forgetting` tombstones, `ephemeral_local` fail-closed rules, decoupled `media_releases[]`, `content_included: false` invariants, and native WebCrypto Ed25519 detached signatures.
- **Projection & Deterministic Markdown (`projectAuditum`, `renderAuditumMarkdown`, `packAuditum`, `unpackAuditum`, `signLayerEd25519`)**: Strips targeted Merkle-isolated `disclosures/` while preserving all prior layer digests and signatures byte-for-byte.

## Zero-Copy Local Browser Playback (`file://`)

```ts
import { locateMediaSlice, sliceMediaBlob } from "@auditum/core";

async function playLocalAuditum(file: File, mediaSha256: string, audioEl: HTMLAudioElement) {
  const slice = await locateMediaSlice(file, mediaSha256);
  const mediaBlob = sliceMediaBlob(file, slice);
  audioEl.src = URL.createObjectURL(mediaBlob);
}
```

## Verification and export

`verifyAuditumBytes` and `verifyAuditumEntries` run offline. Check `valid` together with `assurance`, `pruning`, `signedMedia`, `authenticatedMedia` and `currentSnapshot`. `trustedMediaKeys` contains canonical base64url full public keys approved by the host for the claim. Pruning evidence uses `approvedPruning` objects with `genesisId`, `receiptId` and `scope`. Each `tombstoneLedger` is scoped to its explicit `genesisId`. A matching ledger entry leaves `registryDependent` false when local evidence explains the omission. Standalone exports require local evidence. Store-wide enforcement belongs to the host.

Use `await authorizeExport(bytes, context)` before crossing a trust boundary, including a `full` transfer. `projectAuditum(bytes, { targetProjection: "redacted", authority: "gate", context })` constructs and revalidates a derivative. The [host context and allowlists](../auditum-py/README.md#authorizing-a-transfer) are shared across languages. Default projection strips disclosures and other optional artifacts. The host must review immutable public fields independently.

For `approved_external`, use `(await sha256Jcs(descriptor)).sha256` for every reviewed final external descriptor. Payload hashes alone no longer authorize a resolver. Thin conversion binds `id`, `status` set to `external`, `sha256`, `bytes`, `mime` and the ordered `resolvers` from `externalResolvers[mediaHash]`. A changed URL requires a new review. A preview needs `approved_preview` and an active release for its own digest. Only host-verified non-audio bytes listed in `non_audio_previews` may skip the release. A declared `audio/*` preview always requires one.

Projected entries own their byte buffers, including across `structuredClone`. Pass `{ zipRecords: unpacked.records, limits }` to `verifyAuditumEntries` to check the actual ZIP methods, sizes and directory extras. Use `{ sourceRecords: unpacked.records }` with `packAuditum` to retain optional STORED methods. Features and extensions without compression claims fall back to STORED if DEFLATE would exceed the ratio limit.

In-memory APIs default to a 512 MiB input and logical-size ceiling. Set `limits.maxMemoryBytes` and `limits.maxMediaBytes` for the host. Use the Blob locator for bounded playback reads. Repacking preserves the logical bytes of every entry. DEFLATE output can differ between encoders.

## Scripts

```bash
npm run typecheck   # tsc --noEmit
npm run build       # tsc -> dist/
npm test            # node --test test/*.test.ts
```
