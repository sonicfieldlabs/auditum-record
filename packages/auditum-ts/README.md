# `@auditum/core`

Zero-dependency, zero-WASM, browser-safe and Node-safe TypeScript reference codec for **Auditum Record (`auditum/1`)**.

Uses only Web Standards APIs (`crypto.subtle` for SHA-256 & Ed25519, `CompressionStream`/`DecompressionStream` for raw DEFLATE/INFLATE, `TextEncoder`/`TextDecoder`, `Blob.slice()`), running identically in modern browsers (including local `file://` without a Service Worker) and Node 22+.

## Capabilities

- **RFC 8785 JCS (`canonicalizeJcs`, `sha256Jcs`, `verifyCanonicalJcsBytes`)**: Exact UTF-16 code-unit sorting and ECMAScript IEEE-754 serialization.
- **Strict OCF-ZIP64 Container (`readZipArchive`, `writeZipArchive`)**: Enforces fixed-offset `mimetype` magic bytes (`0` / `30` / `38`), 64-byte aligned `STORED` media, fixed DOS timestamps (`1980-01-01 00:00:00`), ZIP64 extra fields & EOCD, NFC UTF-8 POSIX path safety, symlink/encryption/ZSTD rejection, and streaming zip-bomb limits.
- **Zero-Copy Browser Local Playback (`locateMediaSlice`, `sliceMediaBlob`)**: Locates embedded `STORED` media offsets via targeted `Blob.slice()` reads without loading audio payloads into RAM, returning a `Blob` ready for `URL.createObjectURL()`.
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

## Scripts

```bash
npm run typecheck   # tsc --noEmit
npm run build       # tsc -> dist/
npm test            # node --test test/*.test.ts
```
