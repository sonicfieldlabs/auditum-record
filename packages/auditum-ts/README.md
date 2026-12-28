# `@auditum/core` (`0.3.0`)

Zero-dependency, zero-WASM, browser-safe and Node-safe TypeScript reference codec for **Auditum Record (`auditum/1`, `v1.0-draft3`)**.

Uses only Web Standards APIs (`crypto.subtle` for SHA-256 & Ed25519, `CompressionStream`/`DecompressionStream` for raw DEFLATE/INFLATE, `TextEncoder`/`TextDecoder`, `Blob.slice()`), targeting compatible modern browsers and Node 22+. Browser codec and file-origin support require separate qualification.

Full specification, schemas, and showcase demos live in [`sonicfieldlabs/auditum-record`](https://github.com/sonicfieldlabs/auditum-record).

## Install & build

```bash
# From a local checkout (npm registry release planned for v1.0.0 freeze)
cd packages/auditum-ts
npm install
npm run build       # tsc -> dist/
npm run typecheck   # tsc --noEmit
npm test            # node --test test/*.test.ts
```

## Quickstart

### Zero-copy local browser playback (`File.slice()`)

```ts
import { locateMediaSlice, sliceMediaBlob } from "@auditum/core";

async function playLocalAuditum(file: File, mediaSha256: string, audioEl: HTMLAudioElement) {
  const slice = await locateMediaSlice(file, mediaSha256);
  const mediaBlob = sliceMediaBlob(file, slice);
  audioEl.src = URL.createObjectURL(mediaBlob);
}
```

### Offline verification, policy compilation, embeddings & citations

```ts
import {
  compileListeningMarkdown,
  extractEmbeddings,
  formatAuditumCitation,
  parseAuditumCitation,
  verifyAuditumBytes,
} from "@auditum/core";

const result = await verifyAuditumBytes(archiveBytes, { verifySignatures: true });
if (!result.valid) {
  throw new Error(result.errors.map((e) => e.code).join(", "));
}

// Compile a LISTENING.md policy (auditum-policy-v1 / listening-controls-v1)
const compiled = await compileListeningMarkdown(listeningMarkdownText);

// Extract verified 512d float32 embeddings
const embeddings = await extractEmbeddings(archiveBytes);

// Format and parse canonical persistent citation URNs
const urn = formatAuditumCitation(result.manifest!.genesis_id, {
  mediaId: "m0",
  timeRangeMs: [0, 8000],
});
const parsed = parseAuditumCitation(urn);
```

## Capabilities (`v1.0-draft3` / `0.3.0`)

- **RFC 8785 JCS** (`canonicalizeJcs`, `canonicalizeJcsBytes`, `sha256Jcs`, `verifyCanonicalJcsBytes`): Exact UTF-16 code-unit sorting and ECMAScript IEEE-754 serialization.
- **Strict OCF-ZIP64 container** (`readZipArchive`, `writeZipArchive`, `locateMediaSlice`, `sliceMediaBlob`): Enforces fixed-offset `mimetype` magic bytes (`0` / `30` / `38`), 64-byte aligned `STORED` media, fixed DOS timestamps (`1980-01-01 00:00:00`), ZIP64 extra fields & EOCD, NFC UTF-8 POSIX path safety, symlink/encryption rejection, and streaming zip-bomb limits.
- **Tier 0 & Tier 1 verification & signing** (`verifyAuditumBytes`, `verifyAuditumEntries`, `authorizeExport`, `projectAuditum`, `packAuditum`, `unpackAuditum`, `renderAuditumMarkdown`, `signLayerEd25519`, `verifyEd25519DetachedSignature`): Validates manifest coverage, layer JCS hashes, DAG parents + `forgetting` tombstones, `ephemeral_local` fail-closed rules, decoupled `media_releases[]`, `content_included: false` invariants, and WebCrypto Ed25519 detached signatures with optional `timestamps[]`.
- **Enforceable listening policies (`auditum.policy/1`)**: `compileListeningMarkdown`, `validatePolicy`, `policyProfileSha256`, `PolicyEnforcer`, `evaluatePolicyConformance` (Mode A external policy + Mode B self-contained `policy_constraints` disclosures).
- **Multimodal `features/` & 5-state reconstructability**: `encodeTensor`, `decodeTensor`, `expectedTensorBytes`, `dtypeByteWidth`, `validateTensorBytes`, `validateBinaryCodeBytes`, `validateStaticSvg`, `effectiveReconstructability`, `validateFeatureReconstructability` across `float16`–`complex128` and `int8`–`uint32`.
- **Dense `float32` embeddings**: `buildEmbeddingFeature`, `extractEmbeddings`, `extractEmbeddingsFromVerified`, `compareEmbeddings`, `cosineSimilarity`, `embeddingSpaceId`, `encodeEmbeddingF32`, `decodeEmbeddingF32`, `validateEmbeddingSpace`.
- **Lightweight sidecars**: `createSidecar`, `exportSidecar`, `materializeSidecar`, `verifySidecarMedia`.
- **Persistent citation URNs**: `formatAuditumCitation`, `parseAuditumCitation` (`urn:auditum:sha256:...`).
- **Tier 2 composable collections (`auditum.collection/1`)**: `validateCollection`, `evaluateScoreAtTime`, `scoreDurationMs`.

## Verification and export

`verifyAuditumBytes` and `verifyAuditumEntries` run offline. Check `valid` together with `assurance`, `pruning`, `signedMedia`, `authenticatedMedia`, `currentSnapshot`, and `policyConformance`. `trustedMediaKeys` contains canonical base64url full public keys approved by the host for the claim. Pruning evidence uses `approvedPruning` objects with `genesisId`, `receiptId`, and `scope`. Each `tombstoneLedger` is scoped to its explicit `genesisId`. A matching ledger entry leaves `registryDependent` false when local evidence explains the omission. Standalone exports require local evidence. Store-wide enforcement belongs to the host.

Use `await authorizeExport(bytes, context)` before crossing a trust boundary, including a `full` transfer. `projectAuditum(bytes, { targetProjection: "redacted", authority: "gate", context })` constructs and revalidates a derivative. The [host context and allowlists](https://github.com/sonicfieldlabs/auditum-record/blob/main/packages/auditum-py/README.md#authorizing-a-transfer) are shared across languages. Default projection strips disclosures and other optional artifacts. The host must review immutable public fields independently.

For `approved_external`, use `(await sha256Jcs(descriptor)).sha256` for every reviewed final external descriptor. Payload hashes alone do not authorize a resolver. Thin conversion binds `id`, `status` set to `external`, `sha256`, `bytes`, `mime`, and the ordered `resolvers` from `externalResolvers[mediaHash]`. A changed URL requires a new review. A preview needs `approved_preview` and an active release for its own digest. Only host-verified non-audio bytes listed in `non_audio_previews` may skip the release. A declared `audio/*` preview always requires one. Reconstructable features (`reconstructable_spectral`, `invertible_codec_tokens`, and fail-closed `unknown`) follow the same release gate as embedded audio; `low_res_spectral` requires explicit `allow_low_res_spectral: true`.

Projected entries own their byte buffers, including across `structuredClone`. Pass `{ zipRecords: unpacked.records, limits }` to `verifyAuditumEntries` to check actual ZIP methods, sizes, and directory extras. Use `{ sourceRecords: unpacked.records }` with `packAuditum` to retain optional STORED methods.

In-memory APIs default to a 512 MiB input and logical-size ceiling. Set `limits.maxMemoryBytes` and `limits.maxMediaBytes` for the host. Use `locateMediaSlice` / `sliceMediaBlob` for bounded local playback reads.

## Documentation & links

- [Specification (`1.0.0-draft3`)](https://github.com/sonicfieldlabs/auditum-record/blob/main/spec/auditum-1.0-draft.md)
- [Host export context reference](https://github.com/sonicfieldlabs/auditum-record/blob/main/packages/auditum-py/README.md#authorizing-a-transfer)
- [Security policy & parser limits](https://github.com/sonicfieldlabs/auditum-record/blob/main/SECURITY.md)
- [Changelog](https://github.com/sonicfieldlabs/auditum-record/blob/main/CHANGELOG.md)
- [License (Apache-2.0)](https://github.com/sonicfieldlabs/auditum-record/blob/main/LICENSE)
