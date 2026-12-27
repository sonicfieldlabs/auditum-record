/**
 * Full Tier 0 & Tier 1 Auditum Record verifier (spec/auditum-1.0-draft.md & conformance/matrix.json).
 * Runs identically offline in browsers and Node 22+ with zero runtime dependencies and zero WASM.
 */

import { verifyEd25519DetachedSignature } from "./crypto.ts";
import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import type { AuditumErrorCode, VerificationDiagnostic } from "./errors.ts";
import { bytesEqual, sha256Hex, verifyCanonicalJcsBytes } from "./jcs.ts";
import { DEFAULT_PARSER_LIMITS } from "./types.ts";
import type {
  AbsenceKind,
  ArchiveEntryMeta,
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  EntryRole,
  ForgettingLayer,
  GovernanceLayer,
  MediaEntry,
  MediaRelease,
  ParserLimits,
  Projection,
  Sha256Hex,
  Sha256Ref,
  VerificationResult,
  VerifiedSignatureInfo,
  ZipEntryRecord,
} from "./types.ts";
import { AUDITUM_MIMETYPE, readZipArchive, validateArchivePath } from "./zip.ts";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA256_REF_RE = /^sha256:[0-9a-f]{64}$/;
const PROFILE_ID_RE = /^[a-z0-9][a-z0-9.-]+\/[0-9]+(\.[0-9]+)?(-[a-z0-9.-]+)?$/;
const SPEC_REV_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$/;
const MEDIA_REF_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const MEDIA_PATH_RE = /^media\/sha256\/([0-9a-f]{64})\.[a-z0-9]{1,16}$/;
const FEATURE_PATH_RE = /^features\/sha256\/([0-9a-f]{64})\.[a-z0-9]{1,16}$/;
const LAYER_PATH_RE = /^layers\/sha256\/([0-9a-f]{64})\.json$/;
const DISCLOSURE_PATH_RE = /^disclosures\/sha256\/([0-9a-f]{64})\.json$/;
const SIGNATURE_PATH_RE = /^signatures\/([0-9a-f]{64})\.([0-9a-f]{16})\.sig\.json$/;
const RFC3339_RE =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/;
const EXT_KIND_RE = /^[a-z0-9][a-z0-9.-]+\/[a-z0-9][a-z0-9._-]*$/;

const BUILTIN_SUPPORTED_PROFILES = new Set<string>([
  "auditum.core/1",
  "auditum-core/1",
  "auditum.governance/1",
  "auditum-governance/1",
]);

const VALID_PROJECTIONS = new Set<Projection>(["full", "thin", "redacted", "absent"]);
const VALID_ABSENCE_KINDS = new Set<AbsenceKind>([
  "refused",
  "not_retained",
  "unavailable",
  "forgotten",
  "non_audio",
]);
const VALID_MEDIA_STATUSES = new Set([
  "embedded",
  "external",
  "ephemeral_local",
  "withheld",
  "absent",
]);
const VALID_ENTRY_ROLES = new Set<EntryRole>([
  "media",
  "feature",
  "preview",
  "disclosure",
  "layer",
  "signature",
  "summary",
  "extension",
]);
const VALID_ACTOR_TYPES = new Set(["human", "model", "sensor", "ensemble"]);
const VALID_TIME_BASES = new Set(["media_offset_ms", "utc_iso", "unanchored"]);
const VALID_CLAIM_BASES = new Set(["observed", "measured", "inferred", "interpreted", "uncertain"]);
const VALID_ANNOTATION_TYPES = new Set([
  "curatorial",
  "evaluation",
  "relation",
  "attestation",
  "other",
]);
const VALID_REVERSIBILITIES = new Set(["reversible", "lossy", "irreversible", "unknown"]);
const VALID_DISPUTE_STATUSES = new Set(["open", "resolved", "undetermined"]);
const VALID_GOV_SUBTYPES = new Set([
  "policy_ref",
  "refusal",
  "media_release",
  "projection_receipt",
]);
const VALID_DISCLOSURE_CATEGORIES = new Set([
  "location",
  "identity",
  "private_note",
  "policy_prose",
  "ungranted_summary",
  "other",
]);
const VALID_SIGNATURE_PURPOSES = new Set([
  "authorship",
  "attestation",
  "governance",
  "custody",
  "other",
]);

const MANIFEST_KEYS = new Set([
  "format",
  "spec_revision",
  "profiles",
  "required_profiles",
  "genesis_id",
  "head_ids",
  "logical_ids",
  "projection",
  "media",
  "entries",
]);

const ARCHIVE_ENTRY_KEYS = new Set([
  "bytes",
  "sha256",
  "role",
  "media_type",
  "compression",
  "aligned_64",
]);

const MEDIA_ENTRY_KEYS = new Set([
  "id",
  "status",
  "sha256",
  "bytes",
  "mime",
  "duration_ms",
  "sample_rate_hz",
  "channels",
  "path",
  "resolvers",
  "seektable_present",
  "soft_bindings",
  "absence_kind",
  "attributed_to",
  "note",
  "ext",
]);

const MIMETYPE_BYTES = new TextEncoder().encode(AUDITUM_MIMETYPE);

export interface TombstoneLedger {
  prunedLayerIds?: Iterable<Sha256Ref>;
  prunedMediaSha256?: Iterable<Sha256Hex>;
  prunedDisclosureIds?: Iterable<Sha256Ref>;
}

export interface VerifyOptions {
  limits?: Partial<ParserLimits>;
  /** Additional profile identifiers supported by the host reader (for required_profiles checks). */
  supportedProfiles?: Iterable<string>;
  /** External store tombstone ledger to enforce non-resurrection and validate pruned ancestors. */
  tombstoneLedger?: TombstoneLedger;
}

export interface VerifyEntriesOptions extends VerifyOptions {
  /** Optional ZIP entry metadata from readZipArchive for compression/alignment checks. */
  zipRecords?: Map<string, ZipEntryRecord>;
  /** Optional physical entry order from ZIP Central Directory. */
  entryOrder?: string[];
}

/**
 * Verify a packed `.auditum` archive byte buffer end-to-end (Tier 0 & Tier 1).
 */
export async function verifyAuditumBytes(
  input: Uint8Array | ArrayBuffer,
  options?: VerifyOptions,
): Promise<VerificationResult> {
  try {
    const parsed = await readZipArchive(input, options?.limits);
    return await verifyAuditumEntries(parsed.entries, {
      ...options,
      zipRecords: parsed.records,
      entryOrder: parsed.entryOrder,
    });
  } catch (err) {
    if (err instanceof AuditumError) {
      return {
        valid: false,
        errors: [err.toDiagnostic()],
        warnings: [],
      };
    }
    return {
      valid: false,
      errors: [
        {
          code: AUDITUM_ERRORS.INVALID_ZIP,
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      warnings: [],
    };
  }
}

/**
 * Verify an unpacked `.auditum.d/` logical entry map (Tier 0 & Tier 1).
 */
export async function verifyAuditumEntries(
  entries: Map<string, Uint8Array>,
  options?: VerifyEntriesOptions,
): Promise<VerificationResult> {
  const limits: ParserLimits = { ...DEFAULT_PARSER_LIMITS, ...options?.limits };
  const supportedProfiles = new Set<string>(BUILTIN_SUPPORTED_PROFILES);
  if (options?.supportedProfiles !== undefined) {
    for (const p of options.supportedProfiles) {
      supportedProfiles.add(p);
    }
  }

  const errors: VerificationDiagnostic[] = [];
  const warnings: VerificationDiagnostic[] = [];
  const addError = (
    code: AuditumErrorCode,
    message: string,
    path?: string,
    details?: Record<string, unknown>,
  ) => {
    const diag: VerificationDiagnostic = { code, message };
    if (path !== undefined) diag.path = path;
    if (details !== undefined) diag.details = details;
    errors.push(diag);
  };

  // 1. Validate all entry paths
  for (const path of entries.keys()) {
    try {
      validateArchivePath(path, limits.maxPathBytes);
    } catch (err) {
      if (err instanceof AuditumError) {
        errors.push(err.toDiagnostic());
      } else {
        addError(AUDITUM_ERRORS.UNSAFE_PATH, String(err), path);
      }
    }
  }

  // 2. Verify mimetype content if present
  const mimetypeBytes = entries.get("mimetype");
  if (mimetypeBytes !== undefined && !bytesEqual(mimetypeBytes, MIMETYPE_BYTES)) {
    addError(
      AUDITUM_ERRORS.MIMETYPE_MISSING,
      `mimetype entry must be exact ASCII "${AUDITUM_MIMETYPE}"`,
      "mimetype",
    );
  }

  // 3. Parse & JCS-verify manifest.json
  const manifestBytes = entries.get("manifest.json");
  if (manifestBytes === undefined) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, "Required manifest.json entry is missing", "manifest.json");
    return { valid: false, errors, warnings };
  }

  if (manifestBytes.byteLength > limits.maxJsonEntryBytes) {
    addError(
      AUDITUM_ERRORS.LIMIT_EXCEEDED,
      `manifest.json exceeds max JSON size (${limits.maxJsonEntryBytes} bytes)`,
      "manifest.json",
    );
    return { valid: false, errors, warnings };
  }

  let manifestRaw: unknown;
  try {
    manifestRaw = verifyCanonicalJcsBytes(manifestBytes, {
      maxDepth: limits.maxJsonDepth,
      path: "manifest.json",
    }).value;
  } catch (err) {
    if (err instanceof AuditumError) {
      errors.push(err.toDiagnostic());
    } else {
      addError(AUDITUM_ERRORS.NON_CANONICAL_JCS, String(err), "manifest.json");
    }
    return { valid: false, errors, warnings };
  }

  if (!isPlainObject(manifestRaw)) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, "manifest.json must be a JSON object", "manifest.json");
    return { valid: false, errors, warnings };
  }

  // Check ephemeral_local fail-closed BEFORE generic schema checks so neg-09 always emits AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
  if (Array.isArray(manifestRaw["media"])) {
    checkEphemeralMediaExport(manifestRaw["media"], entries, addError);
  }

  const manifest = validateManifestObject(manifestRaw, supportedProfiles, addError);
  if (manifest === null) {
    return { valid: false, errors, warnings };
  }

  // Check manifest.json final-entry placement as a warning if undeclared files aren't involved
  if (
    options?.entryOrder !== undefined &&
    options.entryOrder.length > 0 &&
    options.entryOrder[options.entryOrder.length - 1] !== "manifest.json"
  ) {
    const lastPath = options.entryOrder[options.entryOrder.length - 1]!;
    if (Object.hasOwn(manifest.entries, lastPath)) {
      warnings.push({
        code: AUDITUM_ERRORS.INVALID_MANIFEST,
        message: `manifest.json should be the final entry in the archive (found "${lastPath}" last)`,
        path: "manifest.json",
      });
    }
  }

  // 4. Exact manifest.entries coverage & entry SHA-256 verification (neg-08, neg-04)
  const digestMismatchedPaths = new Set<string>();
  const actualSha256ByPath = new Map<string, Sha256Hex>();

  for (const path of entries.keys()) {
    if (path === "mimetype" || path === "manifest.json") continue;
    if (!Object.hasOwn(manifest.entries, path)) {
      addError(
        AUDITUM_ERRORS.UNDECLARED_ENTRY,
        `Archive contains undeclared entry "${path}" absent from manifest.entries`,
        path,
      );
    }
  }

  for (const [path, meta] of Object.entries(manifest.entries)) {
    const rawBytes = entries.get(path);
    if (rawBytes === undefined) {
      addError(
        AUDITUM_ERRORS.MISSING_ENTRY,
        `Entry "${path}" declared in manifest.entries is missing from archive`,
        path,
      );
      continue;
    }

    const actualHash = await sha256Hex(rawBytes);
    actualSha256ByPath.set(path, actualHash);

    if (rawBytes.byteLength !== meta.bytes || actualHash !== meta.sha256) {
      digestMismatchedPaths.add(path);
      addError(
        AUDITUM_ERRORS.DIGEST_MISMATCH,
        `Entry "${path}" bytes/SHA-256 do not match manifest.entries (expected ${meta.sha256} / ${meta.bytes}B, got ${actualHash} / ${rawBytes.byteLength}B)`,
        path,
      );
    }

    const zipRec = options?.zipRecords?.get(path);
    if (zipRec !== undefined) {
      if (meta.compression === "stored" && zipRec.compressionMethod !== 0) {
        addError(
          AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
          `Entry "${path}" declared as stored in manifest.entries but compressed with method ${zipRec.compressionMethod}`,
          path,
        );
      } else if (meta.compression === "deflate" && zipRec.compressionMethod !== 8) {
        addError(
          AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
          `Entry "${path}" declared as deflate in manifest.entries but stored with method ${zipRec.compressionMethod}`,
          path,
        );
      }
      if (meta.aligned_64 === true && !zipRec.aligned64) {
        warnings.push({
          code: AUDITUM_ERRORS.INVALID_MEDIA,
          message: `Entry "${path}" declares aligned_64=true but starts at unaligned offset ${zipRec.dataStart}`,
          path,
        });
      }
    }
  }

  // 5. Verify all layers under layers/
  const layers = new Map<Sha256Ref, AuditumLayer>();
  const layerRawBytes = new Map<Sha256Ref, Uint8Array>();

  for (const [path, rawBytes] of entries.entries()) {
    if (!path.startsWith("layers/")) continue;
    const match = LAYER_PATH_RE.exec(path);
    if (match === null) {
      addError(
        AUDITUM_ERRORS.INVALID_LAYER,
        `Invalid layer path "${path}"; expected layers/sha256/<64-hex>.json`,
        path,
      );
      continue;
    }
    const expectedHex = match[1]!;
    const layerId: Sha256Ref = `sha256:${expectedHex}`;

    const meta = manifest.entries[path];
    if (meta !== undefined && meta.role !== "layer") {
      addError(
        AUDITUM_ERRORS.INVALID_MANIFEST,
        `Layer entry "${path}" must have role "layer", got "${meta.role}"`,
        path,
      );
    }

    const actualHex = actualSha256ByPath.get(path) ?? (await sha256Hex(rawBytes));
    // Verify content-addressed digest BEFORE JCS canonicalization so neg-04 always reports AUDITUM_E_DIGEST_MISMATCH
    if (actualHex !== expectedHex) {
      if (!digestMismatchedPaths.has(path)) {
        digestMismatchedPaths.add(path);
        addError(
          AUDITUM_ERRORS.DIGEST_MISMATCH,
          `Layer "${path}" SHA-256 (${actualHex}) does not match filename digest (${expectedHex})`,
          path,
        );
      }
      continue;
    }

    if (rawBytes.byteLength > limits.maxJsonEntryBytes) {
      addError(
        AUDITUM_ERRORS.LIMIT_EXCEEDED,
        `Layer "${path}" exceeds max JSON entry size`,
        path,
      );
      continue;
    }

    let parsedLayer: unknown;
    try {
      parsedLayer = verifyCanonicalJcsBytes(rawBytes, {
        maxDepth: limits.maxJsonDepth,
        path,
      }).value;
    } catch (err) {
      if (err instanceof AuditumError) {
        errors.push(err.toDiagnostic());
      } else {
        addError(AUDITUM_ERRORS.NON_CANONICAL_JCS, String(err), path);
      }
      continue;
    }

    const validatedLayer = validateLayerObject(parsedLayer, path, addError);
    if (validatedLayer !== null) {
      layers.set(layerId, validatedLayer);
      layerRawBytes.set(layerId, rawBytes);
    }
  }

  // 6. Verify all disclosures under disclosures/
  const disclosures = new Map<Sha256Ref, AuditumDisclosure>();
  for (const [path, rawBytes] of entries.entries()) {
    if (!path.startsWith("disclosures/")) continue;
    const match = DISCLOSURE_PATH_RE.exec(path);
    if (match === null) {
      addError(
        AUDITUM_ERRORS.INVALID_DISCLOSURE,
        `Invalid disclosure path "${path}"; expected disclosures/sha256/<64-hex>.json`,
        path,
      );
      continue;
    }
    const expectedHex = match[1]!;
    const disclosureId: Sha256Ref = `sha256:${expectedHex}`;

    const meta = manifest.entries[path];
    if (meta !== undefined && meta.role !== "disclosure") {
      addError(
        AUDITUM_ERRORS.INVALID_MANIFEST,
        `Disclosure entry "${path}" must have role "disclosure", got "${meta.role}"`,
        path,
      );
    }

    const actualHex = actualSha256ByPath.get(path) ?? (await sha256Hex(rawBytes));
    if (actualHex !== expectedHex) {
      if (!digestMismatchedPaths.has(path)) {
        digestMismatchedPaths.add(path);
        addError(
          AUDITUM_ERRORS.DIGEST_MISMATCH,
          `Disclosure "${path}" SHA-256 (${actualHex}) does not match filename digest (${expectedHex})`,
          path,
        );
      }
      continue;
    }

    let parsedDisc: unknown;
    try {
      parsedDisc = verifyCanonicalJcsBytes(rawBytes, {
        maxDepth: limits.maxJsonDepth,
        path,
      }).value;
    } catch (err) {
      if (err instanceof AuditumError) {
        errors.push(err.toDiagnostic());
      } else {
        addError(AUDITUM_ERRORS.NON_CANONICAL_JCS, String(err), path);
      }
      continue;
    }

    const validatedDisc = validateDisclosureObject(parsedDisc, path, addError);
    if (validatedDisc !== null) {
      disclosures.set(disclosureId, validatedDisc);
    }
  }

  // 7. Collect forgetting tombstones & verify DAG integrity (pos-07, neg-05)
  const prunedLayerIds = new Set<Sha256Ref>(options?.tombstoneLedger?.prunedLayerIds ?? []);
  const prunedMediaSha256 = new Set<Sha256Hex>(options?.tombstoneLedger?.prunedMediaSha256 ?? []);
  const prunedDisclosureIds = new Set<Sha256Ref>(
    options?.tombstoneLedger?.prunedDisclosureIds ?? [],
  );

  for (const layer of layers.values()) {
    if (layer.kind === "forgetting") {
      const fl = layer as ForgettingLayer;
      for (const id of fl.pruned_layer_ids) prunedLayerIds.add(id);
      for (const hex of fl.pruned_media_sha256) prunedMediaSha256.add(hex);
      for (const id of fl.pruned_disclosure_ids) prunedDisclosureIds.add(id);
    }
  }

  // Non-resurrection check: pruned items MUST NOT still be present
  for (const presentId of layers.keys()) {
    if (prunedLayerIds.has(presentId)) {
      addError(
        AUDITUM_ERRORS.INVALID_LAYER,
        `Resurrected layer "${presentId}" is listed in a forgetting tombstone`,
        `layers/sha256/${presentId.slice(7)}.json`,
      );
    }
  }
  for (const presentDiscId of disclosures.keys()) {
    if (prunedDisclosureIds.has(presentDiscId)) {
      addError(
        AUDITUM_ERRORS.INVALID_DISCLOSURE,
        `Resurrected disclosure "${presentDiscId}" is listed in a forgetting tombstone`,
        `disclosures/sha256/${presentDiscId.slice(7)}.json`,
      );
    }
  }

  if (layers.size === 0 && errors.length === 0) {
    addError(AUDITUM_ERRORS.INVALID_LAYER, "Archive must contain at least one valid layer");
  }

  // Genesis encounter verification (only if layers parsed cleanly enough to evaluate)
  if (layers.size > 0) {
    const genesisLayer = layers.get(manifest.genesis_id);
    if (genesisLayer === undefined) {
      if (!prunedLayerIds.has(manifest.genesis_id)) {
        addError(
          AUDITUM_ERRORS.MISSING_PARENT,
          `Genesis encounter layer "${manifest.genesis_id}" is absent and not covered by a forgetting tombstone`,
          "manifest.json",
        );
      }
    } else if (genesisLayer.kind !== "encounter") {
      addError(
        AUDITUM_ERRORS.INVALID_LAYER,
        `Genesis layer "${manifest.genesis_id}" must have kind "encounter", got "${genesisLayer.kind}"`,
        `layers/sha256/${manifest.genesis_id.slice(7)}.json`,
      );
    }

    for (const [id, layer] of layers.entries()) {
      if (layer.kind === "encounter" && id !== manifest.genesis_id) {
        addError(
          AUDITUM_ERRORS.INVALID_LAYER,
          `Multiple encounter layers found; "${id}" does not match manifest.genesis_id "${manifest.genesis_id}"`,
          `layers/sha256/${id.slice(7)}.json`,
        );
      }
    }

    // Verify all head_ids exist in layers
    for (const headId of manifest.head_ids) {
      if (!layers.has(headId)) {
        addError(
          AUDITUM_ERRORS.MISSING_PARENT,
          `manifest.head_ids references missing layer "${headId}"`,
          "manifest.json",
        );
      }
    }

    // Verify every parent_id exists in layers OR is covered by pruned_layer_ids (neg-05 / pos-07)
    for (const [id, layer] of layers.entries()) {
      const layerPath = `layers/sha256/${id.slice(7)}.json`;
      for (const parentId of layer.parent_ids) {
        if (!layers.has(parentId) && !prunedLayerIds.has(parentId)) {
          addError(
            AUDITUM_ERRORS.MISSING_PARENT,
            `Layer "${id}" references missing parent "${parentId}" without a covering forgetting tombstone`,
            layerPath,
            { layerId: id, missingParentId: parentId },
          );
        }
      }
    }

    // Cycle detection across DAG
    detectDagCycles(layers, addError);
  }

  // 8. Verify media entries, media files, and decoupled media_releases[] gating (neg-09, neg-10)
  await verifyMediaAndReleases(
    manifest,
    entries,
    layers,
    prunedMediaSha256,
    actualSha256ByPath,
    digestMismatchedPaths,
    options?.zipRecords,
    addError,
  );

  // 9. Verify detached Ed25519 signatures (pos-08, neg-06)
  const signatures: VerifiedSignatureInfo[] = [];
  for (const [path, rawBytes] of entries.entries()) {
    if (!path.startsWith("signatures/")) continue;
    const match = SIGNATURE_PATH_RE.exec(path);
    if (match === null) {
      addError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        `Invalid signature path "${path}"; expected signatures/<64-hex>.<16-hex>.sig.json`,
        path,
      );
      continue;
    }
    const targetHex = match[1]!;
    const keyFp = match[2]!;

    const meta = manifest.entries[path];
    if (meta !== undefined && meta.role !== "signature") {
      addError(
        AUDITUM_ERRORS.INVALID_MANIFEST,
        `Signature entry "${path}" must have role "signature", got "${meta.role}"`,
        path,
      );
    }

    let parsedSig: unknown;
    try {
      parsedSig = verifyCanonicalJcsBytes(rawBytes, {
        maxDepth: limits.maxJsonDepth,
        path,
      }).value;
    } catch (err) {
      if (err instanceof AuditumError) {
        errors.push(err.toDiagnostic());
      } else {
        addError(AUDITUM_ERRORS.NON_CANONICAL_JCS, String(err), path);
      }
      continue;
    }

    const sig = validateSignatureObject(parsedSig, targetHex, keyFp, path, addError);
    if (sig === null) continue;

    const targetRaw = layerRawBytes.get(sig.target_layer_id);
    if (targetRaw === undefined) {
      if (prunedLayerIds.has(sig.target_layer_id)) {
        warnings.push({
          code: AUDITUM_ERRORS.INVALID_SIGNATURE,
          message: `Signature "${path}" targets pruned layer "${sig.target_layer_id}"`,
          path,
        });
        continue;
      }
      addError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        `Signature "${path}" targets missing layer "${sig.target_layer_id}"`,
        path,
      );
      signatures.push({ path, signature: sig, valid: false });
      continue;
    }

    const ok = await verifyEd25519DetachedSignature(sig, targetRaw);
    signatures.push({ path, signature: sig, valid: ok });
    if (!ok) {
      addError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        `Detached Ed25519 signature verification failed for "${path}" targeting "${sig.target_layer_id}"`,
        path,
      );
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    manifest,
    layers,
    disclosures,
    signatures,
    prunedLayerIds,
    prunedMediaSha256,
    prunedDisclosureIds,
  };
}

function checkEphemeralMediaExport(
  mediaList: unknown[],
  entries: Map<string, Uint8Array>,
  addError: (
    code: AuditumErrorCode,
    message: string,
    path?: string,
    details?: Record<string, unknown>,
  ) => void,
): void {
  const mediaPaths = [...entries.keys()].filter((p) => p.startsWith("media/"));

  for (let i = 0; i < mediaList.length; i++) {
    const item = mediaList[i];
    if (!isPlainObject(item) || item["status"] !== "ephemeral_local") continue;

    const id = typeof item["id"] === "string" ? item["id"] : `media[${i}]`;
    if (item["path"] !== undefined) {
      addError(
        AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT,
        `ephemeral_local media "${id}" MUST NOT declare an embedded/local path`,
        "manifest.json",
      );
    }
    if (item["resolvers"] !== undefined) {
      addError(
        AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT,
        `ephemeral_local media "${id}" MUST NOT declare external/local resolvers`,
        "manifest.json",
      );
    }
    if (typeof item["sha256"] === "string" && SHA256_HEX_RE.test(item["sha256"])) {
      const matchingMedia = mediaPaths.find((p) =>
        p.startsWith(`media/sha256/${item["sha256"]}.`),
      );
      if (matchingMedia !== undefined) {
        addError(
          AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT,
          `ephemeral_local media "${id}" has embedded bytes at "${matchingMedia}"`,
          matchingMedia,
        );
      }
    }
  }
}

function validateManifestObject(
  obj: Record<string, unknown>,
  supportedProfiles: Set<string>,
  addError: (
    code: AuditumErrorCode,
    message: string,
    path?: string,
    details?: Record<string, unknown>,
  ) => void,
): AuditumManifest | null {
  let ok = true;
  const fail = (message: string, code: AuditumErrorCode = AUDITUM_ERRORS.INVALID_MANIFEST) => {
    ok = false;
    addError(code, message, "manifest.json");
  };

  for (const key of Object.keys(obj)) {
    if (!MANIFEST_KEYS.has(key)) {
      fail(`Unexpected property "${key}" in manifest.json`);
    }
  }

  if (obj["format"] !== "auditum/1") {
    fail(`manifest.format must be "auditum/1"`);
  }

  if (obj["spec_revision"] !== undefined) {
    if (typeof obj["spec_revision"] !== "string" || !SPEC_REV_RE.test(obj["spec_revision"])) {
      fail("manifest.spec_revision must be a valid semver-like string");
    }
  }

  if (!isUniqueStringArray(obj["profiles"], (s) => s.length <= 128 && PROFILE_ID_RE.test(s))) {
    fail("manifest.profiles must be an array of unique valid profile identifiers");
  }

  if (
    !isUniqueStringArray(obj["required_profiles"], (s) => s.length <= 128 && PROFILE_ID_RE.test(s))
  ) {
    fail("manifest.required_profiles must be an array of unique valid profile identifiers");
  } else {
    for (const reqProfile of obj["required_profiles"] as string[]) {
      if (!supportedProfiles.has(reqProfile)) {
        fail(
          `Unsupported required profile "${reqProfile}"; failing closed`,
          AUDITUM_ERRORS.UNSUPPORTED_PROFILE,
        );
      }
    }
  }

  if (typeof obj["genesis_id"] !== "string" || !SHA256_REF_RE.test(obj["genesis_id"])) {
    fail("manifest.genesis_id must be a valid sha256:<64-hex> reference");
  }

  if (
    !Array.isArray(obj["head_ids"]) ||
    obj["head_ids"].length < 1 ||
    !isUniqueStringArray(obj["head_ids"], (s) => SHA256_REF_RE.test(s))
  ) {
    fail("manifest.head_ids must be a non-empty array of unique sha256:<64-hex> references");
  }

  if (!isUniqueStringArray(obj["logical_ids"], (s) => s.length >= 1 && s.length <= 512)) {
    fail("manifest.logical_ids must be an array of unique non-empty strings (<= 512 chars)");
  }

  if (
    typeof obj["projection"] !== "string" ||
    !VALID_PROJECTIONS.has(obj["projection"] as Projection)
  ) {
    fail(`manifest.projection must be one of full, thin, redacted, absent`);
  }

  if (!Array.isArray(obj["media"])) {
    fail("manifest.media must be an array");
  } else {
    const mediaIds = new Set<string>();
    for (let i = 0; i < obj["media"].length; i++) {
      const m = obj["media"][i];
      if (!validateMediaEntryObject(m, i, mediaIds, addError)) {
        ok = false;
      }
    }
  }

  if (!isPlainObject(obj["entries"])) {
    fail("manifest.entries must be an object");
  } else {
    for (const [entryPath, meta] of Object.entries(obj["entries"])) {
      if (entryPath === "mimetype" || entryPath === "manifest.json") {
        fail(`manifest.entries MUST NOT include "${entryPath}"`);
        continue;
      }
      try {
        validateArchivePath(entryPath);
      } catch (err) {
        ok = false;
        if (err instanceof AuditumError) errorsPush(addError, err);
        else fail(`Invalid path "${entryPath}" in manifest.entries`, AUDITUM_ERRORS.UNSAFE_PATH);
        continue;
      }
      if (!validateArchiveEntryMeta(meta, entryPath, addError)) {
        ok = false;
      }
    }
  }

  return ok ? (obj as unknown as AuditumManifest) : null;
}

function errorsPush(
  addError: (
    code: AuditumErrorCode,
    message: string,
    path?: string,
    details?: Record<string, unknown>,
  ) => void,
  err: AuditumError,
): void {
  addError(err.code, err.message, err.path, err.details);
}

function validateArchiveEntryMeta(
  meta: unknown,
  path: string,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): meta is ArchiveEntryMeta {
  if (!isPlainObject(meta)) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, `manifest.entries["${path}"] must be an object`, path);
    return false;
  }
  let ok = true;
  for (const key of Object.keys(meta)) {
    if (!ARCHIVE_ENTRY_KEYS.has(key)) {
      addError(
        AUDITUM_ERRORS.INVALID_MANIFEST,
        `Unexpected property "${key}" in manifest.entries["${path}"]`,
        path,
      );
      ok = false;
    }
  }
  if (!isNonNegInteger(meta["bytes"])) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, `Invalid bytes in manifest.entries["${path}"]`, path);
    ok = false;
  }
  if (typeof meta["sha256"] !== "string" || !SHA256_HEX_RE.test(meta["sha256"])) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, `Invalid sha256 in manifest.entries["${path}"]`, path);
    ok = false;
  }
  if (typeof meta["role"] !== "string" || !VALID_ENTRY_ROLES.has(meta["role"] as EntryRole)) {
    addError(AUDITUM_ERRORS.INVALID_MANIFEST, `Invalid role in manifest.entries["${path}"]`, path);
    ok = false;
  }
  if (
    typeof meta["media_type"] !== "string" ||
    meta["media_type"].length < 3 ||
    meta["media_type"].length > 255
  ) {
    addError(
      AUDITUM_ERRORS.INVALID_MANIFEST,
      `Invalid media_type in manifest.entries["${path}"]`,
      path,
    );
    ok = false;
  }
  if (
    meta["compression"] !== undefined &&
    meta["compression"] !== "stored" &&
    meta["compression"] !== "deflate"
  ) {
    addError(
      AUDITUM_ERRORS.INVALID_MANIFEST,
      `Invalid compression in manifest.entries["${path}"]`,
      path,
    );
    ok = false;
  }
  if (meta["aligned_64"] !== undefined && typeof meta["aligned_64"] !== "boolean") {
    addError(
      AUDITUM_ERRORS.INVALID_MANIFEST,
      `Invalid aligned_64 in manifest.entries["${path}"]`,
      path,
    );
    ok = false;
  }
  return ok;
}

function validateMediaEntryObject(
  m: unknown,
  index: number,
  seenIds: Set<string>,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): m is MediaEntry {
  if (!isPlainObject(m)) {
    addError(AUDITUM_ERRORS.INVALID_MEDIA, `manifest.media[${index}] must be an object`, "manifest.json");
    return false;
  }
  let ok = true;
  const fail = (msg: string, code: AuditumErrorCode = AUDITUM_ERRORS.INVALID_MEDIA) => {
    ok = false;
    addError(code, msg, "manifest.json");
  };

  for (const key of Object.keys(m)) {
    if (!MEDIA_ENTRY_KEYS.has(key)) {
      fail(`Unexpected property "${key}" in manifest.media[${index}]`);
    }
  }

  if (typeof m["id"] !== "string" || !MEDIA_REF_ID_RE.test(m["id"])) {
    fail(`Invalid media id at manifest.media[${index}]`);
  } else if (seenIds.has(m["id"])) {
    fail(`Duplicate media id "${m["id"]}" in manifest.media`);
  } else {
    seenIds.add(m["id"]);
  }

  const status = m["status"];
  if (typeof status !== "string" || !VALID_MEDIA_STATUSES.has(status)) {
    fail(`Invalid media status at manifest.media[${index}]`);
    return false;
  }

  if (m["sha256"] !== undefined && (typeof m["sha256"] !== "string" || !SHA256_HEX_RE.test(m["sha256"]))) {
    fail(`Invalid sha256 in manifest.media[${index}]`);
  }
  if (m["bytes"] !== undefined && !isNonNegInteger(m["bytes"])) {
    fail(`Invalid bytes in manifest.media[${index}]`);
  }
  if (m["mime"] !== undefined && (typeof m["mime"] !== "string" || m["mime"].length < 3 || m["mime"].length > 255)) {
    fail(`Invalid mime in manifest.media[${index}]`);
  }
  if (m["duration_ms"] !== undefined && (typeof m["duration_ms"] !== "number" || !Number.isFinite(m["duration_ms"]) || m["duration_ms"] < 0)) {
    fail(`Invalid duration_ms in manifest.media[${index}]`);
  }
  if (m["sample_rate_hz"] !== undefined && (typeof m["sample_rate_hz"] !== "number" || !Number.isFinite(m["sample_rate_hz"]) || m["sample_rate_hz"] <= 0)) {
    fail(`Invalid sample_rate_hz in manifest.media[${index}]`);
  }
  if (m["channels"] !== undefined && (!Number.isInteger(m["channels"]) || (m["channels"] as number) < 1)) {
    fail(`Invalid channels in manifest.media[${index}]`);
  }
  if (m["path"] !== undefined && (typeof m["path"] !== "string" || !MEDIA_PATH_RE.test(m["path"]))) {
    if (status !== "ephemeral_local") {
      fail(`Invalid media path "${String(m["path"])}" in manifest.media[${index}]`);
    }
  }
  if (m["resolvers"] !== undefined) {
    if (
      !Array.isArray(m["resolvers"]) ||
      m["resolvers"].length < 1 ||
      !isUniqueStringArray(m["resolvers"], (s) => s.length >= 1 && s.length <= 2048)
    ) {
      if (status !== "ephemeral_local") {
        fail(`Invalid resolvers in manifest.media[${index}]`);
      }
    }
  }
  if (m["absence_kind"] !== undefined && (typeof m["absence_kind"] !== "string" || !VALID_ABSENCE_KINDS.has(m["absence_kind"] as AbsenceKind))) {
    fail(`Invalid absence_kind in manifest.media[${index}]`);
  }
  if (m["attributed_to"] !== undefined && (typeof m["attributed_to"] !== "string" || m["attributed_to"].length < 1 || m["attributed_to"].length > 512)) {
    fail(`Invalid attributed_to in manifest.media[${index}]`);
  }
  if (m["ext"] !== undefined && !validateExtMap(m["ext"], "manifest.json", addError)) {
    ok = false;
  }

  // 5-state media constraints (spec §5.1)
  if (status === "embedded") {
    if (m["sha256"] === undefined || m["bytes"] === undefined || m["mime"] === undefined || m["path"] === undefined) {
      fail(`embedded media[${index}] requires sha256, bytes, mime, and path`);
    }
    if (m["absence_kind"] !== undefined) {
      fail(`embedded media[${index}] MUST NOT set absence_kind`);
    }
  } else if (status === "external") {
    if (m["sha256"] === undefined || m["bytes"] === undefined || m["mime"] === undefined || m["resolvers"] === undefined) {
      fail(`external media[${index}] requires sha256, bytes, mime, and resolvers[]`);
    }
    if (m["path"] !== undefined) {
      fail(`external media[${index}] MUST NOT set path`);
    }
  } else if (status === "ephemeral_local") {
    if (m["path"] !== undefined || m["resolvers"] !== undefined) {
      // Already recorded as AUDITUM_E_EPHEMERAL_MEDIA_EXPORT in checkEphemeralMediaExport
      ok = false;
    }
    if (m["absence_kind"] === undefined || m["attributed_to"] === undefined) {
      fail(`ephemeral_local media[${index}] requires absence_kind and attributed_to`);
    }
  } else if (status === "withheld" || status === "absent") {
    if (m["absence_kind"] === undefined || m["attributed_to"] === undefined) {
      fail(`${status} media[${index}] requires absence_kind and attributed_to`);
    }
    if (m["path"] !== undefined) {
      fail(`${status} media[${index}] MUST NOT set path`);
    }
  }

  return ok;
}

function validateLayerObject(
  raw: unknown,
  path: string,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): AuditumLayer | null {
  if (!isPlainObject(raw)) {
    addError(AUDITUM_ERRORS.INVALID_LAYER, `Layer "${path}" must be a JSON object`, path);
    return null;
  }

  let ok = true;
  const fail = (msg: string, code: AuditumErrorCode = AUDITUM_ERRORS.INVALID_LAYER) => {
    ok = false;
    addError(code, msg, path);
  };

  if (raw["schema"] !== "auditum.layer/1") {
    fail(`Layer schema must be "auditum.layer/1"`);
  }

  const kind = raw["kind"];
  if (typeof kind !== "string") {
    fail("Layer kind must be a string");
    return null;
  }

  if (!isUniqueStringArray(raw["parent_ids"], (s) => SHA256_REF_RE.test(s))) {
    fail("Layer parent_ids must be an array of unique sha256:<64-hex> references");
  }

  if (typeof raw["created_at"] !== "string" || !RFC3339_RE.test(raw["created_at"])) {
    fail("Layer created_at must be a valid RFC 3339 timestamp");
  }

  if (
    raw["disclosures"] !== undefined &&
    !isUniqueStringArray(raw["disclosures"], (s) => SHA256_REF_RE.test(s))
  ) {
    fail("Layer disclosures must be an array of unique sha256:<64-hex> references");
  }

  if (raw["legacy_digests"] !== undefined) {
    if (!Array.isArray(raw["legacy_digests"])) {
      fail("Layer legacy_digests must be an array");
    } else {
      for (const ld of raw["legacy_digests"]) {
        if (
          !isPlainObject(ld) ||
          !hasOnlyKeys(ld, ["alg", "digest", "canonicalization"]) ||
          !isNonEmptyString(ld["alg"], 64) ||
          !isNonEmptyString(ld["digest"], 256) ||
          !isNonEmptyString(ld["canonicalization"], 128)
        ) {
          fail("Invalid entry in layer legacy_digests");
        }
      }
    }
  }

  if (raw["ext"] !== undefined && !validateExtMap(raw["ext"], path, addError)) {
    ok = false;
  }

  const parentIds = Array.isArray(raw["parent_ids"]) ? (raw["parent_ids"] as string[]) : [];

  const universalKeys = [
    "schema",
    "kind",
    "parent_ids",
    "created_at",
    "disclosures",
    "legacy_digests",
    "ext",
  ];

  switch (kind) {
    case "encounter": {
      if (parentIds.length !== 0) {
        fail("encounter genesis layer MUST have empty parent_ids: []");
      }
      if (!isNonEmptyString(raw["subject"], 2048)) {
        fail("encounter layer requires non-empty subject (<= 2048 chars)");
      }
      if (raw["occurred_at"] !== undefined && (typeof raw["occurred_at"] !== "string" || !RFC3339_RE.test(raw["occurred_at"]))) {
        fail("encounter occurred_at must be a valid RFC 3339 timestamp");
      }
      if (raw["time_zone"] !== undefined && !isNonEmptyString(raw["time_zone"], 128)) {
        fail("encounter time_zone must be a non-empty string (<= 128 chars)");
      }
      if (raw["media_refs"] !== undefined && !isUniqueStringArray(raw["media_refs"], (s) => MEDIA_REF_ID_RE.test(s))) {
        fail("encounter media_refs must be unique valid mediaRefIds");
      }
      if (raw["media_absence"] !== undefined && !isValidAbsenceRecord(raw["media_absence"])) {
        fail("encounter media_absence is invalid");
      }
      if (raw["capture_apparatus"] !== undefined) {
        const ca = raw["capture_apparatus"];
        if (
          !isPlainObject(ca) ||
          !hasOnlyKeys(ca, ["device", "microphones", "software", "sample_rate_hz", "channels", "notes"])
        ) {
          fail("encounter capture_apparatus is invalid");
        }
      }
      if (raw["environment"] !== undefined) {
        const env = raw["environment"];
        if (!isPlainObject(env) || !hasOnlyKeys(env, ["coarse_region", "setting", "notes"])) {
          fail("encounter environment is invalid");
        }
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "subject",
          "occurred_at",
          "time_zone",
          "media_refs",
          "media_absence",
          "capture_apparatus",
          "environment",
        ])
      ) {
        fail("encounter layer contains unknown properties");
      }
      break;
    }

    case "observation": {
      if (parentIds.length < 1) {
        fail("observation layer requires parent_ids with at least 1 parent");
      }
      if (!isValidActor(raw["listener"])) {
        fail("observation layer requires valid listener {type, id}");
      }
      if (typeof raw["time_basis"] !== "string" || !VALID_TIME_BASES.has(raw["time_basis"])) {
        fail("observation time_basis must be media_offset_ms, utc_iso, or unanchored");
      }
      if (raw["media_ref"] !== undefined && (typeof raw["media_ref"] !== "string" || !MEDIA_REF_ID_RE.test(raw["media_ref"]))) {
        fail("observation media_ref is invalid");
      }
      if (!Array.isArray(raw["tiers"])) {
        fail("observation layer requires tiers array");
      } else {
        for (const tier of raw["tiers"]) {
          if (!isValidTier(tier)) {
            fail("Invalid tier or tier event in observation layer");
          }
        }
      }
      if (raw["apparatus"] !== undefined) {
        const app = raw["apparatus"];
        if (
          !isPlainObject(app) ||
          !hasOnlyKeys(app, ["name", "version", "weights_sha256", "input_sha256", "aperture_hz", "notes"])
        ) {
          fail("observation apparatus is invalid");
        } else {
          if (app["weights_sha256"] !== undefined && (typeof app["weights_sha256"] !== "string" || !SHA256_HEX_RE.test(app["weights_sha256"]))) {
            fail("observation apparatus.weights_sha256 must be 64-char hex");
          }
          if (app["input_sha256"] !== undefined && (typeof app["input_sha256"] !== "string" || !SHA256_HEX_RE.test(app["input_sha256"]))) {
            fail("observation apparatus.input_sha256 must be 64-char hex");
          }
          if (app["aperture_hz"] !== undefined) {
            if (
              !Array.isArray(app["aperture_hz"]) ||
              app["aperture_hz"].length !== 2 ||
              typeof app["aperture_hz"][0] !== "number" ||
              typeof app["aperture_hz"][1] !== "number" ||
              app["aperture_hz"][0] < 0 ||
              app["aperture_hz"][1] < 0
            ) {
              fail("observation apparatus.aperture_hz must be [minHz, maxHz] non-negative numbers");
            }
          }
        }
      }
      if (raw["feature_refs"] !== undefined) {
        if (!Array.isArray(raw["feature_refs"])) {
          fail("observation feature_refs must be an array");
        } else {
          for (const fr of raw["feature_refs"]) {
            if (
              !isPlainObject(fr) ||
              !hasOnlyKeys(fr, ["sha256", "mime", "kind", "path"]) ||
              typeof fr["sha256"] !== "string" ||
              !SHA256_HEX_RE.test(fr["sha256"]) ||
              typeof fr["mime"] !== "string" ||
              fr["mime"].length < 3 ||
              !isNonEmptyString(fr["kind"], 128) ||
              (fr["path"] !== undefined && (typeof fr["path"] !== "string" || !FEATURE_PATH_RE.test(fr["path"])))
            ) {
              fail("Invalid feature_ref in observation layer");
            }
          }
        }
      }
      if (raw["summary"] !== undefined && (typeof raw["summary"] !== "string" || raw["summary"].length > 8192)) {
        fail("observation summary must be a string (<= 8192 chars)");
      }
      if (raw["limits"] !== undefined) {
        if (!Array.isArray(raw["limits"]) || !raw["limits"].every((l) => isNonEmptyString(l, 1024))) {
          fail("observation limits must be an array of non-empty strings");
        }
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "listener",
          "time_basis",
          "media_ref",
          "apparatus",
          "tiers",
          "feature_refs",
          "summary",
          "limits",
        ])
      ) {
        fail("observation layer contains unknown properties");
      }
      break;
    }

    case "annotation": {
      if (parentIds.length < 1) {
        fail("annotation layer requires parent_ids with at least 1 parent");
      }
      if (
        !Array.isArray(raw["target_layer_ids"]) ||
        raw["target_layer_ids"].length < 1 ||
        !isUniqueStringArray(raw["target_layer_ids"], (s) => SHA256_REF_RE.test(s))
      ) {
        fail("annotation requires non-empty unique target_layer_ids");
      }
      if (typeof raw["annotation_type"] !== "string" || !VALID_ANNOTATION_TYPES.has(raw["annotation_type"])) {
        fail("annotation requires valid annotation_type");
      }
      if (raw["actor"] !== undefined && !isValidActor(raw["actor"])) {
        fail("annotation actor is invalid");
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "target_layer_ids",
          "annotation_type",
          "actor",
          "title",
          "tags",
          "relations",
          "evaluations",
          "note",
        ])
      ) {
        fail("annotation layer contains unknown properties");
      }
      break;
    }

    case "derivation": {
      if (parentIds.length < 1) {
        fail("derivation layer requires parent_ids with at least 1 parent");
      }
      if (!isNonEmptyString(raw["operation"], 256)) {
        fail("derivation requires non-empty operation");
      }
      if (typeof raw["reversibility"] !== "string" || !VALID_REVERSIBILITIES.has(raw["reversibility"])) {
        fail("derivation requires valid reversibility");
      }
      if (typeof raw["new_subject"] !== "boolean") {
        fail("derivation requires boolean new_subject");
      }
      if (raw["actor"] !== undefined && !isValidActor(raw["actor"])) {
        fail("derivation actor is invalid");
      }
      if (raw["parameters"] !== undefined && !isPlainObject(raw["parameters"])) {
        fail("derivation parameters must be an object");
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "operation",
          "reversibility",
          "new_subject",
          "actor",
          "parameters",
          "input_media_refs",
          "output_media_refs",
          "software",
          "note",
        ])
      ) {
        fail("derivation layer contains unknown properties");
      }
      break;
    }

    case "dispute": {
      if (parentIds.length < 1) {
        fail("dispute layer requires parent_ids with at least 1 parent");
      }
      if (
        !Array.isArray(raw["target_layer_ids"]) ||
        raw["target_layer_ids"].length < 1 ||
        !isUniqueStringArray(raw["target_layer_ids"], (s) => SHA256_REF_RE.test(s))
      ) {
        fail("dispute requires non-empty unique target_layer_ids");
      }
      if (typeof raw["status"] !== "string" || !VALID_DISPUTE_STATUSES.has(raw["status"])) {
        fail("dispute requires valid status (open, resolved, undetermined)");
      }
      if (!isValidActor(raw["actor"])) {
        fail("dispute requires valid actor");
      }
      if (!isNonEmptyString(raw["note"], 8192)) {
        fail("dispute requires non-empty note");
      }
      if (raw["status"] === "resolved" && !isNonEmptyString(raw["resolution_note"], 8192)) {
        fail("resolved dispute layer MUST include non-empty resolution_note");
      }
      if (raw["resolution_note"] !== undefined && !isNonEmptyString(raw["resolution_note"], 8192)) {
        fail("dispute resolution_note must be non-empty string (<= 8192 chars)");
      }
      if (raw["time_range_ms"] !== undefined) {
        if (
          !Array.isArray(raw["time_range_ms"]) ||
          raw["time_range_ms"].length !== 2 ||
          typeof raw["time_range_ms"][0] !== "number" ||
          typeof raw["time_range_ms"][1] !== "number" ||
          raw["time_range_ms"][0] < 0 ||
          raw["time_range_ms"][1] < 0
        ) {
          fail("dispute time_range_ms must be [startMs, endMs] non-negative numbers");
        }
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "target_layer_ids",
          "status",
          "actor",
          "subject",
          "time_range_ms",
          "note",
          "resolution_note",
        ])
      ) {
        fail("dispute layer contains unknown properties");
      }
      break;
    }

    case "governance": {
      if (parentIds.length < 1) {
        fail("governance layer requires parent_ids with at least 1 parent");
      }
      const subtype = raw["subtype"];
      if (typeof subtype !== "string" || !VALID_GOV_SUBTYPES.has(subtype)) {
        fail("governance layer requires valid subtype");
      }
      if (!isNonEmptyString(raw["authority"], 512)) {
        fail("governance layer requires non-empty authority");
      }
      if (raw["content_included"] !== undefined && raw["content_included"] !== false) {
        fail(
          "governance layer content_included MUST be false (verbatim policy prose is forbidden in public layers)",
          AUDITUM_ERRORS.CONTENT_INCLUDED,
        );
      }

      if (subtype === "policy_ref") {
        if (!isNonEmptyString(raw["policy_id"], 256)) {
          fail("governance policy_ref requires non-empty policy_id");
        }
        if (typeof raw["policy_sha256"] !== "string" || !SHA256_HEX_RE.test(raw["policy_sha256"])) {
          fail("governance policy_ref requires valid 64-hex policy_sha256");
        }
        if (raw["content_included"] !== false) {
          fail(
            "governance policy_ref MUST set content_included: false",
            AUDITUM_ERRORS.CONTENT_INCLUDED,
          );
        }
      } else if (subtype === "refusal") {
        if (raw["absence_kind"] !== "refused") {
          fail('governance refusal requires absence_kind: "refused"');
        }
        if (!isNonEmptyString(raw["attributed_to"], 512)) {
          fail("governance refusal requires non-empty attributed_to");
        }
        if (!isNonEmptyString(raw["reason"], 2048)) {
          fail("governance refusal requires non-empty reason");
        }
      } else if (subtype === "media_release") {
        if (!Array.isArray(raw["media_releases"]) || raw["media_releases"].length < 1) {
          fail("governance media_release requires non-empty media_releases[]");
        } else {
          for (const rel of raw["media_releases"]) {
            if (!isValidMediaRelease(rel)) {
              fail("Invalid media_release entry in governance layer");
            }
          }
        }
      } else if (subtype === "projection_receipt") {
        if (
          typeof raw["target_projection"] !== "string" ||
          !VALID_PROJECTIONS.has(raw["target_projection"] as Projection)
        ) {
          fail("governance projection_receipt requires valid target_projection");
        }
        if (!isUniqueStringArray(raw["stripped_disclosure_ids"], (s) => SHA256_REF_RE.test(s))) {
          fail("governance projection_receipt requires stripped_disclosure_ids[]");
        }
        if (!isUniqueStringArray(raw["stripped_media_sha256"], (s) => SHA256_HEX_RE.test(s))) {
          fail("governance projection_receipt requires stripped_media_sha256[]");
        }
        if (!Array.isArray(raw["absences"]) || !raw["absences"].every(isValidAbsenceRecord)) {
          fail("governance projection_receipt requires valid absences[]");
        }
      }

      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "subtype",
          "authority",
          "policy_id",
          "policy_sha256",
          "content_included",
          "rules_applied",
          "withheld",
          "absence_kind",
          "attributed_to",
          "reason",
          "media_releases",
          "target_projection",
          "stripped_disclosure_ids",
          "stripped_media_sha256",
          "absences",
          "note",
        ])
      ) {
        fail("governance layer contains unknown properties");
      }
      break;
    }

    case "forgetting": {
      if (parentIds.length < 1) {
        fail("forgetting layer requires parent_ids with at least 1 parent");
      }
      const pl = raw["pruned_layer_ids"];
      const pm = raw["pruned_media_sha256"];
      const pd = raw["pruned_disclosure_ids"];
      if (!isUniqueStringArray(pl, (s) => SHA256_REF_RE.test(s))) {
        fail("forgetting requires pruned_layer_ids[] of unique sha256:<64-hex>");
      }
      if (!isUniqueStringArray(pm, (s) => SHA256_HEX_RE.test(s))) {
        fail("forgetting requires pruned_media_sha256[] of unique 64-hex");
      }
      if (!isUniqueStringArray(pd, (s) => SHA256_REF_RE.test(s))) {
        fail("forgetting requires pruned_disclosure_ids[] of unique sha256:<64-hex>");
      }
      if (
        Array.isArray(pl) &&
        Array.isArray(pm) &&
        Array.isArray(pd) &&
        pl.length === 0 &&
        pm.length === 0 &&
        pd.length === 0
      ) {
        fail("forgetting layer must prune at least one layer, media, or disclosure digest");
      }
      if (!isNonEmptyString(raw["authority"], 512)) {
        fail("forgetting layer requires non-empty authority");
      }
      if (!isNonEmptyString(raw["reason"], 2048)) {
        fail("forgetting layer requires non-empty reason");
      }
      if (raw["content_included"] !== false) {
        fail(
          "forgetting layer MUST set content_included: false",
          AUDITUM_ERRORS.CONTENT_INCLUDED,
        );
      }
      if (
        !hasOnlyKeys(raw, [
          ...universalKeys,
          "pruned_layer_ids",
          "pruned_media_sha256",
          "pruned_disclosure_ids",
          "authority",
          "reason",
          "content_included",
        ])
      ) {
        fail("forgetting layer contains unknown properties");
      }
      break;
    }

    default: {
      // Forward-compatibility preservation law (spec §6.3): reverse-DNS extension kind
      if (kind.length > 128 || !EXT_KIND_RE.test(kind)) {
        fail(`Invalid layer kind "${kind}"`);
      }
      break;
    }
  }

  return ok ? (raw as unknown as AuditumLayer) : null;
}

function validateDisclosureObject(
  raw: unknown,
  path: string,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): AuditumDisclosure | null {
  if (!isPlainObject(raw)) {
    addError(AUDITUM_ERRORS.INVALID_DISCLOSURE, `Disclosure "${path}" must be a JSON object`, path);
    return null;
  }
  let ok = true;
  const fail = (msg: string) => {
    ok = false;
    addError(AUDITUM_ERRORS.INVALID_DISCLOSURE, msg, path);
  };

  if (
    !hasOnlyKeys(raw, [
      "schema",
      "audience",
      "category",
      "payload",
      "created_at",
      "retention_note",
      "redaction_hint",
      "ext",
    ])
  ) {
    fail("Disclosure contains unknown properties");
  }
  if (raw["schema"] !== "auditum.disclosure/1") {
    fail('Disclosure schema must be "auditum.disclosure/1"');
  }
  if (!isNonEmptyString(raw["audience"], 256)) {
    fail("Disclosure audience must be a non-empty string (<= 256 chars)");
  }
  if (typeof raw["category"] !== "string" || !VALID_DISCLOSURE_CATEGORIES.has(raw["category"])) {
    fail("Disclosure category is invalid");
  }
  if (!isPlainObject(raw["payload"])) {
    fail("Disclosure payload must be a JSON object");
  }
  if (raw["created_at"] !== undefined && (typeof raw["created_at"] !== "string" || !RFC3339_RE.test(raw["created_at"]))) {
    fail("Disclosure created_at must be a valid RFC 3339 timestamp");
  }
  if (raw["redaction_hint"] !== undefined) {
    const rh = raw["redaction_hint"];
    if (
      !isPlainObject(rh) ||
      !hasOnlyKeys(rh, ["absence_kind", "subject", "attributed_to"]) ||
      typeof rh["absence_kind"] !== "string" ||
      !VALID_ABSENCE_KINDS.has(rh["absence_kind"] as AbsenceKind) ||
      !isNonEmptyString(rh["subject"], 256) ||
      !isNonEmptyString(rh["attributed_to"], 512)
    ) {
      fail("Disclosure redaction_hint is invalid");
    }
  }
  if (raw["ext"] !== undefined && !validateExtMap(raw["ext"], path, addError)) {
    ok = false;
  }

  return ok ? (raw as unknown as AuditumDisclosure) : null;
}

function validateSignatureObject(
  raw: unknown,
  filenameLayerHex: string,
  filenameKeyFp: string,
  path: string,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): AuditumSignature | null {
  if (!isPlainObject(raw)) {
    addError(AUDITUM_ERRORS.INVALID_SIGNATURE, `Signature "${path}" must be a JSON object`, path);
    return null;
  }
  let ok = true;
  const fail = (msg: string) => {
    ok = false;
    addError(AUDITUM_ERRORS.INVALID_SIGNATURE, msg, path);
  };

  if (
    !hasOnlyKeys(raw, [
      "schema",
      "alg",
      "target_layer_id",
      "public_key",
      "key_fingerprint",
      "signature",
      "signed_at",
      "signer_label",
      "signer_uri",
      "purpose",
      "ext",
    ])
  ) {
    fail("Signature contains unknown properties");
  }
  if (raw["schema"] !== "auditum.signature/1") {
    fail('Signature schema must be "auditum.signature/1"');
  }
  if (raw["alg"] !== "Ed25519") {
    fail('Signature alg must be "Ed25519"');
  }
  if (raw["target_layer_id"] !== `sha256:${filenameLayerHex}`) {
    fail(`Signature target_layer_id does not match filename layer hash "${filenameLayerHex}"`);
  }
  if (raw["key_fingerprint"] !== filenameKeyFp) {
    fail(`Signature key_fingerprint does not match filename fingerprint "${filenameKeyFp}"`);
  }
  if (
    typeof raw["public_key"] !== "string" ||
    (!/^[A-Za-z0-9_-]{43}$/.test(raw["public_key"]) &&
      !/^did:key:z[1-9A-HJ-NP-Za-km-z]{40,128}$/.test(raw["public_key"]))
  ) {
    fail("Signature public_key must be 43-char base64url or did:key:z...");
  }
  if (typeof raw["signature"] !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(raw["signature"])) {
    fail("Signature value must be 86-char unpadded base64url");
  }
  if (typeof raw["signed_at"] !== "string" || !RFC3339_RE.test(raw["signed_at"])) {
    fail("Signature signed_at must be a valid RFC 3339 timestamp");
  }
  if (raw["purpose"] !== undefined && (typeof raw["purpose"] !== "string" || !VALID_SIGNATURE_PURPOSES.has(raw["purpose"]))) {
    fail("Signature purpose is invalid");
  }
  if (raw["ext"] !== undefined && !validateExtMap(raw["ext"], path, addError)) {
    ok = false;
  }

  return ok ? (raw as unknown as AuditumSignature) : null;
}

function detectDagCycles(
  layers: Map<Sha256Ref, AuditumLayer>,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): void {
  const state = new Map<Sha256Ref, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=done

  const visit = (id: Sha256Ref) => {
    state.set(id, 1);
    const layer = layers.get(id);
    if (layer !== undefined) {
      for (const parentId of layer.parent_ids) {
        if (!layers.has(parentId)) continue;
        const pState = state.get(parentId) ?? 0;
        if (pState === 1) {
          addError(
            AUDITUM_ERRORS.INVALID_LAYER,
            `Cycle detected in layer DAG involving "${id}" -> "${parentId}"`,
            `layers/sha256/${id.slice(7)}.json`,
          );
          return;
        }
        if (pState === 0) {
          visit(parentId);
        }
      }
    }
    state.set(id, 2);
  };

  for (const id of layers.keys()) {
    if ((state.get(id) ?? 0) === 0) {
      visit(id);
    }
  }
}

/**
 * Determine active non-revoked media_sha256 grants for manifest.genesis_id across governance layers.
 * Walks governance media_release layers in topological order so a later revocation revokes an earlier grant.
 */
export function computeActiveMediaReleases(
  genesisId: Sha256Ref,
  layers: Map<Sha256Ref, AuditumLayer>,
): Set<Sha256Hex> {
  // Compute DAG depth for topological ordering
  const depthMemo = new Map<Sha256Ref, number>();
  const visiting = new Set<Sha256Ref>();
  const depthOf = (id: Sha256Ref): number => {
    const cached = depthMemo.get(id);
    if (cached !== undefined) return cached;
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const layer = layers.get(id);
    let d = 0;
    if (layer !== undefined) {
      for (const p of layer.parent_ids) {
        d = Math.max(d, depthOf(p) + 1);
      }
    }
    visiting.delete(id);
    depthMemo.set(id, d);
    return d;
  };

  const releaseLayers: Array<[Sha256Ref, GovernanceLayer]> = [];
  for (const [id, layer] of layers.entries()) {
    if (layer.kind === "governance" && (layer as GovernanceLayer).subtype === "media_release") {
      releaseLayers.push([id, layer as GovernanceLayer]);
    }
  }
  releaseLayers.sort(([idA, lA], [idB, lB]) => {
    const dDiff = depthOf(idA) - depthOf(idB);
    if (dDiff !== 0) return dDiff;
    if (lA.created_at !== lB.created_at) {
      return lA.created_at < lB.created_at ? -1 : 1;
    }
    return idA < idB ? -1 : idA > idB ? 1 : 0;
  });

  // Track active releases by (media_sha256, audience)
  const activeByKey = new Map<string, Sha256Hex>();
  for (const [, gov] of releaseLayers) {
    if (gov.media_releases === undefined) continue;
    for (const rel of gov.media_releases) {
      if (rel.genesis_id !== genesisId) continue;
      const key = `${rel.media_sha256}|${rel.audience}`;
      if (rel.revoked === true) {
        activeByKey.delete(key);
        // Also revoke any earlier grant for the same media_sha256 if audience is "*"
        if (rel.audience === "*") {
          for (const [k, hex] of [...activeByKey.entries()]) {
            if (hex === rel.media_sha256) activeByKey.delete(k);
          }
        }
      } else {
        activeByKey.set(key, rel.media_sha256);
      }
    }
  }

  return new Set<Sha256Hex>(activeByKey.values());
}

async function verifyMediaAndReleases(
  manifest: AuditumManifest,
  entries: Map<string, Uint8Array>,
  layers: Map<Sha256Ref, AuditumLayer>,
  prunedMediaSha256: Set<Sha256Hex>,
  actualSha256ByPath: Map<string, Sha256Hex>,
  digestMismatchedPaths: Set<string>,
  zipRecords: Map<string, ZipEntryRecord> | undefined,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): Promise<void> {
  const declaredEmbeddedPaths = new Set<string>();
  const embeddedSha256s = new Set<Sha256Hex>();

  for (const m of manifest.media) {
    if (m.status !== "embedded") continue;
    declaredEmbeddedPaths.add(m.path);
    embeddedSha256s.add(m.sha256);

    if (prunedMediaSha256.has(m.sha256)) {
      addError(
        AUDITUM_ERRORS.INVALID_MEDIA,
        `Resurrected embedded media "${m.sha256}" is listed in a forgetting tombstone`,
        m.path,
      );
    }

    const match = MEDIA_PATH_RE.exec(m.path);
    if (match === null || match[1] !== m.sha256) {
      addError(
        AUDITUM_ERRORS.INVALID_MEDIA,
        `Embedded media "${m.id}" path "${m.path}" does not match sha256 "${m.sha256}"`,
        m.path,
      );
    }

    const rawBytes = entries.get(m.path);
    if (rawBytes === undefined) {
      addError(
        AUDITUM_ERRORS.MISSING_ENTRY,
        `Embedded media "${m.id}" file "${m.path}" is missing from archive`,
        m.path,
      );
      continue;
    }

    const actualHex = actualSha256ByPath.get(m.path) ?? (await sha256Hex(rawBytes));
    if (rawBytes.byteLength !== m.bytes || actualHex !== m.sha256) {
      if (!digestMismatchedPaths.has(m.path)) {
        digestMismatchedPaths.add(m.path);
        addError(
          AUDITUM_ERRORS.DIGEST_MISMATCH,
          `Embedded media "${m.path}" bytes/SHA-256 mismatch manifest.media`,
          m.path,
        );
      }
    }

    const meta = manifest.entries[m.path];
    if (meta !== undefined && meta.role !== "media") {
      addError(
        AUDITUM_ERRORS.INVALID_MANIFEST,
        `Media entry "${m.path}" must have role "media", got "${meta.role}"`,
        m.path,
      );
    }

    const zipRec = zipRecords?.get(m.path);
    if (zipRec !== undefined && zipRec.compressionMethod !== 0) {
      addError(
        AUDITUM_ERRORS.UNSUPPORTED_COMPRESSION,
        `Embedded media "${m.path}" MUST use Method 0 (STORED)`,
        m.path,
      );
    }
  }

  // Verify every physical media/ file matches its filename digest and is declared
  for (const [path, rawBytes] of entries.entries()) {
    if (!path.startsWith("media/")) continue;
    const match = MEDIA_PATH_RE.exec(path);
    if (match === null) {
      addError(
        AUDITUM_ERRORS.INVALID_MEDIA,
        `Invalid media entry path "${path}"; expected media/sha256/<64-hex>.<ext>`,
        path,
      );
      continue;
    }
    const hex = match[1]!;
    embeddedSha256s.add(hex);

    const actualHex = actualSha256ByPath.get(path) ?? (await sha256Hex(rawBytes));
    if (actualHex !== hex && !digestMismatchedPaths.has(path)) {
      digestMismatchedPaths.add(path);
      addError(
        AUDITUM_ERRORS.DIGEST_MISMATCH,
        `Media file "${path}" SHA-256 (${actualHex}) does not match filename digest (${hex})`,
        path,
      );
    }

    if (!declaredEmbeddedPaths.has(path)) {
      const ephemeralMatch = manifest.media.some(
        (m) => m.status === "ephemeral_local" && (m.sha256 === undefined || m.sha256 === hex),
      );
      if (ephemeralMatch) {
        addError(
          AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT,
          `Archive embeds media "${path}" while declaring ephemeral_local media`,
          path,
        );
      } else {
        addError(
          AUDITUM_ERRORS.INVALID_MEDIA,
          `Embedded media file "${path}" is not declared as embedded in manifest.media[]`,
          path,
        );
      }
    }
  }

  // Decoupled media_releases[] gating (spec §6.2, neg-10):
  // Non-local projections (projection !== "full") MUST NOT embed media without an active non-revoked media_release.
  if (manifest.projection !== "full" && embeddedSha256s.size > 0) {
    const activeReleases = computeActiveMediaReleases(manifest.genesis_id, layers);
    for (const hex of embeddedSha256s) {
      if (!activeReleases.has(hex)) {
        addError(
          AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
          `Non-local projection "${manifest.projection}" embeds media sha256:${hex} without a matching non-revoked governance media_release layer`,
          "manifest.json",
        );
      }
    }
  }
}

function validateExtMap(
  ext: unknown,
  path: string,
  addError: (code: AuditumErrorCode, message: string, path?: string) => void,
): boolean {
  if (!isPlainObject(ext)) {
    addError(AUDITUM_ERRORS.INVALID_LAYER, `ext must be an object`, path);
    return false;
  }
  let ok = true;
  for (const [key, val] of Object.entries(ext)) {
    if (key.length > 128 || !PROFILE_ID_RE.test(key)) {
      addError(AUDITUM_ERRORS.INVALID_LAYER, `Invalid reverse-DNS ext key "${key}"`, path);
      ok = false;
    }
    if (!isPlainObject(val)) {
      addError(AUDITUM_ERRORS.INVALID_LAYER, `ext["${key}"] must be a JSON object`, path);
      ok = false;
    }
  }
  return ok;
}

function isValidAbsenceRecord(val: unknown): boolean {
  if (!isPlainObject(val)) return false;
  if (!hasOnlyKeys(val, ["absence_kind", "subject", "attributed_to", "note"])) return false;
  if (typeof val["absence_kind"] !== "string" || !VALID_ABSENCE_KINDS.has(val["absence_kind"] as AbsenceKind)) {
    return false;
  }
  if (!isNonEmptyString(val["attributed_to"], 512)) return false;
  if (val["subject"] !== undefined && !isNonEmptyString(val["subject"], 256)) return false;
  if (val["note"] !== undefined && (typeof val["note"] !== "string" || val["note"].length > 2048)) {
    return false;
  }
  return true;
}

function isValidActor(val: unknown): boolean {
  if (!isPlainObject(val)) return false;
  if (!hasOnlyKeys(val, ["type", "id", "label"])) return false;
  if (typeof val["type"] !== "string" || !VALID_ACTOR_TYPES.has(val["type"])) return false;
  if (!isNonEmptyString(val["id"], 512)) return false;
  if (val["label"] !== undefined && (typeof val["label"] !== "string" || val["label"].length > 256)) {
    return false;
  }
  return true;
}

function isValidTier(val: unknown): boolean {
  if (!isPlainObject(val)) return false;
  if (!hasOnlyKeys(val, ["name", "description", "events"])) return false;
  if (!isNonEmptyString(val["name"], 128)) return false;
  if (val["description"] !== undefined && (typeof val["description"] !== "string" || val["description"].length > 1024)) {
    return false;
  }
  if (!Array.isArray(val["events"])) return false;
  for (const ev of val["events"]) {
    if (!isPlainObject(ev)) return false;
    if (
      !hasOnlyKeys(ev, [
        "label",
        "start_ms",
        "end_ms",
        "start_utc",
        "end_utc",
        "value",
        "confidence",
        "uncertainty",
        "basis",
        "notes",
      ])
    ) {
      return false;
    }
    if (!isNonEmptyString(ev["label"], 1024)) return false;
    if (ev["start_ms"] !== undefined && (typeof ev["start_ms"] !== "number" || ev["start_ms"] < 0)) return false;
    if (ev["end_ms"] !== undefined && (typeof ev["end_ms"] !== "number" || ev["end_ms"] < 0)) return false;
    if (ev["start_utc"] !== undefined && (typeof ev["start_utc"] !== "string" || !RFC3339_RE.test(ev["start_utc"]))) {
      return false;
    }
    if (ev["end_utc"] !== undefined && (typeof ev["end_utc"] !== "string" || !RFC3339_RE.test(ev["end_utc"]))) {
      return false;
    }
    if (
      ev["confidence"] !== undefined &&
      (typeof ev["confidence"] !== "number" || ev["confidence"] < 0 || ev["confidence"] > 1)
    ) {
      return false;
    }
    if (ev["basis"] !== undefined && (typeof ev["basis"] !== "string" || !VALID_CLAIM_BASES.has(ev["basis"]))) {
      return false;
    }
  }
  return true;
}

function isValidMediaRelease(val: unknown): val is MediaRelease {
  if (!isPlainObject(val)) return false;
  if (
    !hasOnlyKeys(val, [
      "media_sha256",
      "genesis_id",
      "audience",
      "authorized_by",
      "basis",
      "expires_at",
      "revoked",
    ])
  ) {
    return false;
  }
  if (typeof val["media_sha256"] !== "string" || !SHA256_HEX_RE.test(val["media_sha256"])) return false;
  if (typeof val["genesis_id"] !== "string" || !SHA256_REF_RE.test(val["genesis_id"])) return false;
  if (!isNonEmptyString(val["audience"], 256)) return false;
  if (!isNonEmptyString(val["authorized_by"], 512)) return false;
  if (!isNonEmptyString(val["basis"], 512)) return false;
  if (val["expires_at"] !== undefined && (typeof val["expires_at"] !== "string" || !RFC3339_RE.test(val["expires_at"]))) {
    return false;
  }
  if (val["revoked"] !== undefined && typeof val["revoked"] !== "boolean") return false;
  return true;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonNegInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isNonEmptyString(value: unknown, maxLen: number): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= maxLen;
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: string[]): boolean {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) return false;
  }
  return true;
}

function isUniqueStringArray(value: unknown, pred: (item: string) => boolean): boolean {
  if (!Array.isArray(value)) return false;
  const seen = new Set<string>();
  for (const item of value) {
    if (typeof item !== "string" || !pred(item) || seen.has(item)) return false;
    seen.add(item);
  }
  return true;
}
