/**
 * High-level Auditum Record (auditum/1) in-memory pack/unpack codecs,
 * Merkle-isolated disclosure projector, and Ed25519 signing re-exports.
 *
 * 100% browser-safe and Node-safe — operates purely on Uint8Array & Map<string, Uint8Array>.
 */

import { signLayerEd25519 } from "./crypto.ts";
import type { SignLayerOptions } from "./crypto.ts";
import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import { canonicalizeJcsBytes, sha256Hex, sha256Jcs } from "./jcs.ts";
import { renderAuditumMarkdown } from "./markdown.ts";
import type { RenderMarkdownOptions } from "./markdown.ts";
import type {
  AbsenceKind,
  AbsenceRecord,
  ArchiveEntryMeta,
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  DisclosureCategory,
  EntryRole,
  GovernanceLayer,
  MediaEntry,
  MediaRelease,
  ProfileId,
  Projection,
  Sha256Hex,
  Sha256Ref,
  VerifiedSignatureInfo,
  ZipEntryRecord,
} from "./types.ts";
import { computeActiveMediaReleases, verifyAuditumEntries } from "./verify.ts";
import type { VerifyOptions } from "./verify.ts";
import { AUDITUM_MIMETYPE, readZipArchive, writeZipArchive } from "./zip.ts";

export { signLayerEd25519 } from "./crypto.ts";
export type { SignLayerOptions } from "./crypto.ts";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const MIMETYPE_BYTES = utf8Encoder.encode(AUDITUM_MIMETYPE);

/**
 * Canonicalize a layer using RFC 8785 JCS and compute its content-addressed ID and path.
 */
export async function computeLayerId(layer: AuditumLayer): Promise<{
  id: Sha256Ref;
  sha256: Sha256Hex;
  bytes: Uint8Array;
  canonical: string;
  path: string;
}> {
  const res = await sha256Jcs(layer);
  return {
    id: res.ref,
    sha256: res.sha256,
    bytes: res.bytes,
    canonical: res.canonical,
    path: `layers/sha256/${res.sha256}.json`,
  };
}

/**
 * Canonicalize a disclosure using RFC 8785 JCS and compute its content-addressed ID and path.
 */
export async function computeDisclosureId(disclosure: AuditumDisclosure): Promise<{
  id: Sha256Ref;
  sha256: Sha256Hex;
  bytes: Uint8Array;
  canonical: string;
  path: string;
}> {
  const res = await sha256Jcs(disclosure);
  return {
    id: res.ref,
    sha256: res.sha256,
    bytes: res.bytes,
    canonical: res.canonical,
    path: `disclosures/sha256/${res.sha256}.json`,
  };
}

/**
 * Compute sorted DAG tip layer IDs (layers not cited as a parent by any other present layer).
 */
export function computeHeadIds(layersById: Map<Sha256Ref, AuditumLayer>): Sha256Ref[] {
  const referencedParents = new Set<Sha256Ref>();
  for (const layer of layersById.values()) {
    for (const parentId of layer.parent_ids) {
      referencedParents.add(parentId);
    }
  }
  const heads: Sha256Ref[] = [];
  for (const id of layersById.keys()) {
    if (!referencedParents.has(id)) {
      heads.push(id);
    }
  }
  heads.sort();
  return heads;
}

export interface BinaryArtifactInput {
  /** Exact archive path (e.g. `media/sha256/<hex>.wav`, `features/sha256/<hex>.bin`, `previews/waveform.svg`). */
  path: string;
  bytes: Uint8Array;
  mediaType: string;
  role?: EntryRole;
  compression?: "stored" | "deflate";
}

export interface AuditumBundleInput {
  specRevision?: string;
  profiles?: ProfileId[];
  requiredProfiles?: ProfileId[];
  logicalIds?: string[];
  projection: Projection;
  genesisId?: Sha256Ref;
  headIds?: Sha256Ref[];
  media: MediaEntry[];
  layers: AuditumLayer[];
  disclosures?: AuditumDisclosure[];
  signatures?: AuditumSignature[];
  /** Raw bytes for embedded media, keyed by exact archive path (`media/sha256/<hex>.<ext>`). */
  mediaFiles?: Map<string, Uint8Array> | Record<string, Uint8Array>;
  /** Additional artifacts (features/, previews/, extension entries). */
  artifacts?: BinaryArtifactInput[];
  /** Include deterministic projection-safe AUDITUM.md (defaults to true). */
  includeMarkdown?: boolean;
  /** Explicit AUDITUM.md override text (if omitted and includeMarkdown is true, rendered deterministically). */
  markdown?: string;
  markdownOptions?: RenderMarkdownOptions;
}

export interface PackOptions {
  /** Verify the assembled record before writing bytes (defaults to true; fail-closed). */
  verify?: boolean;
  verifyOptions?: VerifyOptions;
  /** Force ZIP64 structures even for small archives (testing aid). */
  forceZip64?: boolean;
}

export interface UnpackOptions {
  /** Verify the archive on unpack (defaults to true; fail-closed). */
  verify?: boolean;
  verifyOptions?: VerifyOptions;
}

export interface UnpackedAuditum {
  entries: Map<string, Uint8Array>;
  records: Map<string, ZipEntryRecord>;
  manifest: AuditumManifest;
  layers: Map<Sha256Ref, AuditumLayer>;
  disclosures: Map<Sha256Ref, AuditumDisclosure>;
  signatures: VerifiedSignatureInfo[];
  markdown?: string;
}

/**
 * Build an unpacked `.auditum.d/` in-memory entry map from a structured AuditumBundleInput.
 */
export async function buildAuditumEntries(
  bundle: AuditumBundleInput,
): Promise<{ entries: Map<string, Uint8Array>; manifest: AuditumManifest; layers: Map<Sha256Ref, AuditumLayer> }> {
  const entries = new Map<string, Uint8Array>();
  entries.set("mimetype", MIMETYPE_BYTES);

  const manifestEntries: Record<string, ArchiveEntryMeta> = {};
  const layersById = new Map<Sha256Ref, AuditumLayer>();

  // 1. Layers (RFC 8785 JCS)
  let detectedGenesisId: Sha256Ref | undefined;
  for (const layer of bundle.layers) {
    const computed = await computeLayerId(layer);
    layersById.set(computed.id, layer);
    entries.set(computed.path, computed.bytes);
    manifestEntries[computed.path] = {
      bytes: computed.bytes.byteLength,
      sha256: computed.sha256,
      role: "layer",
      media_type: "application/vnd.auditum.layer+json",
      compression: "deflate",
    };
    if (layer.kind === "encounter") {
      detectedGenesisId = computed.id;
    }
  }

  const genesisId = bundle.genesisId ?? detectedGenesisId;
  if (genesisId === undefined) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_MANIFEST,
      "Cannot determine genesis_id: provide an encounter layer or explicit genesisId",
    );
  }
  const headIds = bundle.headIds ?? computeHeadIds(layersById);

  // 2. Disclosures (RFC 8785 JCS)
  if (bundle.disclosures !== undefined) {
    for (const disc of bundle.disclosures) {
      const computed = await computeDisclosureId(disc);
      entries.set(computed.path, computed.bytes);
      manifestEntries[computed.path] = {
        bytes: computed.bytes.byteLength,
        sha256: computed.sha256,
        role: "disclosure",
        media_type: "application/json",
        compression: "deflate",
      };
    }
  }

  // 3. Detached Ed25519 Signatures (RFC 8785 JCS)
  if (bundle.signatures !== undefined) {
    for (const sig of bundle.signatures) {
      const layerHex = sig.target_layer_id.startsWith("sha256:")
        ? sig.target_layer_id.slice(7)
        : sig.target_layer_id;
      const sigPath = `signatures/${layerHex}.${sig.key_fingerprint}.sig.json`;
      const sigBytes = canonicalizeJcsBytes(sig);
      const sigSha = await sha256Hex(sigBytes);
      entries.set(sigPath, sigBytes);
      manifestEntries[sigPath] = {
        bytes: sigBytes.byteLength,
        sha256: sigSha,
        role: "signature",
        media_type: "application/json",
        compression: "deflate",
      };
    }
  }

  // 4. Embedded media files (STORED, 64B aligned)
  const mediaFilesMap: Map<string, Uint8Array> =
    bundle.mediaFiles instanceof Map
      ? bundle.mediaFiles
      : new Map(Object.entries(bundle.mediaFiles ?? {}));

  for (const [path, bytes] of mediaFilesMap.entries()) {
    const sha = await sha256Hex(bytes);
    const declaredMedia = bundle.media.find(
      (m) => (m.status === "embedded" && m.path === path) || m.sha256 === sha,
    );
    const mime = declaredMedia?.mime ?? "application/octet-stream";
    entries.set(path, bytes);
    manifestEntries[path] = {
      bytes: bytes.byteLength,
      sha256: sha,
      role: "media",
      media_type: mime,
      compression: "stored",
      aligned_64: true,
    };
  }

  // 5. Additional binary/text artifacts (features/, previews/, extension entries)
  if (bundle.artifacts !== undefined) {
    for (const art of bundle.artifacts) {
      const sha = await sha256Hex(art.bytes);
      const role: EntryRole =
        art.role ??
        (art.path.startsWith("features/")
          ? "feature"
          : art.path.startsWith("previews/")
            ? "preview"
            : "extension");
      const compression =
        art.compression ?? (art.path.startsWith("previews/") ? "stored" : "deflate");
      entries.set(art.path, art.bytes);
      manifestEntries[art.path] = {
        bytes: art.bytes.byteLength,
        sha256: sha,
        role,
        media_type: art.mediaType,
        compression,
      };
    }
  }

  // Build preliminary manifest (before AUDITUM.md so markdown can bind manifest headers)
  const manifest: AuditumManifest = {
    format: "auditum/1",
    ...(bundle.specRevision !== undefined ? { spec_revision: bundle.specRevision } : {}),
    profiles: [...(bundle.profiles ?? [])],
    required_profiles: [...(bundle.requiredProfiles ?? [])],
    genesis_id: genesisId,
    head_ids: headIds,
    logical_ids: [...(bundle.logicalIds ?? [])],
    projection: bundle.projection,
    media: bundle.media,
    entries: manifestEntries,
  };

  // 6. Optional deterministic projection-safe AUDITUM.md
  const includeMd = bundle.includeMarkdown ?? true;
  if (includeMd) {
    const mdText =
      bundle.markdown ?? renderAuditumMarkdown(manifest, layersById, bundle.markdownOptions);
    const mdBytes = utf8Encoder.encode(mdText);
    const mdSha = await sha256Hex(mdBytes);
    entries.set("AUDITUM.md", mdBytes);
    manifestEntries["AUDITUM.md"] = {
      bytes: mdBytes.byteLength,
      sha256: mdSha,
      role: "summary",
      media_type: "text/markdown",
      compression: "deflate",
    };
  }

  // 7. Canonical JCS manifest.json
  const manifestBytes = canonicalizeJcsBytes(manifest);
  entries.set("manifest.json", manifestBytes);

  return { entries, manifest, layers: layersById };
}

/**
 * Pack either a structured AuditumBundleInput or an unpacked `.auditum.d/` entry map
 * into a deterministic OCF-ZIP64 `.auditum` byte buffer.
 * Fails closed on any Tier 0 / Tier 1 invariant violation unless `options.verify === false`.
 */
export async function packAuditum(
  input: AuditumBundleInput | Map<string, Uint8Array>,
  options?: PackOptions,
): Promise<Uint8Array> {
  let entries: Map<string, Uint8Array>;
  let manifest: AuditumManifest | undefined;

  if (input instanceof Map) {
    entries = new Map(input);
    if (!entries.has("mimetype")) {
      entries.set("mimetype", MIMETYPE_BYTES);
    }
  } else {
    const built = await buildAuditumEntries(input);
    entries = built.entries;
    manifest = built.manifest;
  }

  if (options?.verify !== false) {
    const check = await verifyAuditumEntries(entries, options?.verifyOptions);
    if (!check.valid) {
      const first = check.errors[0]!;
      throw new AuditumError(first.code, first.message, {
        path: first.path,
        details: { errors: check.errors },
      });
    }
    manifest = check.manifest;
  }

  const writeList = [...entries.entries()].map(([path, data]) => {
    const meta = manifest?.entries[path];
    const compression =
      path === "mimetype"
        ? "stored"
        : path.startsWith("media/")
          ? "stored"
          : meta?.compression ?? (path.startsWith("previews/") ? "stored" : "deflate");
    return {
      path,
      data,
      compression,
      align64: path.startsWith("media/"),
    } as const;
  });

  return writeZipArchive(writeList, { forceZip64: options?.forceZip64 });
}

/**
 * Unpack and verify a packed `.auditum` archive into its lossless in-memory `.auditum.d/` tree.
 */
export async function unpackAuditum(
  archiveBytes: Uint8Array | ArrayBuffer,
  options?: UnpackOptions,
): Promise<UnpackedAuditum> {
  const parsed = await readZipArchive(archiveBytes, options?.verifyOptions?.limits);
  const verification = await verifyAuditumEntries(parsed.entries, {
    ...options?.verifyOptions,
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
  });

  if (options?.verify !== false && !verification.valid) {
    const first = verification.errors[0]!;
    throw new AuditumError(first.code, first.message, {
      path: first.path,
      details: { errors: verification.errors },
    });
  }

  if (verification.manifest === undefined) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_MANIFEST, "Failed to decode manifest.json");
  }

  const mdBytes = parsed.entries.get("AUDITUM.md");
  const markdown = mdBytes !== undefined ? utf8Decoder.decode(mdBytes) : undefined;

  return {
    entries: parsed.entries,
    records: parsed.records,
    manifest: verification.manifest,
    layers: verification.layers ?? new Map(),
    disclosures: verification.disclosures ?? new Map(),
    signatures: verification.signatures ?? [],
    ...(markdown !== undefined ? { markdown } : {}),
  };
}

export interface ProjectSigningConfig extends SignLayerOptions {
  privateKey: CryptoKey;
  publicKey: CryptoKey | Uint8Array;
}

export interface ProjectOptions {
  targetProjection: Projection;
  authority: string;
  createdAt?: string;
  /** Strip disclosures whose audience matches any entry here. */
  stripAudiences?: string[];
  /** Strip disclosures whose category matches any entry here. */
  stripCategories?: DisclosureCategory[];
  /** Strip disclosures with these exact sha256:<hex> IDs. */
  stripDisclosureIds?: Sha256Ref[];
  /** Strip all disclosures present in the archive. */
  stripAllDisclosures?: boolean;
  /** Strip specific embedded media SHA-256 digests. */
  stripMediaSha256?: Sha256Hex[];
  /** Automatically strip embedded media lacking an active non-revoked media_release. */
  stripUnreleasedMedia?: boolean;
  /** For targetProjection === "thin", map media sha256 -> external resolver URIs[]. */
  externalResolvers?: Record<Sha256Hex, string[]>;
  /** Absence kind recorded when stripping media (defaults to "refused"). */
  mediaAbsenceKind?: AbsenceKind;
  /** Additional media_release grant(s) to append before emitting the projection receipt. */
  appendMediaReleases?: MediaRelease[];
  /** Optional Ed25519 key to sign newly appended governance layer(s). */
  signingKey?: ProjectSigningConfig;
  /** Whether to emit/regenerate AUDITUM.md (defaults to true if source had it or true for redacted). */
  includeMarkdown?: boolean;
  markdownOptions?: RenderMarkdownOptions;
  /** Optional note on the projection_receipt governance layer. */
  note?: string;
  verifyOptions?: VerifyOptions;
}

export interface ProjectResult {
  bytes: Uint8Array;
  entries: Map<string, Uint8Array>;
  manifest: AuditumManifest;
  receiptLayerId: Sha256Ref;
  strippedDisclosureIds: Sha256Ref[];
  strippedMediaSha256: Sha256Hex[];
  markdown?: string;
}

/**
 * Project an Auditum Record to a target export posture (`redacted`, `thin`, `absent`, `full`),
 * stripping targeted Merkle-isolated `disclosures/` and/or media bytes while keeping EVERY
 * prior public layer SHA-256 and signature 100% byte-for-byte intact, appending a
 * `governance` (`subtype: "projection_receipt"`) layer, and deterministically regenerating
 * projection-safe `AUDITUM.md`.
 */
export async function projectAuditum(
  input: Uint8Array | ArrayBuffer | Map<string, Uint8Array>,
  options: ProjectOptions,
): Promise<ProjectResult> {
  let sourceEntries: Map<string, Uint8Array>;
  let sourceManifest: AuditumManifest;
  let sourceLayers: Map<Sha256Ref, AuditumLayer>;
  let sourceDisclosures: Map<Sha256Ref, AuditumDisclosure>;

  if (input instanceof Map) {
    const check = await verifyAuditumEntries(input, options.verifyOptions);
    if (!check.valid || check.manifest === undefined) {
      const first = check.errors[0];
      throw new AuditumError(
        first?.code ?? AUDITUM_ERRORS.INVALID_MANIFEST,
        first?.message ?? "Source archive failed verification",
      );
    }
    sourceEntries = new Map(input);
    sourceManifest = check.manifest;
    sourceLayers = check.layers ?? new Map();
    sourceDisclosures = check.disclosures ?? new Map();
  } else {
    const unpacked = await unpackAuditum(input, { verifyOptions: options.verifyOptions });
    sourceEntries = new Map(unpacked.entries);
    sourceManifest = unpacked.manifest;
    sourceLayers = unpacked.layers;
    sourceDisclosures = unpacked.disclosures;
  }

  const nextEntries = new Map<string, Uint8Array>();
  nextEntries.set("mimetype", MIMETYPE_BYTES);

  const nextManifestEntries: Record<string, ArchiveEntryMeta> = {};
  const nextLayers = new Map<Sha256Ref, AuditumLayer>(sourceLayers);

  // Copy all untouched layers, signatures, features, previews, and extension entries byte-for-byte
  for (const [path, rawBytes] of sourceEntries.entries()) {
    if (
      path === "mimetype" ||
      path === "manifest.json" ||
      path === "AUDITUM.md" ||
      path.startsWith("disclosures/") ||
      path.startsWith("media/")
    ) {
      continue;
    }
    nextEntries.set(path, rawBytes);
    const prevMeta = sourceManifest.entries[path];
    if (prevMeta !== undefined) {
      nextManifestEntries[path] = { ...prevMeta };
    }
  }

  // Optional: append media_release governance layer before projection receipt
  let currentHeads: Sha256Ref[] = [...sourceManifest.head_ids];
  const createdAt = options.createdAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  if (options.appendMediaReleases !== undefined && options.appendMediaReleases.length > 0) {
    const relLayer: GovernanceLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      parent_ids: currentHeads,
      created_at: createdAt,
      subtype: "media_release",
      authority: options.authority,
      media_releases: options.appendMediaReleases,
    };
    const relComputed = await computeLayerId(relLayer);
    nextLayers.set(relComputed.id, relLayer);
    nextEntries.set(relComputed.path, relComputed.bytes);
    nextManifestEntries[relComputed.path] = {
      bytes: relComputed.bytes.byteLength,
      sha256: relComputed.sha256,
      role: "layer",
      media_type: "application/vnd.auditum.layer+json",
      compression: "deflate",
    };
    if (options.signingKey !== undefined) {
      const signed = await signLayerEd25519(
        relComputed.bytes,
        options.signingKey.privateKey,
        options.signingKey.publicKey,
        {
          signedAt: options.signingKey.signedAt ?? createdAt,
          signerLabel: options.signingKey.signerLabel,
          signerUri: options.signingKey.signerUri,
          purpose: options.signingKey.purpose ?? "governance",
          ext: options.signingKey.ext,
        },
      );
      const sigSha = await sha256Hex(signed.bytes);
      nextEntries.set(signed.path, signed.bytes);
      nextManifestEntries[signed.path] = {
        bytes: signed.bytes.byteLength,
        sha256: sigSha,
        role: "signature",
        media_type: "application/json",
        compression: "deflate",
      };
    }
    currentHeads = [relComputed.id];
  }

  // 1. Filter Merkle-isolated disclosures/
  const stripAudiences = new Set(options.stripAudiences ?? []);
  const stripCategories = new Set(options.stripCategories ?? []);
  const stripIds = new Set(options.stripDisclosureIds ?? []);
  const strippedDisclosureIds: Sha256Ref[] = [];
  const absences: AbsenceRecord[] = [];

  for (const [discId, disc] of sourceDisclosures.entries()) {
    const discPath = `disclosures/sha256/${discId.slice(7)}.json`;
    const shouldStrip =
      options.stripAllDisclosures === true ||
      stripIds.has(discId) ||
      stripAudiences.has(disc.audience) ||
      stripCategories.has(disc.category);

    if (shouldStrip) {
      strippedDisclosureIds.push(discId);
      if (disc.redaction_hint !== undefined) {
        absences.push({
          absence_kind: disc.redaction_hint.absence_kind,
          subject: disc.redaction_hint.subject,
          attributed_to: disc.redaction_hint.attributed_to,
        });
      } else {
        absences.push({
          absence_kind: "refused",
          subject: `disclosure:${disc.category}`,
          attributed_to: options.authority,
        });
      }
    } else {
      const rawBytes = sourceEntries.get(discPath);
      const prevMeta = sourceManifest.entries[discPath];
      if (rawBytes !== undefined && prevMeta !== undefined) {
        nextEntries.set(discPath, rawBytes);
        nextManifestEntries[discPath] = { ...prevMeta };
      }
    }
  }
  strippedDisclosureIds.sort();

  // 2. Transform media entries & files with fail-closed ephemeral_local and media_release checks
  const activeReleases = computeActiveMediaReleases(sourceManifest.genesis_id, nextLayers);
  const explicitStripMedia = new Set(options.stripMediaSha256 ?? []);
  const strippedMediaSha256: Sha256Hex[] = [];
  const nextMedia: MediaEntry[] = [];

  for (const m of sourceManifest.media) {
    if (m.status === "ephemeral_local") {
      // Never allow embedded bytes or resolvers to survive on ephemeral_local
      nextMedia.push({
        id: m.id,
        status: "ephemeral_local",
        absence_kind: m.absence_kind,
        attributed_to: m.attributed_to,
        ...(m.sha256 !== undefined ? { sha256: m.sha256 } : {}),
        ...(m.bytes !== undefined ? { bytes: m.bytes } : {}),
        ...(m.mime !== undefined ? { mime: m.mime } : {}),
        ...(m.duration_ms !== undefined ? { duration_ms: m.duration_ms } : {}),
        ...(m.note !== undefined ? { note: m.note } : {}),
      });
      continue;
    }

    if (m.status !== "embedded") {
      nextMedia.push({ ...m });
      continue;
    }

    const resolversForMedia = options.externalResolvers?.[m.sha256];
    const shouldThin =
      options.targetProjection === "thin" &&
      resolversForMedia !== undefined &&
      resolversForMedia.length > 0;
    const shouldStrip =
      explicitStripMedia.has(m.sha256) ||
      options.targetProjection === "absent" ||
      (options.stripUnreleasedMedia === true &&
        options.targetProjection !== "full" &&
        !activeReleases.has(m.sha256));

    if (shouldThin) {
      strippedMediaSha256.push(m.sha256);
      nextMedia.push({
        id: m.id,
        status: "external",
        sha256: m.sha256,
        bytes: m.bytes,
        mime: m.mime,
        resolvers: resolversForMedia,
        ...(m.duration_ms !== undefined ? { duration_ms: m.duration_ms } : {}),
        ...(m.sample_rate_hz !== undefined ? { sample_rate_hz: m.sample_rate_hz } : {}),
        ...(m.channels !== undefined ? { channels: m.channels } : {}),
      });
      continue;
    }

    if (shouldStrip) {
      strippedMediaSha256.push(m.sha256);
      const absKind: AbsenceKind = options.mediaAbsenceKind ?? "refused";
      absences.push({
        absence_kind: absKind,
        subject: `media:${m.id}`,
        attributed_to: options.authority,
      });
      nextMedia.push({
        id: m.id,
        status: options.targetProjection === "absent" ? "absent" : "withheld",
        absence_kind: absKind,
        attributed_to: options.authority,
        ...(m.duration_ms !== undefined ? { duration_ms: m.duration_ms } : {}),
      });
      continue;
    }

    // Keeping embedded media: enforce decoupled media_release for non-local projections!
    if (options.targetProjection !== "full" && !activeReleases.has(m.sha256)) {
      throw new AuditumError(
        AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
        `Cannot keep embedded media sha256:${m.sha256} in "${options.targetProjection}" projection without an active non-revoked governance media_release layer`,
        { path: m.path },
      );
    }

    const rawMedia = sourceEntries.get(m.path);
    const prevMeta = sourceManifest.entries[m.path];
    if (rawMedia === undefined || prevMeta === undefined) {
      throw new AuditumError(
        AUDITUM_ERRORS.MISSING_ENTRY,
        `Embedded media file "${m.path}" missing from source archive`,
        { path: m.path },
      );
    }
    nextEntries.set(m.path, rawMedia);
    nextManifestEntries[m.path] = { ...prevMeta };
    nextMedia.push({ ...m });
  }
  strippedMediaSha256.sort();

  // 3. Append governance projection_receipt layer
  const receiptLayer: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    parent_ids: currentHeads,
    created_at: createdAt,
    subtype: "projection_receipt",
    authority: options.authority,
    target_projection: options.targetProjection,
    stripped_disclosure_ids: strippedDisclosureIds,
    stripped_media_sha256: strippedMediaSha256,
    absences,
    ...(options.note !== undefined ? { note: options.note } : {}),
  };

  const receiptComputed = await computeLayerId(receiptLayer);
  nextLayers.set(receiptComputed.id, receiptLayer);
  nextEntries.set(receiptComputed.path, receiptComputed.bytes);
  nextManifestEntries[receiptComputed.path] = {
    bytes: receiptComputed.bytes.byteLength,
    sha256: receiptComputed.sha256,
    role: "layer",
    media_type: "application/vnd.auditum.layer+json",
    compression: "deflate",
  };

  if (options.signingKey !== undefined) {
    const signed = await signLayerEd25519(
      receiptComputed.bytes,
      options.signingKey.privateKey,
      options.signingKey.publicKey,
      {
        signedAt: options.signingKey.signedAt ?? createdAt,
        signerLabel: options.signingKey.signerLabel,
        signerUri: options.signingKey.signerUri,
        purpose: options.signingKey.purpose ?? "governance",
        ext: options.signingKey.ext,
      },
    );
    const sigSha = await sha256Hex(signed.bytes);
    nextEntries.set(signed.path, signed.bytes);
    nextManifestEntries[signed.path] = {
      bytes: signed.bytes.byteLength,
      sha256: sigSha,
      role: "signature",
      media_type: "application/json",
      compression: "deflate",
    };
  }

  // 4. Update manifest (preserving unknown profiles and ext namespaces)
  const nextProfiles = [...sourceManifest.profiles];
  if (!nextProfiles.includes("auditum.governance/1") && !nextProfiles.includes("auditum-governance/1")) {
    nextProfiles.push("auditum.governance/1");
  }

  const nextManifest: AuditumManifest = {
    format: "auditum/1",
    ...(sourceManifest.spec_revision !== undefined
      ? { spec_revision: sourceManifest.spec_revision }
      : {}),
    profiles: nextProfiles,
    required_profiles: [...sourceManifest.required_profiles],
    genesis_id: sourceManifest.genesis_id,
    head_ids: [receiptComputed.id],
    logical_ids: [...sourceManifest.logical_ids],
    projection: options.targetProjection,
    media: nextMedia,
    entries: nextManifestEntries,
  };

  // 5. Deterministically regenerate projection-safe AUDITUM.md
  const includeMd = options.includeMarkdown ?? sourceEntries.has("AUDITUM.md");
  let markdown: string | undefined;
  if (includeMd) {
    markdown = renderAuditumMarkdown(nextManifest, nextLayers, options.markdownOptions);
    const mdBytes = utf8Encoder.encode(markdown);
    const mdSha = await sha256Hex(mdBytes);
    nextEntries.set("AUDITUM.md", mdBytes);
    nextManifestEntries["AUDITUM.md"] = {
      bytes: mdBytes.byteLength,
      sha256: mdSha,
      role: "summary",
      media_type: "text/markdown",
      compression: "deflate",
    };
  }

  nextEntries.set("manifest.json", canonicalizeJcsBytes(nextManifest));

  // 6. Pack and verify fail-closed
  const bytes = await packAuditum(nextEntries, {
    verify: true,
    verifyOptions: options.verifyOptions,
  });

  return {
    bytes,
    entries: nextEntries,
    manifest: nextManifest,
    receiptLayerId: receiptComputed.id,
    strippedDisclosureIds,
    strippedMediaSha256,
    ...(markdown !== undefined ? { markdown } : {}),
  };
}
