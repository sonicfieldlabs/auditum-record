/**
 * High-level Auditum Record (auditum/1) in-memory pack/unpack codecs,
 * Merkle-isolated disclosure projector, forgetting cascade, and Ed25519 signing re-exports.
 *
 * 100% browser-safe and Node-safe — operates purely on Uint8Array & Map<string, Uint8Array>.
 */

import { signLayerEd25519 } from "./crypto.ts";
import type { SignLayerOptions } from "./crypto.ts";
import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import {
  active,
  allMediaBindings,
  boundMediaInfo,
  featureRefsByPath,
  heads,
  requireContext,
  type ExportContext,
} from "./graph.ts";
import { canonicalizeJcsBytes, sha256Hex, sha256Jcs } from "./jcs.ts";
import { renderAuditumMarkdown } from "./markdown.ts";
import type { RenderMarkdownOptions } from "./markdown.ts";
import { collectGoverningPolicies } from "./policy.ts";
import {
  EXPLICIT_RECONSTRUCTABLE_STATES,
  RECONSTRUCTABLE_STATES,
  effectiveReconstructability,
} from "./tensors.ts";
import type {
  AbsenceKind,
  ArchiveEntryMeta,
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  DisclosureCategory,
  EntryRole,
  ForgettingLayer,
  GovernanceLayer,
  MediaEntry,
  MediaRelease,
  ProfileId,
  Projection,
  Rfc3339Timestamp,
  Sha256Hex,
  Sha256Ref,
  VerifiedSignatureInfo,
  ZipEntryRecord,
} from "./types.ts";
import { authorizeExport, verifyAuditumBytes, verifyAuditumEntries } from "./verify.ts";
import type { VerifyOptions } from "./verify.ts";
import {
  AUDITUM_MIMETYPE,
  checkLogicalLimits,
  readZipArchive,
  resolveLimits,
  writeZipArchive,
} from "./zip.ts";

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
  return heads(layersById);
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
  verifyOptions?: VerifyOptions;
  /** Retain optional STORED methods from unpackAuditum without changing manifest claims. */
  sourceRecords?: ReadonlyMap<string, ZipEntryRecord>;
  /** Force ZIP64 structures even for small archives (testing aid). */
  forceZip64?: boolean;
}

export interface UnpackOptions {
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
export async function buildAuditumEntries(bundle: AuditumBundleInput): Promise<{
  entries: Map<string, Uint8Array>;
  manifest: AuditumManifest;
  layers: Map<Sha256Ref, AuditumLayer>;
}> {
  const entries = new Map<string, Uint8Array>();
  function insert(path: string, data: Uint8Array) {
    if (entries.has(path) || path === "manifest.json")
      throw new AuditumError(AUDITUM_ERRORS.DUPLICATE_ENTRY, "Duplicate entry", { path });
    entries.set(path, data);
  }
  insert("mimetype", MIMETYPE_BYTES.slice());

  const manifestEntries: Record<string, ArchiveEntryMeta> = Object.create(null);
  const layersById = new Map<Sha256Ref, AuditumLayer>();

  // 1. Layers (RFC 8785 JCS)
  let detectedGenesisId: Sha256Ref | undefined;
  for (const layer of bundle.layers) {
    const computed = await computeLayerId(layer);
    layersById.set(computed.id, layer);
    insert(computed.path, computed.bytes);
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
  const headIds = bundle.headIds ? [...bundle.headIds].sort() : computeHeadIds(layersById);

  // 2. Disclosures (RFC 8785 JCS)
  if (bundle.disclosures !== undefined) {
    for (const disc of bundle.disclosures) {
      const computed = await computeDisclosureId(disc);
      insert(computed.path, computed.bytes);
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
      insert(sigPath, sigBytes);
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
    insert(path, bytes);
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
      insert(art.path, art.bytes);
      manifestEntries[art.path] = {
        bytes: art.bytes.byteLength,
        sha256: sha,
        role,
        media_type: art.mediaType,
        ...(art.compression
          ? { compression: art.compression }
          : role === "preview"
            ? { compression: "stored" }
            : {}),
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
    insert("AUDITUM.md", mdBytes);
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
 * into a deterministic OCF-ZIP64 `.auditum` byte array.
 * Fails closed on any Tier 0 / Tier 1 invariant violation including supplied maps.
 */
export async function packAuditum(
  input: AuditumBundleInput | Map<string, Uint8Array>,
  options?: PackOptions,
): Promise<Uint8Array> {
  const limits = resolveLimits(options?.verifyOptions?.limits);
  if (input instanceof Map) {
    if (input.size > limits.maxEntries)
      throw new AuditumError(AUDITUM_ERRORS.LIMIT_EXCEEDED, "Entry count");
  } else {
    const media =
      input.mediaFiles instanceof Map
        ? input.mediaFiles
        : new Map(Object.entries(input.mediaFiles ?? {}));
    const artifacts = input.artifacts ?? [];
    if (
      media.size +
        artifacts.length +
        input.layers.length +
        (input.disclosures?.length ?? 0) +
        (input.signatures?.length ?? 0) +
        2 >
      limits.maxEntries
    )
      throw new AuditumError(AUDITUM_ERRORS.LIMIT_EXCEEDED, "Entry count");
    checkLogicalLimits(
      [...media]
        .map(([path, data]) => ({ path, data }))
        .concat(artifacts.map(({ path, bytes: data }) => ({ path, data }))),
      limits,
    );
  }
  const entries =
    input instanceof Map ? new Map(input) : (await buildAuditumEntries(input)).entries;
  const check = await verifyAuditumEntries(entries, options?.verifyOptions);
  if (!check.valid || !check.manifest) {
    const first = check.errors[0]!;
    throw new AuditumError(first.code, first.message, {
      path: first.path,
      details: { errors: check.errors },
    });
  }
  const manifest = check.manifest;
  const writeList = [...entries.entries()].map(([path, data]) => {
    const meta = manifest.entries[path];
    const preferred = options?.sourceRecords?.get(path);
    const compression =
      meta?.compression ??
      ((meta?.role === "feature" || meta?.role === "extension") &&
      preferred?.compressionMethod === 0
        ? "stored"
        : undefined);
    return {
      path,
      data,
      compression,
      align64: path.startsWith("media/") && meta?.aligned_64 !== false,
    } as const;
  });

  const bytes = await writeZipArchive(writeList, {
    forceZip64: options?.forceZip64,
    limits: options?.verifyOptions?.limits,
  });
  const result = await verifyAuditumBytes(bytes, options?.verifyOptions);
  if (!result.valid) {
    const err = result.errors[0]!;
    throw new AuditumError(err.code, err.message, { path: err.path });
  }
  return bytes;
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

  if (!verification.valid) {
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
  context: ExportContext;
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
  /** Strip all embedded/external media (and explicit reconstructable features). */
  stripMedia?: boolean;
  /** Strip specific embedded media SHA-256 digests. */
  stripMediaSha256?: Sha256Hex[];
  /** Automatically strip embedded media and reconstructable features lacking an active media_release. */
  stripUnreleasedMedia?: boolean;
  /** For targetProjection === "thin", map media sha256 -> external resolver URIs[]. */
  externalResolvers?: Record<Sha256Hex, string[]>;
  /** Absence kind recorded when stripping media (must be "unavailable"). */
  mediaAbsenceKind?: AbsenceKind;
  /** Additional media_release grant(s) to append before emitting the projection receipt. */
  appendMediaReleases?: MediaRelease[];
  /** Optional Ed25519 key to sign newly appended governance layer(s). */
  signingKey?: ProjectSigningConfig;
  /** Whether to emit/regenerate AUDITUM.md (defaults to true). */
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
  strippedFeatureSha256: Sha256Hex[];
  markdown?: string;
}

/**
 * Project an Auditum Record to a target export posture (`redacted`, `thin`, `absent`, `full`),
 * stripping targeted Merkle-isolated `disclosures/`, media bytes, and/or reconstructable features
 * while keeping EVERY prior public layer SHA-256 and signature 100% byte-for-byte intact,
 * appending a `governance` (`subtype: "projection_receipt"`) layer, and deterministically
 * regenerating projection-safe `AUDITUM.md`.
 */
export async function projectAuditum(
  input: Uint8Array | ArrayBuffer | Map<string, Uint8Array>,
  options: ProjectOptions,
): Promise<ProjectResult> {
  requireContext(options.context);
  let sourceEntries: Map<string, Uint8Array>;
  let sourceRecords: Map<string, ZipEntryRecord> | undefined;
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
    sourceRecords = unpacked.records;
    sourceEntries = new Map(unpacked.entries);
    sourceManifest = unpacked.manifest;
    sourceLayers = unpacked.layers;
    sourceDisclosures = unpacked.disclosures;
  }

  const nextEntries = new Map<string, Uint8Array>();
  nextEntries.set("mimetype", MIMETYPE_BYTES.slice());

  const nextManifestEntries: Record<string, ArchiveEntryMeta> = Object.create(null);
  const nextLayers = new Map<Sha256Ref, AuditumLayer>(sourceLayers);

  // Preserve ALL governing source policies (Mode B disclosures + supplied policies) BEFORE
  // stripping any disclosures so projection cannot drop allowed_projections / audience limits!
  const preservedPolicies = await collectGoverningPolicies(sourceLayers, sourceDisclosures, [
    ...(options.verifyOptions?.policies ?? []),
    ...(options.context.policies ?? []),
  ]);
  for (const gpol of preservedPolicies) {
    const rp = gpol.constraints.redaction_policy;
    if (
      rp?.allowed_projections !== undefined &&
      !rp.allowed_projections.includes(options.targetProjection)
    ) {
      throw new AuditumError(
        AUDITUM_ERRORS.POLICY_VIOLATION,
        `Target projection ${options.targetProjection} is forbidden by policy ${gpol.policy_id} allowed_projections`,
      );
    }
    if (
      rp?.allowed_audiences !== undefined &&
      !rp.allowed_audiences.includes(options.context.destination_audience)
    ) {
      throw new AuditumError(
        AUDITUM_ERRORS.POLICY_VIOLATION,
        `Destination audience ${options.context.destination_audience} is forbidden by policy ${gpol.policy_id} allowed_audiences`,
      );
    }
    if (rp?.denied_audiences?.includes(options.context.destination_audience)) {
      throw new AuditumError(
        AUDITUM_ERRORS.POLICY_VIOLATION,
        `Destination audience ${options.context.destination_audience} is denied by policy ${gpol.policy_id} denied_audiences`,
      );
    }
  }

  // Optional: append media_release governance layer BEFORE filtering features/media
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
          timestamps: options.signingKey.timestamps,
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

  const ctx = options.context,
    target = options.targetProjection;
  const strippedDisclosureIds: Sha256Ref[] = [],
    features = new Set<string>(),
    removed = new Set<string>();
  const mediaMap = new Map(sourceManifest.media.map((d) => [d.id, d]));
  const bindings = allMediaBindings(nextLayers);
  const featRefs = featureRefsByPath(sourceManifest, nextLayers);

  function drop() {
    if (target === "full")
      throw new AuditumError(
        AUDITUM_ERRORS.MISSING_MEDIA_RELEASE,
        "Full export would require removal",
      );
  }
  for (const [path, meta] of Object.entries(sourceManifest.entries)) {
    const { role, sha256: h } = meta;
    if (role === "summary" || role === "media") continue;
    let keep = true;
    if (role === "disclosure") {
      const id = ("sha256:" + h) as Sha256Ref,
        d = sourceDisclosures.get(id)!;
      keep =
        target !== "absent" &&
        !!ctx.approved_disclosure?.includes(h) &&
        d.audience === ctx.destination_audience &&
        (!d.redaction_hint || !!ctx.approved_hints?.includes(h)) &&
        !options.stripAllDisclosures &&
        !options.stripAudiences?.includes(d.audience) &&
        !options.stripCategories?.includes(d.category) &&
        !options.stripDisclosureIds?.includes(id);
      if (!keep) strippedDisclosureIds.push(id);
    }
    if (role === "feature" || role === "preview" || role === "extension") {
      keep =
        !!ctx[("approved_" + role) as "approved_feature"]?.includes(h) &&
        !(
          target === "absent" &&
          (role === "preview" || meta.media_type.toLowerCase().startsWith("audio/"))
        );
      if (role === "feature" && keep) {
        for (const [, layer, fref] of featRefs.get(path) ?? []) {
          const recon = effectiveReconstructability(fref as unknown as Record<string, unknown>);
          const [boundMids, boundMshas] = boundMediaInfo(layer, fref, mediaMap, bindings);
          if (
            EXPLICIT_RECONSTRUCTABLE_STATES.has(recon) &&
            (options.stripMedia || target === "absent")
          ) {
            keep = false;
            break;
          }
          if (RECONSTRUCTABLE_STATES.has(recon) && options.stripUnreleasedMedia) {
            const candidates = new Set<string>([h, ...boundMshas]);
            const releaseOk = [...candidates].some((sha) =>
              active(nextLayers, sourceManifest.genesis_id, sha, ctx),
            );
            if (!releaseOk) {
              keep = false;
              break;
            }
          }
          if (recon === "low_res_spectral") {
            if (ctx.allow_low_res_spectral !== true) {
              keep = false;
              break;
            }
            if (
              target === "absent" &&
              ctx.waive_withheld_low_res_spectral !== true &&
              (boundMids.size > 0 || boundMshas.size > 0)
            ) {
              keep = false;
              break;
            }
          }
        }
      }
      if (!keep && role === "feature") features.add(h);
      if (
        !keep &&
        role === "extension" &&
        sourceManifest.required_profiles.includes(path.split("/").slice(1, 3).join("/"))
      )
        throw new AuditumError(AUDITUM_ERRORS.MISSING_MEDIA_RELEASE, "Required artifact");
    }
    if (!keep) {
      drop();
      continue;
    }
    nextManifestEntries[path] = { ...meta };
    nextEntries.set(path, Uint8Array.from(sourceEntries.get(path)!));
  }

  const nextMedia: MediaEntry[] = [];
  if (options.mediaAbsenceKind && options.mediaAbsenceKind !== "unavailable")
    throw new AuditumError(AUDITUM_ERRORS.INVALID_MEDIA, "Projection omissions use unavailable");
  for (const d of sourceManifest.media) {
    if (d.status === "external" || d.status === "embedded") {
      const h = d.sha256;
      const external = target === "thin" || d.status === "external";
      const descriptor: MediaEntry =
        external && d.status === "embedded"
          ? {
              id: d.id,
              status: "external",
              sha256: h,
              bytes: d.bytes,
              mime: d.mime,
              resolvers: options.externalResolvers?.[h] ?? [],
            }
          : d;
      const remove =
        target === "absent" ||
        !!options.stripMedia ||
        !!options.stripMediaSha256?.includes(h) ||
        (external
          ? !ctx.approved_external?.includes((await sha256Jcs(descriptor)).sha256)
          : !!options.stripUnreleasedMedia && !active(nextLayers, sourceManifest.genesis_id, h, ctx));
      if (d.status === "embedded" && (external || remove)) {
        drop();
        removed.add(h);
      }
      if (remove) {
        drop();
        nextMedia.push({
          id: d.id,
          status: target === "absent" ? "absent" : "withheld",
          absence_kind: "unavailable",
          attributed_to: options.authority,
        });
      } else {
        nextMedia.push(descriptor);
        if (descriptor.status === "embedded") {
          const path = descriptor.path;
          nextEntries.set(path, Uint8Array.from(sourceEntries.get(path)!));
          nextManifestEntries[path] = { ...sourceManifest.entries[path]! };
        }
      }
    } else if (target === "full") nextMedia.push(d);
    else {
      const allowed = ["id", "status", "absence_kind", "attributed_to"];
      if (ctx.approved_absence_metadata?.includes(d.id))
        allowed.push("sha256", "bytes", "mime", "duration_ms", "sample_rate_hz", "channels");
      nextMedia.push(
        Object.fromEntries(Object.entries(d).filter(([k]) => allowed.includes(k))) as MediaEntry,
      );
    }
  }
  const strippedMediaSha256 = [...removed].sort(),
    featureHashes = [...features].sort();
  const receiptLayer: GovernanceLayer = {
    schema: "auditum.layer/1",
    kind: "governance",
    subtype: "projection_receipt",
    authority: options.authority,
    parent_ids: [...currentHeads].sort(),
    created_at: createdAt,
    target_projection: target,
    stripped_disclosure_ids: strippedDisclosureIds.sort(),
    stripped_media_sha256: strippedMediaSha256,
    ...(featureHashes.length ? { stripped_feature_sha256: featureHashes } : {}),
    absences: [
      ...strippedDisclosureIds.map((x) => "disclosure:" + x),
      ...strippedMediaSha256.map((x) => "media:sha256:" + x),
      ...featureHashes.map((x) => "feature:sha256:" + x),
    ].map((subject) => ({
      absence_kind: "unavailable",
      subject,
      attributed_to: options.authority,
    })),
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
        timestamps: options.signingKey.timestamps,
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
  if (!nextProfiles.includes("auditum.governance/1")) {
    nextProfiles.push("auditum.governance/1");
  }

  const nextManifest: AuditumManifest = {
    format: "auditum/1",
    ...(sourceManifest.spec_revision !== undefined
      ? { spec_revision: sourceManifest.spec_revision }
      : {}),
    profiles: nextProfiles.sort(),
    required_profiles: [...sourceManifest.required_profiles],
    genesis_id: sourceManifest.genesis_id,
    head_ids: [receiptComputed.id],
    logical_ids: [...sourceManifest.logical_ids],
    projection: options.targetProjection,
    media: nextMedia,
    entries: nextManifestEntries,
  };

  // 5. Deterministically regenerate projection-safe AUDITUM.md
  const includeMd = options.includeMarkdown ?? true;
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

  // 6. Pack and verify fail-closed against preserved source policies (even if Mode B disclosures were stripped!)
  const preservedVerifyOptions: VerifyOptions | undefined =
    preservedPolicies.length > 0
      ? { ...options.verifyOptions, policies: preservedPolicies }
      : options.verifyOptions;
  const bytes = await packAuditum(nextEntries, {
    sourceRecords,
    verifyOptions: preservedVerifyOptions,
  });

  const preservedCtx: ExportContext =
    preservedPolicies.length > 0 ? { ...ctx, policies: preservedPolicies } : ctx;
  await authorizeExport(bytes, preservedCtx, preservedVerifyOptions);
  return {
    bytes,
    entries: nextEntries,
    manifest: nextManifest,
    receiptLayerId: receiptComputed.id,
    strippedDisclosureIds,
    strippedMediaSha256,
    strippedFeatureSha256: featureHashes,
    ...(markdown !== undefined ? { markdown } : {}),
  };
}

export interface ForgetOptions {
  prunedLayerIds?: Sha256Ref[];
  prunedMediaSha256?: Sha256Hex[];
  prunedDisclosureIds?: Sha256Ref[];
  prunedFeatureSha256?: Sha256Hex[];
  /** Auto-cascade bound reconstructable features when pruning media (defaults to true). */
  cascadeReconstructableFeatures?: boolean;
  authority: string;
  reason: string;
  scope?: "encounter" | "store";
  createdAt?: Rfc3339Timestamp;
  signingKey?: ProjectSigningConfig;
  includeMarkdown?: boolean;
  markdownOptions?: RenderMarkdownOptions;
  verifyOptions?: VerifyOptions;
}

export interface ForgetResult {
  bytes: Uint8Array;
  entries: Map<string, Uint8Array>;
  manifest: AuditumManifest;
  forgettingLayerId: Sha256Ref;
  prunedLayerIds: Sha256Ref[];
  prunedMediaSha256: Sha256Hex[];
  prunedDisclosureIds: Sha256Ref[];
  prunedFeatureSha256: Sha256Hex[];
  markdown?: string;
}

/**
 * Prune targeted layers, media, disclosures, and/or features from an Auditum Record
 * and append a content-free `forgetting` tombstone layer. Automatically cascades
 * reconstructable features bound to pruned media into `pruned_feature_sha256`.
 */
export async function forgetAuditum(
  input: Uint8Array | ArrayBuffer | Map<string, Uint8Array>,
  options: ForgetOptions,
): Promise<ForgetResult> {
  let sourceEntries: Map<string, Uint8Array>;
  let sourceRecords: Map<string, ZipEntryRecord> | undefined;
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
    sourceRecords = unpacked.records;
    sourceEntries = new Map(unpacked.entries);
    sourceManifest = unpacked.manifest;
    sourceLayers = unpacked.layers;
    sourceDisclosures = unpacked.disclosures;
  }

  const pl = [...new Set(options.prunedLayerIds ?? [])].sort();
  const pm = [...new Set(options.prunedMediaSha256 ?? [])].sort();
  const pd = [...new Set(options.prunedDisclosureIds ?? [])].sort();
  const pfSet = new Set<Sha256Hex>(options.prunedFeatureSha256 ?? []);

  if (pl.length === 0 && pm.length === 0 && pd.length === 0 && pfSet.size === 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.FORGETTING_INVALID,
      "Must specify at least one layer, media, disclosure, or feature hash to prune",
    );
  }
  if (!options.authority || !options.reason) {
    throw new AuditumError(AUDITUM_ERRORS.FORGETTING_INVALID, "Missing authority or reason");
  }

  const presentMediaShas = new Set<string>(
    sourceManifest.media
      .filter((d) => d.status === "embedded" || d.status === "external")
      .map((d) => d.sha256),
  );
  const presentFeatureShas = new Set<string>(
    Object.values(sourceManifest.entries)
      .filter((e) => e.role === "feature")
      .map((e) => e.sha256),
  );
  if (
    pl.length >= sourceLayers.size ||
    !pl.every((id) => sourceLayers.has(id)) ||
    !pd.every((id) => sourceDisclosures.has(id)) ||
    !pm.every((h) => presentMediaShas.has(h)) ||
    ![...pfSet].every((h) => presentFeatureShas.has(h))
  ) {
    throw new AuditumError(
      AUDITUM_ERRORS.FORGETTING_INVALID,
      "Targets must belong to encounter and leave a parent",
    );
  }

  const plSet = new Set<Sha256Ref>(pl);
  const pmSet = new Set<Sha256Hex>(pm);
  const pdSet = new Set<Sha256Ref>(pd);

  // Auto-cascade reconstructable features bound to pruned media
  if (pm.length > 0 && options.cascadeReconstructableFeatures !== false) {
    const mediaMap = new Map(sourceManifest.media.map((d) => [d.id, d]));
    const bindings = allMediaBindings(sourceLayers);
    const featRefs = featureRefsByPath(sourceManifest, sourceLayers);
    for (const [fp, refList] of featRefs) {
      const fSha = sourceManifest.entries[fp]!.sha256;
      for (const [, layer, fref] of refList) {
        if (RECONSTRUCTABLE_STATES.has(effectiveReconstructability(fref as unknown as Record<string, unknown>))) {
          const [boundMids, boundMshas] = boundMediaInfo(layer, fref, mediaMap, bindings);
          const hitsPruned =
            [...boundMshas].some((s) => pmSet.has(s)) ||
            [...boundMids].some((mid) => {
              const desc = mediaMap.get(mid);
              return desc?.sha256 !== undefined && pmSet.has(desc.sha256);
            });
          if (hitsPruned) {
            pfSet.add(fSha);
            break;
          }
        }
      }
    }
  }
  const pf = [...pfSet].sort();

  const nextEntries = new Map<string, Uint8Array>();
  nextEntries.set("mimetype", MIMETYPE_BYTES.slice());
  const nextManifestEntries: Record<string, ArchiveEntryMeta> = Object.create(null);

  const prunedLayerHexes = new Set(pl.map((id) => id.slice(7)));
  for (const [path, meta] of Object.entries(sourceManifest.entries)) {
    if (meta.role === "summary") continue;
    if (meta.role === "layer" && plSet.has(`sha256:${meta.sha256}`)) continue;
    if (meta.role === "signature") {
      const targetHex = path.slice("signatures/".length, "signatures/".length + 64);
      if (prunedLayerHexes.has(targetHex)) continue;
    }
    if (meta.role === "disclosure" && pdSet.has(`sha256:${meta.sha256}`)) continue;
    if (meta.role === "feature" && pfSet.has(meta.sha256)) continue;
    if (meta.role === "media" && pmSet.has(meta.sha256)) continue;
    nextManifestEntries[path] = { ...meta };
    nextEntries.set(path, Uint8Array.from(sourceEntries.get(path)!));
  }

  const nextLayers = new Map<Sha256Ref, AuditumLayer>();
  for (const [lid, layer] of sourceLayers) {
    if (!plSet.has(lid)) nextLayers.set(lid, layer);
  }

  const nextMedia: MediaEntry[] = sourceManifest.media.map((m) => {
    if ((m.status === "embedded" || m.status === "external") && pmSet.has(m.sha256)) {
      return {
        id: m.id,
        status: "absent",
        absence_kind: "forgotten",
        attributed_to: options.authority,
      };
    }
    return m;
  });

  let nextProjection = sourceManifest.projection;
  const hasAnyActiveMedia = sourceManifest.media.some(
    (d) => (d.status === "embedded" || d.status === "external") && !pmSet.has(d.sha256),
  );
  const hasProjectionReceipt = [...sourceLayers.values()].some(
    (l) => l.kind === "governance" && l.subtype === "projection_receipt",
  );
  if (pm.length > 0 && !hasAnyActiveMedia && !hasProjectionReceipt) {
    nextProjection = "redacted";
  }

  let remainingHeads = sourceManifest.head_ids.filter((h) => !plSet.has(h));
  if (remainingHeads.length === 0) {
    remainingHeads = heads(nextLayers);
  }
  if (remainingHeads.length === 0) {
    throw new AuditumError(
      AUDITUM_ERRORS.FORGETTING_INVALID,
      "Cannot prune every layer without a surviving parent",
    );
  }

  const createdAt = options.createdAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const forgettingLayer: ForgettingLayer = {
    schema: "auditum.layer/1",
    kind: "forgetting",
    parent_ids: [...remainingHeads].sort(),
    created_at: createdAt,
    pruned_layer_ids: pl,
    pruned_media_sha256: pm,
    pruned_disclosure_ids: pd,
    ...(pf.length > 0 ? { pruned_feature_sha256: pf } : {}),
    ...(options.scope !== undefined ? { scope: options.scope } : {}),
    authority: options.authority,
    reason: options.reason,
    content_included: false,
  };
  const fgtComputed = await computeLayerId(forgettingLayer);
  nextLayers.set(fgtComputed.id, forgettingLayer);
  nextEntries.set(fgtComputed.path, fgtComputed.bytes);
  nextManifestEntries[fgtComputed.path] = {
    bytes: fgtComputed.bytes.byteLength,
    sha256: fgtComputed.sha256,
    role: "layer",
    media_type: "application/vnd.auditum.layer+json",
    compression: "deflate",
  };

  if (options.signingKey !== undefined) {
    const signed = await signLayerEd25519(
      fgtComputed.bytes,
      options.signingKey.privateKey,
      options.signingKey.publicKey,
      {
        signedAt: options.signingKey.signedAt ?? createdAt,
        signerLabel: options.signingKey.signerLabel,
        signerUri: options.signingKey.signerUri,
        purpose: options.signingKey.purpose ?? "governance",
        timestamps: options.signingKey.timestamps,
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

  const nextProfiles = [...sourceManifest.profiles];
  if (!nextProfiles.includes("auditum.governance/1")) {
    nextProfiles.push("auditum.governance/1");
  }

  const nextManifest: AuditumManifest = {
    format: "auditum/1",
    ...(sourceManifest.spec_revision !== undefined
      ? { spec_revision: sourceManifest.spec_revision }
      : {}),
    profiles: nextProfiles.sort(),
    required_profiles: [...sourceManifest.required_profiles],
    genesis_id: sourceManifest.genesis_id,
    head_ids: heads(nextLayers),
    logical_ids: [...sourceManifest.logical_ids],
    projection: nextProjection,
    media: nextMedia,
    entries: nextManifestEntries,
  };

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

  const bytes = await packAuditum(nextEntries, {
    sourceRecords,
    verifyOptions: options.verifyOptions,
  });

  return {
    bytes,
    entries: nextEntries,
    manifest: nextManifest,
    forgettingLayerId: fgtComputed.id,
    prunedLayerIds: pl,
    prunedMediaSha256: pm,
    prunedDisclosureIds: pd,
    prunedFeatureSha256: pf,
    ...(markdown !== undefined ? { markdown } : {}),
  };
}
