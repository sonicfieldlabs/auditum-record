/**
 * Pure DOM-free four-mode listening engine for Auditum Record (`.auditum`)
 * and Tier 2 collections (`auditum.collection/1`).
 *
 * Modes:
 *   1. `audio`       — Raw & Aperture-Cut Audio Playback (Blob.slice / HTTP Range)
 *   2. `trajectory`  — Choreographed Listening Trajectory & Merkle DAG Explorer
 *   3. `inscription` — Trans-Register & Non-Audio Inscription / Feature Inspector
 *   4. `absence`     — Playing Absence (refusals, coded silence, withheld speech, pruned history)
 */

import {
  AUDITUM_ERRORS,
  AuditumError,
  canonicalizeJcs,
  effectiveReconstructability,
  evaluatePolicyConformance,
  evaluateScoreAtTime,
  hasProseSuppressionRule,
  readZipArchive,
  renderAuditumMarkdown,
  scoreDurationMs,
  sliceMediaBlob,
  verifyAuditumEntries,
  verifyCollection,
  type AbsenceKind,
  type AbsenceRecord,
  type Actor,
  type AnnotationLayer,
  type ArchiveInput,
  type AuditumCollection,
  type AuditumDisclosure,
  type AuditumLayer,
  type AuditumManifest,
  type BinaryCodeDescriptor,
  type CaptureApparatus,
  type ChildCollectionRef,
  type ClaimBasis,
  type ClaimPermissions,
  type CodecSpaceDescriptor,
  type CollectionKind,
  type CollectionMemberStatus,
  type CollectionMove,
  type CollectionTie,
  type DerivationLayer,
  type DisputeLayer,
  type EmbeddingSpace,
  type EncounterEnvironment,
  type EncounterLayer,
  type EvidenceLevel,
  type FeatureDtype,
  type FeatureReconstructability,
  type FeatureRef,
  type ForgettingLayer,
  type GovernanceLayer,
  type InputRendition,
  type MediaEntry,
  type MediaSlice,
  type ModeFrame,
  type ObservationLayer,
  type ParserLimits,
  type PassTelemetry,
  type PolicyConformanceReport,
  type PolicyInput,
  type Projection,
  type ReidentificationRisk,
  type RepresentationClass,
  type RouteDecisionOutcome,
  type ScoreEvaluation,
  type ScoreTrack,
  type Sha256Ref,
  type SonicRegister,
  type SpatialDescriptor,
  type SpectralDescriptor,
  type SymbolicDescriptor,
  type TensorDescriptor,
  type TierCategory,
  type VerificationDiagnostic,
  type VerificationResult,
  type VerifiedSignatureInfo,
  type VisualDescriptor,
  type ZipEntryRecord,
} from "@auditum/core";
import {
  createHttpRangeSource,
  fetchVerifiedMediaSlice,
  type HttpRangeOptions,
  type HttpRangeSource,
  type HttpRangeStats,
} from "./range-reader.ts";

export type PlayerMode = "audio" | "trajectory" | "inscription" | "absence";

export const EMPTY_MEDIA_NEUTRAL_FALLBACK =
  "No media attached. No absence reason recorded.";

export interface ApertureCue {
  readonly id: string;
  readonly layerId: Sha256Ref;
  readonly layerKind: string;
  readonly actorName: string;
  readonly actorType: string;
  readonly tStartMs: number | null;
  readonly tEndMs: number | null;
  readonly label: string;
  readonly basis:
    | ClaimBasis
    | "annotation"
    | "dispute"
    | "governance"
    | "encounter"
    | "derivation"
    | "refused";
  readonly confidence: number | null;
  readonly mediaId: string | null;
  readonly detail: string;
  readonly tier: string | null;
  readonly tierCategory: TierCategory | null;
  readonly sonicRegister: SonicRegister | null;
  readonly evidenceLevel: EvidenceLevel | null;
  readonly modeFrame: ModeFrame | null;
  readonly createdAt: string;
}

export interface MediaReleaseDeclaration {
  readonly audience: string;
  readonly authorizedBy: string;
  readonly basis: string;
  readonly revoked: boolean;
  readonly expiresAt: string | null;
}

export interface MediaTrackModel {
  readonly id: string;
  readonly status: MediaEntry["status"];
  readonly mime: string;
  readonly path: string | null;
  readonly sha256: string | null;
  readonly byteLength: number | null;
  readonly durationMs: number | null;
  readonly sampleRateHz: number | null;
  readonly channels: number | null;
  readonly aligned64: boolean | null;
  readonly slice: MediaSlice | null;
  readonly absenceKind: AbsenceKind | null;
  readonly absenceReason: string | null;
  readonly attributedTo: string | null;
  readonly resolvers: readonly string[];
  readonly playableLocal: boolean;
  readonly playableRemote: boolean;
  readonly releaseDeclarations: readonly MediaReleaseDeclaration[];
  readonly releaseDeclarationSummary: string;
}

export interface DagNodeModel {
  readonly id: Sha256Ref;
  readonly shortId: string;
  readonly kind: string;
  readonly subtype: string | null;
  readonly createdAt: string;
  readonly parentIds: readonly Sha256Ref[];
  readonly depth: number;
  readonly lane: number;
  readonly isGenesis: boolean;
  readonly isHead: boolean;
  readonly isPruned: boolean;
  readonly actorName: string;
  readonly actorType: string;
  readonly summary: string;
  readonly signatureStatus: "verified" | "unsigned" | "invalid";
  readonly signerLabel: string | null;
  readonly layer: AuditumLayer | null;
}

export interface DisputeModel {
  readonly layerId: Sha256Ref;
  readonly targetLayerIds: readonly Sha256Ref[];
  readonly status: DisputeLayer["status"];
  readonly subject: string | null;
  readonly timeRangeMs: readonly [number, number] | null;
  readonly summary: string;
  readonly resolutionNote: string | null;
  readonly actorName: string;
  readonly createdAt: string;
}

export interface RouteDecisionModel {
  readonly layerId: Sha256Ref;
  readonly authority: string;
  readonly createdAt: string;
  readonly gate: string;
  readonly outcome: RouteDecisionOutcome | null;
  readonly subject: string | null;
  readonly reason: string | null;
  readonly modeChain: readonly string[];
  readonly controlIds: readonly string[];
  readonly policyLayerId: Sha256Ref | null;
  readonly policySha256: string | null;
  readonly claimPermissions: ClaimPermissions | null;
  readonly isCodedSilence: boolean;
}

export interface ModelPassSummary {
  readonly layerId: Sha256Ref;
  readonly actorName: string;
  readonly actorType: string;
  readonly listeningMode: string | null;
  readonly modeFrame: ModeFrame | null;
  readonly sonicRegister: SonicRegister | null;
  readonly evidenceLevel: EvidenceLevel | null;
  readonly targetKind: "media" | "representation" | "layer";
  readonly contextPolicy: "independent" | "informed" | null;
  readonly contextLayerIds: readonly Sha256Ref[];
  readonly reportOfLayerIds: readonly Sha256Ref[];
  readonly policyLayerIds: readonly Sha256Ref[];
  readonly orientationSha256: string | null;
  readonly modelId: string | null;
  readonly requestedModelId: string | null;
  readonly modelSubstituted: boolean;
  readonly substrate: string | null;
  readonly knownBlindSpots: readonly string[];
  readonly inputRendition: InputRendition | null;
  readonly claimPermissions: ClaimPermissions | null;
  readonly telemetry: PassTelemetry | null;
  readonly limits: readonly string[];
}

export interface SpectralHeatmapPreview {
  readonly timeCols: number;
  readonly freqRows: number;
  /** Row-major (top = high freq, bottom = low freq) normalized values in [0, 1]. */
  readonly cells: readonly number[];
}

export interface FeatureArtifactModel {
  readonly path: string;
  readonly sha256: string;
  readonly mime: string;
  readonly byteLength: number;
  readonly kind: string | null;
  readonly dtype: FeatureDtype | null;
  readonly representationClass: RepresentationClass | null;
  readonly reconstructability: FeatureReconstructability;
  readonly reidentificationRisk: ReidentificationRisk | null;
  readonly embeddingSpace: EmbeddingSpace | null;
  readonly tensor: TensorDescriptor | null;
  readonly spectral: SpectralDescriptor | null;
  readonly binaryCode: BinaryCodeDescriptor | null;
  readonly visual: VisualDescriptor | null;
  readonly codecSpace: CodecSpaceDescriptor | null;
  readonly symbolic: SymbolicDescriptor | null;
  readonly spatial: SpatialDescriptor | null;
  readonly windowMs: readonly [number, number] | null;
  readonly spectralHeatmap: SpectralHeatmapPreview | null;
  readonly parsedJson: unknown;
  readonly numericPreview: readonly number[];
  readonly summary: string;
}

export interface CollectionMemberSummary {
  readonly genesisId: Sha256Ref;
  readonly shortGenesisId: string;
  readonly status: CollectionMemberStatus;
  readonly absenceReason: string | null;
  readonly role: string | null;
  readonly offsetMs: number | null;
  readonly durationMs: number | null;
  readonly relativePath: string | null;
  readonly resolverUri: string | null;
  readonly headCount: number;
}

export interface CollectionSession {
  readonly collection: AuditumCollection;
  readonly collectionId: string;
  readonly collectionKind: CollectionKind;
  readonly title: string;
  readonly description: string | null;
  readonly createdAt: string;
  readonly missingMemberPolicy: "surface_absence" | "fail_closed";
  readonly profiles: readonly string[];
  readonly orientationSha256: string | null;
  readonly durationMs: number;
  readonly presentMemberCount: number;
  readonly absentMemberCount: number;
  readonly statusCounts: Readonly<Record<CollectionMemberStatus, number>>;
  readonly members: readonly CollectionMemberSummary[];
  readonly moves: readonly CollectionMove[];
  readonly ties: readonly CollectionTie[];
  readonly childCollections: readonly ChildCollectionRef[];
  readonly scoreTracks: readonly ScoreTrack[];
  readonly sourceName: string | null;
  evaluateAt(timeMs: number): ScoreEvaluation;
}

export interface AbsenceItemModel {
  readonly category:
    | "verification_error"
    | "refusal"
    | "coded_silence"
    | "withheld_media"
    | "ephemeral_media"
    | "absent_media"
    | "pruned_ancestor"
    | "prose_suppressed"
    | "stripped_disclosure";
  readonly title: string;
  readonly detail: string;
  readonly authority: string | null;
  readonly timestamp: string | null;
  readonly targetRef: string | null;
  readonly basis: string | null;
}

export interface DisclosureCardModel {
  readonly id: Sha256Ref;
  readonly category: string;
  readonly audience: string;
  readonly summary: string;
  readonly payload: Record<string, unknown>;
}

export interface TransportTelemetry {
  readonly sourceKind: "file" | "bytes" | "http-range" | "http-full";
  readonly sourceName: string;
  readonly totalBytes: number;
  readonly rangeStats?: HttpRangeStats;
}

export interface PlayerSession {
  readonly valid: boolean;
  readonly assurance: VerificationResult["assurance"];
  readonly pruningState: VerificationResult["pruning"] | null;
  readonly currentSnapshot: boolean;
  readonly policyConformance: PolicyConformanceReport | null;
  readonly errors: readonly VerificationDiagnostic[];
  readonly warnings: readonly VerificationDiagnostic[];
  readonly genesisId: Sha256Ref | null;
  readonly headIds: readonly Sha256Ref[];
  readonly projection: Projection | null;
  readonly profiles: readonly string[];
  readonly requiredProfiles: readonly string[];
  readonly logicalIds: readonly string[];
  readonly title: string;
  readonly subject: string;
  readonly mediaAbsenceKind: AbsenceKind | null;
  readonly createdAt: string | null;
  readonly recommendedMode: PlayerMode;
  readonly durationMs: number;
  readonly emptyMediaFallback: string | null;
  readonly tracks: readonly MediaTrackModel[];
  readonly apertures: readonly ApertureCue[];
  readonly dagNodes: readonly DagNodeModel[];
  readonly disputes: readonly DisputeModel[];
  readonly routeDecisions: readonly RouteDecisionModel[];
  readonly modelPasses: readonly ModelPassSummary[];
  readonly features: readonly FeatureArtifactModel[];
  readonly absences: readonly AbsenceItemModel[];
  readonly disclosures: readonly DisclosureCardModel[];
  readonly basisCounts: Readonly<Record<string, number>>;
  readonly apparatusSummary: CaptureApparatus | null;
  readonly environmentSummary: EncounterEnvironment | null;
  readonly extensions: ReadonlyArray<{ layerId: Sha256Ref; namespace: string; payload: unknown }>;
  readonly markdown: string;
  readonly proseSuppressed: boolean;
  readonly signatures: readonly VerifiedSignatureInfo[];
  readonly transport: TransportTelemetry;
  readonly manifest: AuditumManifest | null;
  readonly entries: ReadonlyMap<string, Uint8Array>;
  readonly zipRecords: ReadonlyMap<string, ZipEntryRecord>;
  readonly sourceBlob: Blob | null;
  readonly rangeSource: HttpRangeSource | null;
}

export interface OpenSessionOptions {
  sourceName?: string;
  limits?: Partial<ParserLimits>;
  supportedProfiles?: Iterable<string>;
  verifySignatures?: boolean;
  policies?: readonly PolicyInput[];
}

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });

function shortRef(ref: string): string {
  const hex = ref.startsWith("sha256:") ? ref.slice(7) : ref;
  return hex.slice(0, 12);
}

function formatActor(
  actor: Actor | undefined,
  fallbackName = "unspecified",
  fallbackType = "system",
): { name: string; type: string } {
  if (!actor) {
    return { name: fallbackName, type: fallbackType };
  }
  const name = (actor.label && actor.label.trim()) || actor.id.trim() || fallbackName;
  return { name, type: actor.type };
}

function layerActor(layer: AuditumLayer): { name: string; type: string } {
  switch (layer.kind) {
    case "observation":
      return formatActor((layer as ObservationLayer).listener);
    case "annotation":
      return formatActor((layer as AnnotationLayer).actor);
    case "derivation":
      return formatActor(
        (layer as DerivationLayer).actor,
        (layer as DerivationLayer).software?.name ?? "derivation",
        "model",
      );
    case "dispute":
      return formatActor((layer as DisputeLayer).actor);
    case "governance":
      return { name: (layer as GovernanceLayer).authority, type: "governance" };
    case "forgetting":
      return { name: (layer as ForgettingLayer).authority, type: "governance" };
    case "encounter": {
      const enc = layer as EncounterLayer;
      const dev = enc.capture_apparatus?.device ?? enc.capture_apparatus?.software;
      return { name: dev ?? "encounter", type: dev ? "sensor" : "encounter" };
    }
    default:
      return { name: layer.kind, type: "extension" };
  }
}

function describeLayer(layer: AuditumLayer): string {
  switch (layer.kind) {
    case "encounter": {
      const enc = layer as EncounterLayer;
      if (enc.media_absence) {
        return `${enc.media_absence.absence_kind}: ${enc.subject}`;
      }
      return enc.subject;
    }
    case "observation": {
      const obs = layer as ObservationLayer;
      if (obs.summary?.trim()) {
        return obs.summary.trim();
      }
      const eventCount = obs.tiers.reduce((sum, t) => sum + t.events.length, 0);
      return `${obs.listener.label ?? obs.listener.id}: ${obs.tiers.length} tier${obs.tiers.length === 1 ? "" : "s"}, ${eventCount} event${eventCount === 1 ? "" : "s"}`;
    }
    case "annotation": {
      const ann = layer as AnnotationLayer;
      if (ann.title?.trim()) {
        return ann.title.trim();
      }
      if (ann.note?.trim()) {
        return ann.note.trim();
      }
      if (ann.tags?.length) {
        return `Tags: ${ann.tags.join(", ")}`;
      }
      if (ann.evaluations?.length) {
        return `${ann.evaluations.length} evaluation(s)`;
      }
      if (ann.relations?.length) {
        return `${ann.relations.length} relation(s)`;
      }
      return `Annotation (${ann.annotation_type})`;
    }
    case "dispute": {
      const disp = layer as DisputeLayer;
      return `${disp.status}: ${disp.subject ? `${disp.subject} · ` : ""}${disp.note}`;
    }
    case "derivation": {
      const drv = layer as DerivationLayer;
      return `${drv.operation} (${drv.reversibility})${drv.software?.name ? ` via ${drv.software.name}` : ""}`;
    }
    case "governance": {
      const gov = layer as GovernanceLayer;
      if (gov.subtype === "route_decision") {
        const outcome = gov.outcome ?? "unspecified";
        const gate = gov.gate ?? "gate";
        return `Route decision (${outcome} @ ${gate}): ${gov.reason ?? gov.subject ?? gov.authority}`;
      }
      if (gov.subtype === "policy_ref" && gov.policy_id) {
        const rc = gov.rule_outcomes?.length
          ? ` · ${gov.rule_outcomes.length} rule outcome${gov.rule_outcomes.length === 1 ? "" : "s"}`
          : "";
        return `Policy reference (${gov.policy_id}${rc})`;
      }
      if (gov.media_releases?.length) {
        const rev = gov.media_releases.filter((r) => r.revoked).length;
        const grants = gov.media_releases.length - rev;
        return `Media release declarations (${grants} grant${grants === 1 ? "" : "s"}, ${rev} revocation${rev === 1 ? "" : "s"})`;
      }
      if (gov.snapshot_sha256) {
        return `Snapshot attestation (${shortRef(gov.snapshot_sha256)})`;
      }
      if (gov.reason) {
        return `${gov.subtype}: ${gov.reason}`;
      }
      return `Governance (${gov.subtype}) by ${gov.authority}`;
    }
    case "forgetting": {
      const fgt = layer as ForgettingLayer;
      const total =
        fgt.pruned_layer_ids.length +
        fgt.pruned_media_sha256.length +
        fgt.pruned_disclosure_ids.length;
      return `Forgetting receipt (${total} target${total === 1 ? "" : "s"}): ${fgt.reason}`;
    }
    default:
      return `${layer.kind} extension layer`;
  }
}

function summarizeReleaseDeclarations(
  declarations: readonly MediaReleaseDeclaration[],
  projection: Projection,
): string {
  if (declarations.length === 0) {
    return projection === "full"
      ? "No embedded release declarations (full local projection; host authorization required for sharing)"
      : "No embedded release declarations (host authorization required)";
  }
  const byAudience = new Map<string, { grants: number; revocations: number; expiring: boolean }>();
  for (const d of declarations) {
    const cur = byAudience.get(d.audience) ?? { grants: 0, revocations: 0, expiring: false };
    if (d.revoked) {
      cur.revocations += 1;
    } else {
      cur.grants += 1;
      if (d.expiresAt) {
        cur.expiring = true;
      }
    }
    byAudience.set(d.audience, cur);
  }
  const parts = [...byAudience.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([aud, info]) => {
      const tags: string[] = [];
      if (info.grants > 0) {
        tags.push(info.expiring ? `${info.grants} expiring grant` : `${info.grants} grant`);
      }
      if (info.revocations > 0) {
        tags.push(`${info.revocations} revocation`);
      }
      return `${aud} [${tags.join(", ")}]`;
    });
  return `Declared (unassessed without host policy): ${parts.join("; ")}`;
}

function extractNumericPreview(value: unknown, limit = 64): number[] {
  const out: number[] = [];
  function walk(node: unknown): void {
    if (out.length >= limit) {
      return;
    }
    if (Array.isArray(node)) {
      const nums = node.filter((v): v is number => typeof v === "number" && Number.isFinite(v));
      if (nums.length >= 4 && nums.length === node.length) {
        for (const n of nums) {
          if (out.length < limit) {
            out.push(n);
          }
        }
        return;
      }
      for (const item of node) {
        walk(item);
      }
      return;
    }
    if (node && typeof node === "object") {
      for (const val of Object.values(node as Record<string, unknown>)) {
        walk(val);
      }
    }
  }
  walk(value);
  return out;
}

function buildUint8SpectralHeatmap(
  bytes: Uint8Array,
  tensor: TensorDescriptor | null,
): SpectralHeatmapPreview | null {
  if (!tensor || tensor.shape.length !== 2) {
    return null;
  }
  const tFrames = tensor.shape[0] ?? 0;
  const fBins = tensor.shape[1] ?? 0;
  if (tFrames < 2 || fBins < 2 || bytes.byteLength < tFrames * fBins) {
    return null;
  }
  const timeCols = Math.min(48, tFrames);
  const freqRows = Math.min(16, fBins);
  const cells: number[] = [];
  for (let r = 0; r < freqRows; r++) {
    // Flip vertically so top row is highest frequency bin
    const binStart = Math.floor(((freqRows - 1 - r) * fBins) / freqRows);
    const binEnd = Math.max(binStart + 1, Math.floor(((freqRows - r) * fBins) / freqRows));
    for (let c = 0; c < timeCols; c++) {
      const frameStart = Math.floor((c * tFrames) / timeCols);
      const frameEnd = Math.max(frameStart + 1, Math.floor(((c + 1) * tFrames) / timeCols));
      let sum = 0;
      let count = 0;
      for (let t = frameStart; t < frameEnd; t++) {
        const base = t * fBins;
        for (let b = binStart; b < binEnd; b++) {
          sum += bytes[base + b] ?? 0;
          count += 1;
        }
      }
      cells.push(count > 0 ? Number((sum / (count * 255)).toFixed(3)) : 0);
    }
  }
  return { timeCols, freqRows, cells };
}

function summarizeFeatureArtifact(
  path: string,
  bytes: Uint8Array,
  sha256: string,
  mime: string,
  kind: string | null,
  ref: FeatureRef | null = null,
  ambiguous: boolean = false,
): FeatureArtifactModel {
  const dtype: FeatureDtype | null = ambiguous ? null : (ref?.dtype ?? null);
  const representationClass: RepresentationClass | null = ambiguous
    ? null
    : (ref?.representation_class ?? null);
  const reconstructability: FeatureReconstructability =
    ambiguous || !ref
      ? "unknown"
      : effectiveReconstructability(ref as Partial<FeatureRef> & Record<string, unknown>);
  const reidentificationRisk: ReidentificationRisk | null = ambiguous
    ? null
    : (ref?.reidentification_risk ?? null);
  const embeddingSpace: EmbeddingSpace | null = ambiguous ? null : (ref?.embedding_space ?? null);
  const tensor: TensorDescriptor | null = ambiguous ? null : (ref?.tensor ?? null);
  const spectral: SpectralDescriptor | null = ambiguous ? null : (ref?.spectral ?? null);
  const binaryCode: BinaryCodeDescriptor | null = ambiguous ? null : (ref?.binary_code ?? null);
  const visual: VisualDescriptor | null = ambiguous ? null : (ref?.visual ?? null);
  const codecSpace: CodecSpaceDescriptor | null = ambiguous ? null : (ref?.codec_space ?? null);
  const symbolic: SymbolicDescriptor | null = ambiguous ? null : (ref?.symbolic ?? null);
  const spatial: SpatialDescriptor | null = ambiguous ? null : (ref?.spatial ?? null);
  const windowMs: readonly [number, number] | null = ambiguous ? null : (ref?.window_ms ?? null);

  let parsedJson: unknown = null;
  let numericPreview: number[] = [];
  let spectralHeatmap: SpectralHeatmapPreview | null = null;
  let summary = ambiguous
    ? `${bytes.byteLength} bytes (${mime}, multiple conflicting feature declarations)`
    : `${bytes.byteLength} bytes (${mime})`;

  if (ambiguous) {
    return {
      path,
      sha256,
      mime,
      byteLength: bytes.byteLength,
      kind,
      dtype: null,
      representationClass: null,
      reconstructability: "unknown",
      reidentificationRisk: null,
      embeddingSpace: null,
      tensor: null,
      spectral: null,
      binaryCode: null,
      visual: null,
      codecSpace: null,
      symbolic: null,
      spatial: null,
      windowMs: null,
      spectralHeatmap: null,
      parsedJson,
      numericPreview,
      summary,
    };
  }

  if (dtype === "binary" && binaryCode) {
    const stride = binaryCode.record_stride_bytes;
    const records = stride && stride > 0 ? Math.floor(bytes.byteLength / stride) : null;
    summary = `Binary code (${binaryCode.grammar_id}, ${binaryCode.encoding}${records !== null ? `, ${records} × ${stride}B records` : ""}, non-executable)`;
  } else if (dtype === "json" || (dtype === null && (mime.includes("json") || path.endsWith(".json")))) {
    try {
      parsedJson = JSON.parse(UTF8_DECODER.decode(bytes));
      numericPreview = extractNumericPreview(parsedJson);
      if (parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)) {
        const keys = Object.keys(parsedJson as Record<string, unknown>);
        summary = `JSON object (${keys.slice(0, 5).join(", ")}${keys.length > 5 ? ", …" : ""})`;
      } else if (Array.isArray(parsedJson)) {
        summary = `JSON array (${parsedJson.length} items)`;
      }
    } catch {
      summary = `Unparsed JSON artifact (${bytes.byteLength} bytes)`;
    }
  } else if (dtype === "int16" && mime === "application/octet-stream" && bytes.byteLength >= 2 && bytes.byteLength % 2 === 0) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const total = Math.floor(bytes.byteLength / 2);
    const count = Math.min(64, total);
    for (let i = 0; i < count; i++) {
      numericPreview.push(view.getInt16(i * 2, true));
    }
    summary = `Binary feature vector (${bytes.byteLength} bytes, ${total} int16 slots)`;
  } else if (dtype === "uint8" && mime === "application/octet-stream" && bytes.byteLength >= 1) {
    if (representationClass === "spectral_tensor" && tensor && tensor.shape.length === 2) {
      spectralHeatmap = buildUint8SpectralHeatmap(bytes, tensor);
      const tFrames = tensor.shape[0] ?? 0;
      const fBins = tensor.shape[1] ?? 0;
      if (tFrames > 0 && fBins > 0 && bytes.byteLength >= tFrames * fBins) {
        const step = Math.max(1, Math.floor(tFrames / 64));
        for (let t = 0; t < tFrames && numericPreview.length < 64; t += step) {
          let sum = 0;
          const base = t * fBins;
          for (let b = 0; b < fBins; b++) {
            sum += bytes[base + b] ?? 0;
          }
          numericPreview.push(Number((sum / fBins).toFixed(2)));
        }
      }
      summary = `Spectral tensor [${tensor.shape.join("×")}] uint8 (${bytes.byteLength} bytes${spectral ? `, ${spectral.transform}` : ""})`;
    } else {
      const count = Math.min(64, bytes.byteLength);
      for (let i = 0; i < count; i++) {
        numericPreview.push(bytes[i]!);
      }
      summary = `Binary feature vector (${bytes.byteLength} bytes, ${bytes.byteLength} uint8 slots)`;
    }
  } else if (dtype === "float16" && mime === "application/octet-stream" && bytes.byteLength >= 2 && bytes.byteLength % 2 === 0) {
    summary = `Binary feature vector (${bytes.byteLength} bytes, ${Math.floor(bytes.byteLength / 2)} float16 slots)`;
  } else if (
    (dtype === "float32" || (dtype === null && (path.endsWith(".f32") || bytes.byteLength >= 16))) &&
    bytes.byteLength >= 4 &&
    bytes.byteLength % 4 === 0 &&
    mime === "application/octet-stream"
  ) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const preview: number[] = [];
    const total = Math.floor(bytes.byteLength / 4);
    const count = Math.min(64, total);
    const explicitFloat32 = dtype === "float32" || path.endsWith(".f32");
    let allFinite = true;
    for (let i = 0; i < count; i++) {
      const v = view.getFloat32(i * 4, true);
      if (explicitFloat32) {
        if (!Number.isFinite(v)) {
          allFinite = false;
          break;
        }
        preview.push(Number(v.toPrecision(7)));
      } else if (Number.isFinite(v) && Math.abs(v) < 1e9) {
        preview.push(Number(v.toFixed(4)));
      }
    }
    if (explicitFloat32) {
      if (allFinite) {
        numericPreview = preview;
      }
      summary = `Binary feature vector (${bytes.byteLength} bytes, ${total} float32 slots)`;
    } else if (preview.length >= 4) {
      numericPreview = preview;
      summary = `Binary feature vector (${bytes.byteLength} bytes, ${total} float32 slots)`;
    }
  }

  if (embeddingSpace) {
    summary = `${embeddingSpace.model} (${embeddingSpace.dimensions}d ${embeddingSpace.metric}) · ${summary}`;
  }

  return {
    path,
    sha256,
    mime,
    byteLength: bytes.byteLength,
    kind,
    dtype,
    representationClass,
    reconstructability,
    reidentificationRisk,
    embeddingSpace,
    tensor,
    spectral,
    binaryCode,
    visual,
    codecSpace,
    symbolic,
    spatial,
    windowMs,
    spectralHeatmap,
    parsedJson,
    numericPreview,
    summary,
  };
}

function buildDagLayout(
  manifest: AuditumManifest,
  layers: ReadonlyMap<Sha256Ref, AuditumLayer>,
  signatures: readonly VerifiedSignatureInfo[],
  prunedIds: ReadonlySet<Sha256Ref>,
): DagNodeModel[] {
  const sigByLayer = new Map<Sha256Ref, VerifiedSignatureInfo>();
  for (const sig of signatures) {
    const target = sig.signature.target_layer_id;
    if (!sigByLayer.has(target) || sig.valid) {
      sigByLayer.set(target, sig);
    }
  }

  const headSet = new Set<Sha256Ref>(manifest.head_ids);
  const allIds = new Set<Sha256Ref>([...layers.keys(), ...prunedIds]);
  for (const layer of layers.values()) {
    for (const p of layer.parent_ids) {
      allIds.add(p);
    }
  }

  const depthMap = new Map<Sha256Ref, number>();
  function computeDepth(id: Sha256Ref, stack: Set<Sha256Ref>): number {
    const cached = depthMap.get(id);
    if (cached !== undefined) {
      return cached;
    }
    if (stack.has(id)) {
      return 0;
    }
    stack.add(id);
    const layer = layers.get(id);
    let d = 0;
    for (const parent of layer?.parent_ids ?? []) {
      d = Math.max(d, computeDepth(parent, stack) + 1);
    }
    stack.delete(id);
    depthMap.set(id, d);
    return d;
  }

  for (const id of allIds) {
    computeDepth(id, new Set());
  }

  const orderedIds = [...allIds].sort((a, b) => {
    const da = depthMap.get(a) ?? 0;
    const db = depthMap.get(b) ?? 0;
    if (da !== db) {
      return da - db;
    }
    const ta = layers.get(a)?.created_at ?? "";
    const tb = layers.get(b)?.created_at ?? "";
    if (ta !== tb) {
      return ta.localeCompare(tb);
    }
    return a.localeCompare(b);
  });

  const laneCounters = new Map<number, number>();
  const nodes: DagNodeModel[] = [];

  for (const id of orderedIds) {
    const depth = depthMap.get(id) ?? 0;
    const lane = laneCounters.get(depth) ?? 0;
    laneCounters.set(depth, lane + 1);

    const layer = layers.get(id) ?? null;
    const sig = sigByLayer.get(id);
    const signatureStatus: DagNodeModel["signatureStatus"] = !sig
      ? "unsigned"
      : sig.valid
        ? "verified"
        : "invalid";

    if (!layer) {
      nodes.push({
        id,
        shortId: shortRef(id),
        kind: prunedIds.has(id) ? "pruned" : "missing",
        subtype: null,
        createdAt: "",
        parentIds: [],
        depth,
        lane,
        isGenesis: id === manifest.genesis_id,
        isHead: headSet.has(id),
        isPruned: true,
        actorName: "forgetting receipt",
        actorType: "governance",
        summary: prunedIds.has(id)
          ? "Pruned ancestor (forgetting tombstone)"
          : "Unresolved ancestor",
        signatureStatus: "unsigned",
        signerLabel: null,
        layer: null,
      });
      continue;
    }

    const actor = layerActor(layer);
    nodes.push({
      id,
      shortId: shortRef(id),
      kind: layer.kind,
      subtype: layer.kind === "governance" ? (layer as GovernanceLayer).subtype : null,
      createdAt: layer.created_at,
      parentIds: layer.parent_ids,
      depth,
      lane,
      isGenesis: id === manifest.genesis_id,
      isHead: headSet.has(id),
      isPruned: false,
      actorName: actor.name,
      actorType: actor.type,
      summary: describeLayer(layer),
      signatureStatus,
      signerLabel: sig?.signature.signer_label ?? null,
      layer,
    });
  }

  return nodes;
}

function buildErrorSession(
  result: VerificationResult,
  transport: TransportTelemetry,
  sourceBlob: Blob | null,
  rangeSource: HttpRangeSource | null,
): PlayerSession {
  const absences: AbsenceItemModel[] = result.errors.map((err) => ({
    category: "verification_error",
    title: err.code,
    detail: err.message,
    authority: null,
    timestamp: null,
    targetRef: err.path ?? null,
    basis: "refused",
  }));

  return {
    valid: false,
    assurance: result.assurance,
    pruningState: result.pruning ?? null,
    currentSnapshot: false,
    policyConformance: result.policyConformance ?? null,
    errors: result.errors,
    warnings: result.warnings,
    genesisId: null,
    headIds: [],
    projection: null,
    profiles: [],
    requiredProfiles: [],
    logicalIds: [],
    title: `Verification failed (${transport.sourceName})`,
    subject: result.errors[0]?.message ?? "Archive failed Auditum Record verification",
    mediaAbsenceKind: null,
    createdAt: null,
    recommendedMode: "absence",
    durationMs: 0,
    emptyMediaFallback: null,
    tracks: [],
    apertures: [],
    dagNodes: [],
    disputes: [],
    routeDecisions: [],
    modelPasses: [],
    features: [],
    absences,
    disclosures: [],
    basisCounts: {},
    apparatusSummary: null,
    environmentSummary: null,
    extensions: [],
    markdown: "",
    proseSuppressed: false,
    signatures: result.signatures ?? [],
    transport,
    manifest: null,
    entries: new Map(),
    zipRecords: new Map(),
    sourceBlob,
    rangeSource,
  };
}

export async function openAuditumSession(
  input: ArchiveInput,
  options: OpenSessionOptions = {},
): Promise<PlayerSession> {
  const isBlob = input instanceof Blob;
  const sourceBlob = isBlob ? input : null;
  const maybeRange =
    !isBlob &&
    !(input instanceof Uint8Array) &&
    !(input instanceof ArrayBuffer) &&
    typeof (input as HttpRangeSource).getStats === "function"
      ? (input as HttpRangeSource)
      : null;

  const sourceName =
    options.sourceName ??
    (typeof File !== "undefined" && input instanceof File
      ? input.name
      : maybeRange
        ? maybeRange.url
        : "archive.auditum");

  const totalBytes = isBlob
    ? input.size
    : input instanceof Uint8Array || input instanceof ArrayBuffer
      ? input.byteLength
      : input.size;

  const buildTransport = (): TransportTelemetry => ({
    sourceKind: maybeRange
      ? maybeRange.rangeSupported
        ? "http-range"
        : "http-full"
      : isBlob
        ? "file"
        : "bytes",
    sourceName,
    totalBytes,
    rangeStats: maybeRange ? maybeRange.getStats() : undefined,
  });

  let parsed;
  try {
    parsed = await readZipArchive(input, options.limits);
  } catch (err) {
    const diag: VerificationDiagnostic =
      err instanceof AuditumError
        ? err.toDiagnostic()
        : {
            code: AUDITUM_ERRORS.INVALID_ZIP,
            message: err instanceof Error ? err.message : "Failed to read archive",
          };
    return buildErrorSession(
      { valid: false, errors: [diag], warnings: [], assurance: "incomplete" },
      buildTransport(),
      sourceBlob,
      maybeRange,
    );
  }

  const verification = await verifyAuditumEntries(parsed.entries, {
    zipRecords: parsed.records,
    entryOrder: parsed.entryOrder,
    limits: options.limits,
    supportedProfiles: options.supportedProfiles,
    verifySignatures: options.verifySignatures ?? true,
    ...(options.policies !== undefined ? { policies: options.policies } : {}),
  });

  if (!verification.valid || !verification.manifest || !verification.layers) {
    return buildErrorSession(verification, buildTransport(), sourceBlob, maybeRange);
  }

  const manifest = verification.manifest;
  const layers = verification.layers;
  const playbackVerified = verification.assurance === "complete";
  const disclosureMap = verification.disclosures ?? new Map<Sha256Ref, AuditumDisclosure>();
  const disclosures: DisclosureCardModel[] = [...disclosureMap.entries()].map(([id, disc]) => ({
    id,
    category: disc.category,
    audience: disc.audience,
    summary: `${disc.category} (${disc.audience})`,
    payload: disc.payload,
  }));

  const sampleRateByMediaId = new Map<string, number>();
  for (const m of manifest.media) {
    if (typeof m.sample_rate_hz === "number" && m.sample_rate_hz > 0) {
      sampleRateByMediaId.set(m.id, m.sample_rate_hz);
    }
  }

  const prunedIds = new Set<Sha256Ref>(verification.prunedLayerIds ?? []);
  const absences: AbsenceItemModel[] = [];
  const apertures: ApertureCue[] = [];
  const disputes: DisputeModel[] = [];
  const routeDecisions: RouteDecisionModel[] = [];
  const modelPasses: ModelPassSummary[] = [];
  const extensions: Array<{ layerId: Sha256Ref; namespace: string; payload: unknown }> = [];
  const basisCounts: Record<string, number> = {};
  const releasesByMedia = new Map<string, MediaReleaseDeclaration[]>();
  const featureMetaByPath = new Map<string, string>();
  const featureRefByPath = new Map<string, FeatureRef>();
  const featureSignatureByPath = new Map<string, string>();
  const featureConflictByPath = new Set<string>();
  const featurePathsBySha = new Map<string, string[]>();
  for (const [p, meta] of Object.entries(manifest.entries)) {
    if (meta.role === "feature") {
      const list = featurePathsBySha.get(meta.sha256) ?? [];
      list.push(p);
      featurePathsBySha.set(meta.sha256, list);
    }
  }

  function countBasis(basis: string): void {
    basisCounts[basis] = (basisCounts[basis] ?? 0) + 1;
  }

  const genesisLayer = layers.get(manifest.genesis_id) as EncounterLayer | undefined;
  const subject = genesisLayer?.subject ?? manifest.genesis_id;
  const createdAt = genesisLayer?.occurred_at ?? genesisLayer?.created_at ?? null;
  const mediaAbsenceKind = genesisLayer?.media_absence?.absence_kind ?? null;
  const proseSuppressed = hasProseSuppressionRule([...layers.values()]);

  if (proseSuppressed) {
    absences.push({
      category: "prose_suppressed",
      title: "Prose suppression active",
      detail:
        "A governance rule suppresses free-text prose in AUDITUM.md summaries for this archive.",
      authority: null,
      timestamp: createdAt,
      targetRef: manifest.genesis_id,
      basis: null,
    });
  }

  const sortedLayerEntries = [...layers.entries()].sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0,
  );

  let hasPolicyRefLayer = false;

  for (const [layerId, layer] of sortedLayerEntries) {
    const actor = layerActor(layer);

    if (layer.ext && typeof layer.ext === "object") {
      for (const [namespace, payload] of Object.entries(layer.ext)) {
        extensions.push({ layerId, namespace, payload });
      }
    }

    if (layer.kind === "encounter") {
      const enc = layer as EncounterLayer;
      if (enc.media_absence) {
        const abs: AbsenceRecord = enc.media_absence;
        countBasis(abs.absence_kind);
        absences.push({
          category: abs.absence_kind === "refused" ? "refusal" : "absent_media",
          title:
            abs.absence_kind === "refused"
              ? "Pre-capture refusal"
              : `Encounter media absence (${abs.absence_kind})`,
          detail: abs.note ?? abs.subject ?? enc.subject,
          authority: abs.attributed_to,
          timestamp: enc.occurred_at ?? enc.created_at,
          targetRef: layerId,
          basis: abs.absence_kind,
        });
      }
      apertures.push({
        id: `${layerId}:encounter`,
        layerId,
        layerKind: "encounter",
        actorName: actor.name,
        actorType: actor.type,
        tStartMs: null,
        tEndMs: null,
        label: enc.subject,
        basis: enc.media_absence?.absence_kind === "refused" ? "refused" : "encounter",
        confidence: null,
        mediaId: null,
        detail: describeLayer(layer),
        tier: null,
        tierCategory: null,
        sonicRegister: null,
        evidenceLevel: null,
        modeFrame: null,
        createdAt: enc.created_at,
      });
    } else if (layer.kind === "observation") {
      const obs = layer as ObservationLayer;
      const app = obs.apparatus;
      const modelId = app?.model_id ?? null;
      const requestedModelId = app?.requested_model_id ?? null;
      const isModelPass =
        obs.listener.type === "model" ||
        Boolean(
          obs.listening_mode ||
            obs.mode_frame ||
            obs.context_policy ||
            obs.target_kind ||
            obs.input_rendition ||
            obs.telemetry ||
            obs.claim_permissions ||
            obs.orientation_sha256 ||
            (obs.report_of_layer_ids && obs.report_of_layer_ids.length > 0) ||
            modelId ||
            requestedModelId ||
            app?.provider_id,
        );
      if (isModelPass) {
        modelPasses.push({
          layerId,
          actorName: actor.name,
          actorType: actor.type,
          listeningMode: obs.listening_mode ?? null,
          modeFrame: obs.mode_frame ?? null,
          sonicRegister: obs.sonic_register ?? null,
          evidenceLevel: obs.evidence_level ?? null,
          targetKind: obs.target_kind ?? "media",
          contextPolicy: obs.context_policy ?? null,
          contextLayerIds: obs.context_layer_ids ?? [],
          reportOfLayerIds: obs.report_of_layer_ids ?? [],
          policyLayerIds: obs.policy_layer_ids ?? [],
          orientationSha256: obs.orientation_sha256 ?? null,
          modelId,
          requestedModelId,
          modelSubstituted: Boolean(
            requestedModelId && app?.model_id && requestedModelId !== app.model_id,
          ),
          substrate: app?.substrate ?? null,
          knownBlindSpots: app?.known_blind_spots ?? [],
          inputRendition: obs.input_rendition ?? null,
          claimPermissions: obs.claim_permissions ?? null,
          telemetry: obs.telemetry ?? null,
          limits: obs.limits ?? [],
        });
      }
      for (const f of obs.feature_refs ?? []) {
        const candidates = featurePathsBySha.get(f.sha256) ?? [];
        const matched = candidates.filter(
          (p) => (!f.path || f.path === p) && manifest.entries[p]?.media_type === f.mime,
        );
        if (matched.length === 1) {
          const mp = matched[0]!;
          if (!featureMetaByPath.has(mp)) {
            featureMetaByPath.set(mp, f.kind);
          }
          const sigObj = {
            dtype: f.dtype ?? null,
            representation_class: f.representation_class ?? null,
            reconstructability: f.reconstructability ?? null,
            embedding_space: f.embedding_space ?? null,
            tensor: f.tensor ?? null,
            spectral: f.spectral ?? null,
            binary_code: f.binary_code ?? null,
          };
          const sigJcs = canonicalizeJcs(sigObj);
          const prevSig = featureSignatureByPath.get(mp);
          if (prevSig && prevSig !== sigJcs) {
            featureConflictByPath.add(mp);
          } else {
            featureSignatureByPath.set(mp, sigJcs);
            featureRefByPath.set(mp, f);
          }
        }
      }
      const abstainedOrFailed =
        obs.telemetry?.status !== undefined && obs.telemetry.status !== "complete";
      const heardDisallowed = obs.claim_permissions?.heard_allowed === false;
      const defaultObsBasis: ClaimBasis =
        abstainedOrFailed || heardDisallowed ? "undetermined" : "observed";
      const obsSampleRate =
        (obs.media_ref ? sampleRateByMediaId.get(obs.media_ref) : undefined) ??
        (manifest.media.length === 1 ? sampleRateByMediaId.get(manifest.media[0]!.id) : undefined) ??
        null;
      let addedTierEvent = false;
      for (const tier of obs.tiers) {
        for (let idx = 0; idx < tier.events.length; idx++) {
          const ev = tier.events[idx]!;
          addedTierEvent = true;
          const absentValue =
            ev.value_status !== undefined && ev.value_status !== "known";
          const basis: ClaimBasis =
            ev.basis ?? (absentValue ? "undetermined" : defaultObsBasis);
          countBasis(basis);
          const tStartMs =
            typeof ev.start_ms === "number"
              ? ev.start_ms
              : typeof ev.start_sample === "number" && obsSampleRate
                ? Math.round((ev.start_sample / obsSampleRate) * 1000)
                : null;
          const tEndMs =
            typeof ev.end_ms === "number"
              ? ev.end_ms
              : typeof ev.end_sample === "number" && obsSampleRate
                ? Math.round((ev.end_sample / obsSampleRate) * 1000)
                : null;
          apertures.push({
            id: `${layerId}:${tier.name}:${idx}`,
            layerId,
            layerKind: "observation",
            actorName: actor.name,
            actorType: actor.type,
            tStartMs,
            tEndMs,
            label: ev.label,
            basis,
            confidence: typeof ev.confidence === "number" ? ev.confidence : null,
            mediaId: obs.media_ref ?? null,
            detail:
              ev.notes ??
              ev.absence_reason ??
              ev.uncertainty ??
              `${tier.name} · ${basis}`,
            tier: tier.name,
            tierCategory: tier.category ?? null,
            sonicRegister: obs.sonic_register ?? null,
            evidenceLevel: obs.evidence_level ?? null,
            modeFrame: obs.mode_frame ?? null,
            createdAt: obs.created_at,
          });
        }
      }
      if (!addedTierEvent) {
        countBasis(defaultObsBasis);
        apertures.push({
          id: `${layerId}:obs`,
          layerId,
          layerKind: "observation",
          actorName: actor.name,
          actorType: actor.type,
          tStartMs: null,
          tEndMs: null,
          label: obs.listener.label ?? obs.listener.id,
          basis: defaultObsBasis,
          confidence: null,
          mediaId: obs.media_ref ?? null,
          detail: describeLayer(layer),
          tier: null,
          tierCategory: null,
          sonicRegister: obs.sonic_register ?? null,
          evidenceLevel: obs.evidence_level ?? null,
          modeFrame: obs.mode_frame ?? null,
          createdAt: obs.created_at,
        });
      }
    } else if (layer.kind === "annotation") {
      const ann = layer as AnnotationLayer;
      countBasis("interpreted");
      apertures.push({
        id: `${layerId}:ann`,
        layerId,
        layerKind: "annotation",
        actorName: actor.name,
        actorType: actor.type,
        tStartMs: null,
        tEndMs: null,
        label: ann.title ?? `Annotation (${ann.annotation_type})`,
        basis: "annotation",
        confidence: null,
        mediaId: null,
        detail: describeLayer(layer),
        tier: null,
        tierCategory: null,
        sonicRegister: null,
        evidenceLevel: null,
        modeFrame: null,
        createdAt: ann.created_at,
      });
    } else if (layer.kind === "derivation") {
      const drv = layer as DerivationLayer;
      apertures.push({
        id: `${layerId}:drv`,
        layerId,
        layerKind: "derivation",
        actorName: actor.name,
        actorType: actor.type,
        tStartMs: null,
        tEndMs: null,
        label: `Derivation: ${drv.operation}`,
        basis: "derivation",
        confidence: null,
        mediaId: drv.output_media_refs?.[0] ?? drv.input_media_refs?.[0] ?? null,
        detail: describeLayer(layer),
        tier: null,
        tierCategory: null,
        sonicRegister: null,
        evidenceLevel: null,
        modeFrame: null,
        createdAt: drv.created_at,
      });
    } else if (layer.kind === "dispute") {
      const disp = layer as DisputeLayer;
      countBasis("uncertain");
      disputes.push({
        layerId,
        targetLayerIds: disp.target_layer_ids,
        status: disp.status,
        subject: disp.subject ?? null,
        timeRangeMs: disp.time_range_ms ?? null,
        summary: disp.note,
        resolutionNote: disp.resolution_note ?? null,
        actorName: actor.name,
        createdAt: disp.created_at,
      });
      apertures.push({
        id: `${layerId}:dispute`,
        layerId,
        layerKind: "dispute",
        actorName: actor.name,
        actorType: actor.type,
        tStartMs: disp.time_range_ms ? disp.time_range_ms[0] : null,
        tEndMs: disp.time_range_ms ? disp.time_range_ms[1] : null,
        label: `Dispute (${disp.status})${disp.subject ? `: ${disp.subject}` : ""}`,
        basis: "dispute",
        confidence: null,
        mediaId: null,
        detail: disp.note,
        tier: null,
        tierCategory: null,
        sonicRegister: null,
        evidenceLevel: "contested",
        modeFrame: null,
        createdAt: disp.created_at,
      });
    } else if (layer.kind === "governance") {
      const gov = layer as GovernanceLayer;
      if (gov.subtype === "policy_ref") {
        hasPolicyRefLayer = true;
      }
      for (const rel of gov.media_releases ?? []) {
        const list = releasesByMedia.get(rel.media_sha256) ?? [];
        list.push({
          audience: rel.audience,
          authorizedBy: rel.authorized_by,
          basis: rel.basis,
          revoked: Boolean(rel.revoked),
          expiresAt: rel.expires_at ?? null,
        });
        releasesByMedia.set(rel.media_sha256, list);
      }
      if (gov.subtype === "route_decision") {
        const isCodedSilence =
          (gov.outcome !== undefined && gov.outcome !== "proceed") ||
          Boolean(gov.mode_chain?.includes("coded-silence"));
        routeDecisions.push({
          layerId,
          authority: gov.authority,
          createdAt: gov.created_at,
          gate: gov.gate ?? "unspecified",
          outcome: gov.outcome ?? null,
          subject: gov.subject ?? null,
          reason: gov.reason ?? null,
          modeChain: gov.mode_chain ?? [],
          controlIds: gov.control_ids ?? [],
          policyLayerId: gov.policy_layer_id ?? null,
          policySha256: gov.policy_sha256 ?? null,
          claimPermissions: gov.claim_permissions ?? null,
          isCodedSilence,
        });
        if (isCodedSilence) {
          countBasis("refused");
          absences.push({
            category: "coded_silence",
            title: `Coded silence route decision (${gov.outcome ?? "halt"} @ ${gov.gate ?? "gate"})`,
            detail:
              gov.reason ??
              `Governance gate "${gov.gate ?? "gate"}" routed ${gov.subject ?? "stream"} to ${gov.outcome ?? "coded silence"}.`,
            authority: gov.authority,
            timestamp: gov.created_at,
            targetRef: layerId,
            basis: gov.outcome ?? "refused",
          });
        }
      }
      if (gov.subtype === "refusal") {
        countBasis("refused");
        absences.push({
          category: "refusal",
          title: `Governance refusal (${gov.absence_kind ?? "refused"})`,
          detail: gov.reason ?? gov.note ?? "Capture or retention refused under governance policy.",
          authority: gov.attributed_to ?? gov.authority,
          timestamp: gov.created_at,
          targetRef: layerId,
          basis: gov.absence_kind ?? "refused",
        });
      }
      if (gov.subtype === "projection_receipt") {
        const strippedDisclosures = gov.stripped_disclosure_ids ?? [];
        const strippedMedia = gov.stripped_media_sha256 ?? [];
        const strippedFeatures = gov.stripped_feature_sha256 ?? [];
        if (strippedDisclosures.length > 0) {
          absences.push({
            category: "stripped_disclosure",
            title: `Projection stripped ${strippedDisclosures.length} disclosure${strippedDisclosures.length === 1 ? "" : "s"}`,
            detail: `Projection receipt (${gov.target_projection ?? manifest.projection}) records stripped disclosure digest(s): ${strippedDisclosures.map(shortRef).join(", ")}.`,
            authority: gov.authority,
            timestamp: gov.created_at,
            targetRef: layerId,
            basis: "not_retained",
          });
        }
        if (strippedMedia.length > 0) {
          absences.push({
            category: "withheld_media",
            title: `Projection stripped ${strippedMedia.length} media payload${strippedMedia.length === 1 ? "" : "s"}`,
            detail: `Projection receipt records omitted media digest(s): ${strippedMedia.map(shortRef).join(", ")}.`,
            authority: gov.authority,
            timestamp: gov.created_at,
            targetRef: layerId,
            basis: "not_retained",
          });
        }
        if (strippedFeatures.length > 0) {
          absences.push({
            category: "stripped_disclosure",
            title: `Projection stripped ${strippedFeatures.length} feature artifact${strippedFeatures.length === 1 ? "" : "s"}`,
            detail: `Projection receipt records omitted feature digest(s): ${strippedFeatures.map(shortRef).join(", ")}.`,
            authority: gov.authority,
            timestamp: gov.created_at,
            targetRef: layerId,
            basis: "not_retained",
          });
        }
      }
      for (const w of [...(gov.withheld ?? []), ...(gov.absences ?? [])]) {
        absences.push({
          category: w.absence_kind === "refused" ? "refusal" : "withheld_media",
          title: `Withheld: ${w.subject ?? w.absence_kind}`,
          detail: w.note ?? `${w.absence_kind} attributed to ${w.attributed_to}`,
          authority: w.attributed_to,
          timestamp: gov.created_at,
          targetRef: layerId,
          basis: w.absence_kind,
        });
      }
      apertures.push({
        id: `${layerId}:gov`,
        layerId,
        layerKind: "governance",
        actorName: actor.name,
        actorType: actor.type,
        tStartMs: null,
        tEndMs: null,
        label: `Governance: ${gov.subtype}`,
        basis: "governance",
        confidence: null,
        mediaId: null,
        detail: describeLayer(layer),
        tier: null,
        tierCategory: "governance_absence",
        sonicRegister: null,
        evidenceLevel: null,
        modeFrame: null,
        createdAt: gov.created_at,
      });
    } else if (layer.kind === "forgetting") {
      const fgt = layer as ForgettingLayer;
      for (const pid of fgt.pruned_layer_ids) {
        prunedIds.add(pid);
        absences.push({
          category: "pruned_ancestor",
          title: `Pruned ancestor layer (${shortRef(pid)})`,
          detail: fgt.reason,
          authority: fgt.authority,
          timestamp: fgt.created_at,
          targetRef: pid,
          basis: "forgotten",
        });
      }
      for (const msha of fgt.pruned_media_sha256) {
        absences.push({
          category: "pruned_ancestor",
          title: `Pruned media payload (${shortRef(msha)})`,
          detail: fgt.reason,
          authority: fgt.authority,
          timestamp: fgt.created_at,
          targetRef: msha,
          basis: "forgotten",
        });
      }
      for (const dref of fgt.pruned_disclosure_ids) {
        absences.push({
          category: "pruned_ancestor",
          title: `Pruned disclosure (${shortRef(dref)})`,
          detail: fgt.reason,
          authority: fgt.authority,
          timestamp: fgt.created_at,
          targetRef: dref,
          basis: "forgotten",
        });
      }
    }
  }

  let policyConformance: PolicyConformanceReport | null = verification.policyConformance ?? null;
  if (!policyConformance && hasPolicyRefLayer) {
    try {
      policyConformance = await evaluatePolicyConformance(
        manifest,
        layers,
        disclosureMap,
        (verification.signatures ?? []).map((s) => s.signature),
        {
          policies: [],
          verifiedTargets: new Set(verification.verifiedTargets ?? []),
          currentSnapshot: Boolean(verification.currentSnapshot),
        },
      );
    } catch {
      policyConformance = null;
    }
  }

  let maxDurationMs = 0;
  const tracks: MediaTrackModel[] = manifest.media.map((m) => {
    const durationMs = typeof m.duration_ms === "number" ? m.duration_ms : null;
    if (durationMs !== null && durationMs > maxDurationMs) {
      maxDurationMs = durationMs;
    }
    const rec = m.status === "embedded" ? (parsed.records.get(m.path) ?? null) : null;
    const slice: MediaSlice | null =
      m.status === "embedded" && rec
        ? {
            integrity: "unverified",
            dataStart: rec.dataStart,
            dataEnd: rec.dataEnd,
            byteLength: rec.uncompressedSize,
            mimeType: m.mime,
            path: m.path,
            sha256: m.sha256,
            aligned64: rec.aligned64,
          }
        : null;

    const releaseDeclarations = m.sha256 ? (releasesByMedia.get(m.sha256) ?? []) : [];
    const releaseDeclarationSummary = summarizeReleaseDeclarations(
      releaseDeclarations,
      manifest.projection,
    );

    const absenceKind = m.status === "embedded" || m.status === "external" ? null : m.absence_kind;
    const attributedTo = m.status === "embedded" || m.status === "external" ? null : m.attributed_to;

    if (m.status === "withheld" || m.status === "ephemeral_local" || m.status === "absent") {
      absences.push({
        category:
          m.status === "withheld"
            ? "withheld_media"
            : m.status === "ephemeral_local"
              ? "ephemeral_media"
              : "absent_media",
        title: `Media "${m.id}" is ${m.status} (${m.absence_kind})`,
        detail:
          m.note ??
          `Audio slot "${m.id}" carries no embedded audio bytes in this ${manifest.projection} projection (attributed to ${m.attributed_to}).`,
        authority: m.attributed_to,
        timestamp: createdAt,
        targetRef: m.id,
        basis: m.absence_kind,
      });
    }

    const resolvers = m.status === "external" ? [...m.resolvers] : [];
    const playableLocal = playbackVerified && m.status === "embedded" && slice !== null;
    const playableRemote =
      playbackVerified && m.status === "embedded" && slice !== null && maybeRange !== null;

    return {
      id: m.id,
      status: m.status,
      mime: m.mime ?? "application/octet-stream",
      path: m.status === "embedded" ? m.path : null,
      sha256: m.sha256 ?? null,
      byteLength: m.status === "embedded" && rec ? rec.uncompressedSize : (m.bytes ?? null),
      durationMs,
      sampleRateHz: m.sample_rate_hz ?? null,
      channels: m.channels ?? null,
      aligned64: rec ? rec.aligned64 : null,
      slice,
      absenceKind,
      absenceReason: m.note ?? null,
      attributedTo,
      resolvers,
      playableLocal,
      playableRemote,
      releaseDeclarations,
      releaseDeclarationSummary,
    };
  });

  for (const cue of apertures) {
    if (cue.tEndMs !== null && cue.tEndMs > maxDurationMs) {
      maxDurationMs = cue.tEndMs;
    } else if (cue.tStartMs !== null && cue.tStartMs > maxDurationMs) {
      maxDurationMs = cue.tStartMs;
    }
  }

  apertures.sort((a, b) => {
    if (a.tStartMs !== null && b.tStartMs !== null && a.tStartMs !== b.tStartMs) {
      return a.tStartMs - b.tStartMs;
    }
    if (a.tStartMs !== null && b.tStartMs === null) {
      return -1;
    }
    if (a.tStartMs === null && b.tStartMs !== null) {
      return 1;
    }
    return a.createdAt.localeCompare(b.createdAt);
  });

  const features: FeatureArtifactModel[] = [];
  for (const [path, meta] of Object.entries(manifest.entries)) {
    if (meta.role !== "feature") {
      continue;
    }
    const raw = parsed.entries.get(path);
    if (!raw) {
      continue;
    }
    const ambiguous = featureConflictByPath.has(path);
    const kind = featureMetaByPath.get(path) ?? null;
    const ref = ambiguous ? null : (featureRefByPath.get(path) ?? null);
    features.push(
      summarizeFeatureArtifact(path, raw, meta.sha256, meta.media_type, kind, ref, ambiguous),
    );
  }

  const dagNodes = buildDagLayout(manifest, layers, verification.signatures ?? [], prunedIds);

  const storedMd = parsed.entries.get("AUDITUM.md");
  const markdown = storedMd
    ? UTF8_DECODER.decode(storedMd)
    : renderAuditumMarkdown(manifest, layers, {
        suppressProse: proseSuppressed,
      });

  const hasPlayableAudio = tracks.some((t) => t.playableLocal);
  // Spec §8 Mode 3: with empty `media`, use the encounter's `media_absence` if
  // present, otherwise show all governance refusals in ASCII layer-ID order.
  // If neither exists, expose the verbatim neutral fallback unconditionally.
  const hasEncounterMediaAbsence = Boolean(genesisLayer?.media_absence);
  const hasGovernanceRefusal = sortedLayerEntries.some(
    ([, layer]) => layer.kind === "governance" && (layer as GovernanceLayer).subtype === "refusal",
  );
  const emptyMediaFallback =
    manifest.media.length === 0 && !hasEncounterMediaAbsence && !hasGovernanceRefusal
      ? EMPTY_MEDIA_NEUTRAL_FALLBACK
      : null;

  const recommendedMode: PlayerMode = hasPlayableAudio
    ? "audio"
    : mediaAbsenceKind === "non_audio" || features.length > 0
      ? "inscription"
      : mediaAbsenceKind === "refused" ||
          absences.some(
            (a) =>
              a.category === "refusal" ||
              a.category === "coded_silence" ||
              a.category === "withheld_media" ||
              a.category === "ephemeral_media" ||
              a.category === "pruned_ancestor",
          )
        ? "absence"
        : "trajectory";

  return {
    valid: true,
    assurance: verification.assurance,
    pruningState: verification.pruning ?? "intact",
    currentSnapshot: Boolean(verification.currentSnapshot),
    policyConformance,
    errors: verification.errors,
    warnings: verification.warnings,
    genesisId: manifest.genesis_id,
    headIds: manifest.head_ids,
    projection: manifest.projection,
    profiles: manifest.profiles,
    requiredProfiles: manifest.required_profiles,
    logicalIds: manifest.logical_ids,
    title: subject,
    subject,
    mediaAbsenceKind,
    createdAt,
    recommendedMode,
    durationMs: maxDurationMs,
    emptyMediaFallback,
    tracks,
    apertures,
    dagNodes,
    disputes,
    routeDecisions,
    modelPasses,
    features,
    absences,
    disclosures,
    basisCounts,
    apparatusSummary: genesisLayer?.capture_apparatus ?? null,
    environmentSummary: genesisLayer?.environment ?? null,
    extensions,
    markdown,
    proseSuppressed,
    signatures: verification.signatures ?? [],
    transport: buildTransport(),
    manifest,
    entries: parsed.entries,
    zipRecords: parsed.records,
    sourceBlob,
    rangeSource: maybeRange,
  };
}

export async function openRemoteAuditumSession(
  url: string | URL,
  options: OpenSessionOptions & HttpRangeOptions = {},
): Promise<PlayerSession> {
  const source = await createHttpRangeSource(url, options);
  return openAuditumSession(source, {
    ...options,
    sourceName: options.sourceName ?? source.url,
  });
}

/**
 * Validate a Tier 2 `auditum.collection/1` document, cryptographically verify any
 * attached detached Ed25519 signature, and wrap its score evaluator, member
 * absence counts, moves timeline, and cross-encounter ties.
 *
 * Assurance boundary: verifies collection schema, member declarations, score
 * structure, and any attached Ed25519 signature offline. Does not fetch, open, or
 * cryptographically verify referenced member `.auditum` archives.
 */
export async function openAuditumCollection(
  doc: unknown,
  options: { sourceName?: string } = {},
): Promise<CollectionSession> {
  const collection = await verifyCollection(doc);
  const statusCounts: Record<CollectionMemberStatus, number> = {
    present: 0,
    forgotten: 0,
    withheld: 0,
    unavailable: 0,
  };
  const members: CollectionMemberSummary[] = collection.members.map((m) => {
    const status: CollectionMemberStatus = m.status ?? "present";
    statusCounts[status] += 1;
    return {
      genesisId: m.genesis_id,
      shortGenesisId: shortRef(m.genesis_id),
      status,
      absenceReason: m.absence_reason ?? null,
      role: m.role ?? null,
      offsetMs: typeof m.offset_ms === "number" ? m.offset_ms : null,
      durationMs: typeof m.duration_ms === "number" ? m.duration_ms : null,
      relativePath: m.relative_path ?? null,
      resolverUri: m.resolver_uri ?? null,
      headCount: m.head_ids?.length ?? 0,
    };
  });
  const absentMemberCount =
    statusCounts.forgotten + statusCounts.withheld + statusCounts.unavailable;

  return {
    collection,
    collectionId: collection.collection_id,
    collectionKind: collection.collection_kind ?? "corpus",
    title: collection.title,
    description: collection.description ?? null,
    createdAt: collection.created_at,
    missingMemberPolicy: collection.missing_member_policy ?? "surface_absence",
    profiles: collection.profiles ?? [],
    orientationSha256: collection.orientation_sha256 ?? null,
    durationMs: scoreDurationMs(collection),
    presentMemberCount: statusCounts.present,
    absentMemberCount,
    statusCounts,
    members,
    moves: collection.moves ?? [],
    ties: collection.ties ?? [],
    childCollections: collection.child_collections ?? [],
    scoreTracks: collection.score_tracks ?? [],
    sourceName: options.sourceName ?? null,
    evaluateAt(timeMs: number): ScoreEvaluation {
      return evaluateScoreAtTime(collection, timeMs);
    },
  };
}

/**
 * Produce a browser-ready audio Blob for an embedded STORED media track.
 * Requires complete verification (`valid && assurance === "complete"`): skipped
 * or incomplete signature verification never yields playable media.
 * Uses zero-copy `Blob.slice()` when opened from a local File/Blob, verified
 * HTTP Range reads when opened from a Range source, or copied verified entry bytes.
 */
export async function getPlayableMediaBlob(
  session: PlayerSession,
  mediaId: string,
): Promise<Blob> {
  if (!session.valid || session.assurance !== "complete") {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Cannot play media unless archive verification is complete (valid=${session.valid}, assurance=${session.assurance})`,
    );
  }
  const track = session.tracks.find((t) => t.id === mediaId);
  if (!track || !track.playableLocal || !track.slice) {
    throw new AuditumError(
      AUDITUM_ERRORS.MEDIA_NOT_FOUND,
      `Media track "${mediaId}" is not locally playable in this archive`,
    );
  }
  if (session.sourceBlob) {
    return sliceMediaBlob(session.sourceBlob, track.slice);
  }
  if (session.rangeSource && track.path && !session.entries.has(track.path)) {
    const bytes = await fetchVerifiedMediaSlice(session.rangeSource, track.slice);
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return new Blob([copy.buffer], { type: track.mime });
  }
  const raw = track.path ? session.entries.get(track.path) : undefined;
  if (!raw) {
    throw new AuditumError(
      AUDITUM_ERRORS.MEDIA_NOT_FOUND,
      `Media entry "${track.path ?? mediaId}" bytes unavailable`,
    );
  }
  const copy = new Uint8Array(raw.byteLength);
  copy.set(raw);
  return new Blob([copy.buffer], { type: track.mime });
}

/**
 * Return cues scoped to a specific media track (plus archive-wide cues where `mediaId === null`).
 */
export function getCuesForTrack(
  session: PlayerSession,
  mediaId: string | null,
): ApertureCue[] {
  if (mediaId === null) {
    return [...session.apertures];
  }
  return session.apertures.filter((cue) => cue.mediaId === null || cue.mediaId === mediaId);
}

/**
 * Return observation/annotation cues active at a given playback timestamp (ms),
 * optionally scoped to a specific media track ID.
 */
export function getActiveCuesAtTime(
  session: PlayerSession,
  currentTimeMs: number,
  mediaId?: string | null,
): ApertureCue[] {
  const pool = mediaId !== undefined ? getCuesForTrack(session, mediaId) : session.apertures;
  return pool.filter((cue) => {
    if (cue.tStartMs === null) {
      return false;
    }
    const end = cue.tEndMs ?? cue.tStartMs + 1500;
    return currentTimeMs >= cue.tStartMs && currentTimeMs <= end;
  });
}
