/**
 * TypeScript types for Auditum Record (auditum/1) matching schemas/v1/*.schema.json.
 */

import type { VerificationDiagnostic } from "./errors.ts";

export type Sha256Hex = string;
export type Sha256Ref = `sha256:${string}`;
export type ProfileId = string;
export type MediaRefId = string;
export type Rfc3339Timestamp = string;

export type Projection = "full" | "thin" | "redacted" | "absent";

export type AbsenceKind = "refused" | "not_retained" | "unavailable" | "forgotten" | "non_audio";

export type MediaStatus = "embedded" | "external" | "ephemeral_local" | "withheld" | "absent";

export type EntryRole =
  "media" | "feature" | "preview" | "disclosure" | "layer" | "signature" | "summary" | "extension";

export type EntryCompression = "stored" | "deflate";

export type ExtMap = Record<ProfileId, Record<string, unknown>>;

export interface ArchiveEntryMeta {
  bytes: number;
  sha256: Sha256Hex;
  role: EntryRole;
  media_type: string;
  compression?: EntryCompression;
  aligned_64?: boolean;
}

export interface SoftBinding {
  algorithm: string;
  value: string;
  resolver_uri?: string;
}

export interface MediaEntryBase {
  id: MediaRefId;
  status: MediaStatus;
  sha256?: Sha256Hex;
  bytes?: number;
  mime?: string;
  duration_ms?: number;
  sample_rate_hz?: number;
  channels?: number;
  path?: string;
  resolvers?: string[];
  seektable_present?: boolean;
  soft_bindings?: SoftBinding[];
  absence_kind?: AbsenceKind;
  attributed_to?: string;
  note?: string;
  ext?: ExtMap;
}

export interface EmbeddedMediaEntry extends MediaEntryBase {
  status: "embedded";
  sha256: Sha256Hex;
  bytes: number;
  mime: string;
  path: string;
  absence_kind?: never;
}

export interface ExternalMediaEntry extends MediaEntryBase {
  status: "external";
  sha256: Sha256Hex;
  bytes: number;
  mime: string;
  resolvers: string[];
  path?: never;
}

export interface EphemeralLocalMediaEntry extends MediaEntryBase {
  status: "ephemeral_local";
  absence_kind: AbsenceKind;
  attributed_to: string;
  path?: never;
  resolvers?: never;
}

export interface WithheldOrAbsentMediaEntry extends MediaEntryBase {
  status: "withheld" | "absent";
  absence_kind: AbsenceKind;
  attributed_to: string;
  path?: never;
}

export type MediaEntry =
  EmbeddedMediaEntry | ExternalMediaEntry | EphemeralLocalMediaEntry | WithheldOrAbsentMediaEntry;

export interface AuditumManifest {
  format: "auditum/1";
  spec_revision?: string;
  profiles: ProfileId[];
  required_profiles: ProfileId[];
  genesis_id: Sha256Ref;
  head_ids: Sha256Ref[];
  logical_ids: string[];
  projection: Projection;
  media: MediaEntry[];
  entries: Record<string, ArchiveEntryMeta>;
}

export interface AbsenceRecord {
  absence_kind: AbsenceKind;
  subject?: string;
  attributed_to: string;
  note?: string;
}

export type ActorType = "human" | "model" | "sensor" | "ensemble";

export interface Actor {
  type: ActorType;
  id: string;
  label?: string;
}

export interface LegacyDigest {
  alg: string;
  digest: string;
  canonicalization: string;
}

export type EmbeddingMetric = "cosine" | "l2" | "dot";

export interface EmbeddingSpace {
  model: string;
  revision: string;
  preprocessing_sha256: Sha256Hex;
  dimensions: number;
  pooling: string;
  metric: EmbeddingMetric;
}

export type FeatureDtype = "float32" | "float16" | "int16" | "uint8" | "json";
export type ReidentificationRisk = "high" | "medium" | "low" | "unknown";

export interface FeatureRef {
  sha256: Sha256Hex;
  mime: string;
  kind: string;
  path?: string;
  dtype?: FeatureDtype;
  embedding_space?: EmbeddingSpace;
  window_ms?: [number, number];
  reidentification_risk?: ReidentificationRisk;
}

export type ClaimBasis =
  | "observed"
  | "measured"
  | "inferred"
  | "interpreted"
  | "speculative"
  | "uncertain"
  | "undetermined";

export type ValueStatus = "known" | "unknown" | "withheld" | "unavailable" | "not_applicable";
export type ConfidenceKind = "not_provided" | "uncalibrated_score" | "calibrated_probability";

export interface TierEvent {
  label: string;
  start_ms?: number;
  end_ms?: number;
  start_utc?: Rfc3339Timestamp;
  end_utc?: Rfc3339Timestamp;
  value?: unknown;
  value_status?: ValueStatus;
  unit?: string;
  absence_reason?: string;
  confidence?: number;
  confidence_kind?: ConfidenceKind;
  uncertainty?: string;
  basis?: ClaimBasis;
  notes?: string;
}

export interface ObservationTier {
  name: string;
  description?: string;
  events: TierEvent[];
}

export interface MediaRelease {
  media_sha256: Sha256Hex;
  genesis_id: Sha256Ref;
  audience: string;
  authorized_by: string;
  basis: string;
  expires_at?: Rfc3339Timestamp;
  revoked?: boolean;
}

export interface LayerBase {
  schema: "auditum.layer/1";
  parent_ids: Sha256Ref[];
  created_at: Rfc3339Timestamp;
  disclosures?: Sha256Ref[];
  legacy_digests?: LegacyDigest[];
  ext?: ExtMap;
}

export interface CaptureApparatus {
  device?: string;
  microphones?: string[];
  software?: string;
  sample_rate_hz?: number;
  channels?: number;
  notes?: string;
}

export interface EncounterEnvironment {
  coarse_region?: string;
  setting?: string;
  notes?: string;
}

export interface MediaBinding {
  media_id: string;
  sha256: string;
  byte_length: number;
  mime_type: string;
}
export interface EncounterLayer extends LayerBase {
  media_bindings?: MediaBinding[];
  kind: "encounter";
  parent_ids: [];
  subject: string;
  occurred_at?: Rfc3339Timestamp;
  time_zone?: string;
  media_refs?: MediaRefId[];
  media_absence?: AbsenceRecord;
  capture_apparatus?: CaptureApparatus;
  environment?: EncounterEnvironment;
}

export type TimeBasis = "media_offset_ms" | "utc_iso" | "unanchored";

export type RepresentationForm =
  | "waveform"
  | "spectrogram"
  | "mel_spectrogram"
  | "transcript"
  | "features"
  | "symbolic"
  | "other";

export interface InputRendition {
  submitted_sha256?: Sha256Hex;
  representation_form?: RepresentationForm;
  sample_rate_hz?: number;
  channels?: number;
  start_sample?: number;
  end_sample?: number;
  start_ms?: number;
  end_ms?: number;
  encoding?: string;
  transformations?: string[];
  binding_basis?: "verified" | "unknown";
}

export interface ClaimPermissions {
  heard_allowed?: boolean;
  measured_allowed?: boolean;
  inferred_allowed?: boolean;
  interpreted_allowed?: boolean;
  speculative_allowed?: boolean;
}

export interface PassTelemetry {
  status: "complete" | "abstained" | "failed" | "cancelled";
  latency_ms?: number;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
}

export interface ReadingConvention {
  id: string;
  revision: string;
}

export interface ObservationApparatus {
  name?: string;
  version?: string;
  provider_id?: string;
  model_id?: string;
  requested_model_id?: string;
  deployment_id?: string;
  revision?: string;
  runtime_backend?: string;
  weights_sha256?: Sha256Hex;
  input_sha256?: Sha256Hex;
  prompt_sha256?: Sha256Hex;
  aperture_hz?: [number, number];
  notes?: string;
}

export interface ObservationLayer extends LayerBase {
  kind: "observation";
  listener: Actor;
  time_basis: TimeBasis;
  media_ref?: MediaRefId;
  apparatus?: ObservationApparatus;
  listening_mode?: string;
  reading_convention?: ReadingConvention;
  orientation_sha256?: Sha256Hex;
  target_kind?: "media" | "representation" | "layer";
  report_of_layer_ids?: Sha256Ref[];
  context_policy?: "independent" | "informed";
  context_layer_ids?: Sha256Ref[];
  input_rendition?: InputRendition;
  claim_permissions?: ClaimPermissions;
  telemetry?: PassTelemetry;
  tiers: ObservationTier[];
  feature_refs?: FeatureRef[];
  summary?: string;
  limits?: string[];
}

export type AnnotationType = "curatorial" | "evaluation" | "relation" | "attestation" | "other";

export interface AnnotationRelation {
  relation_type: string;
  target_genesis_id?: Sha256Ref;
  target_layer_id?: Sha256Ref;
  target_logical_id?: string;
  source_time_range_ms?: [number, number];
  target_time_range_ms?: [number, number];
  note?: string;
}

export interface AnnotationEvaluation {
  metric: string;
  value: number | string | boolean;
  scale?: string;
  note?: string;
}

export interface AnnotationLayer extends LayerBase {
  kind: "annotation";
  target_layer_ids: Sha256Ref[];
  annotation_type: AnnotationType;
  actor?: Actor;
  title?: string;
  tags?: string[];
  relations?: AnnotationRelation[];
  evaluations?: AnnotationEvaluation[];
  note?: string;
}

export type Reversibility = "reversible" | "lossy" | "irreversible" | "unknown";

export interface DerivationSoftware {
  name: string;
  version?: string;
  digest?: Sha256Ref;
}

export interface DerivationLayer extends LayerBase {
  kind: "derivation";
  operation: string;
  reversibility: Reversibility;
  new_subject: boolean;
  actor?: Actor;
  parameters?: Record<string, unknown>;
  input_media_refs?: MediaRefId[];
  output_media_refs?: MediaRefId[];
  source_genesis_ids?: Sha256Ref[];
  conditioning_layer_ids?: Sha256Ref[];
  prompt_sha256?: Sha256Hex;
  software?: DerivationSoftware;
  note?: string;
}

export type DisputeStatus = "open" | "resolved" | "undetermined";

export interface DisputeLayer extends LayerBase {
  kind: "dispute";
  target_layer_ids: Sha256Ref[];
  status: DisputeStatus;
  actor: Actor;
  subject?: string;
  time_range_ms?: [number, number];
  note: string;
  resolution_note?: string;
}

export type GovernanceSubtype =
  "policy_ref" | "refusal" | "media_release" | "projection_receipt" | "snapshot_attestation";

export interface GovernanceLayer extends LayerBase {
  kind: "governance";
  subtype: GovernanceSubtype;
  authority: string;
  policy_id?: string;
  policy_sha256?: Sha256Hex;
  content_included?: false;
  rules_applied?: string[];
  withheld?: AbsenceRecord[];
  absence_kind?: AbsenceKind;
  attributed_to?: string;
  reason?: string;
  media_releases?: MediaRelease[];
  target_projection?: Projection;
  stripped_disclosure_ids?: Sha256Ref[];
  media_bindings?: MediaBinding[];
  snapshot_sha256?: string;
  stripped_feature_sha256?: string[];
  stripped_media_sha256?: Sha256Hex[];
  absences?: AbsenceRecord[];
  note?: string;
}

export interface ForgettingLayer extends LayerBase {
  kind: "forgetting";
  scope?: "store" | "encounter";
  pruned_layer_ids: Sha256Ref[];
  pruned_media_sha256: Sha256Hex[];
  pruned_disclosure_ids: Sha256Ref[];
  authority: string;
  reason: string;
  content_included: false;
}

export interface ExtensionLayer extends LayerBase {
  kind: `${string}/${string}`;
  [key: string]: unknown;
}

export type CoreLayerKind =
  | "encounter"
  | "observation"
  | "annotation"
  | "derivation"
  | "dispute"
  | "governance"
  | "forgetting";

export type AuditumLayer =
  | EncounterLayer
  | ObservationLayer
  | AnnotationLayer
  | DerivationLayer
  | DisputeLayer
  | GovernanceLayer
  | ForgettingLayer
  | ExtensionLayer;

export type DisclosureCategory =
  "location" | "identity" | "private_note" | "policy_prose" | "ungranted_summary" | "other";

export interface RedactionHint {
  absence_kind: AbsenceKind;
  subject: string;
  attributed_to: string;
}

export interface AuditumDisclosure {
  schema: "auditum.disclosure/1";
  audience: string;
  category: DisclosureCategory;
  payload: Record<string, unknown>;
  created_at?: Rfc3339Timestamp;
  retention_note?: string;
  redaction_hint?: RedactionHint;
  ext?: ExtMap;
}

export type SignaturePurpose = "authorship" | "attestation" | "governance" | "custody" | "other";

export interface AuditumSignature {
  schema: "auditum.signature/1";
  alg: "Ed25519";
  target_layer_id: Sha256Ref;
  public_key: string;
  key_fingerprint: string;
  signature: string;
  signed_at: Rfc3339Timestamp;
  signer_label?: string;
  signer_uri?: string;
  purpose?: SignaturePurpose;
  ext?: ExtMap;
}

export interface ParserLimits {
  maxDirectoryBytes: number;
  maxMemoryBytes: number;
  maxMediaBytes: number;
  maxEntries: number;
  maxMetadataBytes: number;
  maxJsonEntryBytes: number;
  maxTailCompressedBytes: number;
  maxDeflateRatio: number;
  maxPathBytes: number;
  maxJsonDepth: number;
}

export const DEFAULT_PARSER_LIMITS: ParserLimits = {
  maxDirectoryBytes: 16 * 1024 * 1024,
  maxMemoryBytes: 512 * 1024 * 1024,
  maxMediaBytes: Number.MAX_SAFE_INTEGER,
  maxEntries: 10_000,
  maxMetadataBytes: 256 * 1024 * 1024, // 256 MiB
  maxJsonEntryBytes: 16 * 1024 * 1024, // 16 MiB
  maxTailCompressedBytes: 1024 * 1024, // 1 MiB
  maxDeflateRatio: 100,
  maxPathBytes: 1024,
  maxJsonDepth: 128,
};

export interface MediaSlice {
  integrity: "unverified";
  dataStart: number;
  dataEnd: number;
  byteLength: number;
  mimeType: string;
  path: string;
  sha256: Sha256Hex;
  aligned64: boolean;
}

export interface ZipEntryRecord {
  path: string;
  centralExtraLength: number;
  archiveSize: number;
  compressionMethod: number;
  compressedSize: number;
  uncompressedSize: number;
  crc32: number;
  localHeaderOffset: number;
  dataStart: number;
  dataEnd: number;
  aligned64: boolean;
  gpbf: number;
  dosTime: number;
  dosDate: number;
}

export interface VerifiedSignatureInfo {
  path: string;
  signature: AuditumSignature;
  valid: boolean;
}

export interface VerificationResult {
  valid: boolean;
  errors: VerificationDiagnostic[];
  warnings: VerificationDiagnostic[];
  manifest?: AuditumManifest;
  layers?: Map<Sha256Ref, AuditumLayer>;
  disclosures?: Map<Sha256Ref, AuditumDisclosure>;
  signatures?: VerifiedSignatureInfo[];
  pruning?: "intact" | "declared_pruned" | "authorized_pruned";
  registryDependent?: boolean;
  assurance: "complete" | "skipped" | "unavailable" | "incomplete";
  verifiedTargets?: Sha256Ref[];
  signedMedia?: string[];
  authenticatedMedia?: string[];
  currentSnapshot?: boolean;
  prunedLayerIds?: Set<Sha256Ref>;
  prunedMediaSha256?: Set<Sha256Hex>;
  prunedDisclosureIds?: Set<Sha256Ref>;
}
