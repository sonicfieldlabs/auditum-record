/**
 * TypeScript types for Auditum Record (auditum/1, v1.0-draft3) matching schemas/v1/*.schema.json.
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

export type MediaRole =
  | "primary"
  | "preservation_master"
  | "access_proxy"
  | "derived"
  | "reference";

export type EntryRole =
  | "media"
  | "feature"
  | "preview"
  | "disclosure"
  | "layer"
  | "signature"
  | "summary"
  | "extension";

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
  role?: MediaRole;
  time_reference_samples?: number;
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
  | EmbeddedMediaEntry
  | ExternalMediaEntry
  | EphemeralLocalMediaEntry
  | WithheldOrAbsentMediaEntry;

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
  role?: string;
}

export type AuditoryScale =
  | "micro"
  | "event"
  | "phrase"
  | "soundscape"
  | "long_duration"
  | "multi_scale"
  | "other";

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

export type NumericTensorDtype =
  | "float16"
  | "float32"
  | "float64"
  | "complex64"
  | "complex128"
  | "int8"
  | "uint8"
  | "int16"
  | "uint16"
  | "int32"
  | "uint32";

export type FeatureDtype = NumericTensorDtype | "binary" | "hex" | "json";

export type RepresentationClass =
  | "embedding"
  | "spectral_tensor"
  | "visual_representation"
  | "codec_tokens"
  | "binary_code"
  | "symbolic_stream"
  | "spatial_stream"
  | "structured_json";

export type FeatureReconstructability =
  | "non_invertible_summary"
  | "low_res_spectral"
  | "reconstructable_spectral"
  | "invertible_codec_tokens"
  | "unknown";

export type FeatureSourceKind = "media" | "representation" | "layer" | "synthetic" | "external";

export interface TensorQuantization {
  scale: number;
  zero_point?: number;
  min_value?: number;
  max_value?: number;
  unit?: string;
}

export interface TensorDescriptor {
  shape: number[];
  axes?: string[];
  layout?: "c_contiguous_le";
  quantization?: TensorQuantization;
}

export type SpectralTransform =
  | "stft"
  | "mel"
  | "log_mel"
  | "cqt"
  | "nsgt"
  | "chroma"
  | "mfcc"
  | "bark"
  | "erb"
  | "scattering"
  | "f0_contour"
  | "envelope"
  | "other";

export type SpectralFreqScale = "linear" | "mel" | "log" | "bark" | "erb" | "chroma" | "other";

export interface SpectralDescriptor {
  transform: SpectralTransform;
  sample_rate_hz: number;
  window_samples?: number;
  hop_samples?: number;
  n_fft?: number;
  n_bins?: number;
  bands_hz?: number[];
  freq_scale?: SpectralFreqScale;
  fmin_hz?: number;
  fmax_hz?: number;
  phase_preserved?: boolean;
  losses?: string[];
}

export type VisualKind =
  | "spectrogram_tile"
  | "waveform"
  | "phase_scope"
  | "spatial_map"
  | "score_graphic"
  | "other";

export interface VisualDescriptor {
  visual_kind: VisualKind;
  width_px?: number;
  height_px?: number;
  dpi?: number;
  color_map?: string;
  static_svg_verified?: boolean;
  time_axis_ms?: [number, number];
  freq_axis_hz?: [number, number];
}

export type CodecLatentKind = "discrete_rvq" | "discrete_fsq" | "continuous_latent" | "other";

export interface CodecSpaceDescriptor {
  codec_id: string;
  weights_sha256?: Sha256Hex;
  frame_rate_hz: number;
  n_codebooks: number;
  active_codebooks?: number[];
  latent_kind?: CodecLatentKind;
  decoder_available_publicly: boolean;
}

export interface BinaryCodeBitfield {
  name: string;
  bit_offset: number;
  bit_width: number;
  interpretation?: string;
}

export interface BinaryCodeDescriptor {
  grammar_id: string;
  grammar_sha256?: Sha256Hex;
  encoding: "raw_binary" | "hex_utf8";
  record_stride_bytes?: number;
  executable: false;
  bitfield_layout?: BinaryCodeBitfield[];
}

export type SymbolicNotation =
  | "midi"
  | "mpe"
  | "osc"
  | "musicxml"
  | "morse"
  | "text_score"
  | "other";

export type SymbolicTimeUnit = "ticks" | "media_offset_ms" | "beats" | "unanchored";

export interface SymbolicDescriptor {
  notation: SymbolicNotation;
  time_unit: SymbolicTimeUnit;
  ppq?: number;
  tempo_bpm?: number;
}

export type SpatialFormat =
  | "ambisonics_foa"
  | "ambisonics_hoa"
  | "adm_bs2076"
  | "doa_trajectory"
  | "scene_graph"
  | "other";

export type SpatialCoordinateFrame =
  | "acn_sn3d"
  | "fuma"
  | "cartesian_xyz"
  | "spherical_az_el_r"
  | "listener_head"
  | "other";

export interface SpatialDescriptor {
  format: SpatialFormat;
  coordinate_frame: SpatialCoordinateFrame;
  order?: number;
  channel_count?: number;
}

export type ReidentificationRisk = "high" | "medium" | "low" | "unknown";

export interface FeatureRef {
  sha256: Sha256Hex;
  mime: string;
  kind: string;
  path?: string;
  dtype?: FeatureDtype;
  representation_class?: RepresentationClass;
  reconstructability?: FeatureReconstructability;
  source_media_ref?: MediaRefId;
  source_media_sha256?: Sha256Hex;
  source_kind?: FeatureSourceKind;
  embedding_space?: EmbeddingSpace;
  tensor?: TensorDescriptor;
  spectral?: SpectralDescriptor;
  visual?: VisualDescriptor;
  codec_space?: CodecSpaceDescriptor;
  binary_code?: BinaryCodeDescriptor;
  symbolic?: SymbolicDescriptor;
  spatial?: SpatialDescriptor;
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

export type TierCategory =
  | "signal_measurement"
  | "spectral_morphology"
  | "temporal_rhythm"
  | "pitch_harmony"
  | "source_causality"
  | "voice_speech"
  | "spatial_field"
  | "affect_embodiment"
  | "mediation_apparatus"
  | "ecology_context"
  | "semantic_symbolic"
  | "aesthetic_evaluation"
  | "memory_lineage"
  | "governance_absence"
  | "undetermined_limits"
  | "other";

export interface TierEvent {
  label: string;
  start_ms?: number;
  end_ms?: number;
  start_sample?: number;
  end_sample?: number;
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
  category?: TierCategory;
  submode?: string;
  auditory_scale?: AuditoryScale;
  feature_ref_sha256?: Sha256Hex;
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

export type SampleFormat = "pcm_int" | "ieee_float" | "compressed" | "other";
export type ClockSource =
  | "internal_rtc"
  | "ntp"
  | "gps_pps"
  | "smpte_ltc"
  | "wordclock"
  | "unverified"
  | "other";

export interface CaptureApparatus {
  device?: string;
  microphones?: string[];
  software?: string;
  sample_rate_hz?: number;
  channels?: number;
  bit_depth?: number;
  sample_format?: SampleFormat;
  clock_source?: ClockSource;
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

export type TimeBasis = "media_offset_ms" | "media_sample" | "utc_iso" | "unanchored";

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
  must_include_undetermined?: boolean;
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

export type ApparatusSubstrate =
  | "human_cochlear"
  | "human_embodied"
  | "dsp_deterministic"
  | "neural_audio_model"
  | "multimodal_llm"
  | "hardware_sensor"
  | "hybrid_ensemble"
  | "other";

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
  substrate?: ApparatusSubstrate;
  known_blind_spots?: string[];
  notes?: string;
}

export type ModeFrameFamily =
  | "perceptual_morphological"
  | "signal_material_machine"
  | "semantic_vocal_symbolic"
  | "ecological_mediated_lineage"
  | "critical_evidentiary_sovereign";

export type ModeFrameRole =
  | "solo"
  | "primary"
  | "secondary"
  | "corrective"
  | "comparative"
  | "archival"
  | "governance"
  | "other";

export type CausalSituation =
  | "visualized_identified"
  | "acousmatic_contextual"
  | "acousmatic_unidentified"
  | "causal_vagueness";

export interface ModeFrame {
  family: ModeFrameFamily;
  mode_id?: string;
  submodes?: string[];
  role?: ModeFrameRole;
  causal_situation?: CausalSituation;
  tradition?: string;
  skill_ref?: string;
}

export type SonicRegister =
  | "acoustic_direct"
  | "electroacoustic_mediated"
  | "acousmatic"
  | "machine_signal"
  | "symbolic_inscribed"
  | "hybrid"
  | "other";

export type ClockDomain =
  | "utc_wall"
  | "media_sample"
  | "audio_buffer"
  | "musical_beat"
  | "ecological_cycle"
  | "session_relative"
  | "unanchored"
  | "other";

export type EvidenceLevel =
  | "direct_perceptual"
  | "instrument_measured"
  | "model_inferred"
  | "second_order_report"
  | "contested"
  | "undetermined";

export interface ObservationLayer extends LayerBase {
  kind: "observation";
  listener: Actor;
  time_basis: TimeBasis;
  media_ref?: MediaRefId;
  apparatus?: ObservationApparatus;
  listening_mode?: string;
  reading_convention?: ReadingConvention;
  orientation_sha256?: Sha256Hex;
  policy_layer_ids?: Sha256Ref[];
  mode_frame?: ModeFrame;
  sonic_register?: SonicRegister;
  auditory_scales?: AuditoryScale[];
  clock_domain?: ClockDomain;
  evidence_level?: EvidenceLevel;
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
  policy_layer_ids?: Sha256Ref[];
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

export interface RedactedRangeMs {
  start_ms: number;
  end_ms: number;
  absence_kind: AbsenceKind;
  attributed_to: string;
  reason?: string;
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
  policy_layer_ids?: Sha256Ref[];
  preserves_timeline_of?: MediaRefId;
  redacted_ranges_ms?: RedactedRangeMs[];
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
  | "policy_ref"
  | "refusal"
  | "media_release"
  | "projection_receipt"
  | "snapshot_attestation"
  | "route_decision";

export type RuleOutcomeStatus =
  | "enforced"
  | "passed"
  | "screened_negative"
  | "refused"
  | "withheld"
  | "waived"
  | "not_applicable";

export interface RuleOutcome {
  rule_id: string;
  outcome: RuleOutcomeStatus;
  control_id?: string;
  gate?: string;
  target_media_ids?: MediaRefId[];
}

export type RouteDecisionOutcome =
  | "proceed"
  | "pause"
  | "defer"
  | "abstain"
  | "refuse"
  | "withhold"
  | "forget"
  | "do_not_act";

export interface GovernanceLayer extends LayerBase {
  kind: "governance";
  subtype: GovernanceSubtype;
  authority: string;
  policy_id?: string;
  policy_sha256?: Sha256Hex;
  policy_profile_sha256?: Sha256Hex;
  policy_grammar?: string;
  commitment_count?: number;
  supersedes_policy_layer_id?: Sha256Ref;
  rule_outcomes?: RuleOutcome[];
  policy_layer_id?: Sha256Ref;
  gate?: string;
  control_ids?: string[];
  outcome?: RouteDecisionOutcome;
  subject?: string;
  mode_chain?: string[];
  claim_permissions?: ClaimPermissions;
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

export interface RouteDecisionLayer extends GovernanceLayer {
  subtype: "route_decision";
  gate: string;
  outcome: RouteDecisionOutcome;
  subject: string;
  reason: string;
  content_included: false;
}

export interface ForgettingLayer extends LayerBase {
  kind: "forgetting";
  scope?: "store" | "encounter";
  pruned_layer_ids: Sha256Ref[];
  pruned_media_sha256: Sha256Hex[];
  pruned_disclosure_ids: Sha256Ref[];
  pruned_feature_sha256?: Sha256Hex[];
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
  | "location"
  | "identity"
  | "private_note"
  | "policy_prose"
  | "ungranted_summary"
  | "biometric"
  | "transcript"
  | "policy_constraints"
  | "other";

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

export type TimestampStandard = "rfc3161" | "sigstore_bundle" | "opentimestamps" | "other";

export interface SignatureTimestamp {
  standard: TimestampStandard;
  digest_alg: "sha256";
  target: "layer" | "signature";
  token_b64: string;
  tsa_uri?: string;
}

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
  timestamps?: SignatureTimestamp[];
  ext?: ExtMap;
}

// --- Policy profile (auditum.policy/1) ---

export interface PolicyCommitmentSpan {
  start_byte: number;
  end_byte: number;
  sha256: Sha256Hex;
}

export type ForbiddenExtraction =
  | "speech_transcript"
  | "speaker_identity"
  | "speaker_biometrics"
  | "affect"
  | "song_identity"
  | "exact_location"
  | "raw_events"
  | "spectral_detail"
  | "untyped_prose"
  | "inline_audio";

export interface QuietHoursWindow {
  start_hour: number;
  end_hour: number;
  start_minute?: number;
  end_minute?: number;
}

export interface PolicyConstraints {
  listening_modes?: {
    allow?: string[];
    deny?: string[];
  };
  claim_permissions?: ClaimPermissions;
  forbidden_extractions?: ForbiddenExtraction[];
  denied_tier_names?: string[];
  media_policy?: {
    allowed_statuses?: MediaStatus[];
    max_window_ms?: number;
    quiet_hours_utc?: QuietHoursWindow[];
    require_speech_free?: boolean;
    require_media_binding?: boolean;
    forbid_audio_previews?: boolean;
  };
  feature_policy?: {
    max_reidentification_risk?: ReidentificationRisk;
    denied_feature_kinds?: string[];
    max_embedding_dimensions?: number;
    allowed_embedding_spaces_sha256?: Sha256Hex[];
    forbid_reconstructable_features?: boolean;
    allow_low_res_spectral?: boolean;
  };
  redaction_policy?: {
    forbid_public_prose?: boolean;
    isolate_categories?: DisclosureCategory[];
    location_coarsening_km?: number;
    allowed_projections?: Projection[];
    allowed_audiences?: string[];
    denied_audiences?: string[];
  };
  opacity_and_silence?: {
    forbid_policy_prose_in_public_layers?: boolean;
    coded_silence_default_outcome?: Exclude<RouteDecisionOutcome, "proceed">;
    require_attributed_refusal?: boolean;
    require_coded_silence_on_violation?: boolean;
    forbid_silent_omission?: boolean;
    require_policy_layer_binding?: boolean;
  };
  custody_policy?: {
    require_signed_governance?: boolean;
    require_signed_observations?: boolean;
    require_snapshot_attestation?: boolean;
    require_timestamps?: boolean;
  };
}

export interface CompiledPolicy {
  schema: "auditum.policy/1";
  policy_id: string;
  policy_version?: string;
  source_grammar?: string;
  source_document_sha256: Sha256Hex;
  commitment_spans?: PolicyCommitmentSpan[];
  constraints: PolicyConstraints;
  ext?: ExtMap;
}

export interface CompiledPolicyResult {
  policy: CompiledPolicy;
  policy_id: string;
  source_document_sha256: Sha256Hex;
  policy_profile_sha256: Sha256Hex;
}

export interface PolicyViolation {
  code: "AUDITUM_E_POLICY_VIOLATION";
  policy_id: string;
  rule: string;
  message: string;
  layer_id?: Sha256Ref;
}

export interface CheckedPolicySummary {
  policy_id: string;
  source_document_sha256: Sha256Hex;
  policy_profile_sha256: Sha256Hex;
  mode: "external" | "disclosure";
}

export interface UnverifiedExternalPolicy {
  layer_id: Sha256Ref;
  policy_id: string;
  policy_sha256: Sha256Hex;
}

export type PolicyConformanceStatus =
  | "conformant"
  | "non_conformant"
  | "partial"
  | "unverified_external_policy"
  | "none";

export interface PolicyConformanceReport {
  status: PolicyConformanceStatus;
  policy_count: number;
  checked_policies: CheckedPolicySummary[];
  violations: PolicyViolation[];
  unverified_external_policies: UnverifiedExternalPolicy[];
}

// --- Acoulogy Tier 2 Extension (auditum.acoulogy/1) ---

export type AcoulogyClockDomain =
  | "utc_wall"
  | "media_sample"
  | "audio_buffer"
  | "musical_beat"
  | "ecological_cycle"
  | "session_relative"
  | "other";

export interface AcoulogyClock {
  clock_id: string;
  domain: AcoulogyClockDomain;
  rate_hz?: number;
  resolution_ms?: number;
  source?: string;
  drift_note?: string;
}

export type AcoulogyApertureKind =
  | "frequency_band"
  | "temporal_window"
  | "spatial_sector"
  | "dynamic_range"
  | "symbolic_filter"
  | "other";

export interface AcoulogyAperture {
  aperture_id?: string;
  kind: AcoulogyApertureKind;
  range_hz?: [number, number];
  window_ms?: [number, number];
  dynamic_range_db?: [number, number];
  description?: string;
  blind_spots?: string[];
}

export interface AcoulogyMediations {
  transduction?: string;
  encoding_compression?: string;
  segmentation_windowing?: string;
  representation_projection?: string;
  interface_playback?: string;
  institutional_governance?: string;
}

export type AcoulogyRiskLevel = "none" | "low" | "medium" | "high" | "unknown";

export interface AcoulogyRiskAssessment {
  level: AcoulogyRiskLevel;
  note?: string;
}

export interface AcoulogyRisks {
  causal_overreach?: AcoulogyRiskAssessment;
  vococentrism?: AcoulogyRiskAssessment;
  anthropocentrism?: AcoulogyRiskAssessment;
  false_consensus?: AcoulogyRiskAssessment;
  reidentification_privacy?: AcoulogyRiskAssessment;
  machinic_hallucination?: AcoulogyRiskAssessment;
}

export interface AcoulogyAlternativeReading {
  reading_id?: string;
  summary: string;
  basis?: ClaimBasis;
  mode_id?: string;
  confidence?: number;
  layer_id?: Sha256Ref;
}

export type AcoulogyMass =
  | "tonic"
  | "complex"
  | "variable"
  | "nodal"
  | "noise"
  | "hybrid"
  | "undetermined";

export interface AcoulogyMorphology {
  mass?: AcoulogyMass;
  dynamic_profile?: string;
  harmonic_timbre?: string;
  grain?: string;
  allure?: string;
  motion_growth?: string;
  spectral_space?: string;
  onset_continuant_termination?: {
    onset?: string;
    continuant?: string;
    termination?: string;
  };
  notes?: string;
}

export interface AcoulogyFigurative {
  present?: boolean;
  figure_ground?: string;
  rhetorical_codes?: string[];
  visual_association?: string;
  notes?: string;
}

export interface AcoulogyErgoAuditory {
  feedback_loop?: boolean;
  coupled_action?: string;
  instrument_body_link?: string;
  latency_ms?: number;
  notes?: string;
}

export type AcoulogyInfluenceRelation =
  | "informed_by"
  | "critiqued_by"
  | "calibrated_by"
  | "re_listened_by"
  | "routed_to"
  | "other";

export interface AcoulogyInfluenceEdge {
  from_layer_id: Sha256Ref;
  to_layer_id: Sha256Ref;
  relation: AcoulogyInfluenceRelation;
  note?: string;
}

export interface AcoulogyEnsemble {
  kind: "plural_listening" | "ear_swarm";
  participant_layer_ids: Sha256Ref[];
  influence_edges?: AcoulogyInfluenceEdge[];
  permissions_preserved: boolean;
  disagreements_preserved: boolean;
  dissolution_rule?: string;
}

export interface AcoulogyCrossScaleRelation {
  from_scale: AuditoryScale;
  to_scale: AuditoryScale;
  relation: string;
  from_tier?: string;
  to_tier?: string;
  time_range_ms?: [number, number];
  note?: string;
}

export type AcoulogyHumanProjectionKind =
  | "audification"
  | "sonification"
  | "spectrogram_tile"
  | "waveform_plot"
  | "spatial_map"
  | "textual_gloss"
  | "other";

export interface AcoulogyHumanProjection {
  kind: AcoulogyHumanProjectionKind;
  source_feature_sha256?: Sha256Hex;
  transform_description: string;
  losses?: string[];
  not_direct_human_hearing?: true;
  note?: string;
}

export interface AcoulogyExtension {
  schema?: "auditum.acoulogy/1";
  clocks?: AcoulogyClock[];
  apertures?: AcoulogyAperture[];
  mediations?: AcoulogyMediations;
  risks?: AcoulogyRisks;
  alternative_readings?: AcoulogyAlternativeReading[];
  morphology?: AcoulogyMorphology;
  figurative?: AcoulogyFigurative;
  ergo_auditory?: AcoulogyErgoAuditory;
  ensemble?: AcoulogyEnsemble;
  cross_scale_relations?: AcoulogyCrossScaleRelation[];
  human_projections?: AcoulogyHumanProjection[];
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
  prunedFeatureSha256?: Set<Sha256Hex>;
  policyConformance?: PolicyConformanceReport;
}

export type VerificationReport = VerificationResult;
