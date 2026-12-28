/**
 * @auditum/core — Zero-dependency, zero-WASM browser-safe & Node-safe TypeScript
 * reference codec for Auditum Record (auditum/1).
 */

export { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
export type { AuditumErrorCode, VerificationDiagnostic } from "./errors.ts";

export {
  bytesEqual,
  bytesToHex,
  canonicalizeJcs,
  canonicalizeJcsBytes,
  checkJsonDepth,
  compareUtf16CodeUnits,
  sha256Hex,
  sha256Jcs,
  verifyCanonicalJcsBytes,
} from "./jcs.ts";
export type { JcsOptions } from "./jcs.ts";

export {
  computeEd25519KeyFingerprint,
  decodeBase64Url,
  decodeEd25519PublicKey,
  encodeBase64Url,
  generateEd25519KeyPair,
  importEd25519PrivateSeed,
  signLayerEd25519,
  verifyEd25519DetachedSignature,
} from "./crypto.ts";
export type { GeneratedEd25519KeyPair, SignLayerOptions } from "./crypto.ts";

export {
  AUDITUM_MIMETYPE,
  FIXED_DOS_DATE,
  FIXED_DOS_TIME,
  compareUtf8Bytes,
  crc32,
  deflateRaw,
  getCanonicalSectionRank,
  inflateRaw,
  locateMediaSlice,
  readZipArchive,
  sliceMediaBlob,
  sortCanonicalArchivePaths,
  validateArchivePath,
  verifyMimetypeHeader,
  writeZipArchive,
} from "./zip.ts";
export type {
  ArchiveInput,
  ParsedZipArchive,
  RandomAccessSource,
  ZipWriteEntry,
  ZipWriteOptions,
} from "./zip.ts";

export { authorizeExport, verifyAuditumBytes, verifyAuditumEntries } from "./verify.ts";
export type { TombstoneLedger, ExportContext, HostEvidence } from "./graph.ts";
export { snapshotDigest } from "./graph.ts";
export type { VerifyEntriesOptions, VerifyOptions } from "./verify.ts";

export { hasProseSuppressionRule, renderAuditumMarkdown } from "./markdown.ts";
export type { RenderMarkdownOptions } from "./markdown.ts";

export {
  buildAuditumEntries,
  computeDisclosureId,
  computeHeadIds,
  computeLayerId,
  packAuditum,
  projectAuditum,
  unpackAuditum,
} from "./project.ts";
export type {
  AuditumBundleInput,
  BinaryArtifactInput,
  PackOptions,
  ProjectOptions,
  ProjectResult,
  ProjectSigningConfig,
  UnpackOptions,
  UnpackedAuditum,
} from "./project.ts";

export {
  EMBEDDING_MIME,
  buildEmbeddingFeature,
  compareEmbeddings,
  cosineSimilarity,
  decodeEmbeddingF32,
  embeddingSpaceId,
  encodeEmbeddingF32,
  extractEmbeddings,
  extractEmbeddingsFromVerified,
  validateEmbeddingSpace,
} from "./embeddings.ts";
export type { BuiltEmbeddingFeature, ExtractedEmbedding } from "./embeddings.ts";

export {
  evaluateScoreAtTime,
  scoreDurationMs,
  validateCollection,
} from "./collections.ts";
export type {
  AbsentScoreCue,
  ActiveScoreCue,
  AuditumCollection,
  CollectionKind,
  CollectionMember,
  CollectionMemberStatus,
  CollectionMove,
  CollectionTie,
  ScoreAutomationLane,
  ScoreCue,
  ScoreEvaluation,
  ScoreTrack,
  ScoreTrackKind,
} from "./collections.ts";

export { createSidecar, exportSidecar, materializeSidecar, verifySidecarMedia } from "./sidecar.ts";
export type { CreateSidecarOptions, VerifiedSidecarMedia } from "./sidecar.ts";

export { DEFAULT_PARSER_LIMITS } from "./types.ts";
export type {
  AbsenceKind,
  AbsenceRecord,
  Actor,
  ActorType,
  AnnotationEvaluation,
  AnnotationLayer,
  AnnotationRelation,
  AnnotationType,
  ArchiveEntryMeta,
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  CaptureApparatus,
  ClaimBasis,
  ClaimPermissions,
  ConfidenceKind,
  CoreLayerKind,
  DerivationLayer,
  DerivationSoftware,
  DisclosureCategory,
  DisputeLayer,
  DisputeStatus,
  EmbeddedMediaEntry,
  EmbeddingMetric,
  EmbeddingSpace,
  EncounterEnvironment,
  EncounterLayer,
  EntryCompression,
  EntryRole,
  EphemeralLocalMediaEntry,
  ExtMap,
  ExtensionLayer,
  ExternalMediaEntry,
  FeatureDtype,
  FeatureRef,
  ForgettingLayer,
  GovernanceLayer,
  GovernanceSubtype,
  InputRendition,
  LayerBase,
  LegacyDigest,
  MediaBinding,
  MediaEntry,
  MediaEntryBase,
  MediaRefId,
  MediaRelease,
  MediaSlice,
  MediaStatus,
  ObservationApparatus,
  ObservationLayer,
  ObservationTier,
  ParserLimits,
  PassTelemetry,
  ProfileId,
  Projection,
  ReadingConvention,
  RedactionHint,
  ReidentificationRisk,
  RepresentationForm,
  Reversibility,
  Rfc3339Timestamp,
  Sha256Hex,
  Sha256Ref,
  SignaturePurpose,
  SoftBinding,
  TierEvent,
  TimeBasis,
  ValueStatus,
  VerificationResult,
  VerifiedSignatureInfo,
  WithheldOrAbsentMediaEntry,
  ZipEntryRecord,
} from "./types.ts";
