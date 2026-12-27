/**
 * Normative Auditum Record (auditum/1) diagnostic error codes and error type.
 * Codes align with conformance/matrix.json, spec/auditum-1.0-draft.md, and SECURITY.md.
 */

export const AUDITUM_ERRORS = {
  // Conformance matrix negative vectors (neg-01 .. neg-10)
  MIMETYPE_COMPRESSED: "AUDITUM_E_MIMETYPE_COMPRESSED",
  MIMETYPE_EXTRA_FIELD: "AUDITUM_E_MIMETYPE_EXTRA_FIELD",
  NON_CANONICAL_JCS: "AUDITUM_E_NON_CANONICAL_JCS",
  DIGEST_MISMATCH: "AUDITUM_E_DIGEST_MISMATCH",
  MISSING_PARENT: "AUDITUM_E_MISSING_PARENT",
  INVALID_SIGNATURE: "AUDITUM_E_INVALID_SIGNATURE",
  UNSAFE_PATH: "AUDITUM_E_UNSAFE_PATH",
  UNDECLARED_ENTRY: "AUDITUM_E_UNDECLARED_ENTRY",
  EPHEMERAL_MEDIA_EXPORT: "AUDITUM_E_EPHEMERAL_MEDIA_EXPORT",
  MISSING_MEDIA_RELEASE: "AUDITUM_E_MISSING_MEDIA_RELEASE",

  // Additional container, schema, and Tier 0/1 semantic diagnostics
  INVALID_ZIP: "AUDITUM_E_INVALID_ZIP",
  MIMETYPE_MISSING: "AUDITUM_E_MIMETYPE_MISSING",
  UNSUPPORTED_COMPRESSION: "AUDITUM_E_UNSUPPORTED_COMPRESSION",
  ENCRYPTED_ENTRY: "AUDITUM_E_ENCRYPTED_ENTRY",
  SYMLINK_ENTRY: "AUDITUM_E_SYMLINK_ENTRY",
  DUPLICATE_ENTRY: "AUDITUM_E_DUPLICATE_ENTRY",
  LIMIT_EXCEEDED: "AUDITUM_E_LIMIT_EXCEEDED",
  INVALID_MANIFEST: "AUDITUM_E_INVALID_MANIFEST",
  MISSING_ENTRY: "AUDITUM_E_MISSING_ENTRY",
  UNSUPPORTED_PROFILE: "AUDITUM_E_UNSUPPORTED_PROFILE",
  INVALID_LAYER: "AUDITUM_E_INVALID_LAYER",
  CONTENT_INCLUDED: "AUDITUM_E_CONTENT_INCLUDED",
  INVALID_DISCLOSURE: "AUDITUM_E_INVALID_DISCLOSURE",
  INVALID_MEDIA: "AUDITUM_E_INVALID_MEDIA",
  MEDIA_NOT_FOUND: "AUDITUM_E_MEDIA_NOT_FOUND",
  JCS_ERROR: "AUDITUM_E_JCS_ERROR",
} as const;

export type AuditumErrorCode = (typeof AUDITUM_ERRORS)[keyof typeof AUDITUM_ERRORS];

export interface VerificationDiagnostic {
  code: AuditumErrorCode;
  message: string;
  path?: string;
  details?: Record<string, unknown>;
}

export class AuditumError extends Error {
  readonly code: AuditumErrorCode;
  readonly path?: string;
  readonly details?: Record<string, unknown>;

  constructor(
    code: AuditumErrorCode,
    message: string,
    options?: { path?: string; details?: Record<string, unknown>; cause?: unknown },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "AuditumError";
    this.code = code;
    this.path = options?.path;
    this.details = options?.details;
  }

  toDiagnostic(): VerificationDiagnostic {
    const diag: VerificationDiagnostic = {
      code: this.code,
      message: this.message,
    };
    if (this.path !== undefined) {
      diag.path = this.path;
    }
    if (this.details !== undefined) {
      diag.details = this.details;
    }
    return diag;
  }
}
