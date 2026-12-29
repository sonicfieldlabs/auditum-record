/** Offline verification and separate host authorization. */
import {
  computeEd25519KeyFingerprint,
  decodeBase64Url,
  decodeEd25519PublicKey,
  encodeBase64Url,
  verifyEd25519DetachedSignature,
} from "./crypto.ts";
import { AUDITUM_ERRORS as E, AuditumError, type VerificationDiagnostic } from "./errors.ts";
import { bytesEqual, sha256Hex, verifyCanonicalJcsBytes } from "./jcs.ts";
import {
  type ArchiveInput,
  AUDITUM_MIMETYPE,
  checkLogicalLimits,
  defaultCompressionForPath,
  readZipArchive,
  resolveLimits,
  validateArchivePath,
  deflateRaw,
  getCanonicalSectionRank,
} from "./zip.ts";
import type {
  AuditumDisclosure,
  AuditumLayer,
  AuditumSignature,
  ParserLimits,
  PolicyConformanceReport,
  Sha256Ref,
  VerificationResult,
  VerifiedSignatureInfo,
  ZipEntryRecord,
} from "./types.ts";
import { validateManifest, requireValid as check } from "./manifest.ts";
import { validate } from "./schema.ts";
import { authorize, checkGraph, type HostEvidence, type ExportContext } from "./graph.ts";
import { renderAuditumMarkdown } from "./markdown.ts";
import { evaluatePolicyConformance, type PolicyInput } from "./policy.ts";

export interface VerifyOptions extends HostEvidence {
  limits?: Partial<ParserLimits>;
  supportedProfiles?: Iterable<string>;
  verifySignatures?: boolean;
  policies?: readonly PolicyInput[];
}
export interface VerifyEntriesOptions extends VerifyOptions {
  zipRecords?: Map<string, ZipEntryRecord>;
  entryOrder?: string[];
}

function failed(err: unknown): VerificationResult {
  const issue =
    err instanceof AuditumError
      ? err
      : new AuditumError(E.INVALID_ZIP, err instanceof Error ? err.message : "Invalid archive");
  return {
    valid: false,
    errors: [issue.toDiagnostic()],
    warnings: [],
    assurance: issue.code === E.CRYPTO_UNAVAILABLE ? "unavailable" : "incomplete",
  };
}
export async function verifyAuditumBytes(
  input: ArchiveInput,
  options?: VerifyOptions,
): Promise<VerificationResult> {
  try {
    const parsed = await readZipArchive(input, options?.limits);
    return verifyAuditumEntries(parsed.entries, {
      ...options,
      zipRecords: parsed.records,
      entryOrder: parsed.entryOrder,
    });
  } catch (err) {
    return failed(err);
  }
}
export async function verifyAuditumEntries(
  entries: Map<string, Uint8Array>,
  options?: VerifyEntriesOptions,
): Promise<VerificationResult> {
  try {
    const limits = resolveLimits(options?.limits),
      warnings: VerificationDiagnostic[] = [];
    check(entries.size <= limits.maxEntries, E.LIMIT_EXCEEDED, "Entry count");
    checkLogicalLimits(
      [...entries].map(([path, data]) => ({ path, data })),
      limits,
    );
    const records = options?.zipRecords;
    check(!records || records.size === entries.size, E.INVALID_ZIP, "Incomplete ZIP records");
    let directoryBytes = 0;
    for (const [p, b] of entries) {
      if (records) {
        const r = records.get(p);
        check(
          r &&
            r.path === p &&
            r.uncompressedSize === b.length &&
            r.dataEnd - r.dataStart === r.compressedSize &&
            Number.isSafeInteger(r.centralExtraLength) &&
            r.centralExtraLength >= 0 &&
            Number.isSafeInteger(r.archiveSize) &&
            r.archiveSize >= r.dataEnd,
          E.INVALID_ZIP,
          "Inconsistent ZIP records",
          p,
        );
        const section = getCanonicalSectionRank(p);
        check(
          (r.compressionMethod === 8 ||
            (r.compressionMethod === 0 && r.compressedSize === b.length)) &&
            (section === 2 ||
              section === 7 ||
              r.compressionMethod === (defaultCompressionForPath(p) === "stored" ? 0 : 8)),
          E.UNSUPPORTED_COMPRESSION,
          "Wrong section method",
          p,
        );
        check(
          r.archiveSize <= limits.maxMemoryBytes &&
            (!r.compressionMethod || b.length <= r.compressedSize * limits.maxDeflateRatio),
          E.LIMIT_EXCEEDED,
          "ZIP entry budget",
          p,
        );
        directoryBytes += r.centralExtraLength;
      }
      directoryBytes += 46 + new TextEncoder().encode(p).length;
      check(directoryBytes <= limits.maxDirectoryBytes, E.LIMIT_EXCEEDED, "Directory size");
      validateArchivePath(p, limits.maxPathBytes);
      for (let i = p.indexOf("/"); i >= 0; i = p.indexOf("/", i + 1))
        check(!entries.has(p.slice(0, i)), E.UNSAFE_PATH, "Path collision");
    }
    const enc = new TextEncoder(),
      mt = entries.get("mimetype");
    check(
      mt && bytesEqual(mt, enc.encode(AUDITUM_MIMETYPE)),
      E.MIMETYPE_MISSING,
      "Missing mimetype",
    );
    const raw = entries.get("manifest.json");
    check(raw, E.MANIFEST_MISSING, "Missing manifest");
    const parse = (b: Uint8Array, path: string) =>
      verifyCanonicalJcsBytes(b, { path, maxDepth: limits.maxJsonDepth }).value;
    const m = validateManifest(
      parse(raw, "manifest.json"),
      options?.zipRecords,
      limits,
      options?.supportedProfiles,
      entries.keys(),
    );
    const layers = new Map<Sha256Ref, AuditumLayer>(),
      disclosures = new Map<Sha256Ref, AuditumDisclosure>(),
      signatures: VerifiedSignatureInfo[] = [];
    let tail = 0;
    for (const [p, b] of entries) {
      const sec = getCanonicalSectionRank(p);
      const e = m.entries[p];
      if (!sec) continue;
      // A logical entry with no compression claim may be stored. A parsed ZIP
      // always uses the actual sizes checked above, never a recompression estimate.
      if (records) {
        if (sec >= 8) tail += records.get(p)!.compressedSize;
      } else if (e?.compression === "deflate" || [4, 5, 6, 8, 9].includes(sec)) {
        const compressed = (await deflateRaw(b)).length;
        if (sec >= 8) tail += compressed;
        check(
          b.length <= compressed * limits.maxDeflateRatio,
          E.LIMIT_EXCEEDED,
          "Expansion ratio",
          p,
        );
      }
      if (!e) continue;
      check(b.length === e.bytes, E.ENTRY_SIZE_MISMATCH, "Byte length mismatch", p);
      check((await sha256Hex(b)) === e.sha256, E.DIGEST_MISMATCH, "Digest mismatch", p);
      const id: Sha256Ref = ("sha256:" + e.sha256) as Sha256Ref;
      if (e.role === "layer") {
        const layer = parse(b, p) as AuditumLayer;
        if (layer?.kind === "governance" || layer?.kind === "forgetting")
          check(
            layer.content_included === undefined || layer.content_included === false,
            E.CONTENT_INCLUDED,
            "Forbidden policy content",
            p,
          );
        validate(layer, "layer", E.INVALID_LAYER, p);
        layers.set(id, layer);
      }
      if (e.role === "disclosure") {
        const d = parse(b, p) as AuditumDisclosure;
        validate(d, "disclosure", E.INVALID_DISCLOSURE, p);
        disclosures.set(id, d);
      }
      if (e.role === "signature") {
        const signature = parse(b, p) as AuditumSignature;
        validate(signature, "signature", E.INVALID_SIGNATURE, p);
        signatures.push({ path: p, signature, valid: false });
      }
    }
    check(tail <= limits.maxTailCompressedBytes, E.TAIL_TOO_LARGE, "Tail too large");
    if (tail > 32768)
      warnings.push({ code: E.TAIL_TOO_LARGE, message: "Tail exceeds recommendation" });
    const { bound, current, ...graph } = await checkGraph(
      m,
      layers,
      disclosures,
      signatures.map((s) => s.signature),
      options,
      entries,
    );
    const verified = new Set<Sha256Ref>(),
      signed = new Set<string>(),
      trusted = new Set<string>();
    for (const info of signatures) {
      const { signature: s, path } = info,
        lid = s.target_layer_id,
        key = decodeEd25519PublicKey(s.public_key);
      check(
        layers.has(lid) &&
          path === "signatures/" + lid.slice(7) + "." + s.key_fingerprint + ".sig.json" &&
          decodeBase64Url(s.signature).length === 64 &&
          (await computeEd25519KeyFingerprint(key)) === s.key_fingerprint,
        E.INVALID_SIGNATURE,
        "Signature filename, key or target mismatch",
        path,
      );
      if (options?.verifySignatures === false) continue;
      info.valid = await verifyEd25519DetachedSignature(
        s,
        entries.get("layers/sha256/" + lid.slice(7) + ".json")!,
      );
      check(info.valid, E.INVALID_SIGNATURE, "Invalid signature", path);
      verified.add(lid);
      for (const mid of bound.get(lid) ?? []) {
        signed.add(mid);
        if (options?.trustedMediaKeys?.includes(encodeBase64Url(key))) trusted.add(mid);
      }
    }
    const summary = entries.get("AUDITUM.md");
    if (summary)
      check(
        bytesEqual(summary, enc.encode(renderAuditumMarkdown(m, layers))),
        E.MARKDOWN_INVALID,
        "Summary differs from canonical rendering",
      );
    const currentSnapshot = !!current && verified.has(current);
    const hasPolicyDisclosure = [...disclosures.values()].some(
      (d) => d.category === "policy_constraints",
    );
    const hasPolicyRef = [...layers.values()].some(
      (l) => l.kind === "governance" && l.subtype === "policy_ref",
    );
    let policyConformance: PolicyConformanceReport | undefined;
    if (options?.policies !== undefined || hasPolicyDisclosure || hasPolicyRef) {
      policyConformance = await evaluatePolicyConformance(
        m,
        layers,
        disclosures,
        signatures.map((s) => s.signature),
        {
          policies: options?.policies ?? [],
          verifiedTargets: verified,
          currentSnapshot,
        },
      );
      if (policyConformance.violations.length > 0) {
        return {
          valid: false,
          errors: policyConformance.violations.map((v) => ({
            code: E.POLICY_VIOLATION,
            message: v.message,
            ...(v.layer_id !== undefined ? { path: v.layer_id } : {}),
          })),
          warnings,
          manifest: m,
          layers,
          disclosures,
          signatures,
          ...graph,
          assurance:
            signatures.length && options?.verifySignatures === false ? "skipped" : "complete",
          verifiedTargets: [...verified].sort(),
          signedMedia: [...signed].sort(),
          authenticatedMedia: m.media
            .filter((d) => d.status === "embedded" && trusted.has(d.id))
            .map((d) => d.id)
            .sort(),
          currentSnapshot,
          policyConformance,
        };
      }
    }
    return {
      valid: true,
      errors: [],
      warnings,
      manifest: m,
      layers,
      disclosures,
      signatures,
      ...graph,
      assurance: signatures.length && options?.verifySignatures === false ? "skipped" : "complete",
      verifiedTargets: [...verified].sort(),
      signedMedia: [...signed].sort(),
      authenticatedMedia: m.media
        .filter((d) => d.status === "embedded" && trusted.has(d.id))
        .map((d) => d.id)
        .sort(),
      currentSnapshot,
      ...(policyConformance !== undefined ? { policyConformance } : {}),
    };
  } catch (err) {
    return failed(err);
  }
}
export async function authorizeExport(
  input: Uint8Array | ArrayBuffer | Map<string, Uint8Array>,
  ctx: ExportContext,
  options?: VerifyOptions,
) {
  const combinedPolicies: PolicyInput[] = [
    ...(options?.policies ?? []),
    ...(ctx.policies ?? []),
  ];
  const verifyOpts: VerifyOptions | undefined =
    combinedPolicies.length > 0
      ? { ...options, policies: combinedPolicies }
      : options;
  const result = await (input instanceof Map
    ? verifyAuditumEntries(input, verifyOpts)
    : verifyAuditumBytes(input, verifyOpts));
  if (!result.valid) {
    const issue = result.errors[0]!;
    throw new AuditumError(issue.code, issue.message, { path: issue.path });
  }
  const effectiveCtx: ExportContext =
    combinedPolicies.length > 0 ? { ...ctx, policies: combinedPolicies } : ctx;
  return authorize(result, effectiveCtx);
}
