import { AUDITUM_ERRORS as E, AuditumError, type AuditumErrorCode } from "./errors.ts";
import { validate } from "./schema.ts";
import type { AuditumManifest, MediaEntry, ParserLimits, ZipEntryRecord } from "./types.ts";
import { validateArchivePath, sortCanonicalArchivePaths, getCanonicalSectionRank } from "./zip.ts";

export const SUPPORTED_PROFILES = [
  "auditum.core/1",
  "auditum.governance/1",
  "auditum.acoulogy/1",
] as const;

export function requireValid(
  ok: unknown,
  code: AuditumErrorCode,
  message: string,
  path?: string,
): asserts ok {
  if (!ok) throw new AuditumError(code, message, { path });
}

export function safeResolver(uri: string, digest?: string) {
  if (digest && uri === "cas:sha256:" + digest) return true;
  const match =
    /^https:\/\/(\[[a-fA-F0-9:.]+\]|[a-zA-Z0-9.-]+)(?::([0-9]+))?(?:[/?](?:[a-zA-Z0-9._~:/?@!$&'()*+,;=-]|%[a-fA-F0-9]{2})*)?$/.exec(
      uri,
    );
  if (!match || (match[2] !== undefined && !(Number(match[2]) >= 1 && Number(match[2]) <= 65535)))
    return false;
  const host = match[1]!.toLowerCase();
  if (host.startsWith("[")) {
    let normalized;
    try {
      normalized = new URL(uri).hostname.slice(1, -1);
    } catch {
      return false;
    }
    const [a, b] = normalized.split(":", 2).map((x) => parseInt(x || "0", 16));
    return (
      a! >= 0x2000 &&
      a! < 0x4000 &&
      a !== 0x2002 &&
      !(a === 0x2001 && (b! < 0x200 || b === 0xdb8)) &&
      !(a === 0x3fff && b! < 0x1000)
    );
  }
  const parts = host.split(".");
  if (
    parts.length === 4 &&
    parts.every((x) => /^(?:0|[1-9][0-9]{0,2})$/.test(x) && Number(x) <= 255)
  ) {
    const [a, b, c] = parts.map(Number) as [number, number, number, number];
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && [0, 2].includes(c)) || (b === 88 && c === 99))) ||
      (a === 198 && ([18, 19].includes(b) || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    );
  }
  return (
    parts.length >= 2 &&
    !/^(?:[0-9]+|0x[0-9a-f]+)$/.test(parts.at(-1)!) &&
    !/(?:^|\.)(?:localhost|local|localdomain|internal|lan|home\.arpa)$/.test(host) &&
    parts.every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))
  );
}
const TOKEN_RE = /[^\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+/g;
const FILE_REF_RE = /(?:^|[^a-z0-9_])file:/i;
const RESTRICTED_SCHEME_RE =
  /(?:^|[^a-z0-9_+.-])(?!(?:urn|doi|did):)[a-z][a-z0-9+.-]*:[^\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]/i;
const LOCAL_RE =
  /\\|(?:^|[^a-z0-9_/])(?:~[^\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>()[\]{}/:]*\/|\.\.?\/|file:)|(?:^|[^a-z0-9_/+.-])[a-z]:[^\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>:]|(?:^|[^a-z0-9_:/])\/|:\/(?!\/)/i;
const URI_RE =
  /(?<![a-z0-9_])(?:[a-z][a-z0-9+.-]*:\/\/|cas:)[^\x00-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"'<>]+/gi;

function decodeAsciiPct(s: string): string {
  return s.replace(/%([0-9a-f]{2})/gi, (m, hex: string) => {
    const code = parseInt(hex, 16);
    return code < 128 ? String.fromCharCode(code) : m;
  });
}

function safeStandaloneUri(uri: string): boolean {
  if (!(safeResolver(uri) || /^cas:sha256:[0-9a-f]{64}$/.test(uri))) return false;
  const decoded = decodeAsciiPct(uri);
  if (
    FILE_REF_RE.test(uri) ||
    FILE_REF_RE.test(decoded) ||
    uri.includes("\\") ||
    decoded.includes("\\") ||
    uri.slice(8).includes("://") ||
    decoded.slice(8).includes("://")
  )
    return false;
  return true;
}

export function unsafe(obj: unknown, restricted = false): boolean {
  if (typeof obj === "string") {
    // Mirror the ASCII identifier boundaries and Unicode separators in the Python codec.
    // Scrub only standalone whitespace-delimited validated safe resolvers before local-path
    // scanning so URL path segments like "/-/" or "O'Brien" pass without masking glued
    // local paths or embedded schemes.
    if (restricted && RESTRICTED_SCHEME_RE.test(obj)) return true;
    let badUri = false;
    const paths = obj.replace(TOKEN_RE, (tok) => {
      if (!restricted && (safeResolver(tok) || /^cas:sha256:[0-9a-f]{64}$/.test(tok))) {
        if (!safeStandaloneUri(tok)) {
          badUri = true;
          return tok;
        }
        return "URI";
      }
      return tok;
    });
    if (badUri || LOCAL_RE.test(paths)) return true;
    for (const uri of paths.match(URI_RE) ?? [])
      if (restricted || !safeStandaloneUri(uri)) return true;
    return (
      restricted && ["path", "resolvers", "resolver_uri", "url", "uri"].includes(obj.toLowerCase())
    );
  }
  return (
    !!obj &&
    typeof obj === "object" &&
    Object.entries(obj).some(([k, v]) => unsafe(k, restricted) || unsafe(v, restricted))
  );
}
export function checkIsolation(d: MediaEntry, digest: string | undefined, accessible: Set<string>) {
  if (d.status !== "embedded" && d.status !== "external" && digest)
    requireValid(
      !accessible.has(digest),
      d.status === "ephemeral_local" ? E.EPHEMERAL_MEDIA_EXPORT : E.INVALID_MEDIA,
      "Restricted payload accessible",
    );
}
export function validateManifest(
  value: unknown,
  records: Map<string, ZipEntryRecord> | undefined,
  limits: ParserLimits,
  supported?: Iterable<string>,
  paths?: Iterable<string>,
): AuditumManifest {
  const m = value as AuditumManifest,
    bad = E.INVALID_MANIFEST,
    med = E.INVALID_MEDIA;
  requireValid(m && Array.isArray(m.media), bad, "Expected media array");
  for (const d of m.media) {
    if (["ephemeral_local", "absent", "withheld"].includes(d?.status))
      requireValid(
        !unsafe(d, true),
        d.status === "ephemeral_local" ? E.EPHEMERAL_MEDIA_EXPORT : med,
        "Restricted descriptor carries locator",
      );
    validate(d, "manifest", med, undefined, "mediaEntry");
  }
  validate(m, "manifest", bad);
  const profiles = new Set(m.profiles),
    known = new Set<string>([...SUPPORTED_PROFILES, ...(supported ?? [])]);
  requireValid(
    m.required_profiles.every((x) => profiles.has(x)),
    bad,
    "Undeclared required profile",
  );
  requireValid(
    m.required_profiles.every((x) => known.has(x)),
    E.UNSUPPORTED_PROFILE,
    "Unsupported required profile",
  );
  const entries = m.entries;
  const names = new Set(paths ?? records?.keys());
  for (const path of names)
    requireValid(
      path === "mimetype" || path === "manifest.json" || Object.hasOwn(entries, path),
      E.UNDECLARED_ENTRY,
      "Undeclared path",
      path,
    );
  if (records) {
    const ordered = sortCanonicalArchivePaths(records.keys());
    requireValid(
      [...records.keys()].every((p, i) => p === ordered[i]),
      E.INVALID_ZIP,
      "Section order",
    );
  }
  const accessible = new Set<string>(),
    embedded = new Set<string>(),
    ids = new Set<string>();
  const mimes: Record<string, string> = {
    layer: "application/vnd.auditum.layer+json",
    summary: "text/markdown",
    disclosure: "application/json",
    signature: "application/json",
  };
  for (const [p, e] of Object.entries(entries)) {
    validateArchivePath(p, limits.maxPathBytes);
    requireValid(names.has(p), E.MISSING_ENTRY, "Missing entry", p);
    accessible.add(e.sha256);
    const sec = getCanonicalSectionRank(p);
    requireValid(
      e.role ===
        [
          "",
          "media",
          "feature",
          "preview",
          "disclosure",
          "layer",
          "signature",
          "extension",
          "summary",
        ][sec],
      bad,
      "Role mismatch",
      p,
    );
    if (sec === 7)
      requireValid(
        p.startsWith("extensions/") &&
          p.split("/").length >= 4 &&
          profiles.has(p.split("/").slice(1, 3).join("/")),
        bad,
        "Undeclared section",
        p,
      );
    if (sec === 3) requireValid(p.split("/").length === 2, bad, "Invalid preview", p);
    if (sec === 6)
      requireValid(
        /^signatures\/[0-9a-f]{64}\.[0-9a-f]{16}\.sig\.json$/.test(p),
        bad,
        "Invalid signature path",
        p,
      );
    if ([1, 2, 4, 5].includes(sec)) {
      requireValid(
        (sec < 4
          ? /^(media|features)\/sha256\/[0-9a-f]{64}\.[a-z0-9]{1,16}$/
          : /^(layers|disclosures)\/sha256\/[0-9a-f]{64}\.json$/
        ).test(p),
        bad,
        "Address syntax",
        p,
      );
      requireValid(
        p.split("/")[2]!.slice(0, 64) === e.sha256,
        E.DIGEST_MISMATCH,
        "Filename digest",
        p,
      );
    }
    if (mimes[e.role]) requireValid(e.media_type === mimes[e.role], bad, "MIME mismatch", p);
    const r = records?.get(p);
    if (e.compression !== undefined) {
      const method = e.compression === "deflate" ? 8 : 0;
      requireValid(
        ([2, 7].includes(sec) || method === ([1, 3].includes(sec) ? 0 : 8)) &&
          (!r || r.compressionMethod === method),
        E.UNSUPPORTED_COMPRESSION,
        "Compression claim",
        p,
      );
    }
    if (records) {
      requireValid(
        r && r.uncompressedSize === e.bytes,
        E.ENTRY_SIZE_MISMATCH,
        "Length mismatch",
        p,
      );
      requireValid(
        e.aligned_64 === undefined || r.aligned64 === e.aligned_64,
        bad,
        "Alignment mismatch",
        p,
      );
    }
  }
  requireValid(
    Object.values(entries).some((e) => e.role === "layer"),
    bad,
    "Missing layer",
  );
  for (const d of m.media) {
    requireValid(!ids.has(d.id), med, "Duplicate media ID");
    ids.add(d.id);
    requireValid(
      Object.keys(d.ext ?? {}).every((x) => profiles.has(x)),
      bad,
      "Undeclared media profile",
    );
    const resolvers = d.status === "external" ? d.resolvers : [];
    for (const uri of [
      ...resolvers,
      ...(d.soft_bindings ?? []).flatMap((b) => (b.resolver_uri ? [b.resolver_uri] : [])),
    ])
      requireValid(safeResolver(uri, d.sha256), med, "Unsafe resolver");
    if (d.status === "external") accessible.add(d.sha256);
    if (d.status === "embedded") {
      const e = entries[d.path];
      requireValid(
        e &&
          e.role === "media" &&
          e.sha256 === d.sha256 &&
          e.bytes === d.bytes &&
          e.media_type === d.mime,
        med,
        "Descriptor mismatch",
      );
      embedded.add(d.path);
    }
  }
  for (const d of m.media) checkIsolation(d, d.sha256, accessible);
  requireValid(
    Object.keys(entries).every((p) => !p.startsWith("media/") || embedded.has(p)),
    med,
    "Unclaimed media",
  );
  const external = m.media.some((d) => d.status === "external");
  if (m.projection === "thin")
    requireValid(external && !embedded.size, med, "Invalid thin projection");
  if (m.projection === "absent")
    requireValid(
      !external &&
        !embedded.size &&
        !Object.values(entries).some(
          (e) =>
            ["disclosure", "preview"].includes(e.role) ||
            e.media_type.toLowerCase().startsWith("audio/"),
        ),
      med,
      "Forbidden absent artifact",
    );
  return m;
}
