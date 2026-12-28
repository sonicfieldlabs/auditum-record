import type { AuditumLayer, AuditumManifest, Sha256Ref } from "./types.ts";
import { canonicalizeJcs } from "./jcs.ts";
import { AuditumError, AUDITUM_ERRORS } from "./errors.ts";

export interface RenderMarkdownOptions {
  suppressProse?: boolean;
}
const rules = new Set([
  "no-untyped-prose",
  "suppress-free-text",
  "no-free-text",
  "structured-headers-only",
]);
export function hasProseSuppressionRule(layers: Iterable<AuditumLayer>): boolean {
  for (const l of layers)
    if (l.kind === "governance" && ["refusal", "policy_ref"].includes(l.subtype))
      for (const rule of l.rules_applied ?? [])
        if (
          rules.has(
            rule
              .replace(/^[\x09-\x0d ]+|[\x09-\x0d ]+$/g, "")
              .toLowerCase()
              .replaceAll("_", "-"),
          )
        )
          return true;
  return false;
}
function escape(s: string) {
  return (
    s.replace(/[\x00- \x7f-\x9f\u2028-\u202e\u2066-\u2069]+/g, " ").replace(/^ | $/g, "") ||
    "[empty]"
  ).replace(/[!-/:-@\[-\x60{-~]/g, "\\$&");
}
export function renderAuditumMarkdown(
  m: AuditumManifest,
  layers: Map<Sha256Ref, AuditumLayer>,
  options?: RenderMarkdownOptions,
): string {
  const suppressed = hasProseSuppressionRule(layers.values());
  if (options?.suppressProse && !suppressed)
    throw new AuditumError(AUDITUM_ERRORS.MARKDOWN_INVALID, "Record a suppression policy first");
  const header = {
    format: m.format,
    genesis_id: m.genesis_id,
    head_ids: [...m.head_ids].sort(),
    projection: m.projection,
    profiles: [...m.profiles].sort(),
    media_status: [...m.media]
      .sort((a, b) => (a.id < b.id ? -1 : 1))
      .map((d) => d.id + ":" + d.status),
  };
  const counts = new Map<string, number>();
  function add(k: string) {
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  for (const d of m.media) if ("absence_kind" in d && d.absence_kind) add(d.absence_kind);
  const prose: string[] = [];
  let subject = "";
  for (const id of [...layers.keys()].sort()) {
    const l = layers.get(id)!;
    if (l.kind === "encounter") {
      subject = "- Subject: " + escape(l.subject);
      if (l.media_absence) add(l.media_absence.absence_kind);
    }
    if (l.kind === "governance") {
      if (l.subtype === "refusal") add("refused");
      for (const a of [...(l.absences ?? []), ...(l.withheld ?? [])]) add(a.absence_kind);
    }
    if (l.kind === "observation" && l.summary)
      prose.push("- Observation " + id + ": " + escape(l.summary));
    if (l.kind === "annotation" && l.title)
      prose.push("- Annotation " + id + ": " + escape(l.title));
  }
  const lines = [
    "---",
    ...Object.entries(header).map(([k, v]) => k + ": " + canonicalizeJcs(v)),
    "---",
    "",
    "# Auditum Record",
    "",
    "- Layers: " + layers.size,
    "- Disclosures: " + Object.keys(m.entries).filter((p) => p.startsWith("disclosures/")).length,
    "- Prose: " + (suppressed ? "suppressed" : "permitted"),
  ];
  for (const label of ["Refused", "Not retained", "Unavailable", "Forgotten", "Non-audio"])
    lines.push("- " + label + ": " + (counts.get(label.toLowerCase().replace(/[ -]/g, "_")) ?? 0));
  if (!suppressed) {
    if (subject) lines.push(subject);
    lines.push(...prose);
  }
  return lines.join("\n") + "\n";
}
