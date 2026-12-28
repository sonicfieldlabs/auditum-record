/** Present edges alone determine reachability, ancestry and current tips. */
import { AUDITUM_ERRORS as E } from "./errors.ts";
import { canonicalizeJcs, sha256Jcs } from "./jcs.ts";
import { requireValid as check, checkIsolation, unsafe } from "./manifest.ts";
import { instant, audience } from "./schema.ts";
import type {
  AuditumLayer,
  AuditumManifest,
  AuditumDisclosure,
  AuditumSignature,
  Sha256Ref,
  GovernanceLayer,
  VerificationResult,
} from "./types.ts";

type Layers = Map<Sha256Ref, AuditumLayer>;
export interface TombstoneLedger {
  genesisId: Sha256Ref;
  prunedLayerIds?: Iterable<Sha256Ref>;
  prunedMediaSha256?: Iterable<string>;
  prunedDisclosureIds?: Iterable<Sha256Ref>;
}
export interface HostEvidence {
  tombstoneLedger?: TombstoneLedger;
  approvedPruning?: { genesisId: Sha256Ref; receiptId: Sha256Ref; scope: "encounter" | "store" }[];
  trustedMediaKeys?: string[];
}
export interface ExportContext {
  destination_audience: string;
  evaluation_time: string;
  trusted_authorities?: string[];
  public_fields_reviewed: boolean;
  reviewed_profiles?: string[];
  policy_history_confirmed?: boolean;
  approved_receipts?: string[];
  rejected_receipts?: string[];
  approved_disclosure?: string[];
  approved_hints?: string[];
  approved_preview?: string[];
  non_audio_previews?: string[];
  approved_feature?: string[];
  approved_extension?: string[];
  approved_external?: string[];
  approved_absence_metadata?: string[];
}
const bad = E.INVALID_LAYER,
  disc = E.INVALID_DISCLOSURE,
  deny = E.MISSING_MEDIA_RELEASE,
  digest = E.DIGEST_MISMATCH;
export function heads(layers: Layers) {
  const tips = new Set(layers.keys());
  for (const l of layers.values()) for (const p of l.parent_ids) tips.delete(p);
  return [...tips].sort();
}
export function ancestors(layers: Layers, lid: Sha256Ref) {
  const stack = [...layers.get(lid)!.parent_ids],
    seen = new Set<Sha256Ref>();
  while (stack.length) {
    const p = stack.pop()!;
    if (!seen.has(p) && layers.has(p)) {
      seen.add(p);
      for (const k of layers.get(p)!.parent_ids) stack.push(k);
    }
  }
  return seen;
}
function checkCycles(layers: Layers) {
  const degree = new Map<Sha256Ref, number>(),
    children = new Map<Sha256Ref, Sha256Ref[]>(),
    queue: Sha256Ref[] = [];
  for (const [k, l] of layers) {
    let n = 0;
    for (const p of l.parent_ids)
      if (layers.has(p)) {
        n++;
        if (!children.has(p)) children.set(p, []);
        children.get(p)!.push(k);
      }
    if (!n) queue.push(k);
    degree.set(k, n);
  }
  for (const id of queue)
    for (const child of children.get(id) ?? []) {
      const n = degree.get(child)! - 1;
      degree.set(child, n);
      if (!n) queue.push(child);
    }
  check(queue.length === layers.size, E.CYCLE_DETECTED, "Layer cycle");
}
export async function snapshotDigest(m: AuditumManifest, parents: Sha256Ref[]) {
  return (
    await sha256Jcs({
      format: m.format,
      genesis_id: m.genesis_id,
      projection: m.projection,
      head_ids: [...parents].sort(),
      profiles: [...m.profiles].sort(),
      required_profiles: [...m.required_profiles].sort(),
      logical_ids: [...m.logical_ids].sort(),
      media: [...m.media].sort((a, b) => (a.id < b.id ? -1 : 1)),
    })
  ).sha256;
}
export async function checkGraph(
  m: AuditumManifest,
  layers: Layers,
  disclosures: Map<Sha256Ref, AuditumDisclosure>,
  signatures: AuditumSignature[],
  options?: HostEvidence,
) {
  checkCycles(layers);
  const media = new Map(m.media.map((d) => [d.id, d])),
    profiles = new Set(m.profiles);
  check(
    canonicalizeJcs([...m.head_ids].sort()) === canonicalizeJcs(heads(layers)),
    E.HEAD_INVALID,
    "Head set mismatch",
  );
  const ledger =
    options?.tombstoneLedger?.genesisId === m.genesis_id ? options.tombstoneLedger : undefined;
  const pl = new Set<Sha256Ref>(),
    pm = new Set<string>(),
    pd = new Set<Sha256Ref>();
  let pruning: NonNullable<VerificationResult["pruning"]> = "intact";
  const cuts = new Set<Sha256Ref>();
  let governed = !!(disclosures.size || signatures.length);
  for (const [id, l] of layers) {
    governed ||= l.kind === "governance" || l.kind === "forgetting" || !!l.disclosures?.length;
    if (l.kind !== "forgetting") continue;
    cuts.add(id);
    if (
      !options?.approvedPruning?.some(
        (a) =>
          a.genesisId === m.genesis_id &&
          a.receiptId === id &&
          a.scope === (l.scope ?? "encounter"),
      )
    )
      pruning = "declared_pruned";
    else if (pruning === "intact") pruning = "authorized_pruned";
    for (const k of l.pruned_layer_ids) pl.add(k);
    for (const k of l.pruned_media_sha256) pm.add(k);
    for (const k of l.pruned_disclosure_ids) pd.add(k);
  }
  // Always check resurrection against the union. Keep track of omissions explained
  // only by the ledger separately from matching in-bundle evidence.
  const ledgerLayers = new Set([...(ledger?.prunedLayerIds ?? [])].filter((k) => !pl.has(k)));
  const ledgerDisclosures = new Set(
    [...(ledger?.prunedDisclosureIds ?? [])].filter((k) => !pd.has(k)),
  );
  for (const k of ledgerLayers) pl.add(k);
  for (const k of ledger?.prunedMediaSha256 ?? []) pm.add(k);
  for (const k of ledgerDisclosures) pd.add(k);
  let registryDependent = ledgerLayers.has(m.genesis_id);
  const payloads = new Set(Object.values(m.entries).map((e) => e.sha256));
  const accessible = new Set(payloads);
  for (const d of m.media) if (d.status === "external") accessible.add(d.sha256);
  check(
    ![...pl].some((k) => layers.has(k)) &&
      ![...pd].some((k) => disclosures.has(k)) &&
      ![...pm].some((h) => accessible.has(h)),
    E.FORGETTING_INVALID,
    "Resurrection in encounter",
  );
  const genesis = [...layers].filter(([, l]) => l.kind === "encounter");
  check(
    pl.has(m.genesis_id)
      ? genesis.length === 0
      : genesis.length === 1 && genesis[0]![0] === m.genesis_id,
    E.GENESIS_INVALID,
    "Genesis mismatch",
  );
  for (const obj of [...layers.values(), ...disclosures.values(), ...signatures])
    check(
      Object.keys(obj.ext ?? {}).every((k) => profiles.has(k)),
      bad,
      "Undeclared extension",
    );
  check(
    !governed || profiles.has("auditum.governance/1"),
    E.INVALID_MANIFEST,
    "Governance profile required",
  );
  const refs = new Map<string, Set<Sha256Ref>>();
  function reference(s: string, id: Sha256Ref) {
    if (!refs.has(s)) refs.set(s, new Set());
    refs.get(s)!.add(id);
  }
  const features = new Map<string, string[]>(),
    used = new Set<string>(),
    bindings = new Map<string, string>(),
    bound = new Map<Sha256Ref, Set<string>>(),
    grants = new Set<string>(),
    receipts = new Map<Sha256Ref, GovernanceLayer>(),
    stripped = new Set<string>();
  for (const [p, e] of Object.entries(m.entries))
    if (e.role === "feature") {
      if (!features.has(e.sha256)) features.set(e.sha256, []);
      features.get(e.sha256)!.push(p);
    }
  for (const [id, l] of layers) {
    check(
      l.parent_ids.every((p) => layers.has(p) || pl.has(p)),
      E.MISSING_PARENT,
      "Missing parent",
    );
    registryDependent ||= l.parent_ids.some((k) => ledgerLayers.has(k));
    for (const d of l.disclosures ?? []) reference("disclosure:" + d, id);
    if (l.kind.includes("/"))
      check(
        m.profiles.some((k) => k.split("/")[0] === l.kind.split("/")[0]),
        bad,
        "Unknown extension domain",
      );
    const ids =
      l.kind === "encounter"
        ? (l.media_refs ?? [])
        : l.kind === "derivation"
          ? [...(l.input_media_refs ?? []), ...(l.output_media_refs ?? [])]
          : l.kind === "observation" && l.media_ref
            ? [l.media_ref]
            : [];
    check(
      ids.every((x) => media.has(x)),
      E.INVALID_MEDIA,
      "Unknown media reference",
    );
    if (l.kind === "annotation" || l.kind === "dispute") {
      registryDependent ||= l.target_layer_ids.some((k) => ledgerLayers.has(k));
      check(
        l.target_layer_ids.every((k) => layers.has(k) || pl.has(k)),
        bad,
        "Missing target",
      );
    }
    if (l.kind === "annotation") {
      for (const rel of l.relations ?? []) {
        if (rel.source_time_range_ms) {
          check(
            rel.source_time_range_ms[0]! <= rel.source_time_range_ms[1]!,
            bad,
            "Reversed relation range",
          );
        }
        if (rel.target_time_range_ms) {
          check(
            rel.target_time_range_ms[0]! <= rel.target_time_range_ms[1]!,
            bad,
            "Reversed relation range",
          );
        }
      }
    }
    if (l.kind === "derivation") {
      const condIds = l.conditioning_layer_ids ?? [];
      for (const cid of condIds) {
        check(cid !== id && (layers.has(cid) || pl.has(cid)), bad, "Invalid conditioning layer ref");
      }
      registryDependent ||= condIds.some((k) => ledgerLayers.has(k));
    }
    const range =
      l.kind === "dispute"
        ? l.time_range_ms
        : l.kind === "observation"
          ? l.apparatus?.aperture_hz
          : undefined;
    if (range) check(range[0]! <= range[1]!, bad, "Reversed endpoints");
    if (l.kind === "observation") {
      const cids = l.context_layer_ids ?? [];
      if (l.context_policy === "independent") {
        check(cids.length === 0, bad, "Independent observation must not declare context_layer_ids");
      } else if (l.context_policy === "informed") {
        check(cids.length > 0, bad, "Informed observation requires context_layer_ids");
      }
      for (const cid of cids) {
        check(cid !== id && (layers.has(cid) || pl.has(cid)), bad, "Invalid context layer ref");
      }
      registryDependent ||= cids.some((k) => ledgerLayers.has(k));
      const rids = l.report_of_layer_ids ?? [];
      for (const rid of rids) {
        check(rid !== id && (layers.has(rid) || pl.has(rid)), bad, "Invalid report_of_layer_ids ref");
      }
      registryDependent ||= rids.some((k) => ledgerLayers.has(k));
      if (l.input_rendition) {
        if (
          l.input_rendition.start_sample !== undefined &&
          l.input_rendition.end_sample !== undefined
        ) {
          check(
            l.input_rendition.start_sample < l.input_rendition.end_sample,
            bad,
            "Invalid rendition sample range",
          );
        }
        if (l.input_rendition.start_ms !== undefined && l.input_rendition.end_ms !== undefined) {
          check(
            l.input_rendition.start_ms <= l.input_rendition.end_ms,
            bad,
            "Reversed rendition millisecond range",
          );
        }
      }
      const perms = l.claim_permissions;
      for (const t of l.tiers)
        for (const e of t.events) {
          if (
            e.value_status === "unknown" ||
            e.value_status === "withheld" ||
            e.value_status === "unavailable" ||
            e.value_status === "not_applicable"
          ) {
            check(!Object.hasOwn(e, "value"), bad, "Value prohibited when value_status is absent");
            check(
              typeof e.absence_reason === "string" && e.absence_reason.length > 0,
              bad,
              "absence_reason required when value_status is absent",
            );
          }
          if (perms && e.basis) {
            if (perms.heard_allowed === false) check(e.basis !== "observed", bad, "Basis observed disallowed");
            if (perms.measured_allowed === false) check(e.basis !== "measured", bad, "Basis measured disallowed");
            if (perms.inferred_allowed === false) check(e.basis !== "inferred", bad, "Basis inferred disallowed");
            if (perms.interpreted_allowed === false) check(e.basis !== "interpreted", bad, "Basis interpreted disallowed");
            if (perms.speculative_allowed === false) check(e.basis !== "speculative", bad, "Basis speculative disallowed");
          }
          if (e.start_ms !== undefined) {
            const end = e.end_ms ?? e.start_ms;
            check(
              l.time_basis === "media_offset_ms" &&
                end >= e.start_ms &&
                end <= (media.get(l.media_ref!)?.duration_ms ?? end),
              bad,
              "Invalid event interval",
            );
          }
          if (e.start_utc !== undefined)
            check(
              l.time_basis === "utc_iso" &&
                instant(e.end_utc ?? e.start_utc)! >= instant(e.start_utc)!,
              bad,
              "Invalid event interval",
            );
        }
      for (const f of l.feature_refs ?? []) {
        if (f.window_ms) check(f.window_ms[0]! <= f.window_ms[1]!, bad, "Reversed feature window");
        reference("feature:sha256:" + f.sha256, id);
        const paths = features.get(f.sha256) ?? [];
        const matches = paths.filter(
          (p) => (!f.path || f.path === p) && m.entries[p]!.media_type === f.mime,
        );
        check(!paths.length || matches.length === 1, bad, "Feature reference mismatch");
        const targetPath = matches.length === 1 ? matches[0]! : f.path;
        const isF32Path = Boolean(targetPath?.endsWith(".f32"));
        const isJsonPath = Boolean(targetPath?.endsWith(".json"));
        if (isF32Path && (f.dtype !== undefined || f.embedding_space !== undefined)) {
          check(
            f.dtype === undefined || f.dtype === "float32",
            bad,
            "Feature .f32 path contradicts declared dtype",
          );
          check(
            f.mime === "application/octet-stream",
            bad,
            "Feature .f32 requires application/octet-stream MIME",
          );
        }
        if (
          f.dtype === "float32" ||
          f.dtype === "float16" ||
          f.dtype === "int16" ||
          f.dtype === "uint8"
        ) {
          check(
            f.mime === "application/octet-stream",
            bad,
            `Feature dtype ${f.dtype} requires application/octet-stream MIME`,
          );
          check(!isJsonPath, bad, `Feature dtype ${f.dtype} contradicts .json path`);
          if (f.dtype !== "float32") {
            check(!isF32Path, bad, `Feature dtype ${f.dtype} contradicts .f32 path`);
          }
        } else if (f.dtype === "json") {
          const mimeL = f.mime.toLowerCase();
          const validJsonMime =
            mimeL === "application/json" ||
            /^[a-z0-9][a-z0-9!#$&^_.-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\+json$/.test(mimeL);
          check(validJsonMime, bad, "Feature dtype json requires valid JSON MIME");
          check(!isF32Path, bad, "Feature dtype json contradicts .f32 path");
        }
        if (matches.length === 1) {
          const mp = matches[0]!;
          const nbytes = m.entries[mp]!.bytes;
          const effectiveDtype =
            f.dtype ?? (f.embedding_space && mp.endsWith(".f32") ? "float32" : undefined);
          if (f.embedding_space) {
            const dims = f.embedding_space.dimensions;
            if (effectiveDtype === "float32") {
              check(nbytes === dims * 4, bad, "Embedding float32 byte length mismatch");
            } else if (effectiveDtype === "float16" || effectiveDtype === "int16") {
              check(nbytes === dims * 2, bad, `Embedding ${effectiveDtype} byte length mismatch`);
            } else if (effectiveDtype === "uint8") {
              check(nbytes === dims, bad, "Embedding uint8 byte length mismatch");
            }
          } else if (f.dtype === "float32") {
            check(nbytes >= 4 && nbytes % 4 === 0, bad, "Feature float32 byte length invalid");
          } else if (f.dtype === "float16" || f.dtype === "int16") {
            check(nbytes >= 2 && nbytes % 2 === 0, bad, `Feature ${f.dtype} byte length invalid`);
          } else if (f.dtype === "uint8") {
            check(nbytes >= 1, bad, "Feature uint8 byte length invalid");
          }
        }
        for (const path of matches) used.add(path);
      }
    }
    if (l.kind === "encounter" || l.kind === "governance") {
      const mids = new Set<string>();
      for (const b of l.media_bindings ?? []) {
        const d = media.get(b.media_id),
          claim = canonicalizeJcs(b);
        check(
          d &&
            !mids.has(d.id) &&
            (!bindings.has(d.id) || bindings.get(d.id) === claim) &&
            (d.sha256 ?? b.sha256) === b.sha256 &&
            (d.bytes ?? b.byte_length) === b.byte_length &&
            (d.mime ?? b.mime_type) === b.mime_type,
          digest,
          "Media binding mismatch",
        );
        checkIsolation(d, b.sha256, accessible);
        mids.add(d.id);
        bindings.set(d.id, claim);
      }
      bound.set(id, mids);
    }
    if (l.kind === "governance") {
      const seen = new Set<string>();
      for (const r of l.media_releases ?? []) {
        const key = r.media_sha256 + r.audience;
        check(
          !seen.has(key) && r.genesis_id === m.genesis_id && r.authorized_by === l.authority,
          bad,
          "Release binding",
        );
        seen.add(key);
        if (!r.revoked) grants.add(r.media_sha256);
      }
      if (l.subtype === "projection_receipt") receipts.set(id, l);
    }
  }
  if (m.projection !== "full")
    check(
      m.media.every((d) => d.status !== "embedded" || grants.has(d.sha256)),
      deny,
      "Missing grant declaration",
    );
  check(
    [...features.values()].flat().every((p) => used.has(p)),
    bad,
    "Orphan feature",
  );
  const maximal = new Set(receipts.keys());
  for (const [id, l] of receipts) {
    const past = ancestors(layers, id);
    for (const p of past) maximal.delete(p);
    const subjects = [
      ...l.stripped_disclosure_ids!.map((h) => "disclosure:" + h),
      ...l.stripped_media_sha256!.map((h) => "media:sha256:" + h),
      ...(l.stripped_feature_sha256 ?? []).map((h) => "feature:sha256:" + h),
    ];
    check(
      canonicalizeJcs(subjects.sort()) ===
        canonicalizeJcs(l.absences!.map((a) => a.subject).sort()),
      disc,
      "Stripping absence mismatch",
    );
    for (const subject of subjects) {
      check(!payloads.has(subject.slice(-64)), disc, "Stripped artifact still present");
      const origins = refs.get(subject);
      if (!subject.startsWith("media:"))
        check(
          origins
            ? [...origins].some((o) => past.has(o))
            : [...cuts].some((c) => {
                const cut = layers.get(c)!;
                return (
                  cut.kind === "forgetting" &&
                  cut.pruned_layer_ids.length &&
                  ancestors(layers, c).has(id)
                );
              }),
          disc,
          "Unrelated stripping receipt",
        );
      stripped.add(subject);
    }
  }
  check(
    [...maximal].every((k) => receipts.get(k)!.target_projection === m.projection),
    disc,
    "Projection mismatch",
  );
  check(
    m.projection !== "redacted" || receipts.size || cuts.size,
    disc,
    "Redacted without evidence",
  );
  for (const k of disclosures.keys()) check(refs.has("disclosure:" + k), disc, "Orphan disclosure");
  for (const s of refs.keys())
    if (!stripped.has(s)) {
      if (s.startsWith("feature:")) check(features.has(s.slice(-64)), bad, "Missing feature");
      else {
        const k = s.slice(11) as Sha256Ref;
        registryDependent ||= ledgerDisclosures.has(k);
        check(disclosures.has(k) || pd.has(k), disc, "Missing disclosure");
      }
    }
  if (registryDependent && pruning === "intact") pruning = "authorized_pruned";
  let current: Sha256Ref | undefined;
  const id = m.head_ids[0]!,
    l = layers.get(id)!;
  if (m.head_ids.length === 1 && l.kind === "governance" && l.subtype === "snapshot_attestation") {
    const previous = new Map(layers);
    previous.delete(id);
    check(
      canonicalizeJcs([...l.parent_ids].sort()) === canonicalizeJcs(heads(previous)) &&
        l.snapshot_sha256 === (await snapshotDigest(m, l.parent_ids)),
      digest,
      "Snapshot mismatch",
    );
    current = id;
  }
  return {
    pruning,
    registryDependent,
    prunedLayerIds: pl,
    prunedDisclosureIds: pd,
    prunedMediaSha256: pm,
    bound,
    current,
  };
}
export function requireContext(ctx: ExportContext) {
  for (const k of [
    "trusted_authorities",
    "approved_receipts",
    "rejected_receipts",
    "approved_disclosure",
    "approved_hints",
    "approved_external",
    "approved_preview",
    "non_audio_previews",
    "approved_extension",
    "approved_feature",
    "approved_absence_metadata",
    "reviewed_profiles",
  ] as const) {
    const items = ctx?.[k];
    check(
      items === undefined ||
        (Array.isArray(items) &&
          items.every((x) => typeof x === "string" && x) &&
          new Set(items).size === items.length),
      deny,
      "Invalid host list",
    );
  }
  check(
    !ctx?.approved_receipts?.some((k) => ctx.rejected_receipts?.includes(k)),
    deny,
    "Contradictory decisions",
  );
  const trust = ctx?.trusted_authorities;
  check(
    audience(ctx?.destination_audience) &&
      instant(ctx?.evaluation_time) &&
      (trust === undefined ||
        (Array.isArray(trust) &&
          trust.every((x) => typeof x === "string" && x) &&
          new Set(trust).size === trust.length)),
    deny,
    "Host export context required",
  );
}
export function active(layers: Layers, genesis: string, h: string, ctx: ExportContext) {
  requireContext(ctx);
  const grants = new Map<Sha256Ref, string>(),
    revocations = new Map<Sha256Ref, string>(),
    now = instant(ctx.evaluation_time)!;
  for (const [id, l] of layers) {
    if (l.kind !== "governance" || l.subtype !== "media_release") continue;
    const t = instant(l.created_at)!;
    if (t > now) continue;
    for (const r of l.media_releases!) {
      if (
        r.genesis_id !== genesis ||
        r.audience !== ctx.destination_audience ||
        r.media_sha256 !== h ||
        ctx.rejected_receipts?.includes(id)
      )
        continue;
      const approved =
        ctx.approved_receipts?.includes(id) &&
        (!ctx.trusted_authorities || ctx.trusted_authorities.includes(l.authority));
      if (r.revoked) {
        if (!approved) return false;
        revocations.set(id, t);
      } else if (approved && (!r.expires_at || instant(r.expires_at)! > now)) grants.set(id, t);
    }
  }
  for (const [id, t] of grants) {
    if (!revocations.size) return true;
    const past = ancestors(layers, id);
    if ([...revocations].every(([rid, rt]) => t > rt && past.has(rid))) return true;
  }
  return false;
}
export async function authorize(result: VerificationResult, ctx: ExportContext) {
  requireContext(ctx);
  check(
    result.valid &&
      result.assurance === "complete" &&
      !result.registryDependent &&
      (result.pruning === "intact" ||
        (result.pruning === "authorized_pruned" && ctx.policy_history_confirmed === true)),
    deny,
    "Incomplete verification or policy",
  );
  const m = result.manifest!,
    layers = result.layers!;
  for (const d of m.media) {
    if (d.status === "embedded")
      check(active(layers, m.genesis_id, d.sha256, ctx), deny, "No active grant");
    else if (d.status === "external")
      check(
        ctx.approved_external?.includes((await sha256Jcs(d)).sha256),
        deny,
        "Unapproved resolver",
      );
    else {
      const fields = ["id", "status", "absence_kind", "attributed_to"];
      if (ctx.approved_absence_metadata?.includes(d.id))
        fields.push("sha256", "bytes", "mime", "duration_ms", "sample_rate_hz", "channels");
      check(
        Object.keys(d).every((k) => fields.includes(k)),
        deny,
        "Unsanitized absence",
      );
    }
  }
  check(
    m.profiles.every(
      (k) =>
        ["auditum.core/1", "auditum.governance/1"].includes(k) ||
        ctx.reviewed_profiles?.includes(k),
    ),
    deny,
    "Profile review required",
  );
  check(
    ctx.public_fields_reviewed === true &&
      !unsafe([m, ...layers.values(), ...result.disclosures!.values(), result.signatures]),
    deny,
    "Review public fields for unsafe content",
  );
  for (const e of Object.values(m.entries)) {
    const h = e.sha256,
      role = e.role;
    if (role === "preview" || role === "feature" || role === "extension" || role === "disclosure") {
      check(
        ctx[("approved_" + role) as "approved_feature"]?.includes(h),
        deny,
        "Unapproved " + role,
      );
      if (role === "disclosure") {
        const d = result.disclosures!.get(("sha256:" + h) as Sha256Ref)!;
        check(
          d.audience === ctx.destination_audience &&
            (!d.redaction_hint || ctx.approved_hints?.includes(h)),
          deny,
          "Disclosure policy",
        );
      }
      if (
        role === "preview" &&
        (e.media_type.toLowerCase().startsWith("audio/") || !ctx.non_audio_previews?.includes(h))
      )
        check(active(layers, m.genesis_id, h, ctx), deny, "Unreleased preview");
    }
  }
  return true;
}
