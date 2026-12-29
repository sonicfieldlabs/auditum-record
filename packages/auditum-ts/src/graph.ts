/** Present edges alone determine reachability, ancestry and current tips. */
import { AUDITUM_ERRORS as E, AuditumError } from "./errors.ts";
import { canonicalizeJcs, sha256Jcs } from "./jcs.ts";
import { requireValid as check, checkIsolation, unsafe } from "./manifest.ts";
import {
  collectGoverningPolicies,
  evaluatePolicyConformance,
  type PolicyInput,
} from "./policy.ts";
import { instant, audience, validate } from "./schema.ts";
import {
  EXPLICIT_RECONSTRUCTABLE_STATES,
  FLOAT_OR_COMPLEX_DTYPES,
  NUMERIC_DTYPES,
  RECONSTRUCTABLE_STATES,
  dtypeByteWidth,
  effectiveReconstructability,
  expectedTensorBytes,
  isJsonMime,
  validateBinaryCodeBytes,
  validateFeatureReconstructability,
  validateStaticSvg,
  validateTensorBytes,
} from "./tensors.ts";
import type {
  AcoulogyExtension,
  AuditumDisclosure,
  AuditumLayer,
  AuditumManifest,
  AuditumSignature,
  FeatureRef,
  GovernanceLayer,
  MediaBinding,
  MediaEntry,
  ObservationLayer,
  Sha256Hex,
  Sha256Ref,
  VerificationResult,
} from "./types.ts";

type Layers = Map<Sha256Ref, AuditumLayer>;

export interface TombstoneLedger {
  genesisId: Sha256Ref;
  prunedLayerIds?: Iterable<Sha256Ref>;
  prunedMediaSha256?: Iterable<string>;
  prunedDisclosureIds?: Iterable<Sha256Ref>;
  prunedFeatureSha256?: Iterable<string>;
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
  allow_low_res_spectral?: boolean;
  waive_withheld_low_res_spectral?: boolean;
  local_only?: boolean;
  allowUnverifiedExternalPolicy?: boolean;
  policies?: readonly PolicyInput[];
}

const bad = E.INVALID_LAYER,
  disc = E.INVALID_DISCLOSURE,
  deny = E.MISSING_MEDIA_RELEASE,
  digest = E.DIGEST_MISMATCH,
  pol = E.POLICY_VIOLATION,
  ACOULOGY = "auditum.acoulogy/1";

export function heads(layers: Layers): Sha256Ref[] {
  const tips = new Set(layers.keys());
  for (const l of layers.values()) for (const p of l.parent_ids) tips.delete(p);
  return [...tips].sort();
}

export function ancestors(layers: Layers, lid: Sha256Ref): Set<Sha256Ref> {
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

function topologicalOrder(layers: Layers): Sha256Ref[] {
  const degree = new Map<Sha256Ref, number>(),
    children = new Map<Sha256Ref, Sha256Ref[]>(),
    ready: Sha256Ref[] = [];
  for (const [k, l] of layers) {
    let n = 0;
    for (const p of l.parent_ids) {
      if (layers.has(p)) {
        n++;
        let list = children.get(p);
        if (!list) {
          list = [];
          children.set(p, list);
        }
        list.push(k);
      }
    }
    if (!n) ready.push(k);
    degree.set(k, n);
  }
  ready.sort();
  const order: Sha256Ref[] = [];
  while (ready.length) {
    const id = ready.shift()!;
    order.push(id);
    for (const child of children.get(id) ?? []) {
      const n = degree.get(child)! - 1;
      degree.set(child, n);
      if (!n) ready.push(child);
    }
  }
  check(order.length === layers.size, E.CYCLE_DETECTED, "Layer cycle");
  return order;
}

export async function snapshotDigest(m: AuditumManifest, parents: Sha256Ref[]): Promise<Sha256Hex> {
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

export function allMediaBindings(layers: Layers): Map<string, MediaBinding> {
  const out = new Map<string, MediaBinding>();
  for (const l of layers.values()) {
    if (l.kind === "encounter" || l.kind === "governance") {
      for (const b of l.media_bindings ?? []) {
        if (!out.has(b.media_id)) out.set(b.media_id, b);
      }
    }
  }
  return out;
}

export function boundMediaInfo(
  layer: ObservationLayer,
  fref: FeatureRef,
  media: ReadonlyMap<string, MediaEntry>,
  bindings: ReadonlyMap<string, MediaBinding>,
): [Set<string>, Set<string>] {
  const boundMids = new Set<string>();
  if (fref.source_media_ref) boundMids.add(fref.source_media_ref);
  if (layer.media_ref) boundMids.add(layer.media_ref);

  const boundMshas = new Set<string>();
  if (fref.source_media_sha256) boundMshas.add(fref.source_media_sha256);
  if (layer.input_rendition?.submitted_sha256) boundMshas.add(layer.input_rendition.submitted_sha256);

  for (const mid of boundMids) {
    const desc = media.get(mid);
    if (desc?.sha256) boundMshas.add(desc.sha256);
    const binding = bindings.get(mid);
    if (binding?.sha256) boundMshas.add(binding.sha256);
  }
  return [boundMids, boundMshas];
}

export function featureRefsByPath(
  m: AuditumManifest,
  layers: Layers,
): Map<string, Array<[Sha256Ref, ObservationLayer, FeatureRef]>> {
  const featuresBySha = new Map<string, string[]>();
  for (const [p, e] of Object.entries(m.entries)) {
    if (e.role === "feature") {
      let list = featuresBySha.get(e.sha256);
      if (!list) {
        list = [];
        featuresBySha.set(e.sha256, list);
      }
      list.push(p);
    }
  }
  const byPath = new Map<string, Array<[Sha256Ref, ObservationLayer, FeatureRef]>>();
  for (const [lid, l] of layers) {
    if (l.kind !== "observation") continue;
    for (const f of l.feature_refs ?? []) {
      const candidates = featuresBySha.get(f.sha256) ?? [];
      const matches = candidates.filter(
        (p) => (!f.path || f.path === p) && m.entries[p]!.media_type === f.mime,
      );
      for (const mp of matches) {
        let list = byPath.get(mp);
        if (!list) {
          list = [];
          byPath.set(mp, list);
        }
        list.push([lid, l, f]);
      }
    }
  }
  return byPath;
}

function validateAcoulogyExt(
  acoulogyObj: unknown,
  layers: Layers,
  pl: ReadonlySet<Sha256Ref>,
  knownFeatureShas: ReadonlySet<string>,
  pf: ReadonlySet<string>,
  getAncestors: (id: Sha256Ref) => Set<Sha256Ref>,
): void {
  validate(acoulogyObj, "acoulogy", bad);
  const ext = acoulogyObj as AcoulogyExtension;
  for (const ap of ext.apertures ?? []) {
    for (const pair of [ap.range_hz, ap.window_ms, ap.dynamic_range_db]) {
      if (pair) check(pair[0]! <= pair[1]!, bad, "Reversed acoulogy aperture range");
    }
  }
  for (const rel of ext.cross_scale_relations ?? []) {
    if (rel.time_range_ms) {
      check(
        rel.time_range_ms[0]! <= rel.time_range_ms[1]!,
        bad,
        "Reversed acoulogy cross_scale time_range_ms",
      );
    }
  }
  for (const ar of ext.alternative_readings ?? []) {
    if (ar.layer_id !== undefined) {
      check(
        layers.has(ar.layer_id) || pl.has(ar.layer_id),
        bad,
        "acoulogy alternative_reading references unknown layer",
      );
    }
  }
  const ens = ext.ensemble;
  if (ens) {
    for (const pid of ens.participant_layer_ids) {
      check(
        layers.has(pid) || pl.has(pid),
        bad,
        "acoulogy ensemble participant_layer_id not found",
      );
    }
    const edges = ens.influence_edges ?? [];
    let verifiedEdges = 0;
    for (const edge of edges) {
      const src = edge.from_layer_id;
      const dst = edge.to_layer_id;
      check(src !== dst, bad, "acoulogy influence_edge cannot self-reference");
      if (ens.kind === "ear_swarm") {
        check(
          layers.has(src) && layers.has(dst),
          bad,
          "acoulogy ear_swarm influence_edge requires present layers for causal proof",
        );
        check(
          getAncestors(dst).has(src),
          bad,
          "acoulogy ear_swarm influence_edge must follow causal DAG ancestry",
        );
        verifiedEdges++;
      } else {
        check(
          (layers.has(src) || pl.has(src)) && (layers.has(dst) || pl.has(dst)),
          bad,
          "acoulogy influence_edge references unknown layer",
        );
        if (layers.has(src) && layers.has(dst)) {
          check(
            getAncestors(dst).has(src),
            bad,
            "acoulogy influence_edge must follow causal DAG ancestry",
          );
          verifiedEdges++;
        }
      }
    }
    if (ens.kind === "ear_swarm") {
      check(
        verifiedEdges >= 1,
        bad,
        "acoulogy ear_swarm requires at least one verified causal influence_edge",
      );
    }
  }
  for (const hp of ext.human_projections ?? []) {
    if (hp.source_feature_sha256 !== undefined) {
      check(
        knownFeatureShas.has(hp.source_feature_sha256) || pf.has(hp.source_feature_sha256),
        bad,
        "acoulogy human_projection references unknown source_feature_sha256",
      );
    }
  }
}

export async function checkGraph(
  m: AuditumManifest,
  layers: Layers,
  disclosures: Map<Sha256Ref, AuditumDisclosure>,
  signatures: AuditumSignature[],
  options?: HostEvidence,
  payloads?: ReadonlyMap<string, Uint8Array>,
) {
  const order = topologicalOrder(layers);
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
    pd = new Set<Sha256Ref>(),
    pf = new Set<string>();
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
    for (const k of l.pruned_feature_sha256 ?? []) pf.add(k);
  }
  // Always check resurrection against the union. Keep track of omissions explained
  // only by the ledger separately from matching in-bundle evidence.
  const ledgerLayers = new Set([...(ledger?.prunedLayerIds ?? [])].filter((k) => !pl.has(k)));
  const ledgerDisclosures = new Set(
    [...(ledger?.prunedDisclosureIds ?? [])].filter((k) => !pd.has(k)),
  );
  const ledgerFeatures = new Set(
    [...(ledger?.prunedFeatureSha256 ?? [])].filter((k) => !pf.has(k)),
  );
  for (const k of ledgerLayers) pl.add(k);
  for (const k of ledger?.prunedMediaSha256 ?? []) pm.add(k);
  for (const k of ledgerDisclosures) pd.add(k);
  for (const k of ledgerFeatures) pf.add(k);

  let registryDependent = ledgerLayers.has(m.genesis_id);
  const payloadShas = new Set(Object.values(m.entries).map((e) => e.sha256));
  const accessible = new Set(payloadShas);
  for (const d of m.media) if (d.status === "external") accessible.add(d.sha256);
  check(
    ![...pl].some((k) => layers.has(k)) &&
      ![...pd].some((k) => disclosures.has(k)) &&
      ![...pm].some((h) => accessible.has(h)) &&
      ![...pf].some((h) => payloadShas.has(h)),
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
    let set = refs.get(s);
    if (!set) {
      set = new Set();
      refs.set(s, set);
    }
    set.add(id);
  }

  const features = new Map<string, string[]>(),
    used = new Set<string>(),
    bindingsClaim = new Map<string, string>(),
    bindingsMap = new Map<string, MediaBinding>(),
    bound = new Map<Sha256Ref, Set<string>>(),
    grants = new Set<string>(),
    receipts = new Map<Sha256Ref, GovernanceLayer>(),
    stripped = new Set<string>(),
    featureRefsOnPath = new Map<string, Array<[Sha256Ref, ObservationLayer, FeatureRef]>>(),
    allDeclaredFeatureShas = new Set<string>();

  for (const [p, e] of Object.entries(m.entries))
    if (e.role === "feature") {
      let list = features.get(e.sha256);
      if (!list) {
        list = [];
        features.set(e.sha256, list);
      }
      list.push(p);
    }

  const ancestorsCache = new Map<Sha256Ref, Set<Sha256Ref>>();
  const getAncestors = (lid: Sha256Ref): Set<Sha256Ref> => {
    let cached = ancestorsCache.get(lid);
    if (!cached) {
      cached = ancestors(layers, lid);
      ancestorsCache.set(lid, cached);
    }
    return cached;
  };

  for (const id of order) {
    const l = layers.get(id)!;
    check(
      l.parent_ids.every((p) => layers.has(p) || pl.has(p)),
      E.MISSING_PARENT,
      "Missing parent",
    );
    registryDependent ||= l.parent_ids.some((k) => ledgerLayers.has(k));
    for (const d of l.disclosures ?? []) reference("disclosure:" + d, id);
    if (l.kind.includes("/")) {
      check(
        m.profiles.some((k) => k.split("/")[0] === l.kind.split("/")[0]),
        bad,
        "Unknown extension domain",
      );
      continue;
    }

    const ids: string[] =
      l.kind === "encounter"
        ? (l.media_refs ?? [])
        : l.kind === "derivation"
          ? [
              ...(l.input_media_refs ?? []),
              ...(l.output_media_refs ?? []),
              ...(l.preserves_timeline_of ? [l.preserves_timeline_of] : []),
            ]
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

    // Policy ancestor binding checks (v1.0-draft3)
    const plids =
      l.kind === "observation" || l.kind === "annotation" || l.kind === "derivation"
        ? (l.policy_layer_ids ?? [])
        : [];
    if (plids.length > 0) {
      const past = getAncestors(id);
      const presentCitedPolicies: GovernanceLayer[] = [];
      for (const pid of plids) {
        check(pid !== id, pol, "policy_layer_ids cannot self-reference");
        if (layers.has(pid)) {
          check(
            past.has(pid),
            pol,
            "policy_layer_ids must reference a strict ancestor policy_ref layer",
          );
          const targetPol = layers.get(pid)!;
          check(
            targetPol.kind === "governance" && targetPol.subtype === "policy_ref",
            pol,
            "policy_layer_ids must reference a governance policy_ref layer",
          );
          presentCitedPolicies.push(targetPol);
        } else {
          check(pl.has(pid), pol, "policy_layer_ids references missing policy layer");
          registryDependent ||= ledgerLayers.has(pid);
        }
      }
      // Retain orientation_sha256 verification against all present cited ancestor policy_refs
      // even when another cited policy_ref was pruned!
      if (
        l.kind === "observation" &&
        l.orientation_sha256 !== undefined &&
        presentCitedPolicies.length > 0
      ) {
        check(
          presentCitedPolicies.every((tp) => tp.policy_sha256 === l.orientation_sha256),
          pol,
          "observation.orientation_sha256 must match every present cited ancestor policy_ref.policy_sha256",
        );
      }
    } else if (l.kind === "observation" && l.orientation_sha256 !== undefined) {
      const past = getAncestors(id);
      const ancPolicyRefs: GovernanceLayer[] = [];
      for (const a of past) {
        const al = layers.get(a)!;
        if (al.kind === "governance" && al.subtype === "policy_ref") {
          ancPolicyRefs.push(al);
        }
      }
      if (ancPolicyRefs.length > 0) {
        check(
          ancPolicyRefs.some((pr) => pr.policy_sha256 === l.orientation_sha256),
          pol,
          "observation.orientation_sha256 does not match any ancestor policy_ref.policy_sha256",
        );
      }
    }

    if (l.kind === "governance") {
      for (const [refKey, refPid] of [
        ["policy_layer_id", l.policy_layer_id],
        ["supersedes_policy_layer_id", l.supersedes_policy_layer_id],
      ] as const) {
        if (refPid !== undefined) {
          const past = getAncestors(id);
          check(refPid !== id, pol, `${refKey} cannot self-reference`);
          if (layers.has(refPid)) {
            check(
              past.has(refPid),
              pol,
              `${refKey} must reference a strict ancestor policy_ref layer`,
            );
            const targetPol = layers.get(refPid)!;
            check(
              targetPol.kind === "governance" && targetPol.subtype === "policy_ref",
              pol,
              `${refKey} must reference a governance policy_ref layer`,
            );
            if (refKey === "policy_layer_id" && l.policy_sha256 !== undefined) {
              check(
                l.policy_sha256 === targetPol.policy_sha256,
                pol,
                "governance.policy_sha256 must match referenced policy_layer_id.policy_sha256",
              );
            }
          } else {
            check(pl.has(refPid), pol, `${refKey} references missing policy layer`);
            registryDependent ||= ledgerLayers.has(refPid);
          }
        }
      }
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
      for (const rr of l.redacted_ranges_ms ?? []) {
        check(rr.start_ms <= rr.end_ms, bad, "Reversed redacted_ranges_ms interval");
      }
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
        check(
          rid !== id && (layers.has(rid) || pl.has(rid)),
          bad,
          "Invalid report_of_layer_ids ref",
        );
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
      let hasUndetermined = false;
      for (const t of l.tiers) {
        if (t.category === "undetermined_limits") hasUndetermined = true;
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
          if (e.basis === "undetermined") hasUndetermined = true;
          if (perms && e.basis) {
            if (perms.heard_allowed === false)
              check(e.basis !== "observed", bad, "Basis observed disallowed");
            if (perms.measured_allowed === false)
              check(e.basis !== "measured", bad, "Basis measured disallowed");
            if (perms.inferred_allowed === false)
              check(e.basis !== "inferred", bad, "Basis inferred disallowed");
            if (perms.interpreted_allowed === false)
              check(e.basis !== "interpreted", bad, "Basis interpreted disallowed");
            if (perms.speculative_allowed === false)
              check(e.basis !== "speculative", bad, "Basis speculative disallowed");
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
          if (e.start_sample !== undefined) {
            const end = e.end_sample ?? e.start_sample;
            check(
              l.time_basis === "media_sample" && end >= e.start_sample,
              bad,
              "Invalid event sample interval",
            );
          }
          if (e.start_utc !== undefined) {
            check(
              l.time_basis === "utc_iso" &&
                instant(e.end_utc ?? e.start_utc)! >= instant(e.start_utc)!,
              bad,
              "Invalid event interval",
            );
          }
        }
      }
      if (perms?.must_include_undetermined === true) {
        check(
          hasUndetermined,
          bad,
          "claim_permissions.must_include_undetermined requires an undetermined event or undetermined_limits tier",
        );
      }

      const layerFeatureShas = new Set<string>();
      for (const f of l.feature_refs ?? []) {
        allDeclaredFeatureShas.add(f.sha256);
        layerFeatureShas.add(f.sha256);
        if (f.window_ms) check(f.window_ms[0]! <= f.window_ms[1]!, bad, "Reversed feature window");
        if (f.spectral?.fmin_hz !== undefined && f.spectral?.fmax_hz !== undefined) {
          check(f.spectral.fmin_hz <= f.spectral.fmax_hz, bad, "Reversed spectral frequency range");
        }
        if (f.visual?.time_axis_ms) {
          check(
            f.visual.time_axis_ms[0]! <= f.visual.time_axis_ms[1]!,
            bad,
            "Reversed visual axis range",
          );
        }
        if (f.visual?.freq_axis_hz) {
          check(
            f.visual.freq_axis_hz[0]! <= f.visual.freq_axis_hz[1]!,
            bad,
            "Reversed visual axis range",
          );
        }
        if (f.source_media_ref !== undefined) {
          check(media.has(f.source_media_ref), E.INVALID_MEDIA, "Unknown feature source_media_ref");
        }
        validateFeatureReconstructability(f as unknown as Record<string, unknown>);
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
        if (f.tensor !== undefined) {
          check(
            f.dtype !== undefined && NUMERIC_DTYPES.has(f.dtype),
            bad,
            "Tensor feature requires numeric dtype",
          );
          check(
            f.mime === "application/octet-stream",
            bad,
            "Tensor feature requires application/octet-stream MIME",
          );
          if (f.tensor.axes !== undefined) {
            check(
              f.tensor.axes.length === f.tensor.shape.length,
              bad,
              "Tensor axes length must equal tensor shape rank",
            );
          }
          const expBytes = expectedTensorBytes(f.tensor.shape, f.dtype);
          if (matches.length === 1) {
            const mp = matches[0]!;
            check(
              m.entries[mp]!.bytes === expBytes,
              bad,
              `Tensor ${f.dtype} [${f.tensor.shape.join(",")}] byte length mismatch`,
            );
            const raw = payloads?.get(mp);
            if (raw !== undefined) {
              validateTensorBytes(raw, f.tensor.shape, f.dtype);
            }
          }
        } else if (f.dtype !== undefined && NUMERIC_DTYPES.has(f.dtype)) {
          check(
            f.mime === "application/octet-stream",
            bad,
            `Feature dtype ${f.dtype} requires application/octet-stream MIME`,
          );
          check(!isJsonPath, bad, `Feature dtype ${f.dtype} contradicts .json path`);
          if (f.dtype !== "float32") {
            check(!isF32Path, bad, `Feature dtype ${f.dtype} contradicts .f32 path`);
          }
          if (matches.length === 1) {
            const mp = matches[0]!;
            const nbytes = m.entries[mp]!.bytes;
            const width = dtypeByteWidth(f.dtype);
            if (f.embedding_space) {
              const dims = f.embedding_space.dimensions;
              check(nbytes === dims * width, bad, `Embedding ${f.dtype} byte length mismatch`);
            } else {
              check(
                nbytes >= width && nbytes % width === 0,
                bad,
                `Feature ${f.dtype} byte length invalid`,
              );
            }
            const raw = payloads?.get(mp);
            if (raw !== undefined && FLOAT_OR_COMPLEX_DTYPES.has(f.dtype)) {
              validateTensorBytes(raw, [nbytes / width], f.dtype);
            }
          }
        } else if (f.dtype === "json") {
          check(isJsonMime(f.mime), bad, "Feature dtype json requires valid JSON MIME");
          check(!isF32Path, bad, "Feature dtype json contradicts .f32 path");
        } else if (matches.length === 1 && f.embedding_space !== undefined) {
          const mp = matches[0]!;
          if (mp.endsWith(".f32")) {
            const dims = f.embedding_space.dimensions;
            check(m.entries[mp]!.bytes === dims * 4, bad, "Embedding float32 byte length mismatch");
            const raw = payloads?.get(mp);
            if (raw !== undefined) {
              validateTensorBytes(raw, [dims], "float32");
            }
          }
        }
        if (f.representation_class === "binary_code") {
          check(
            f.binary_code !== undefined,
            bad,
            "binary_code representation_class requires binary_code metadata",
          );
        }
        if (f.binary_code !== undefined) {
          if (f.dtype === "hex") {
            check(
              f.binary_code.encoding === "hex_utf8",
              bad,
              "Feature dtype hex requires binary_code.encoding hex_utf8",
            );
          } else if (f.dtype === "binary") {
            check(
              f.binary_code.encoding === "raw_binary",
              bad,
              "Feature dtype binary requires binary_code.encoding raw_binary",
            );
          }
          if (matches.length === 1) {
            const raw = payloads?.get(matches[0]!);
            if (raw !== undefined) {
              validateBinaryCodeBytes(raw, f.binary_code as unknown as Record<string, unknown>);
            }
          }
        }
        if (f.mime.toLowerCase() === "image/svg+xml" && matches.length === 1) {
          const raw = payloads?.get(matches[0]!);
          if (raw !== undefined) {
            validateStaticSvg(raw);
          }
        }
        if (matches.length === 1) {
          const mp = matches[0]!;
          let list = featureRefsOnPath.get(mp);
          if (!list) {
            list = [];
            featureRefsOnPath.set(mp, list);
          }
          list.push([id, l, f]);
        }
        for (const path of matches) used.add(path);
      }

      // Verify tier.feature_ref_sha256 references a feature in this layer or an ancestor observation
      const tierFshas = l.tiers
        .map((t) => t.feature_ref_sha256)
        .filter((x): x is Sha256Hex => x !== undefined);
      if (tierFshas.length > 0) {
        const visibleFshas = new Set<string>([...layerFeatureShas, ...pf]);
        for (const ancId of getAncestors(id)) {
          const anc = layers.get(ancId)!;
          if (anc.kind === "observation") {
            for (const af of anc.feature_refs ?? []) visibleFshas.add(af.sha256);
          }
        }
        for (const fsha of tierFshas) {
          check(
            visibleFshas.has(fsha) || pl.size > 0,
            bad,
            `tier.feature_ref_sha256 ${fsha} not found in layer or ancestor feature_refs`,
          );
        }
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
            (!bindingsClaim.has(d.id) || bindingsClaim.get(d.id) === claim) &&
            (d.sha256 ?? b.sha256) === b.sha256 &&
            (d.bytes ?? b.byte_length) === b.byte_length &&
            (d.mime ?? b.mime_type) === b.mime_type,
          digest,
          "Media binding mismatch",
        );
        checkIsolation(d, b.sha256, accessible);
        mids.add(d.id);
        bindingsClaim.set(d.id, claim);
        if (!bindingsMap.has(d.id)) bindingsMap.set(d.id, b);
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

  // Validate Tier 2 auditum.acoulogy/1 extension payloads (including ear_swarm causal DAG check)
  for (const id of order) {
    const extMap = layers.get(id)!.ext;
    if (extMap && Object.hasOwn(extMap, ACOULOGY)) {
      validateAcoulogyExt(extMap[ACOULOGY], layers, pl, allDeclaredFeatureShas, pf, getAncestors);
    }
  }

  // Reconstructability & Forgetting Cascade Gate for present features
  const restrictedMediaDigests = new Map<string, string>();
  for (const [mid, desc] of media) {
    if (
      (desc.status === "ephemeral_local" || desc.status === "withheld" || desc.status === "absent") &&
      desc.absence_kind !== "non_audio"
    ) {
      if (desc.sha256) restrictedMediaDigests.set(desc.sha256, desc.status);
      const b = bindingsMap.get(mid);
      if (b) restrictedMediaDigests.set(b.sha256, desc.status);
    }
  }

  for (const [mp, refList] of featureRefsOnPath) {
    const fSha = m.entries[mp]!.sha256;
    for (const [, layer, fref] of refList) {
      const recon = effectiveReconstructability(fref as unknown as Record<string, unknown>);
      const [boundMids, boundMshas] = boundMediaInfo(layer, fref, media, bindingsMap);
      if (RECONSTRUCTABLE_STATES.has(recon)) {
        const forgottenBound =
          [...boundMshas].some((s) => pm.has(s)) ||
          [...boundMids].some((mid) => {
            const desc = media.get(mid);
            return desc !== undefined && "absence_kind" in desc && desc.absence_kind === "forgotten";
          });
        if (forgottenBound) {
          throw new AuditumError(
            E.FORGETTING_INVALID,
            "Surviving reconstructable feature bound to forgotten media",
            { path: mp },
          );
        }
        for (const mid of boundMids) {
          const desc = media.get(mid);
          if (
            desc &&
            (desc.status === "ephemeral_local" ||
              desc.status === "withheld" ||
              desc.status === "absent") &&
            desc.absence_kind !== "non_audio"
          ) {
            throw new AuditumError(
              desc.status === "ephemeral_local" ? E.EPHEMERAL_MEDIA_EXPORT : E.INVALID_MEDIA,
              "Reconstructable feature bound to restricted media",
              { path: mp },
            );
          }
        }
        for (const msha of boundMshas) {
          const rstat = restrictedMediaDigests.get(msha);
          if (rstat !== undefined) {
            throw new AuditumError(
              rstat === "ephemeral_local" ? E.EPHEMERAL_MEDIA_EXPORT : E.INVALID_MEDIA,
              "Reconstructable feature bound to restricted media digest",
              { path: mp },
            );
          }
        }
      }
      if (EXPLICIT_RECONSTRUCTABLE_STATES.has(recon)) {
        if (m.projection === "absent") {
          throw new AuditumError(
            E.INVALID_MEDIA,
            "Reconstructable feature forbidden in absent projection",
            { path: mp },
          );
        }
        if (m.projection !== "full") {
          check(
            grants.has(fSha) || [...boundMshas].some((s) => grants.has(s)),
            deny,
            "Missing media_release grant declaration for reconstructable feature",
            mp,
          );
        }
      }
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
    const past = getAncestors(id);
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
      check(!payloadShas.has(subject.slice(-64)), disc, "Stripped artifact still present");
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
                  getAncestors(c).has(id)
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
      if (s.startsWith("feature:")) {
        const fhex = s.slice(-64);
        check(features.has(fhex) || pf.has(fhex), bad, "Missing feature");
        registryDependent ||= ledgerFeatures.has(fhex);
      } else {
        const k = s.slice(11) as Sha256Ref;
        registryDependent ||= ledgerDisclosures.has(k);
        check(disclosures.has(k) || pd.has(k), disc, "Missing disclosure");
      }
    }
  if (registryDependent && pruning === "intact") pruning = "authorized_pruned";
  let current: Sha256Ref | undefined;
  const headId = m.head_ids[0]!,
    headLayer = layers.get(headId)!;
  if (
    m.head_ids.length === 1 &&
    headLayer.kind === "governance" &&
    headLayer.subtype === "snapshot_attestation"
  ) {
    const previous = new Map(layers);
    previous.delete(headId);
    check(
      canonicalizeJcs([...headLayer.parent_ids].sort()) === canonicalizeJcs(heads(previous)) &&
        headLayer.snapshot_sha256 === (await snapshotDigest(m, headLayer.parent_ids)),
      digest,
      "Snapshot mismatch",
    );
    current = headId;
  }
  return {
    pruning,
    registryDependent,
    prunedLayerIds: pl,
    prunedDisclosureIds: pd,
    prunedMediaSha256: pm,
    prunedFeatureSha256: pf,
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
    ctx?.policies === undefined || Array.isArray(ctx.policies),
    deny,
    "ExportContext.policies must be a list of policies",
  );
  check(
    ctx?.local_only === undefined || typeof ctx.local_only === "boolean",
    deny,
    "ExportContext.local_only must be a boolean",
  );
  check(
    ctx?.allowUnverifiedExternalPolicy === undefined ||
      typeof ctx.allowUnverifiedExternalPolicy === "boolean",
    deny,
    "ExportContext.allowUnverifiedExternalPolicy must be a boolean",
  );
  const rawCtx = ctx as unknown as Record<string, unknown> | undefined;
  check(
    rawCtx?.allow_unverified_external_policy === undefined ||
      typeof rawCtx.allow_unverified_external_policy === "boolean",
    deny,
    "ExportContext.allow_unverified_external_policy must be a boolean",
  );
  if (ctx?.local_only === true) {
    check(
      ctx.destination_audience === "local" ||
        ctx.destination_audience === "local_only" ||
        ctx.destination_audience === "local-only",
      deny,
      "local_only requires a local destination_audience",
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

export function active(layers: Layers, genesis: string, h: string, ctx: ExportContext): boolean {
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

export async function authorize(result: VerificationResult, ctx: ExportContext): Promise<boolean> {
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
  const mediaMap = new Map(m.media.map((d) => [d.id, d]));
  const bindings = allMediaBindings(layers);
  const featRefs = featureRefsByPath(m, layers);

  // Collect BOTH IDs and SHA-256 digests of withheld/ephemeral/absent (non-non_audio) media
  // so digest-only source_media_sha256 bindings cannot evade the low_res_spectral waiver!
  const restrictedNonAudioIds = new Set<string>();
  const restrictedNonAudioShas = new Set<string>();
  for (const d of m.media) {
    if (
      d.status === "withheld" ||
      d.status === "ephemeral_local" ||
      (d.status === "absent" && d.absence_kind !== "non_audio")
    ) {
      restrictedNonAudioIds.add(d.id);
      if (d.sha256) restrictedNonAudioShas.add(d.sha256);
      const b = bindings.get(d.id);
      if (b) restrictedNonAudioShas.add(b.sha256);
    }
  }

  // Enforce governing policies (Mode B disclosures + ctx.policies) against destination_audience & projection
  const hasModeBDisclosure = [...(result.disclosures?.values() ?? [])].some(
    (d) => d.category === "policy_constraints",
  );
  const hasPolicyRef = [...layers.values()].some(
    (l) => l.kind === "governance" && l.subtype === "policy_ref",
  );
  const isLocalDest =
    (ctx.destination_audience === "local" ||
      ctx.destination_audience === "local_only" ||
      ctx.destination_audience === "local-only") &&
    ctx.local_only !== false;
  const governingPolicies = await collectGoverningPolicies(
    layers,
    result.disclosures ?? new Map(),
    ctx.policies ?? [],
  );
  if (
    governingPolicies.length > 0 ||
    (ctx.policies && ctx.policies.length > 0) ||
    hasModeBDisclosure ||
    hasPolicyRef
  ) {
    const policyReport = await evaluatePolicyConformance(
      m,
      layers,
      result.disclosures ?? new Map(),
      (result.signatures ?? []).map((s) => s.signature),
      {
        policies: ctx.policies ?? [],
        verifiedTargets: result.verifiedTargets,
        currentSnapshot: result.currentSnapshot,
      },
    );
    if (policyReport.violations.length > 0) {
      const first = policyReport.violations[0]!;
      throw new AuditumError(pol, first.message, { path: first.layer_id });
    }
    if (
      policyReport.unverified_external_policies.length > 0 &&
      !isLocalDest &&
      ctx.allowUnverifiedExternalPolicy !== true
    ) {
      const firstUnv = policyReport.unverified_external_policies[0]!;
      throw new AuditumError(
        pol,
        `Unverified policy_ref requires matching policy for non-local export (${firstUnv.policy_id})`,
        { path: firstUnv.layer_id },
      );
    }
    for (const gpol of governingPolicies) {
      const rp = gpol.constraints.redaction_policy;
      if (rp?.allowed_audiences !== undefined && !rp.allowed_audiences.includes(ctx.destination_audience)) {
        throw new AuditumError(
          pol,
          `Destination audience ${ctx.destination_audience} is not in policy ${gpol.policy_id} allowed_audiences`,
        );
      }
      if (rp?.denied_audiences?.includes(ctx.destination_audience)) {
        throw new AuditumError(
          pol,
          `Destination audience ${ctx.destination_audience} is denied by policy ${gpol.policy_id} denied_audiences`,
        );
      }
      if (rp?.allowed_projections !== undefined && !rp.allowed_projections.includes(m.projection)) {
        throw new AuditumError(
          pol,
          `Projection ${m.projection} is not in policy ${gpol.policy_id} allowed_projections`,
        );
      }
    }
  }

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
        ["auditum.core/1", "auditum.governance/1", "auditum.acoulogy/1"].includes(k) ||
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
  for (const [p, e] of Object.entries(m.entries)) {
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
      if (role === "feature") {
        for (const [, layer, fref] of featRefs.get(p) ?? []) {
          const recon = effectiveReconstructability(fref as unknown as Record<string, unknown>);
          const [boundMids, boundMshas] = boundMediaInfo(layer, fref, mediaMap, bindings);
          if (RECONSTRUCTABLE_STATES.has(recon)) {
            const candidates = new Set<string>([h, ...boundMshas]);
            const releaseOk = [...candidates].some((sha) =>
              active(layers, m.genesis_id, sha, ctx),
            );
            check(releaseOk, deny, "Reconstructable feature requires active media_release");
          } else if (recon === "low_res_spectral") {
            check(
              ctx.allow_low_res_spectral === true,
              deny,
              "low_res_spectral feature requires allow_low_res_spectral",
            );
            const boundToRestricted =
              [...boundMids].some((mid) => restrictedNonAudioIds.has(mid)) ||
              [...boundMshas].some((sha) => restrictedNonAudioShas.has(sha));
            if (m.projection === "absent" && boundToRestricted) {
              check(
                ctx.waive_withheld_low_res_spectral === true,
                deny,
                "low_res_spectral from withheld/restricted media forbidden in absent projection",
              );
            }
          }
        }
      }
    }
  }
  return true;
}
