"""Iterative DAG validation, evidence and host-scoped policy decisions."""

from collections import defaultdict, deque

from . import errors as E
from .jcs import sha256_jcs_hex
from .manifest import check_isolation, require, strings, unsafe_text
from .schema import audience, instant, validate
from .tensors import (
    EXPLICIT_RECONSTRUCTABLE_STATES,
    NUMERIC_DTYPES,
    RECONSTRUCTABLE_STATES,
    dtype_byte_width,
    effective_reconstructability,
    expected_tensor_bytes,
    is_json_mime,
    validate_binary_code_bytes,
    validate_feature_reconstructability,
    validate_static_svg,
    validate_tensor_bytes,
)

BAD = E.AUDITUM_E_INVALID_LAYER
DISC = E.AUDITUM_E_DISCLOSURE_INVALID
DIGEST = E.AUDITUM_E_DIGEST_MISMATCH
DENY = E.AUDITUM_E_MISSING_MEDIA_RELEASE
POL = E.AUDITUM_E_POLICY_VIOLATION
GOV = "auditum.governance/1"
ACOULOGY = "auditum.acoulogy/1"

_FLOAT_OR_COMPLEX_DTYPES = frozenset(("float16", "float32", "float64", "complex64", "complex128"))


def tips(layers):
    return sorted(layers.keys() - {p for l in layers.values() for p in l["parent_ids"]})


def topological(layers):
    children = defaultdict(list)
    pending = dict.fromkeys(layers, 0)
    for lid, l in layers.items():
        for p in l["parent_ids"]:
            if p in layers:
                children[p].append(lid)
                pending[lid] += 1
    queue = deque(sorted(k for k, v in pending.items() if not v))
    order = []
    while queue:
        v = queue.popleft()
        order.append(v)
        for c in children[v]:
            pending[c] -= 1
            if not pending[c]:
                queue.append(c)
    require(len(order) == len(layers), E.AUDITUM_E_CYCLE_DETECTED, "Layer cycle")
    return order


def ancestors(layers, lid):
    seen = set()
    stack = list(layers[lid]["parent_ids"])
    while stack:
        p = stack.pop()
        if p not in seen and p in layers:
            seen.add(p)
            stack.extend(layers[p]["parent_ids"])
    return seen


def snapshot_digest(m, parents):
    state = {k: m[k] for k in ("format", "genesis_id", "projection")}
    state["head_ids"] = sorted(parents)
    for k in ("profiles", "required_profiles", "logical_ids"):
        state[k] = sorted(m[k], key=lambda s: s.encode("utf-16-be"))
    state["media"] = sorted(m["media"], key=lambda d: d["id"])
    return sha256_jcs_hex(state)


_ABSENT_VALUE_STATUSES = frozenset({"unknown", "withheld", "unavailable", "not_applicable"})
_CLAIM_PERMISSION_BASIS = (
    ("heard_allowed", "observed"),
    ("measured_allowed", "measured"),
    ("inferred_allowed", "inferred"),
    ("interpreted_allowed", "interpreted"),
    ("speculative_allowed", "speculative"),
)


def check_time(l, media):
    for pair in (l.get("time_range_ms"), l.get("apparatus", {}).get("aperture_hz")):
        require(not pair or pair[0] <= pair[1], BAD, "Reversed endpoints")
    for rr in l.get("redacted_ranges_ms", []):
        require(rr["start_ms"] <= rr["end_ms"], BAD, "Reversed redacted_ranges_ms interval")
    rendition = l.get("input_rendition")
    if isinstance(rendition, dict):
        if "start_sample" in rendition and "end_sample" in rendition:
            require(
                rendition["start_sample"] < rendition["end_sample"],
                BAD,
                "Invalid rendition sample range",
            )
        if "start_ms" in rendition and "end_ms" in rendition:
            require(
                rendition["start_ms"] <= rendition["end_ms"],
                BAD,
                "Reversed rendition millisecond range",
            )
    for rel in l.get("relations", []):
        for key in ("source_time_range_ms", "target_time_range_ms"):
            pair = rel.get(key)
            require(not pair or pair[0] <= pair[1], BAD, "Reversed relation range")
    for f in l.get("feature_refs", []):
        pair = f.get("window_ms")
        require(not pair or pair[0] <= pair[1], BAD, "Reversed feature window")
        spec = f.get("spectral")
        if isinstance(spec, dict) and "fmin_hz" in spec and "fmax_hz" in spec:
            require(spec["fmin_hz"] <= spec["fmax_hz"], BAD, "Reversed spectral frequency range")
        vis = f.get("visual")
        if isinstance(vis, dict):
            for key in ("time_axis_ms", "freq_axis_hz"):
                vp = vis.get(key)
                require(not vp or vp[0] <= vp[1], BAD, "Reversed visual axis range")
    perms = l.get("claim_permissions") if isinstance(l.get("claim_permissions"), dict) else {}
    has_undetermined = False
    for tier in l.get("tiers", []):
        if tier.get("category") == "undetermined_limits":
            has_undetermined = True
        for event in tier["events"]:
            vstatus = event.get("value_status")
            if vstatus in _ABSENT_VALUE_STATUSES:
                require("value" not in event, BAD, "Value prohibited when value_status is absent")
                require(
                    bool(event.get("absence_reason")),
                    BAD,
                    "absence_reason required when value_status is absent",
                )
            ev_basis = event.get("basis")
            if ev_basis == "undetermined":
                has_undetermined = True
            if ev_basis:
                for perm_key, blocked_basis in _CLAIM_PERMISSION_BASIS:
                    if perms.get(perm_key) is False:
                        require(
                            ev_basis != blocked_basis,
                            BAD,
                            f"Basis {blocked_basis} disallowed by claim_permissions",
                        )
            for unit, basis in (("ms", "media_offset_ms"), ("sample", "media_sample"), ("utc", "utc_iso")):
                start = event.get("start_" + unit)
                end = event.get("end_" + unit, start)
                if start is None:
                    continue
                require(l["time_basis"] == basis, BAD, "Event time basis")
                if unit == "utc":
                    start, end = instant(start), instant(end)
                elif unit == "ms":
                    require(
                        end <= media[l["media_ref"]].get("duration_ms", end), BAD, "Media duration"
                    )
                require(start <= end, BAD, "Reversed event")
    if l.get("kind") == "observation" and perms.get("must_include_undetermined") is True:
        require(
            has_undetermined,
            BAD,
            "claim_permissions.must_include_undetermined requires an undetermined event or undetermined_limits tier",
        )


def _bound_media_info(layer, fref, media, bindings):
    bound_mids = {x for x in (fref.get("source_media_ref"), layer.get("media_ref")) if x}
    bound_mshas = set()
    if fref.get("source_media_sha256"):
        bound_mshas.add(fref["source_media_sha256"])
    rend = layer.get("input_rendition")
    if isinstance(rend, dict) and rend.get("submitted_sha256"):
        bound_mshas.add(rend["submitted_sha256"])
    for mid in bound_mids:
        desc = media.get(mid)
        if desc and desc.get("sha256"):
            bound_mshas.add(desc["sha256"])
        if mid in bindings:
            bound_mshas.add(bindings[mid]["sha256"])
    return bound_mids, bound_mshas


def _feature_refs_by_path(m, layers):
    entries = m["entries"]
    features_by_sha = defaultdict(list)
    for p, e in entries.items():
        if e["role"] == "feature":
            features_by_sha[e["sha256"]].append(p)
    by_path = defaultdict(list)
    for lid, l in layers.items():
        if l.get("kind") != "observation":
            continue
        for f in l.get("feature_refs", []):
            h = f["sha256"]
            matches = [
                p
                for p in features_by_sha[h]
                if p == f.get("path", p) and entries[p]["media_type"] == f["mime"]
            ]
            for mp in matches:
                by_path[mp].append((lid, l, f))
    return by_path


def _all_media_bindings(layers):
    bindings = {}
    for l in layers.values():
        for b in l.get("media_bindings", []):
            bindings.setdefault(b["media_id"], b)
    return bindings


def _validate_acoulogy_ext(acoulogy_obj, layers, pl, known_feature_shas, pf):
    validate(acoulogy_obj, "acoulogy", BAD)
    for ap in acoulogy_obj.get("apertures", []):
        for key in ("range_hz", "window_ms", "dynamic_range_db"):
            pair = ap.get(key)
            require(not pair or pair[0] <= pair[1], BAD, "Reversed acoulogy aperture range")
    for rel in acoulogy_obj.get("cross_scale_relations", []):
        pair = rel.get("time_range_ms")
        require(not pair or pair[0] <= pair[1], BAD, "Reversed acoulogy cross_scale time_range_ms")
    for ar in acoulogy_obj.get("alternative_readings", []):
        if "layer_id" in ar:
            require(
                ar["layer_id"] in layers or ar["layer_id"] in pl,
                BAD,
                "acoulogy alternative_reading references unknown layer",
            )
    ens = acoulogy_obj.get("ensemble")
    if isinstance(ens, dict):
        for pid in ens["participant_layer_ids"]:
            require(
                pid in layers or pid in pl,
                BAD,
                "acoulogy ensemble participant_layer_id not found",
            )
        edges = ens.get("influence_edges", [])
        verified_edges = 0
        for edge in edges:
            src = edge["from_layer_id"]
            dst = edge["to_layer_id"]
            require(src != dst, BAD, "acoulogy influence_edge cannot self-reference")
            if ens["kind"] == "ear_swarm":
                require(
                    src in layers and dst in layers,
                    BAD,
                    "acoulogy ear_swarm influence_edge endpoints must both be present layers",
                )
                require(
                    src in ancestors(layers, dst),
                    BAD,
                    "acoulogy ear_swarm influence_edge must follow causal DAG ancestry",
                )
                verified_edges += 1
            else:
                require(
                    (src in layers or src in pl) and (dst in layers or dst in pl),
                    BAD,
                    "acoulogy influence_edge references unknown layer",
                )
                if src in layers and dst in layers:
                    require(
                        src in ancestors(layers, dst),
                        BAD,
                        "acoulogy influence_edge must follow causal DAG ancestry",
                    )
                    verified_edges += 1
        if ens["kind"] == "ear_swarm":
            require(
                verified_edges >= 1,
                BAD,
                "acoulogy ear_swarm requires at least one verified causal influence_edge",
            )
    for hp in acoulogy_obj.get("human_projections", []):
        fsha = hp.get("source_feature_sha256")
        if fsha is not None:
            require(
                fsha in known_feature_shas or fsha in pf,
                BAD,
                "acoulogy human_projection references unknown source_feature_sha256",
            )


def check_graph(
    m, layers, disclosures, signatures, *, registry=None, approved_pruning=(), payloads=None
):
    order = topological(layers)
    genesis = m["genesis_id"]
    media = {d["id"]: d for d in m["media"]}
    profiles = set(m["profiles"])
    require(sorted(m["head_ids"]) == tips(layers), E.AUDITUM_E_HEAD_INVALID, "Head set mismatch")
    registry = (registry or {}).get(genesis, {})
    keys = ("pruned_layer_ids", "pruned_media_sha256", "pruned_disclosure_ids", "pruned_feature_sha256")
    removed = [set() for _ in keys]
    pl, pm, pd, pf = removed
    state = "intact"
    cuts = {}
    for lid, l in layers.items():
        if l["kind"] == "forgetting":
            cuts[lid] = l
            if (genesis, lid, l.get("scope", "encounter")) not in approved_pruning:
                state = "declared_pruned"
            elif state == "intact":
                state = "authorized_pruned"
            for bag, k in zip(removed, keys):
                bag.update(l.get(k, ()))
    # Ledger entries always prevent resurrection. Only missing references without
    # in-bundle evidence make the verification depend on the ledger.
    ledger_layers = set(registry.get(keys[0], ())) - pl
    ledger_disclosures = set(registry.get(keys[2], ())) - pd
    ledger_features = set(registry.get(keys[3], ())) - pf
    pl.update(ledger_layers)
    pm.update(registry.get(keys[1], ()))
    pd.update(ledger_disclosures)
    pf.update(ledger_features)
    dependent = genesis in ledger_layers
    entries = m["entries"]
    payload_shas = {e["sha256"] for e in entries.values()}
    accessible = payload_shas | {d["sha256"] for d in media.values() if d["status"] == "external"}
    require(
        not (pl & layers.keys() or pd & disclosures.keys() or pm & accessible or pf & payload_shas),
        E.AUDITUM_E_FORGETTING_INVALID,
        "Resurrection in encounter",
    )
    require(
        {k for k, l in layers.items() if l["kind"] == "encounter"}
        == ({genesis} if genesis not in pl else set()),
        E.AUDITUM_E_GENESIS_INVALID,
        "Genesis mismatch",
    )
    for obj in [*layers.values(), *disclosures.values(), *signatures]:
        require(obj.get("ext", {}).keys() <= profiles, BAD, "Undeclared extension")
    if (
        disclosures
        or signatures
        or any(
            l["kind"] in ("governance", "forgetting") or l.get("disclosures")
            for l in layers.values()
        )
    ):
        require(GOV in profiles, E.AUDITUM_E_INVALID_MANIFEST, "Governance profile required")
    refs = defaultdict(set)
    features = defaultdict(list)
    used = set()
    bindings = {}
    bound = defaultdict(list)
    grants = set()
    receipts = {}
    stripped = set()
    feature_refs_on_path = defaultdict(list)
    all_declared_feature_shas = set()
    for p, e in entries.items():
        if e["role"] == "feature":
            features[e["sha256"]].append(p)
    ancestors_cache = {}

    def get_ancestors(layer_id):
        if layer_id not in ancestors_cache:
            ancestors_cache[layer_id] = ancestors(layers, layer_id)
        return ancestors_cache[layer_id]

    for lid in order:
        l = layers[lid]
        kind = l["kind"]
        dependent |= not ledger_layers.isdisjoint(l["parent_ids"])
        require(
            all(p in layers or p in pl for p in l["parent_ids"]),
            E.AUDITUM_E_MISSING_PARENT,
            "Missing parent",
        )
        for d in l.get("disclosures", []):
            refs["disclosure:" + d].add(lid)
        if "/" in kind:
            require(
                any(k.split("/")[0] == kind.split("/")[0] for k in profiles),
                BAD,
                "Unknown extension domain",
            )
            continue
        for key in (
            "media_refs",
            "input_media_refs",
            "output_media_refs",
            "media_ref",
            "preserves_timeline_of",
        ):
            ids = (
                [l[key]]
                if key in ("media_ref", "preserves_timeline_of") and key in l
                else l.get(key, [])
            )
            require(
                all(x in media for x in ids),
                E.AUDITUM_E_INVALID_MEDIA_ENTRY,
                "Unknown media reference",
            )
        require(
            all(x in layers or x in pl for x in l.get("target_layer_ids", [])),
            BAD,
            "Missing target",
        )
        dependent |= not ledger_layers.isdisjoint(l.get("target_layer_ids", []))

        # Policy ancestor binding checks (v1.0-draft3)
        plids = l.get("policy_layer_ids", [])
        if plids:
            past = get_ancestors(lid)
            present_cited_policies = []
            for pid in plids:
                require(pid != lid, POL, "policy_layer_ids cannot self-reference")
                if pid in layers:
                    require(
                        pid in past,
                        POL,
                        "policy_layer_ids must reference a strict ancestor policy_ref layer",
                    )
                    target_pol = layers[pid]
                    require(
                        target_pol["kind"] == "governance"
                        and target_pol.get("subtype") == "policy_ref",
                        POL,
                        "policy_layer_ids must reference a governance policy_ref layer",
                    )
                    present_cited_policies.append(target_pol)
                else:
                    require(pid in pl, POL, "policy_layer_ids references missing policy layer")
                    dependent |= pid in ledger_layers
            if kind == "observation" and "orientation_sha256" in l and present_cited_policies:
                require(
                    all(l["orientation_sha256"] == tp["policy_sha256"] for tp in present_cited_policies),
                    POL,
                    "observation.orientation_sha256 must match every present cited ancestor policy_ref.policy_sha256",
                )
        elif kind == "observation" and "orientation_sha256" in l:
            past = get_ancestors(lid)
            anc_policy_refs = [
                layers[a]
                for a in past
                if layers[a]["kind"] == "governance" and layers[a].get("subtype") == "policy_ref"
            ]
            if anc_policy_refs:
                require(
                    any(pr["policy_sha256"] == l["orientation_sha256"] for pr in anc_policy_refs),
                    POL,
                    "observation.orientation_sha256 does not match any ancestor policy_ref.policy_sha256",
                )

        if kind == "governance":
            for ref_key in ("policy_layer_id", "supersedes_policy_layer_id"):
                ref_pid = l.get(ref_key)
                if ref_pid is not None:
                    past = get_ancestors(lid)
                    require(ref_pid != lid, POL, f"{ref_key} cannot self-reference")
                    if ref_pid in layers:
                        require(
                            ref_pid in past,
                            POL,
                            f"{ref_key} must reference a strict ancestor policy_ref layer",
                        )
                        target_pol = layers[ref_pid]
                        require(
                            target_pol["kind"] == "governance"
                            and target_pol.get("subtype") == "policy_ref",
                            POL,
                            f"{ref_key} must reference a governance policy_ref layer",
                        )
                    else:
                        require(ref_pid in pl, POL, f"{ref_key} references missing policy layer")
                        dependent |= ref_pid in ledger_layers

        if kind == "observation":
            cpol = l.get("context_policy")
            cids = l.get("context_layer_ids", [])
            if cpol == "independent":
                require(not cids, BAD, "Independent observation must not declare context_layer_ids")
            elif cpol == "informed":
                require(bool(cids), BAD, "Informed observation requires context_layer_ids")
            for cid in cids:
                require(cid != lid and (cid in layers or cid in pl), BAD, "Invalid context layer ref")
            dependent |= not ledger_layers.isdisjoint(cids)
            rids = l.get("report_of_layer_ids", [])
            for rid in rids:
                require(
                    rid != lid and (rid in layers or rid in pl),
                    BAD,
                    "Invalid report_of_layer_ids ref",
                )
            dependent |= not ledger_layers.isdisjoint(rids)
        if kind == "derivation":
            cond_ids = l.get("conditioning_layer_ids", [])
            for cid in cond_ids:
                require(
                    cid != lid and (cid in layers or cid in pl),
                    BAD,
                    "Invalid conditioning layer ref",
                )
            dependent |= not ledger_layers.isdisjoint(cond_ids)
        check_time(l, media)

        layer_feature_shas = set()
        for f in l.get("feature_refs", []):
            h = f["sha256"]
            all_declared_feature_shas.add(h)
            layer_feature_shas.add(h)
            refs["feature:sha256:" + h].add(lid)
            if "source_media_ref" in f:
                require(
                    f["source_media_ref"] in media,
                    E.AUDITUM_E_INVALID_MEDIA_ENTRY,
                    "Unknown feature source_media_ref",
                )
            validate_feature_reconstructability(f)
            matches = [
                p
                for p in features[h]
                if p == f.get("path", p) and entries[p]["media_type"] == f["mime"]
            ]
            require(not features[h] or len(matches) == 1, BAD, "Feature reference mismatch")
            dtype = f.get("dtype")
            space = f.get("embedding_space")
            tensor = f.get("tensor")
            binary_code = f.get("binary_code")
            rclass = f.get("representation_class")
            declared_path = f.get("path")
            target_path = matches[0] if matches else declared_path
            is_f32_path = bool(target_path and target_path.endswith(".f32"))
            is_json_path = bool(target_path and target_path.endswith(".json"))
            if is_f32_path and (dtype is not None or isinstance(space, dict)):
                require(
                    dtype is None or dtype == "float32",
                    BAD,
                    "Feature .f32 path contradicts declared dtype",
                )
                require(
                    f["mime"] == "application/octet-stream",
                    BAD,
                    "Feature .f32 requires application/octet-stream MIME",
                )
            if isinstance(tensor, dict):
                require(
                    dtype in NUMERIC_DTYPES,
                    BAD,
                    "Tensor feature requires numeric dtype",
                )
                require(
                    f["mime"] == "application/octet-stream",
                    BAD,
                    "Tensor feature requires application/octet-stream MIME",
                )
                if "axes" in tensor:
                    require(
                        len(tensor["axes"]) == len(tensor["shape"]),
                        BAD,
                        "Tensor axes length must equal tensor shape rank",
                    )
                exp_bytes = expected_tensor_bytes(tensor["shape"], dtype)
                if matches:
                    mp = matches[0]
                    require(
                        entries[mp]["bytes"] == exp_bytes,
                        BAD,
                        f"Tensor {dtype} {tensor['shape']} byte length mismatch",
                    )
                    if payloads is not None and mp in payloads:
                        validate_tensor_bytes(payloads[mp], tensor["shape"], dtype)
            elif dtype in NUMERIC_DTYPES:
                require(
                    f["mime"] == "application/octet-stream",
                    BAD,
                    f"Feature dtype {dtype} requires application/octet-stream MIME",
                )
                require(not is_json_path, BAD, f"Feature dtype {dtype} contradicts .json path")
                if dtype != "float32":
                    require(not is_f32_path, BAD, f"Feature dtype {dtype} contradicts .f32 path")
                if matches:
                    mp = matches[0]
                    nbytes = entries[mp]["bytes"]
                    width = dtype_byte_width(dtype)
                    if isinstance(space, dict):
                        dims = space["dimensions"]
                        require(
                            nbytes == dims * width,
                            BAD,
                            f"Embedding {dtype} byte length mismatch",
                        )
                    else:
                        require(
                            nbytes >= width and nbytes % width == 0,
                            BAD,
                            f"Feature {dtype} byte length invalid",
                        )
                    if payloads is not None and mp in payloads and dtype in _FLOAT_OR_COMPLEX_DTYPES:
                        validate_tensor_bytes(payloads[mp], [nbytes // width], dtype)
            elif dtype == "json":
                require(is_json_mime(f["mime"]), BAD, "Feature dtype json requires valid JSON MIME")
                require(not is_f32_path, BAD, "Feature dtype json contradicts .f32 path")
            elif matches and isinstance(space, dict):
                mp = matches[0]
                if mp.endswith(".f32"):
                    require(
                        entries[mp]["bytes"] == space["dimensions"] * 4,
                        BAD,
                        "Embedding float32 byte length mismatch",
                    )
                    if payloads is not None and mp in payloads:
                        validate_tensor_bytes(payloads[mp], [space["dimensions"]], "float32")
            if rclass == "binary_code":
                require(
                    isinstance(binary_code, dict),
                    BAD,
                    "binary_code representation_class requires binary_code metadata",
                )
            if isinstance(binary_code, dict):
                if dtype == "hex":
                    require(
                        binary_code["encoding"] == "hex_utf8",
                        BAD,
                        "Feature dtype hex requires binary_code.encoding hex_utf8",
                    )
                elif dtype == "binary":
                    require(
                        binary_code["encoding"] == "raw_binary",
                        BAD,
                        "Feature dtype binary requires binary_code.encoding raw_binary",
                    )
                if matches and payloads is not None and matches[0] in payloads:
                    validate_binary_code_bytes(payloads[matches[0]], binary_code)
            if f["mime"].lower() == "image/svg+xml" and matches and payloads is not None and matches[0] in payloads:
                validate_static_svg(payloads[matches[0]])
            if matches:
                feature_refs_on_path[matches[0]].append((lid, l, f))
            used.update(matches)

        # Verify tier.feature_ref_sha256 references a feature in this layer or an ancestor observation
        if kind == "observation":
            tier_fshas = [t["feature_ref_sha256"] for t in l.get("tiers", []) if "feature_ref_sha256" in t]
            if tier_fshas:
                visible_fshas = set(layer_feature_shas) | pf
                for anc_id in get_ancestors(lid):
                    anc = layers[anc_id]
                    if anc.get("kind") == "observation":
                        for af in anc.get("feature_refs", []):
                            visible_fshas.add(af["sha256"])
                for fsha in tier_fshas:
                    require(
                        fsha in visible_fshas or bool(pl),
                        BAD,
                        f"tier.feature_ref_sha256 {fsha} not found in layer or ancestor feature_refs",
                    )

        for b in l.get("media_bindings", []):
            mid = b["media_id"]
            require(
                mid in media and mid not in bound[lid] and bindings.setdefault(mid, b) == b,
                DIGEST,
                "Invalid media binding",
            )
            bound[lid].append(mid)
            for a, k in (("sha256", "sha256"), ("bytes", "byte_length"), ("mime", "mime_type")):
                require(media[mid].get(a, b[k]) == b[k], DIGEST, "Media binding does not match")
            check_isolation(media[mid], b["sha256"], accessible)
        seen = set()
        for r in l.get("media_releases", []):
            key = (r["media_sha256"], r["audience"])
            require(
                key not in seen
                and r["genesis_id"] == genesis
                and r["authorized_by"] == l["authority"],
                BAD,
                "Release binding",
            )
            seen.add(key)
            if not r.get("revoked"):
                grants.add(key[0])
        if l.get("subtype") == "projection_receipt":
            receipts[lid] = l

    # Validate Tier 2 auditum.acoulogy/1 extension payloads (including ear_swarm causal DAG check)
    for lid in order:
        ext_map = layers[lid].get("ext")
        if isinstance(ext_map, dict) and ACOULOGY in ext_map:
            _validate_acoulogy_ext(ext_map[ACOULOGY], layers, pl, all_declared_feature_shas, pf)

    # Reconstructability & Forgetting Cascade Gate for present features
    restricted_media_digests = {}
    for mid, desc in media.items():
        if desc["status"] in ("ephemeral_local", "withheld", "absent") and desc.get("absence_kind") != "non_audio":
            if desc.get("sha256"):
                restricted_media_digests[desc["sha256"]] = desc["status"]
            if mid in bindings:
                restricted_media_digests[bindings[mid]["sha256"]] = desc["status"]

    for mp, ref_list in feature_refs_on_path.items():
        f_sha = entries[mp]["sha256"]
        for _lid, layer, fref in ref_list:
            recon = effective_reconstructability(fref)
            bound_mids, bound_mshas = _bound_media_info(layer, fref, media, bindings)
            if recon in RECONSTRUCTABLE_STATES:
                if (bound_mshas & pm) or any(
                    mid in media and media[mid].get("absence_kind") == "forgotten"
                    for mid in bound_mids
                ):
                    raise E.AuditumError(
                        E.AUDITUM_E_FORGETTING_INVALID,
                        "Surviving reconstructable feature bound to forgotten media",
                        path=mp,
                    )
                for mid in bound_mids:
                    if (
                        mid in media
                        and media[mid]["status"] in ("ephemeral_local", "withheld", "absent")
                        and media[mid].get("absence_kind") != "non_audio"
                    ):
                        raise E.AuditumError(
                            E.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
                            if media[mid]["status"] == "ephemeral_local"
                            else E.AUDITUM_E_INVALID_MEDIA_ENTRY,
                            "Reconstructable feature bound to restricted media",
                            path=mp,
                        )
                for msha in bound_mshas:
                    if msha in restricted_media_digests:
                        rstat = restricted_media_digests[msha]
                        raise E.AuditumError(
                            E.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
                            if rstat == "ephemeral_local"
                            else E.AUDITUM_E_INVALID_MEDIA_ENTRY,
                            "Reconstructable feature bound to restricted media digest",
                            path=mp,
                        )
            if recon in EXPLICIT_RECONSTRUCTABLE_STATES:
                if m["projection"] == "absent":
                    raise E.AuditumError(
                        E.AUDITUM_E_INVALID_MEDIA_ENTRY,
                        "Reconstructable feature forbidden in absent projection",
                        path=mp,
                    )
                if m["projection"] != "full":
                    require(
                        f_sha in grants or bool(bound_mshas & grants),
                        DENY,
                        "Missing media_release grant declaration for reconstructable feature",
                        mp,
                    )

    if m["projection"] != "full":
        require(
            all(d["status"] != "embedded" or d["sha256"] in grants for d in media.values()),
            DENY,
            "Missing grant declaration",
        )
    require(used == {p for ps in features.values() for p in ps}, BAD, "Orphan feature")
    maximal = set(receipts)
    for lid, l in receipts.items():
        past = get_ancestors(lid)
        maximal.difference_update(past)
        subjects = ["disclosure:" + h for h in l["stripped_disclosure_ids"]]
        subjects += ["media:sha256:" + h for h in l["stripped_media_sha256"]]
        subjects += ["feature:sha256:" + h for h in l.get("stripped_feature_sha256", [])]
        require(
            sorted(subjects) == sorted(a["subject"] for a in l["absences"]),
            DISC,
            "Stripping absence mismatch",
        )
        for s in subjects:
            require(s[-64:] not in payload_shas, DISC, "Stripped artifact still present")
            if not s.startswith("media:"):
                require(
                    refs[s] & past
                    or (
                        pl
                        and not refs[s]
                        and any(
                            cuts[c]["pruned_layer_ids"] for c in cuts if lid in get_ancestors(c)
                        )
                    ),
                    DISC,
                    "Unrelated stripping receipt",
                )
            stripped.add(s)
    require(
        all(receipts[k]["target_projection"] == m["projection"] for k in maximal),
        DISC,
        "Projection receipt mismatch",
    )
    require(m["projection"] != "redacted" or receipts or cuts, DISC, "Redacted without evidence")
    require(all("disclosure:" + k in refs for k in disclosures), DISC, "Orphan disclosure")
    for s in refs.keys() - stripped:
        if s.startswith("feature:"):
            fhex = s[-64:]
            require(bool(features[fhex]) or fhex in pf, BAD, "Missing feature")
            dependent |= fhex in ledger_features
        else:
            require(s[11:] in disclosures or s[11:] in pd, DISC, "Missing disclosure")
            dependent |= s[11:] in ledger_disclosures
    if dependent and state == "intact":
        state = "authorized_pruned"
    current = None
    if len(m["head_ids"]) == 1:
        lid = m["head_ids"][0]
        l = layers[lid]
        if l["kind"] == "governance" and l["subtype"] == "snapshot_attestation":
            require(
                sorted(l["parent_ids"]) == tips({k: v for k, v in layers.items() if k != lid})
                and l["snapshot_sha256"] == snapshot_digest(m, l["parent_ids"]),
                DIGEST,
                "Snapshot mismatch",
            )
            current = lid
    return state, dependent, bound, current


def check_context(ctx):
    require(
        isinstance(ctx, dict)
        and audience(ctx.get("destination_audience"))
        and instant(ctx.get("evaluation_time")),
        DENY,
        "Host context required",
    )
    for k in (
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
    ):
        if k in ctx:
            items = ctx[k]
            require(
                isinstance(items, list)
                and all(isinstance(t, str) and t for t in items)
                and len(set(items)) == len(items),
                DENY,
                "Invalid host list",
            )
    if "policies" in ctx:
        require(
            isinstance(ctx["policies"], (list, tuple)),
            DENY,
            "ExportContext.policies must be a list of policies",
        )
    for bk in ("local_only", "allow_unverified_external_policy"):
        if bk in ctx:
            require(
                isinstance(ctx[bk], bool),
                DENY,
                f"ExportContext.{bk} must be a boolean",
            )
    if ctx.get("local_only") is True:
        require(
            ctx.get("destination_audience") in ("local", "local_only", "local-only"),
            DENY,
            "local_only requires a local destination_audience",
        )
    require(
        not set(ctx.get("approved_receipts", [])).intersection(ctx.get("rejected_receipts", [])),
        DENY,
        "Contradictory receipt decisions",
    )


def active(layers, genesis, digest, ctx):
    grants = []
    revocations = {}
    now = instant(ctx.get("evaluation_time"))
    dest = ctx.get("destination_audience")
    trust = ctx.get("trusted_authorities")
    check_context(ctx)
    for lid, l in layers.items():
        if l["kind"] != "governance" or l["subtype"] != "media_release":
            continue
        created = instant(l["created_at"])
        if created > now:
            continue
        for r in l["media_releases"]:
            if (r["media_sha256"], r["genesis_id"], r["audience"]) != (digest, genesis, dest):
                continue
            if lid in ctx.get("rejected_receipts", ()):
                continue
            authorized = lid in ctx.get("approved_receipts", ()) and (
                trust is None or l["authority"] in trust
            )
            if r.get("revoked"):
                if not authorized:
                    return False
                revocations[lid] = created
            elif authorized and ("expires_at" not in r or instant(r["expires_at"]) > now):
                grants.append((lid, created))
    return any(
        all(t > rt for rt in revocations.values())
        and (not revocations or revocations.keys() <= ancestors(layers, k))
        for k, t in grants
    )


def authorize(
    m, layers, objects, state, ctx, *, verified_targets=(), current_snapshot=False
):
    from .policy import _coerce_policy, evaluate_policy_conformance

    check_context(ctx)
    require(
        state == "intact"
        or state == "authorized_pruned"
        and ctx.get("policy_history_confirmed") is True,
        DENY,
        "Incomplete policy history",
    )
    media_map = {d["id"]: d for d in m["media"]}
    bindings = _all_media_bindings(layers)
    feat_refs = _feature_refs_by_path(m, layers)
    restricted_media_ids = {
        mid
        for mid, d in media_map.items()
        if d["status"] in ("withheld", "ephemeral_local", "absent")
        and d.get("absence_kind") != "non_audio"
    }
    restricted_media_shas = set()
    for mid in restricted_media_ids:
        if media_map[mid].get("sha256"):
            restricted_media_shas.add(media_map[mid]["sha256"])
        if mid in bindings:
            restricted_media_shas.add(bindings[mid]["sha256"])

    # Enforce governing policies (Mode B policy_constraints disclosures + ExportContext.policies)
    disclosures_map = {
        "sha256:" + p.split("/")[-1][:-5]: obj
        for p, obj in objects.items()
        if p.startswith("disclosures/") and p.endswith(".json")
    }
    signatures_list = [obj for p, obj in objects.items() if p.startswith("signatures/")]
    ctx_policies = list(ctx.get("policies") or ())
    has_mode_b = any(d.get("category") == "policy_constraints" for d in disclosures_map.values())
    has_policy_ref = any(
        l.get("kind") == "governance" and l.get("subtype") == "policy_ref"
        for l in layers.values()
    )
    dest_aud = ctx["destination_audience"]
    is_local_dest = (
        dest_aud in ("local", "local_only", "local-only")
        and ctx.get("local_only") is not False
    )
    if ctx_policies or has_mode_b or has_policy_ref:
        pol_report = evaluate_policy_conformance(
            m,
            layers,
            disclosures_map,
            signatures_list,
            policies=ctx_policies,
            verified_targets=verified_targets,
            current_snapshot=current_snapshot,
        )
        if pol_report["violations"]:
            first_v = pol_report["violations"][0]
            raise E.AuditumError(POL, first_v["message"], path=first_v.get("layer_id"))

        if (
            pol_report["unverified_external_policies"]
            and not is_local_dest
            and ctx.get("allow_unverified_external_policy") is not True
        ):
            first_u = pol_report["unverified_external_policies"][0]
            raise E.AuditumError(
                POL,
                f"Unverified policy_ref requires matching policy for non-local export ({first_u['policy_id']!r})",
                path=first_u.get("layer_id"),
            )

        # Check destination_audience and manifest.projection against every governing policy
        governing_docs = []
        seen_profs = set()
        for item in ctx_policies:
            pol_doc, prof_sha = _coerce_policy(item)
            if prof_sha not in seen_profs:
                seen_profs.add(prof_sha)
                governing_docs.append(pol_doc)
        for disc in disclosures_map.values():
            if disc.get("category") == "policy_constraints":
                pol_doc, prof_sha = _coerce_policy(disc["payload"])
                if prof_sha not in seen_profs:
                    seen_profs.add(prof_sha)
                    governing_docs.append(pol_doc)
        for pol_doc in governing_docs:
            rp = pol_doc.get("constraints", {}).get("redaction_policy", {})
            if "denied_audiences" in rp and dest_aud in set(rp["denied_audiences"] or ()):
                raise E.AuditumError(
                    POL,
                    f"Destination audience {dest_aud!r} denied by policy {pol_doc['policy_id']!r}",
                )
            if "allowed_audiences" in rp and rp["allowed_audiences"] is not None:
                if dest_aud not in set(rp["allowed_audiences"]):
                    raise E.AuditumError(
                        POL,
                        f"Destination audience {dest_aud!r} excluded by policy {pol_doc['policy_id']!r} allowed_audiences",
                    )
            if "allowed_projections" in rp and rp["allowed_projections"] is not None:
                if m["projection"] not in set(rp["allowed_projections"]):
                    raise E.AuditumError(
                        POL,
                        f"Projection {m['projection']!r} excluded by policy {pol_doc['policy_id']!r} allowed_projections",
                    )

    for d in m["media"]:
        if d["status"] == "embedded":
            require(active(layers, m["genesis_id"], d["sha256"], ctx), DENY, "No active grant")
        if d["status"] == "external":
            require(
                sha256_jcs_hex(d) in ctx.get("approved_external", ()), DENY, "Unapproved resolver"
            )
        if d["status"] not in ("external", "embedded"):
            allowed = {"id", "status", "absence_kind", "attributed_to"}
            if d["id"] in ctx.get("approved_absence_metadata", ()):
                allowed.update(
                    ("sha256", "bytes", "mime", "duration_ms", "sample_rate_hz", "channels")
                )
            require(d.keys() <= allowed, DENY, "Unsanitized absence")
    require(
        set(m["profiles"]) - {GOV, "auditum.core/1", ACOULOGY} <= set(ctx.get("reviewed_profiles", ())),
        DENY,
        "Profile review required",
    )
    require(ctx.get("public_fields_reviewed") is True, DENY, "Review public fields for destination")
    require(
        not any(unsafe_text(s) for s in strings([m, objects])), DENY, "Unsafe exported URI or path"
    )
    for p, e in m["entries"].items():
        role, h = e["role"], e["sha256"]
        if role in ("preview", "extension", "feature", "disclosure"):
            require(h in ctx.get("approved_" + role, ()), DENY, "Unapproved " + role)
            if role == "disclosure":
                obj = objects[p]
                require(
                    obj["audience"] == ctx["destination_audience"]
                    and ("redaction_hint" not in obj or h in ctx.get("approved_hints", ())),
                    DENY,
                    "Disclosure policy",
                )
            if role == "preview" and (
                e["media_type"].lower().startswith("audio/")
                or h not in ctx.get("non_audio_previews", ())
            ):
                require(active(layers, m["genesis_id"], h, ctx), DENY, "Unreleased preview")
            if role == "feature":
                for _lid, layer, fref in feat_refs.get(p, ()):
                    recon = effective_reconstructability(fref)
                    bound_mids, bound_mshas = _bound_media_info(layer, fref, media_map, bindings)
                    if recon in RECONSTRUCTABLE_STATES:
                        release_ok = any(
                            active(layers, m["genesis_id"], target_sha, ctx)
                            for target_sha in {h, *bound_mshas}
                        )
                        require(
                            release_ok,
                            DENY,
                            "Reconstructable feature requires active media_release",
                        )
                    elif recon == "low_res_spectral":
                        require(
                            ctx.get("allow_low_res_spectral") is True,
                            DENY,
                            "low_res_spectral feature requires allow_low_res_spectral",
                        )
                        from_restricted = bool(bound_mids & restricted_media_ids) or bool(
                            bound_mshas & restricted_media_shas
                        )
                        if m["projection"] == "absent" and from_restricted:
                            require(
                                ctx.get("waive_withheld_low_res_spectral") is True,
                                DENY,
                                "low_res_spectral from withheld/restricted media forbidden in absent projection",
                            )
    return True
