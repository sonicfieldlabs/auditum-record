"""Iterative DAG validation, evidence and host-scoped policy decisions."""

from collections import defaultdict, deque
import re

from . import errors as E
from .jcs import sha256_jcs_hex
from .manifest import check_isolation, require, strings, unsafe_text
from .schema import audience, instant

BAD = E.AUDITUM_E_INVALID_LAYER
DISC = E.AUDITUM_E_DISCLOSURE_INVALID
DIGEST = E.AUDITUM_E_DIGEST_MISMATCH
DENY = E.AUDITUM_E_MISSING_MEDIA_RELEASE
GOV = "auditum.governance/1"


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
    perms = l.get("claim_permissions") if isinstance(l.get("claim_permissions"), dict) else {}
    for tier in l.get("tiers", []):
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
            if ev_basis:
                for perm_key, blocked_basis in _CLAIM_PERMISSION_BASIS:
                    if perms.get(perm_key) is False:
                        require(ev_basis != blocked_basis, BAD, f"Basis {blocked_basis} disallowed by claim_permissions")
            for unit, basis in (("ms", "media_offset_ms"), ("utc", "utc_iso")):
                start = event.get("start_" + unit)
                end = event.get("end_" + unit, start)
                if start is None:
                    continue
                require(l["time_basis"] == basis, BAD, "Event time basis")
                if unit == "utc":
                    start, end = instant(start), instant(end)
                else:
                    require(
                        end <= media[l["media_ref"]].get("duration_ms", end), BAD, "Media duration"
                    )
                require(start <= end, BAD, "Reversed event")


def check_graph(m, layers, disclosures, signatures, *, registry=None, approved_pruning=()):
    order = topological(layers)
    genesis = m["genesis_id"]
    media = {d["id"]: d for d in m["media"]}
    profiles = set(m["profiles"])
    require(sorted(m["head_ids"]) == tips(layers), E.AUDITUM_E_HEAD_INVALID, "Head set mismatch")
    registry = (registry or {}).get(genesis, {})
    keys = ("pruned_layer_ids", "pruned_media_sha256", "pruned_disclosure_ids")
    removed = [set() for _ in keys]
    pl, pm, pd = removed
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
                bag.update(l[k])
    # Ledger entries always prevent resurrection. Only missing references without
    # in-bundle evidence make the verification depend on the ledger.
    ledger_layers = set(registry.get(keys[0], ())) - pl
    ledger_disclosures = set(registry.get(keys[2], ())) - pd
    pl.update(ledger_layers)
    pm.update(registry.get(keys[1], ()))
    pd.update(ledger_disclosures)
    dependent = genesis in ledger_layers
    entries = m["entries"]
    payloads = {e["sha256"] for e in entries.values()}
    accessible = payloads | {d["sha256"] for d in media.values() if d["status"] == "external"}
    require(
        not (pl & layers.keys() or pd & disclosures.keys() or pm & accessible),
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
    for p, e in entries.items():
        if e["role"] == "feature":
            features[e["sha256"]].append(p)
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
        for key in ("media_refs", "input_media_refs", "output_media_refs", "media_ref"):
            ids = [l[key]] if key == "media_ref" and key in l else l.get(key, [])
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
                require(rid != lid and (rid in layers or rid in pl), BAD, "Invalid report_of_layer_ids ref")
            dependent |= not ledger_layers.isdisjoint(rids)
        if kind == "derivation":
            cond_ids = l.get("conditioning_layer_ids", [])
            for cid in cond_ids:
                require(cid != lid and (cid in layers or cid in pl), BAD, "Invalid conditioning layer ref")
            dependent |= not ledger_layers.isdisjoint(cond_ids)
        check_time(l, media)
        for f in l.get("feature_refs", []):
            h = f["sha256"]
            refs["feature:sha256:" + h].add(lid)
            matches = [
                p
                for p in features[h]
                if p == f.get("path", p) and entries[p]["media_type"] == f["mime"]
            ]
            require(not features[h] or len(matches) == 1, BAD, "Feature reference mismatch")
            dtype = f.get("dtype")
            space = f.get("embedding_space")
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
            if dtype in ("float32", "float16", "int16", "uint8"):
                require(
                    f["mime"] == "application/octet-stream",
                    BAD,
                    f"Feature dtype {dtype} requires application/octet-stream MIME",
                )
                require(not is_json_path, BAD, f"Feature dtype {dtype} contradicts .json path")
                if dtype != "float32":
                    require(not is_f32_path, BAD, f"Feature dtype {dtype} contradicts .f32 path")
            elif dtype == "json":
                mime_l = f["mime"].lower()
                valid_json_mime = mime_l == "application/json" or bool(
                    re.fullmatch(
                        r"[a-z0-9][a-z0-9!#$&^_.-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\+json",
                        mime_l,
                    )
                )
                require(valid_json_mime, BAD, "Feature dtype json requires valid JSON MIME")
                require(not is_f32_path, BAD, "Feature dtype json contradicts .f32 path")
            if matches:
                mp = matches[0]
                nbytes = entries[mp]["bytes"]
                effective_dtype = dtype or ("float32" if (isinstance(space, dict) and mp.endswith(".f32")) else None)
                if isinstance(space, dict):
                    dims = space["dimensions"]
                    if effective_dtype == "float32":
                        require(nbytes == dims * 4, BAD, "Embedding float32 byte length mismatch")
                    elif effective_dtype in ("float16", "int16"):
                        require(nbytes == dims * 2, BAD, f"Embedding {effective_dtype} byte length mismatch")
                    elif effective_dtype == "uint8":
                        require(nbytes == dims, BAD, "Embedding uint8 byte length mismatch")
                elif dtype == "float32":
                    require(nbytes >= 4 and nbytes % 4 == 0, BAD, "Feature float32 byte length invalid")
                elif dtype in ("float16", "int16"):
                    require(nbytes >= 2 and nbytes % 2 == 0, BAD, f"Feature {dtype} byte length invalid")
                elif dtype == "uint8":
                    require(nbytes >= 1, BAD, "Feature uint8 byte length invalid")
            used.update(matches)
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
    if m["projection"] != "full":
        require(
            all(d["status"] != "embedded" or d["sha256"] in grants for d in media.values()),
            DENY,
            "Missing grant declaration",
        )
    require(used == {p for ps in features.values() for p in ps}, BAD, "Orphan feature")
    maximal = set(receipts)
    for lid, l in receipts.items():
        past = ancestors(layers, lid)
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
            require(s[-64:] not in payloads, DISC, "Stripped artifact still present")
            if not s.startswith("media:"):
                require(
                    refs[s] & past
                    or (
                        pl
                        and not refs[s]
                        and any(
                            cuts[c]["pruned_layer_ids"] for c in cuts if lid in ancestors(layers, c)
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
            require(features[s[-64:]], BAD, "Missing feature")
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


def authorize(m, layers, objects, state, ctx):
    check_context(ctx)
    require(
        state == "intact"
        or state == "authorized_pruned"
        and ctx.get("policy_history_confirmed") is True,
        DENY,
        "Incomplete policy history",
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
        set(m["profiles"]) - {GOV, "auditum.core/1"} <= set(ctx.get("reviewed_profiles", ())),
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
    return True
