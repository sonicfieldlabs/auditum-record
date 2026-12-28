"""Canonical summary of verified public fields (§7.2)."""

import re
from collections import Counter

from .jcs import canonicalize

RULES = {"no-untyped-prose", "suppress-free-text", "no-free-text", "structured-headers-only"}


def escape(s):
    s = re.sub(r"[\x00- \x7f-\x9f\u2028-\u202e\u2066-\u2069]+", " ", s).strip(" ") or "[empty]"
    return re.sub(r"([!-/:-@\[-\x60{-~])", r"\\\1", s)


def render_auditum_md(manifest, layers, *, present_disclosure_ids=None, signature_count=0):
    header = {
        k: manifest[k] for k in ("format", "genesis_id", "head_ids", "projection", "profiles")
    }
    for k in ("head_ids", "profiles"):
        header[k] = sorted(header[k])
    header["media_status"] = [
        m["id"] + ":" + m["status"] for m in sorted(manifest["media"], key=lambda m: m["id"])
    ]
    lines = [
        "---",
        *(k + ": " + canonicalize(v) for k, v in header.items()),
        "---",
        "",
        "# Auditum Record",
        "",
    ]
    counts = Counter(m["absence_kind"] for m in manifest["media"] if "absence_kind" in m)
    suppressed = False
    subject = []
    prose = []
    for lid, l in sorted(layers.items()):
        if l["kind"] == "encounter":
            subject = ["- Subject: " + escape(l["subject"])]
            if "media_absence" in l:
                counts[l["media_absence"]["absence_kind"]] += 1
        if l["kind"] == "governance":
            if l["subtype"] == "refusal":
                counts["refused"] += 1
            for rule in l.get("rules_applied", []):
                suppressed |= rule.strip(" \t\n\v\f\r").lower().replace("_", "-") in RULES
            for item in l.get("withheld", []) + l.get("absences", []):
                counts[item["absence_kind"]] += 1
        for kind, key in (("observation", "summary"), ("annotation", "title")):
            if l["kind"] == kind and l.get(key):
                prose.append(f"- {kind.title()} {lid}: " + escape(l[key]))
    n = (
        len(present_disclosure_ids)
        if present_disclosure_ids is not None
        else sum(p.startswith("disclosures/") for p in manifest["entries"])
    )
    lines.extend(
        [
            f"- Layers: {len(layers)}",
            f"- Disclosures: {n}",
            "- Prose: " + ("suppressed" if suppressed else "permitted"),
        ]
    )
    for label in ("Refused", "Not retained", "Unavailable", "Forgotten", "Non-audio"):
        lines.append(
            f"- {label}: " + str(counts[label.lower().replace(" ", "_").replace("-", "_")])
        )
    return "\n".join(lines + ([] if suppressed else subject + prose)) + "\n"
