"""Zero-dependency CLI for Auditum Record (auditum/1)."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .citations import format_auditum_citation, parse_auditum_citation
from .collections import evaluate_score_at_time, score_duration_ms, validate_collection
from .container import load_container
from .dag import (
    append_layer,
    diff_records,
    forget_items,
    fork_branch,
    init_bundle,
    inspect_record,
    pack,
    project,
    unpack,
    verify,
)
from .embeddings import compare_embeddings, extract_embeddings
from .errors import AuditumError
from .jcs import parse_json_strict
from .sidecar import (
    create_sidecar,
    materialize_sidecar,
    probe_audio_headers,
    verify_sidecar_media,
)
from .sign import encode_public_key_b64url, generate_ed25519_keypair, key_fingerprint


def _load_layer_arg(layer_file: str | None, layer_json: str | None) -> dict[str, Any]:
    if layer_file:
        raw = Path(layer_file).read_bytes()
        obj = parse_json_strict(raw, path=layer_file)
    elif layer_json:
        obj = parse_json_strict(layer_json.encode("utf-8"))
    else:
        obj = {}
    if not isinstance(obj, dict):
        raise ValueError("Layer JSON must be an object")
    return obj


def _parse_key_hex(key_hex: str | None) -> bytes | None:
    if key_hex is None:
        return None
    raw = bytes.fromhex(key_hex.strip())
    if len(raw) != 32:
        raise ValueError("Ed25519 private key must be 32 bytes (64 hex chars)")
    return raw


def _key_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sign-key-file", help="Owner-only seed file (raw or hex), or - for stdin")
    group.add_argument("--sign-key-fd", type=int, help="Open seed descriptor, 0 for stdin")
    group.add_argument("--sign-key-hex", help="Deprecated. Visible to local process listings")


def _signing_key(args):
    if args.sign_key_hex is not None:
        print("Deprecated --sign-key-hex. Use --sign-key-file or --sign-key-fd.", file=sys.stderr)
        return _parse_key_hex(args.sign_key_hex)
    if args.sign_key_file is not None and args.sign_key_file != "-":
        fd = os.open(args.sign_key_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    elif args.sign_key_fd is not None or args.sign_key_file == "-":
        fd = os.dup(args.sign_key_fd or 0)
    else:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and (st.st_uid != os.getuid() or st.st_mode & 0o077):
            raise ValueError("Expected owner-only key file")
        if args.sign_key_file not in (None, "-") and not stat.S_ISREG(st.st_mode):
            raise ValueError("Expected regular file")
        data = f.read(67)
    if len(data) == 32:
        return data
    if len(data) > 66:
        raise ValueError("Invalid seed length")
    return _parse_key_hex(data.decode("ascii"))


def _cmd_init(args: argparse.Namespace) -> int:
    media_files = None
    media_entries = None
    media_absence = None
    if args.media:
        mpath = Path(args.media)
        ext = mpath.suffix.lstrip(".") or "bin"
        mime = args.media_mime or (
            "audio/wav"
            if ext == "wav"
            else "audio/flac"
            if ext == "flac"
            else "application/octet-stream"
        )
        media_files = [(args.media_id, mpath, ext, mime)]
    elif args.absence_kind:
        if not args.attributed_to:
            raise ValueError("--attributed-to is required with --absence-kind")
        media_absence = {
            "absence_kind": args.absence_kind,
            "attributed_to": args.attributed_to,
        }
        if args.media_status:
            media_entries = [
                {
                    "id": args.media_id,
                    "status": args.media_status,
                    "absence_kind": args.absence_kind,
                    "attributed_to": args.attributed_to,
                }
            ]

    bundle, manifest, genesis_id = init_bundle(
        args.output_dir,
        subject=args.subject,
        created_at=args.created_at,
        occurred_at=args.occurred_at,
        time_zone=args.time_zone,
        projection=args.projection,
        profiles=args.profile or [],
        logical_ids=args.logical_id or [],
        media_entries=media_entries,
        media_files=media_files,
        media_absence=media_absence,
        include_markdown=not args.no_markdown,
        overwrite=args.overwrite,
    )
    if args.pack:
        pack(bundle, args.pack, overwrite=args.overwrite)
    if args.json:
        print(
            json.dumps(
                {"path": str(bundle), "genesis_id": genesis_id, "manifest": manifest}, indent=2
            )
        )
    else:
        print(f"Initialized {bundle} (genesis_id={genesis_id})")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_record(args.path, verify_signatures=not args.skip_signatures)
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        mf = info["manifest"]
        ver = info["verification"]
        print(f"Path:       {info['path']} ({'packed' if info['is_packed'] else 'unpacked'})")
        print(f"Valid:      {ver['ok']} ({ver['assurance']}, {ver['pruning']})")
        print(f"Format:     {mf['format']}")
        print(f"Projection: {mf['projection']}")
        print(f"Genesis:    {mf['genesis_id']}")
        print(f"Heads:      {', '.join(mf['head_ids'] or [])}")
        print(f"Profiles:   {', '.join(mf['profiles'] or []) or '(none)'}")
        print(
            f"Counts:     {ver['layer_count']} layer(s), {ver['media_count']} media, "
            f"{ver['disclosure_count']} disclosure(s), {ver['signature_count']} signature(s)"
        )
        for layer in info["layers"]:
            sub = f"/{layer['subtype']}" if "subtype" in layer else ""
            print(f"  - {layer['id'][:19]}.. {layer['kind']}{sub} ({layer['created_at']})")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    policies = [Path(p) for p in args.policy] if args.policy else None
    report = verify(args.path, verify_signatures=not args.skip_signatures, policies=policies)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        if report.ok:
            pol_info = ""
            if report.policy_conformance is not None:
                pol_info = f", policy={report.policy_conformance['status']}"
            print(
                f"{report.assurance} ({report.pruning}): {args.path} ({report.layer_count} layers, {report.media_count} media, "
                f"{report.disclosure_count} disclosures, {report.signatures_verified}/{report.signature_count} sigs verified{pol_info})"
            )
            for w in report.warnings:
                print(f"  WARN [{w.code}]: {w.message}", file=sys.stderr)
        else:
            for e in report.errors:
                loc = f" ({e.path})" if e.path else ""
                print(f"FAIL [{e.code}]{loc}: {e.message}", file=sys.stderr)
    return 0 if report.ok else 1


def _cmd_pack(args: argparse.Namespace) -> int:
    out = pack(
        args.source_dir,
        args.output_archive,
        overwrite=args.overwrite,
        verify_signatures=not args.skip_signatures,
    )
    size = out.stat().st_size
    print(f"Packed {out} ({size} bytes)")
    return 0


def _cmd_unpack(args: argparse.Namespace) -> int:
    out = unpack(
        args.input_archive,
        args.output_dir,
        overwrite=args.overwrite,
        verify_signatures=not args.skip_signatures,
    )
    print(f"Unpacked {out}")
    return 0


def _cmd_append(args: argparse.Namespace) -> int:
    layer = _load_layer_arg(args.layer_file, args.layer_json)
    if args.kind:
        layer["kind"] = args.kind
    if layer.get("kind") == "observation" and not args.layer_file and not args.layer_json:
        layer.setdefault(
            "listener",
            {"type": args.listener_type or "human", "id": args.listener_id or "anonymous"},
        )
        layer.setdefault("time_basis", args.time_basis or "unanchored")
        layer.setdefault("tiers", [])
        if args.summary:
            layer["summary"] = args.summary
    new_id, manifest = append_layer(
        args.bundle_dir,
        layer,
        parent_ids=args.parent or None,
        created_at=args.created_at,
        signing_private_key=_signing_key(args),
        signer_label=args.signer_label,
    )
    if args.json:
        print(json.dumps({"layer_id": new_id, "head_ids": manifest["head_ids"]}, indent=2))
    else:
        print(f"Appended {new_id} (heads={len(manifest['head_ids'])})")
    return 0


def _cmd_fork(args: argparse.Namespace) -> int:
    layer = _load_layer_arg(args.layer_file, args.layer_json)
    if args.kind:
        layer["kind"] = args.kind
    target, new_id, manifest = fork_branch(
        args.source_path,
        layer,
        parent_ids=args.parent,
        output_dir=args.out,
        created_at=args.created_at,
        signing_private_key=_signing_key(args),
        overwrite=args.overwrite,
    )
    if args.json:
        print(
            json.dumps(
                {"path": str(target), "layer_id": new_id, "head_ids": manifest["head_ids"]},
                indent=2,
            )
        )
    else:
        print(f"Forked {target} with {new_id} (heads={len(manifest['head_ids'])})")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    result = diff_records(
        args.path_a,
        args.path_b,
        layer_a=args.layer_a,
        layer_b=args.layer_b,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        if result["mode"] == "branches":
            print(f"Branch diff ({result['genesis_id']})")
            print(f"  A: {result['layer_a']}")
            print(f"  B: {result['layer_b']}")
            print(f"  Common ancestors: {len(result['common_ancestors'])}")
            print(f"  Only in A:        {len(result['only_in_a'])}")
            print(f"  Only in B:        {len(result['only_in_b'])}")
            print(f"  Disputes:         {len(result['disputes'])}")
        else:
            print(f"Snapshot diff (same_genesis={result['same_genesis']})")
            print(f"  Projection: {result['projection_a']} -> {result['projection_b']}")
            print(f"  Shared layers:       {len(result['shared_layers'])}")
            print(f"  Only in A:           {len(result['layers_only_in_a'])}")
            print(f"  Only in B:           {len(result['layers_only_in_b'])}")
            print(f"  Disclosures removed: {len(result['disclosures_removed_in_b'])}")
            print(f"  Disclosures added:   {len(result['disclosures_added_in_b'])}")
    return 0


def _cmd_project(args: argparse.Namespace) -> int:
    out, manifest, receipt_id = project(
        args.input_path,
        args.output_path,
        target_projection=args.projection,
        authority=args.authority,
        context=parse_json_strict(Path(args.context).read_bytes()),
        strip_audiences=args.strip_audience or [],
        strip_disclosure_ids=args.strip_disclosure or [],
        strip_media=args.strip_media,
        media_absence_kind=args.media_absence_kind,
        created_at=args.created_at,
        signing_private_key=_signing_key(args),
        signer_label=args.signer_label,
        note=args.note,
        include_markdown=not args.no_markdown,
        overwrite=args.overwrite,
        verify_signatures=not args.skip_signatures,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "output": str(out),
                    "projection": manifest["projection"],
                    "receipt_id": receipt_id,
                    "head_ids": manifest["head_ids"],
                },
                indent=2,
            )
        )
    else:
        print(f"Projected {out} (projection={manifest['projection']}, receipt={receipt_id})")
    return 0


def _cmd_forget(args: argparse.Namespace) -> int:
    lid, manifest = forget_items(
        args.bundle_dir,
        pruned_layer_ids=args.prune_layer or [],
        pruned_media_sha256=args.prune_media or [],
        pruned_disclosure_ids=args.prune_disclosure or [],
        pruned_feature_sha256=args.prune_feature or [],
        authority=args.authority,
        reason=args.reason,
        created_at=args.created_at,
        signing_private_key=_signing_key(args),
    )
    if args.json:
        print(
            json.dumps(
                {
                    "forgetting_layer_id": lid,
                    "projection": manifest["projection"],
                    "head_ids": manifest["head_ids"],
                },
                indent=2,
            )
        )
    else:
        print(f"Pruned items with forgetting receipt {lid} (projection={manifest['projection']})")
    return 0


def _cmd_embeddings(args: argparse.Namespace) -> int:
    items = extract_embeddings(args.path)
    rows = []
    for emb in items:
        row: dict[str, Any] = {
            "layer_id": emb.layer_id,
            "path": emb.path,
            "space_id": emb.space_id,
            "dimensions": len(emb.vector),
            "space": dict(emb.space),
        }
        if args.include_vectors:
            row["vector"] = list(emb.vector)
        rows.append(row)
    if args.json:
        print(json.dumps({"count": len(rows), "embeddings": rows}, indent=2))
    else:
        print(f"Extracted {len(rows)} embedding(s) from {args.path}")
        for r in rows:
            print(
                f"  - {r['space']['model']} ({r['dimensions']}D, metric={r['space']['metric']}) "
                f"space={r['space_id'][:16]}.. layer={r['layer_id'][:19]}.."
            )
    return 0


def _cmd_similarity(args: argparse.Namespace) -> int:
    embs_a = extract_embeddings(args.path_a)
    embs_b = extract_embeddings(args.path_b)
    matches = []
    for ea in embs_a:
        for eb in embs_b:
            score = compare_embeddings(ea, eb)
            if score is not None:
                matches.append(
                    {
                        "space_id": ea.space_id,
                        "model": ea.space["model"],
                        "layer_a": ea.layer_id,
                        "layer_b": eb.layer_id,
                        "cosine_similarity": score,
                    }
                )
    if args.json:
        print(json.dumps({"matches": matches, "comparable_pairs": len(matches)}, indent=2))
    else:
        if not matches:
            print("No comparable same-space cosine embeddings found.")
        for m in matches:
            print(f"{m['model']} (space={m['space_id'][:16]}..): cosine={m['cosine_similarity']:.6f}")
    return 0 if matches else 1


def _cmd_verify_sidecar(args: argparse.Namespace) -> int:
    res = verify_sidecar_media(
        args.auditum_path,
        args.audio_path,
        media_id=args.media_id,
        verify_signatures=not args.skip_signatures,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Verified sidecar {args.auditum_path} <-> {args.audio_path} "
            f"(media_id={res['media_id']}, sha256={res['sha256'][:16]}.., {res['bytes']} B)"
        )
    return 0


def _cmd_eval_score(args: argparse.Namespace) -> int:
    raw = Path(args.collection_path).read_bytes()
    doc = parse_json_strict(raw, path=args.collection_path)
    state = evaluate_score_at_time(doc, args.at_ms)
    state["duration_ms"] = score_duration_ms(doc)
    if args.json:
        print(json.dumps(state, indent=2))
    else:
        print(
            f"t={state['time_ms']}ms / {state['duration_ms']}ms | "
            f"coded_silence={state['coded_silence_active']} | "
            f"audible={len(state['audible_sound_cues'])} | "
            f"suppressed={len(state['suppressed_sound_cues'])} | "
            f"absent={len(state['absent_sound_cues'])}"
        )
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    raw_priv, raw_pub = generate_ed25519_keypair()
    pub_b64 = encode_public_key_b64url(raw_pub)
    fp = key_fingerprint(raw_pub)
    out_path_str: str | None = None
    if args.out:
        out_path = Path(args.out)
        if out_path.exists() and not args.overwrite:
            raise ValueError(f"Key output already exists: {out_path}")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw_priv if args.raw else (raw_priv.hex() + "\n").encode("ascii"))
        os.chmod(out_path, 0o600)
        out_path_str = str(out_path)
    payload: dict[str, Any] = {
        "public_key": pub_b64,
        "key_fingerprint": fp,
    }
    if out_path_str is not None:
        payload["private_key_file"] = out_path_str
    elif args.json:
        payload["private_key_hex"] = raw_priv.hex()
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Fingerprint: {fp}")
        print(f"Public key:  {pub_b64}")
        if out_path_str:
            print(f"Private key: {out_path_str} (mode 0600)")
        else:
            print(f"Private hex: {raw_priv.hex()}")
    return 0


def _parse_range_pair(raw: str, *, as_int: bool) -> tuple[Any, Any]:
    if "-" not in raw:
        raise ValueError(f"Expected start-end range, got {raw!r}")
    a_str, b_str = raw.split("-", 1)
    if as_int:
        return (int(a_str), int(b_str))
    return (int(a_str) if "." not in a_str else float(a_str), int(b_str) if "." not in b_str else float(b_str))


def _cmd_cite(args: argparse.Namespace) -> int:
    if args.parse:
        parsed = parse_auditum_citation(args.parse)
        if args.json:
            print(json.dumps(parsed, indent=2))
        else:
            print(f"genesis_id: {parsed['genesis_id']}")
            if parsed["layer_id"]:
                print(f"layer_id:   {parsed['layer_id']}")
            if parsed["media_id"]:
                print(f"media_id:   {parsed['media_id']}")
            if parsed["time_range_ms"]:
                print(f"time_ms:    {parsed['time_range_ms'][0]}-{parsed['time_range_ms'][1]}")
            if parsed["sample_range"]:
                print(f"samples:    {parsed['sample_range'][0]}-{parsed['sample_range'][1]}")
        return 0

    genesis_id = args.genesis
    if args.path:
        cont = load_container(args.path)
        genesis_id = cont.manifest["genesis_id"]
    if not genesis_id:
        raise ValueError("Provide either an archive path, --genesis, or --parse")
    t_range = _parse_range_pair(args.time_ms, as_int=False) if args.time_ms else None
    s_range = _parse_range_pair(args.samples, as_int=True) if args.samples else None
    urn = format_auditum_citation(
        genesis_id,
        layer_id=args.layer,
        media_id=args.media,
        time_range_ms=t_range,
        sample_range=s_range,
    )
    if args.json:
        print(json.dumps({"urn": urn, **parse_auditum_citation(urn)}, indent=2))
    else:
        print(urn)
    return 0


def _cmd_probe_audio(args: argparse.Namespace) -> int:
    info = probe_audio_headers(args.audio_path)
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(
            f"{args.audio_path}: format={info.get('format')} mime={info.get('mime')} "
            f"sr={info.get('sample_rate_hz')} ch={info.get('channels')} "
            f"bits={info.get('bit_depth')} dur_ms={info.get('duration_ms')}"
        )
    return 0


def _cmd_sidecar(args: argparse.Namespace) -> int:
    out, manifest, genesis_id = create_sidecar(
        args.audio_path,
        args.output_path,
        subject=args.subject,
        media_id=args.media_id,
        mime=args.media_mime,
        created_at=args.created_at,
        occurred_at=args.occurred_at,
        time_zone=args.time_zone,
        profiles=args.profile or [],
        logical_ids=args.logical_id or [],
        include_markdown=not args.no_markdown,
        overwrite=args.overwrite,
    )
    if args.json:
        print(json.dumps({"path": str(out), "genesis_id": genesis_id, "manifest": manifest}, indent=2))
    else:
        print(f"Created sidecar {out} (genesis_id={genesis_id})")
    return 0


def _cmd_materialize(args: argparse.Namespace) -> int:
    out, manifest = materialize_sidecar(
        args.auditum_path,
        args.audio_path,
        args.output_path,
        media_id=args.media_id,
        overwrite=args.overwrite,
    )
    if args.json:
        print(json.dumps({"path": str(out), "manifest": manifest}, indent=2))
    else:
        print(f"Materialized {out} (projection={manifest['projection']})")
    return 0


def _cmd_validate_collection(args: argparse.Namespace) -> int:
    raw = Path(args.collection_path).read_bytes()
    doc = parse_json_strict(raw, path=args.collection_path)
    col = validate_collection(doc)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": True,
                    "collection_id": col["collection_id"],
                    "kind": col.get("collection_kind"),
                },
                indent=2,
            )
        )
    else:
        print(f"Valid auditum.collection/1: {col['collection_id']} ({len(col['members'])} member(s))")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditum",
        description="Reference CLI for Auditum Record (auditum/1) containers and DAGs.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create a new unpacked .auditum.d/ encounter bundle")
    p_init.add_argument("output_dir", help="Target .auditum.d/ directory path")
    p_init.add_argument("--subject", required=True, help="Encounter subject description")
    p_init.add_argument("--created-at", help="RFC 3339 creation timestamp (UTC)")
    p_init.add_argument("--occurred-at", help="RFC 3339 occurrence timestamp (UTC)")
    p_init.add_argument("--time-zone", help="IANA time zone name")
    p_init.add_argument("--projection", choices=["full", "thin", "redacted", "absent"])
    p_init.add_argument("--profile", action="append", help="Declared reverse-DNS profile ID")
    p_init.add_argument("--logical-id", action="append", help="External stable logical ID")
    p_init.add_argument("--media", help="Path to audio file to embed")
    p_init.add_argument("--media-id", default="m0", help="Media reference ID (default: m0)")
    p_init.add_argument("--media-mime", help="Explicit MIME type for embedded media")
    p_init.add_argument("--media-status", choices=["absent", "withheld", "ephemeral_local"])
    p_init.add_argument(
        "--absence-kind",
        choices=["refused", "not_retained", "unavailable", "forgotten", "non_audio"],
    )
    p_init.add_argument("--attributed-to", help="Governing rule/actor attributing media absence")
    p_init.add_argument(
        "--no-markdown", action="store_true", help="Omit optional AUDITUM.md (minimal bare Tier 0)"
    )
    p_init.add_argument("--pack", help="Also pack directly to the given .auditum output path")
    p_init.add_argument("--overwrite", action="store_true")
    p_init.add_argument("--json", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_insp = sub.add_parser("inspect", help="Inspect a .auditum archive or .auditum.d/ bundle")
    p_insp.add_argument("path", help="Input .auditum or .auditum.d/ path")
    p_insp.add_argument("--skip-signatures", action="store_true")
    p_insp.add_argument("--json", action="store_true")
    p_insp.set_defaults(func=_cmd_inspect)

    p_ver = sub.add_parser("verify", help="Verify a .auditum archive or .auditum.d/ bundle")
    p_ver.add_argument("path", help="Input .auditum or .auditum.d/ path")
    p_ver.add_argument(
        "--policy",
        action="append",
        help="Path to an external LISTENING.md or auditum.policy/1 JSON policy to enforce",
    )
    p_ver.add_argument("--skip-signatures", action="store_true")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_pack = sub.add_parser(
        "pack", help="Pack a .auditum.d/ directory into an immutable .auditum archive"
    )
    p_pack.add_argument("source_dir")
    p_pack.add_argument("output_archive")
    p_pack.add_argument("--overwrite", action="store_true")
    p_pack.add_argument("--skip-signatures", action="store_true")
    p_pack.set_defaults(func=_cmd_pack)

    p_unp = sub.add_parser("unpack", help="Unpack a .auditum archive losslessly to .auditum.d/")
    p_unp.add_argument("input_archive")
    p_unp.add_argument("output_dir")
    p_unp.add_argument("--overwrite", action="store_true")
    p_unp.add_argument("--skip-signatures", action="store_true")
    p_unp.set_defaults(func=_cmd_unpack)

    p_app = sub.add_parser(
        "append", help="Append a new immutable layer to an unpacked .auditum.d/ bundle"
    )
    p_app.add_argument("bundle_dir")
    p_app.add_argument(
        "--kind", help="Layer kind (observation, annotation, dispute, governance, etc.)"
    )
    p_app.add_argument("--layer-file", help="JSON file with layer body")
    p_app.add_argument("--layer-json", help="Inline JSON string with layer body")
    p_app.add_argument(
        "--parent", action="append", help="Explicit parent layer ID (default: current head_ids)"
    )
    p_app.add_argument("--created-at", help="RFC 3339 creation timestamp")
    p_app.add_argument("--listener-type", choices=["human", "model", "sensor", "ensemble"])
    p_app.add_argument("--listener-id", help="Listener identifier (for quick observation append)")
    p_app.add_argument("--time-basis", choices=["media_offset_ms", "media_sample", "utc_iso", "unanchored"])
    p_app.add_argument("--summary", help="Observation summary")
    _key_options(p_app)
    p_app.add_argument("--signer-label", help="Optional signer label for signature metadata")
    p_app.add_argument("--json", action="store_true")
    p_app.set_defaults(func=_cmd_append)

    p_fork = sub.add_parser("fork", help="Fork a plural branch off an explicit ancestor layer")
    p_fork.add_argument("source_path")
    p_fork.add_argument(
        "--parent", action="append", required=True, help="Ancestor layer ID(s) to branch from"
    )
    p_fork.add_argument("--kind", help="Layer kind")
    p_fork.add_argument("--layer-file", help="JSON file with layer body")
    p_fork.add_argument("--layer-json", help="Inline JSON string with layer body")
    p_fork.add_argument("--out", help="Optional destination .auditum.d/ copy")
    p_fork.add_argument("--created-at", help="RFC 3339 creation timestamp")
    _key_options(p_fork)
    p_fork.add_argument("--overwrite", action="store_true")
    p_fork.add_argument("--json", action="store_true")
    p_fork.set_defaults(func=_cmd_fork)

    p_diff = sub.add_parser("diff", help="Diff two snapshots or two branches within one record")
    p_diff.add_argument("path_a")
    p_diff.add_argument("path_b", nargs="?")
    p_diff.add_argument("--layer-a", help="First branch/layer ID (for intra-record diff)")
    p_diff.add_argument("--layer-b", help="Second branch/layer ID (for intra-record diff)")
    p_diff.add_argument("--json", action="store_true")
    p_diff.set_defaults(func=_cmd_diff)

    p_proj = sub.add_parser(
        "project", help="Emit a projected/redacted snapshot preserving ancestor hashes"
    )
    p_proj.add_argument("input_path")
    p_proj.add_argument("output_path")
    p_proj.add_argument(
        "--projection", required=True, choices=["full", "thin", "redacted", "absent"]
    )
    p_proj.add_argument("--context", required=True, help="Trusted host export context JSON file")
    p_proj.add_argument(
        "--authority", required=True, help="Governing authority/rule for projection receipt"
    )
    p_proj.add_argument(
        "--strip-audience", action="append", help="Disclosure audience scope to strip"
    )
    p_proj.add_argument(
        "--strip-disclosure", action="append", help="Specific sha256:<hex> disclosure ID to strip"
    )
    p_proj.add_argument("--strip-media", action="store_true", help="Strip embedded media bytes")
    p_proj.add_argument(
        "--media-absence-kind",
        default="unavailable",
        choices=["unavailable"],
    )
    p_proj.add_argument("--created-at", help="RFC 3339 timestamp for projection receipt")
    _key_options(p_proj)
    p_proj.add_argument("--signer-label")
    p_proj.add_argument("--note")
    p_proj.add_argument("--no-markdown", action="store_true")
    p_proj.add_argument("--overwrite", action="store_true")
    p_proj.add_argument("--skip-signatures", action="store_true")
    p_proj.add_argument("--json", action="store_true")
    p_proj.set_defaults(func=_cmd_project)

    p_fgt = sub.add_parser(
        "forget", help="Prune layers/media/disclosures/features and append a forgetting tombstone"
    )
    p_fgt.add_argument("bundle_dir", help="Target unpacked .auditum.d/ bundle directory")
    p_fgt.add_argument("--prune-layer", action="append", help="Layer ID (sha256:<hex>) to prune")
    p_fgt.add_argument("--prune-media", action="append", help="Media SHA-256 hex digest to prune")
    p_fgt.add_argument(
        "--prune-disclosure", action="append", help="Disclosure ID (sha256:<hex>) to prune"
    )
    p_fgt.add_argument(
        "--prune-feature", action="append", help="Feature SHA-256 hex digest to prune"
    )
    p_fgt.add_argument("--authority", required=True, help="Claimed forgetting authority")
    p_fgt.add_argument("--reason", required=True, help="Content-free forgetting reason")
    p_fgt.add_argument("--created-at", help="RFC 3339 timestamp")
    _key_options(p_fgt)
    p_fgt.add_argument("--json", action="store_true")
    p_fgt.set_defaults(func=_cmd_forget)

    p_emb = sub.add_parser("embeddings", help="Extract verified float32 embeddings from a record")
    p_emb.add_argument("path")
    p_emb.add_argument("--include-vectors", action="store_true")
    p_emb.add_argument("--json", action="store_true")
    p_emb.set_defaults(func=_cmd_embeddings)

    p_sim = sub.add_parser(
        "similarity", help="Compute verified same-space cosine similarity between two records"
    )
    p_sim.add_argument("path_a")
    p_sim.add_argument("path_b")
    p_sim.add_argument("--json", action="store_true")
    p_sim.set_defaults(func=_cmd_similarity)

    p_side = sub.add_parser(
        "sidecar", help="Create a lightweight external-binding .auditum sidecar for an audio file"
    )
    p_side.add_argument("audio_path")
    p_side.add_argument("output_path")
    p_side.add_argument("--subject", required=True)
    p_side.add_argument("--media-id", default="m0")
    p_side.add_argument("--media-mime")
    p_side.add_argument("--created-at")
    p_side.add_argument("--occurred-at")
    p_side.add_argument("--time-zone")
    p_side.add_argument("--profile", action="append")
    p_side.add_argument("--logical-id", action="append")
    p_side.add_argument("--no-markdown", action="store_true")
    p_side.add_argument("--overwrite", action="store_true")
    p_side.add_argument("--json", action="store_true")
    p_side.set_defaults(func=_cmd_sidecar)

    p_vside = sub.add_parser(
        "verify-sidecar", help="Verify a .auditum sidecar against its sibling audio file"
    )
    p_vside.add_argument("auditum_path")
    p_vside.add_argument("audio_path")
    p_vside.add_argument("--media-id", default="m0")
    p_vside.add_argument("--skip-signatures", action="store_true")
    p_vside.add_argument("--json", action="store_true")
    p_vside.set_defaults(func=_cmd_verify_sidecar)

    p_mat = sub.add_parser(
        "materialize", help="Embed a verified sibling audio file into a self-contained .auditum"
    )
    p_mat.add_argument("auditum_path")
    p_mat.add_argument("audio_path")
    p_mat.add_argument("output_path")
    p_mat.add_argument("--media-id", default="m0")
    p_mat.add_argument("--overwrite", action="store_true")
    p_mat.add_argument("--json", action="store_true")
    p_mat.set_defaults(func=_cmd_materialize)

    p_col = sub.add_parser("validate-collection", help="Validate an auditum.collection/1 JSON file")
    p_col.add_argument("collection_path")
    p_col.add_argument("--json", action="store_true")
    p_col.set_defaults(func=_cmd_validate_collection)

    p_score = sub.add_parser(
        "eval-score", help="Evaluate an auditum.collection/1 listening_score at a playhead time"
    )
    p_score.add_argument("collection_path")
    p_score.add_argument("--at-ms", type=float, required=True, help="Playhead timestamp in milliseconds")
    p_score.add_argument("--json", action="store_true")
    p_score.set_defaults(func=_cmd_eval_score)

    p_kg = sub.add_parser("keygen", help="Generate a new Ed25519 keypair (requires auditum[crypto])")
    p_kg.add_argument("--out", help="Write owner-only (0600) private seed file to this path")
    p_kg.add_argument("--raw", action="store_true", help="Write raw 32-byte binary seed instead of hex")
    p_kg.add_argument("--overwrite", action="store_true")
    p_kg.add_argument("--json", action="store_true")
    p_kg.set_defaults(func=_cmd_keygen)

    p_cite = sub.add_parser("cite", help="Format or parse a normative urn:auditum:sha256:... citation")
    p_cite.add_argument("path", nargs="?", help="Optional .auditum or .auditum.d/ path to read genesis_id from")
    p_cite.add_argument("--genesis", help="Explicit genesis_id (sha256:<64-hex>)")
    p_cite.add_argument("--layer", help="Optional layer_id (sha256:<64-hex>)")
    p_cite.add_argument("--media", help="Optional media_id")
    p_cite.add_argument("--time-ms", help="Optional millisecond range <start>-<end>")
    p_cite.add_argument("--samples", help="Optional sample range <start>-<end>")
    p_cite.add_argument("--parse", help="Parse and validate an existing urn:auditum:sha256:... citation")
    p_cite.add_argument("--json", action="store_true")
    p_cite.set_defaults(func=_cmd_cite)

    p_probe = sub.add_parser(
        "probe-audio", help="Probe RIFF/RF64/BWF or FLAC headers using stdlib only"
    )
    p_probe.add_argument("audio_path")
    p_probe.add_argument("--json", action="store_true")
    p_probe.set_defaults(func=_cmd_probe_audio)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.func is _cmd_init:
        if args.media and (args.media_status or args.absence_kind or args.attributed_to):
            parser.error("--media conflicts with absence declarations")
        if args.media_mime and not args.media:
            parser.error("--media-mime requires --media")
        if (args.media_status or args.absence_kind or args.attributed_to) and not (
            args.absence_kind and args.attributed_to
        ):
            parser.error("Absences require --absence-kind and --attributed-to")
    try:
        return int(args.func(args))
    except AuditumError as exc:
        print(f"ERROR [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
