"""Tier 0 and Tier 1 semantic verifier, DAG operations, projection, diff, and AUDITUM.md renderer."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any

from . import errors as E
from .container import (
    DEFAULT_LIMITS,
    MANIFEST_NAME,
    MARKDOWN_NAME,
    MIMETYPE_NAME,
    MIMETYPE_VALUE,
    ContainerData,
    ContainerLimits,
    ZipEntryMeta,
    default_compression_for_path,
    load_container,
    media_type_for_path,
    pack_dir_raw,
    role_for_path,
    section_order_key,
    verify_container_limits,
    unpack_archive_raw,
)
from .errors import (
    AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
    AUDITUM_E_DIGEST_MISMATCH,
    AUDITUM_E_DISCLOSURE_INVALID,
    AUDITUM_E_FORGETTING_INVALID,
    AUDITUM_E_HEAD_INVALID,
    AUDITUM_E_INVALID_LAYER,
    AUDITUM_E_INVALID_MANIFEST,
    AUDITUM_E_INVALID_MEDIA_ENTRY,
    AUDITUM_E_INVALID_SIGNATURE,
    AUDITUM_E_MARKDOWN_INVALID,
    AUDITUM_E_MISSING_MEDIA_RELEASE,
    AUDITUM_E_MISSING_PARENT,
    AUDITUM_E_NON_CANONICAL_JCS,
    AUDITUM_E_TARGET_EXISTS,
    AuditumError,
    VerificationIssue,
    VerificationReport,
)
from .graph import (
    GOV,
    _all_media_bindings,
    _bound_media_info,
    _feature_refs_by_path,
    active,
    authorize,
    check_context,
    check_graph,
    tips,
)
from .graph import topological as _topological_order
from .jcs import canonicalize_bytes, sha256_jcs_hex, verify_canonical_jcs
from .manifest import SUPPORTED_PROFILES, require
from .manifest import validate_manifest as _validate_manifest
from .markdown import render_auditum_md
from .policy import _coerce_policy, evaluate_policy_conformance
from .schema import validate
from .sign import (
    sign_layer_bytes,
    validate_signature_structure,
    verify_signature_object,
)
from .tensors import (
    EXPLICIT_RECONSTRUCTABLE_STATES,
    RECONSTRUCTABLE_STATES,
    effective_reconstructability,
)

_LAYER_PATH_RE = re.compile(r"^layers/sha256/([0-9a-f]{64})\.json$")
_DISCLOSURE_PATH_RE = re.compile(r"^disclosures/sha256/([0-9a-f]{64})\.json$")


def _now_utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_layer_object(layer, *, path):
    if (
        isinstance(layer, dict)
        and layer.get("kind") in ("governance", "forgetting")
        and layer.get("content_included", False) is not False
    ):
        raise AuditumError(
            AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN, "Forbidden policy content", path=path
        )
    validate(layer, "layer", AUDITUM_E_INVALID_LAYER, path)


def _objects(container, limits):
    result = {}
    for p, raw in container.payloads.items():
        if p.startswith(("layers/", "disclosures/", "signatures/")):
            ok, obj = verify_canonical_jcs(raw, path=p, max_depth=limits.max_json_depth)
            require(ok, AUDITUM_E_NON_CANONICAL_JCS, "Noncanonical entry", p)
            result[p] = obj
    return result


def verify_container(
    container: ContainerData,
    *,
    verify_signatures=True,
    supported_profiles=SUPPORTED_PROFILES,
    registry=None,
    approved_pruning=(),
    trusted_media_keys=(),
    policies=None,
    limits=DEFAULT_LIMITS,
):
    m = container.manifest
    warnings = list(container.warnings)
    try:
        verify_container_limits(container, limits)
        _validate_manifest(
            m, container.zip_entries, limits=limits, supported_profiles=supported_profiles
        )
        require(
            m["entries"].keys() == container.entry_digests.keys(),
            E.AUDITUM_E_UNDECLARED_ENTRY,
            "Coverage mismatch",
        )
        for p, e in m["entries"].items():
            require(
                container.entry_digests[p] == (e["bytes"], e["sha256"]),
                AUDITUM_E_DIGEST_MISMATCH,
                "Digest mismatch",
                p,
            )
        objs = _objects(container, limits)
        layers = {}
        disclosures = {}
        signatures = {}
        for p, obj in objs.items():
            if p.startswith("layers/"):
                _validate_layer_object(obj, path=p)
                layers["sha256:" + Path(p).stem] = obj
            elif p.startswith("disclosures/"):
                validate(obj, "disclosure", AUDITUM_E_DISCLOSURE_INVALID, p)
                disclosures["sha256:" + Path(p).stem] = obj
            else:
                validate(obj, "signature", AUDITUM_E_INVALID_SIGNATURE, p)
                signatures[p] = obj
        state, dependent, bound, current = check_graph(
            m,
            layers,
            disclosures,
            signatures.values(),
            registry=registry,
            approved_pruning=approved_pruning,
            payloads=container.payloads,
        )
        verified = set()
        trusted = set()
        for p, sig in signatures.items():
            key, _ = validate_signature_structure(sig, path=p)
            lid = sig["target_layer_id"]
            require(
                lid in layers and p == f"signatures/{lid[7:]}.{sig['key_fingerprint']}.sig.json",
                AUDITUM_E_INVALID_SIGNATURE,
                "Missing signature target or filename mismatch",
                p,
            )
            if verify_signatures:
                verify_signature_object(
                    sig, container.payloads[f"layers/sha256/{lid[7:]}.json"], path=p
                )
                verified.add(lid)
                if key in trusted_media_keys:
                    trusted.update(bound.get(lid, []))
            else:
                warnings.append(
                    VerificationIssue(
                        "AUDITUM_W_SIGNATURE_SKIPPED", "Signature check skipped", p, "warning"
                    )
                )
        if MARKDOWN_NAME in container.payloads:
            require(
                container.payloads[MARKDOWN_NAME] == render_auditum_md(m, layers).encode(),
                AUDITUM_E_MARKDOWN_INVALID,
                "Summary differs from canonical rendering",
            )
        has_policy_disclosure = any(
            d.get("category") == "policy_constraints" for d in disclosures.values()
        )
        has_policy_ref = any(
            l.get("kind") == "governance" and l.get("subtype") == "policy_ref"
            for l in layers.values()
        )
        policy_report = None
        if policies is not None or has_policy_disclosure or has_policy_ref:
            try:
                policy_report = evaluate_policy_conformance(
                    m,
                    layers,
                    disclosures,
                    signatures.values(),
                    policies=list(policies or ()),
                    verified_targets=verified,
                    current_snapshot=current in verified,
                )
            except ValueError as exc:
                raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, str(exc)) from exc
            if policy_report["violations"]:
                issues = [
                    VerificationIssue(
                        E.AUDITUM_E_POLICY_VIOLATION,
                        v["message"],
                        v.get("layer_id"),
                    )
                    for v in policy_report["violations"]
                ]
                return VerificationReport(
                    ok=False,
                    errors=issues,
                    warnings=warnings,
                    manifest=m,
                    layer_count=len(layers),
                    media_count=len(m["media"]),
                    disclosure_count=len(disclosures),
                    signature_count=len(signatures),
                    signatures_verified=len(signatures) if verify_signatures else 0,
                    assurance="skipped" if signatures and not verify_signatures else "complete",
                    pruning=state,
                    registry_dependent=dependent,
                    signed_media=sorted({mid for k in verified for mid in bound.get(k, [])}),
                    authenticated_media=sorted(
                        d["id"] for d in m["media"] if d["status"] == "embedded" and d["id"] in trusted
                    ),
                    verified_targets=sorted(verified),
                    current_snapshot=current in verified,
                    policy_conformance=policy_report,
                )
        return VerificationReport(
            ok=True,
            manifest=m,
            warnings=warnings,
            layer_count=len(layers),
            media_count=len(m["media"]),
            disclosure_count=len(disclosures),
            signature_count=len(signatures),
            signatures_verified=len(signatures) if verify_signatures else 0,
            assurance="skipped" if signatures and not verify_signatures else "complete",
            pruning=state,
            registry_dependent=dependent,
            signed_media=sorted({mid for k in verified for mid in bound.get(k, [])}),
            authenticated_media=sorted(
                d["id"] for d in m["media"] if d["status"] == "embedded" and d["id"] in trusted
            ),
            verified_targets=sorted(verified),
            current_snapshot=current in verified,
            policy_conformance=policy_report,
        )
    except AuditumError as exc:
        return VerificationReport(
            ok=False,
            errors=[VerificationIssue(exc.code, exc.message, exc.path)],
            warnings=warnings,
            assurance="unavailable" if exc.code == E.AUDITUM_E_CRYPTO_UNAVAILABLE else "incomplete",
            manifest=m,
        )


def verify(path, *, limits=DEFAULT_LIMITS, **kwargs):
    try:
        return verify_container(load_container(path, limits=limits), limits=limits, **kwargs)
    except AuditumError as exc:
        return VerificationReport(
            ok=False, errors=[VerificationIssue(exc.code, exc.message, exc.path)]
        )


def authorize_export(path, context, *, limits=DEFAULT_LIMITS, **kwargs):
    kw_policies = kwargs.pop("policies", None)
    kw_allow_unv = kwargs.pop("allow_unverified_external_policy", None)
    ctx_policies = context.get("policies") if isinstance(context, dict) else None
    has_policies_arg = kw_policies is not None or ctx_policies is not None
    combined_policies = []
    if kw_policies is not None:
        require(
            isinstance(kw_policies, (list, tuple)),
            AUDITUM_E_MISSING_MEDIA_RELEASE,
            "policies must be a list or tuple",
        )
        combined_policies.extend(kw_policies)
    if ctx_policies is not None:
        require(
            isinstance(ctx_policies, (list, tuple)),
            AUDITUM_E_MISSING_MEDIA_RELEASE,
            "ExportContext.policies must be a list or tuple",
        )
        combined_policies.extend(ctx_policies)
    effective_context = dict(context) if isinstance(context, dict) else context
    if has_policies_arg:
        kwargs["policies"] = combined_policies
        if isinstance(effective_context, dict):
            effective_context["policies"] = combined_policies
    if kw_allow_unv is not None:
        require(
            isinstance(kw_allow_unv, bool),
            AUDITUM_E_MISSING_MEDIA_RELEASE,
            "allow_unverified_external_policy must be a boolean",
        )
        if isinstance(effective_context, dict):
            if "allow_unverified_external_policy" in effective_context:
                ctx_allow_unv = effective_context["allow_unverified_external_policy"]
                require(
                    isinstance(ctx_allow_unv, bool) and ctx_allow_unv is kw_allow_unv,
                    AUDITUM_E_MISSING_MEDIA_RELEASE,
                    "Conflicting or invalid allow_unverified_external_policy",
                )
            effective_context["allow_unverified_external_policy"] = kw_allow_unv
    container = load_container(path, limits=limits)
    report = verify_container(container, limits=limits, **kwargs)
    report.raise_if_invalid()
    require(
        report.assurance == "complete" and not report.registry_dependent,
        AUDITUM_E_MISSING_MEDIA_RELEASE,
        "Export requires standalone evidence",
    )
    return authorize(
        container.manifest,
        _extract_layers(container),
        _objects(container, limits),
        report.pruning,
        effective_context,
        verified_targets=report.verified_targets,
        current_snapshot=report.current_snapshot,
    )


def _promote(stage, dst, overwrite):
    """Exchange the verified sibling and destination. Preserve a backup on unsupported platforms."""
    require(
        not dst.is_symlink() and (not dst.exists() or overwrite and dst.is_dir()),
        AUDITUM_E_TARGET_EXISTS,
        "Refusing replacement",
        str(dst),
    )
    if not dst.exists():
        os.rename(stage, dst)
        return
    # An exchange moves the inode used as cwd to the old tree. Rebind before
    # cleanup so subsequent relative edits still address the promoted bundle.
    cwd = Path.cwd()

    def restore_working_directory():
        if cwd.is_relative_to(dst):
            os.chdir(cwd if cwd.is_dir() else dst)

    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    if hasattr(libc, "renamex_np"):
        status = libc.renamex_np(os.fsencode(stage), os.fsencode(dst), 2)
    elif hasattr(libc, "renameat2"):
        status = libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(dst), 2)
    else:
        backup = Path(tempfile.mkdtemp(prefix=".auditum-recovery-", dir=dst.parent))
        os.replace(dst, backup / "original")
        try:
            os.replace(stage, dst)
        except BaseException:
            os.replace(backup / "original", dst)
            raise
        finally:
            if not (backup / "original").exists():
                backup.rmdir()
        restore_working_directory()
        shutil.rmtree(backup, ignore_errors=True)
        return
    if status:
        raise OSError(ctypes.get_errno(), "Directory exchange failed")
    restore_working_directory()
    shutil.rmtree(stage, ignore_errors=True)


@contextmanager
def _staged(dst, src=None, *, overwrite=False, limits=DEFAULT_LIMITS):
    require(
        not dst.is_symlink() and (not dst.exists() or overwrite),
        AUDITUM_E_TARGET_EXISTS,
        "Destination exists",
    )
    dst = dst.resolve()
    if src:
        require(not src.is_symlink(), AUDITUM_E_INVALID_MANIFEST, "Symlink source")
        src = src.resolve()
        require(
            dst not in src.parents and src not in dst.parents,
            AUDITUM_E_INVALID_MANIFEST,
            "Overlapping paths",
        )
        verify(src, limits=limits).raise_if_invalid()
    dst.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".auditum-stage-", dir=dst.parent))
    try:
        if src:
            if src.is_dir():
                shutil.copytree(src, stage, dirs_exist_ok=True, symlinks=True)
            else:
                unpack(src, stage, overwrite=True, limits=limits)
            verify(stage, limits=limits).raise_if_invalid()
        yield stage
        verify(stage, limits=limits).raise_if_invalid()
        _promote(stage, dst, overwrite)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def _transaction(fn):
    @wraps(fn)
    def wrapped(bundle_dir, *args, **kwargs):
        root = Path(bundle_dir)
        require(root.is_dir(), AUDITUM_E_INVALID_MANIFEST, "Unpack before editing")
        with _staged(root, root, overwrite=True) as stage:
            return fn(stage, *args, **kwargs)

    return wrapped


def pack(
    source_dir: Path | str,
    output_archive: Path | str,
    *,
    overwrite: bool = False,
    verify_signatures: bool = True,
    limits: ContainerLimits = DEFAULT_LIMITS,
    source_records: dict[str, ZipEntryMeta] | None = None,
) -> Path:
    """Verify an unpacked .auditum.d/ bundle (Tier 0 & Tier 1) and deterministically pack it to .auditum."""
    report = verify(source_dir, verify_signatures=verify_signatures, limits=limits)
    report.raise_if_invalid()
    return pack_dir_raw(
        source_dir,
        output_archive,
        source_records=source_records,
        overwrite=overwrite,
        limits=limits,
        verify_signatures=verify_signatures,
    )


def unpack(
    archive_path: Path | str,
    output_dir: Path | str,
    *,
    overwrite: bool = False,
    verify_signatures: bool = True,
    limits: ContainerLimits = DEFAULT_LIMITS,
) -> Path:
    """Verify a packed .auditum archive and losslessly unpack it into .auditum.d/."""
    report = verify(archive_path, verify_signatures=verify_signatures, limits=limits)
    report.raise_if_invalid()
    return unpack_archive_raw(
        archive_path,
        output_dir,
        overwrite=overwrite,
        limits=limits,
        verify_signatures=verify_signatures,
    )


def _rebuild_entries_map(
    bundle_dir: Path,
    existing_entries: dict[str, dict[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Scan a bundle directory and build the canonical manifest.entries coverage map."""
    prev = existing_entries or {}
    out: dict[str, dict[str, Any]] = {}
    for current_root, dirnames, filenames in os.walk(bundle_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            fpath = Path(current_root) / fname
            rel = fpath.relative_to(bundle_dir).as_posix()
            if rel in (MIMETYPE_NAME, MANIFEST_NAME):
                continue
            hasher = hashlib.sha256()
            size = 0
            with fpath.open("rb") as fp:
                while True:
                    chunk = fp.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    hasher.update(chunk)
            prev_meta = prev.get(rel, {})
            declared_comp = prev_meta.get("compression")
            method = default_compression_for_path(rel, declared=declared_comp)
            meta: dict[str, Any] = {
                "bytes": size,
                "sha256": hasher.hexdigest(),
                "role": prev_meta.get("role") or role_for_path(rel),
                "media_type": prev_meta.get("media_type") or media_type_for_path(rel),
            }
            if declared_comp or section_order_key(rel)[0] not in (2, 7):
                meta["compression"] = "stored" if method == 0 else "deflate"
            if rel.startswith("media/"):
                meta["aligned_64"] = True
            out[rel] = meta
    return out


def _load_layers_from_dir(bundle_dir: Path) -> tuple[dict[str, dict[str, Any]], set[str], int]:
    layers: dict[str, dict[str, Any]] = {}
    layers_dir = bundle_dir / "layers" / "sha256"
    if layers_dir.is_dir():
        for fpath in sorted(layers_dir.glob("*.json")):
            _, obj = verify_canonical_jcs(fpath.read_bytes(), path=str(fpath))
            layers[f"sha256:{fpath.stem}"] = obj
    disc_ids: set[str] = set()
    disc_dir = bundle_dir / "disclosures" / "sha256"
    if disc_dir.is_dir():
        for fpath in sorted(disc_dir.glob("*.json")):
            disc_ids.add(f"sha256:{fpath.stem}")
    sig_dir = bundle_dir / "signatures"
    sig_count = len(list(sig_dir.glob("*.sig.json"))) if sig_dir.is_dir() else 0
    return layers, disc_ids, sig_count


def _sync_bundle_metadata(
    bundle_dir: Path,
    manifest: dict[str, Any],
    *,
    include_markdown: bool,
) -> dict[str, Any]:
    """Deterministically regenerate AUDITUM.md (if enabled) and write canonical manifest.json."""
    layers, disc_ids, sig_count = _load_layers_from_dir(bundle_dir)
    md_path = bundle_dir / MARKDOWN_NAME
    if include_markdown:
        md_text = render_auditum_md(
            manifest,
            layers,
            present_disclosure_ids=disc_ids,
            signature_count=sig_count,
        )
        md_path.write_bytes(md_text.encode("utf-8"))
        os.chmod(md_path, 0o644)
    elif md_path.exists():
        md_path.unlink()

    manifest["entries"] = _rebuild_entries_map(bundle_dir, manifest.get("entries"))
    manifest_bytes = canonicalize_bytes(manifest)
    mf_path = bundle_dir / MANIFEST_NAME
    mf_path.write_bytes(manifest_bytes)
    os.chmod(mf_path, 0o644)
    return manifest


def _init_bundle(
    output_dir: Path | str,
    *,
    subject: str,
    created_at: str | None = None,
    occurred_at: str | None = None,
    time_zone: str | None = None,
    projection: str | None = None,
    profiles: list[str] | None = None,
    required_profiles: list[str] | None = None,
    logical_ids: list[str] | None = None,
    media_entries: list[dict[str, Any]] | None = None,
    media_files: list[tuple[str, Path | bytes, str, str]] | None = None,
    media_absence: dict[str, Any] | None = None,
    media_bindings: list[dict[str, Any]] | None = None,
    capture_apparatus: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    disclosures: list[dict[str, Any]] | None = None,
    ext: dict[str, dict[str, Any]] | None = None,
    spec_revision: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
) -> tuple[Path, dict[str, Any], str]:
    """Initialize a new unpacked .auditum.d/ encounter bundle.

    `media_files`: optional list of (media_id, file_path_or_bytes, ext_without_dot, mime).
    Returns (bundle_path, manifest, genesis_id).
    """
    dst = Path(output_dir)
    dst.mkdir(parents=True, exist_ok=True)
    mt_path = dst / MIMETYPE_NAME
    mt_path.write_bytes(MIMETYPE_VALUE)
    os.chmod(mt_path, 0o644)

    media_list: list[dict[str, Any]] = [dict(m) for m in (media_entries or [])]
    for item in media_list:
        validate(item, "manifest", AUDITUM_E_INVALID_MEDIA_ENTRY, definition="mediaEntry")
    media_refs: list[str] = [m["id"] for m in media_list]

    if media_files:
        for mid, src, file_ext, mime in media_files:
            if isinstance(src, Path):
                require(
                    src.is_file() and not src.is_symlink(),
                    AUDITUM_E_INVALID_MEDIA_ENTRY,
                    "Expected regular media file",
                )
                hasher = hashlib.sha256()
                with src.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        hasher.update(chunk)
                sha_hex = hasher.hexdigest()
            else:
                sha_hex = hashlib.sha256(src).hexdigest()
            clean_ext = file_ext.lstrip(".").lower()
            require(
                re.fullmatch("[a-z0-9]{1,16}", clean_ext),
                AUDITUM_E_INVALID_MEDIA_ENTRY,
                "Invalid file extension",
            )
            rel_path = f"media/sha256/{sha_hex}.{clean_ext}"
            target = dst / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(src, Path):
                shutil.copyfile(src, target)
            else:
                target.write_bytes(src)
            os.chmod(target, 0o644)
            media_list.append(
                {
                    "id": mid,
                    "status": "embedded",
                    "sha256": sha_hex,
                    "bytes": target.stat().st_size,
                    "mime": mime,
                    "path": rel_path,
                }
            )
            if mid not in media_refs:
                media_refs.append(mid)

    disclosure_refs: list[str] = []
    if disclosures:
        for disc in disclosures:
            validate(disc, "disclosure", AUDITUM_E_DISCLOSURE_INVALID)
            d_bytes = canonicalize_bytes(disc)
            d_hex = hashlib.sha256(d_bytes).hexdigest()
            d_path = dst / "disclosures" / "sha256" / f"{d_hex}.json"
            d_path.parent.mkdir(parents=True, exist_ok=True)
            d_path.write_bytes(d_bytes)
            os.chmod(d_path, 0o644)
            disclosure_refs.append(f"sha256:{d_hex}")

    ts = created_at or _now_utc_iso()
    encounter: dict[str, Any] = {
        "schema": "auditum.layer/1",
        "kind": "encounter",
        "parent_ids": [],
        "created_at": ts,
        "subject": subject,
    }
    if occurred_at is not None:
        encounter["occurred_at"] = occurred_at
    if time_zone is not None:
        encounter["time_zone"] = time_zone
    if media_refs:
        encounter["media_refs"] = media_refs
    if media_bindings is not None:
        encounter["media_bindings"] = media_bindings
    if media_absence is not None:
        encounter["media_absence"] = media_absence
    if capture_apparatus is not None:
        encounter["capture_apparatus"] = capture_apparatus
    if environment is not None:
        encounter["environment"] = environment
    if disclosure_refs:
        encounter["disclosures"] = sorted(set(disclosure_refs))
    if ext is not None:
        encounter["ext"] = ext

    enc_bytes = canonicalize_bytes(encounter)
    enc_hex = hashlib.sha256(enc_bytes).hexdigest()
    genesis_id = f"sha256:{enc_hex}"
    lpath = dst / "layers" / "sha256" / f"{enc_hex}.json"
    lpath.parent.mkdir(parents=True, exist_ok=True)
    lpath.write_bytes(enc_bytes)
    os.chmod(lpath, 0o644)

    prof_set = set(profiles or [])
    if disclosures:
        prof_set.add(GOV)
    for item in [*media_list, *(disclosures or [])]:
        prof_set.update(item.get("ext", {}))
    if ext:
        prof_set.update(ext.keys())
    if projection is None:
        has_embedded = any(m["status"] == "embedded" for m in media_list)
        has_external = any(m["status"] == "external" for m in media_list)
        projection = (
            "full" if has_embedded or disclosures else ("thin" if has_external else "absent")
        )

    manifest: dict[str, Any] = {
        "format": "auditum/1",
        "profiles": sorted(prof_set),
        "required_profiles": sorted(set(required_profiles or [])),
        "genesis_id": genesis_id,
        "head_ids": [genesis_id],
        "logical_ids": list(logical_ids or []),
        "projection": projection,
        "media": media_list,
        "entries": {},
    }
    if spec_revision is not None:
        manifest["spec_revision"] = spec_revision

    manifest["entries"] = {
        d["path"]: {"media_type": d["mime"]}
        for d in media_list
        if d.get("status") == "embedded" and "path" in d and "mime" in d
    }
    manifest = _sync_bundle_metadata(dst, manifest, include_markdown=include_markdown)
    return dst, manifest, genesis_id


@wraps(_init_bundle)
def init_bundle(output_dir, **kwargs):
    dst = Path(output_dir)
    with _staged(dst, overwrite=kwargs.get("overwrite", False)) as stage:
        _, m, lid = _init_bundle(stage, **kwargs)
    return dst, m, lid


@_transaction
def append_layer(
    bundle_dir: Path | str,
    layer_payload: dict[str, Any],
    *,
    parent_ids: list[str] | None = None,
    created_at: str | None = None,
    disclosures: list[dict[str, Any]] | None = None,
    features: list[tuple[bytes | Path, str, str]] | None = None,
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    signature_purpose: str | None = None,
    signature_timestamps: list[dict[str, Any]] | None = None,
    include_markdown: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Append a new immutable layer to an unpacked .auditum.d/ bundle.

    `features`: optional list of (bytes_or_path, ext_without_dot, mime).
    Returns (new_layer_id, updated_manifest).
    """
    root = Path(bundle_dir)
    container = load_container(root)
    if container.is_packed:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            "Packed .auditum snapshots are immutable; unpack to .auditum.d/ before appending",
            path=str(root),
        )

    manifest = dict(container.manifest)
    require(isinstance(layer_payload, dict), AUDITUM_E_INVALID_LAYER, "Expected layer object")
    layer = dict(layer_payload)
    layer.setdefault("schema", "auditum.layer/1")
    layer.setdefault("created_at", created_at or _now_utc_iso())

    if parent_ids is not None:
        layer["parent_ids"] = list(parent_ids)
    elif "parent_ids" not in layer:
        layer["parent_ids"] = list(manifest["head_ids"])

    _validate_layer_object(layer, path="new layer")
    previous, _, _ = _load_layers_from_dir(root)
    require(
        set(layer["parent_ids"]) <= previous.keys(), AUDITUM_E_MISSING_PARENT, "Parent not present"
    )
    disc_refs = list(layer.get("disclosures") or [])
    if disclosures:
        for disc in disclosures:
            validate(disc, "disclosure", AUDITUM_E_DISCLOSURE_INVALID)
            d_bytes = canonicalize_bytes(disc)
            d_hex = hashlib.sha256(d_bytes).hexdigest()
            d_path = root / "disclosures" / "sha256" / f"{d_hex}.json"
            d_path.parent.mkdir(parents=True, exist_ok=True)
            d_path.write_bytes(d_bytes)
            os.chmod(d_path, 0o644)
            d_ref = f"sha256:{d_hex}"
            if d_ref not in disc_refs:
                disc_refs.append(d_ref)
    if disc_refs:
        layer["disclosures"] = sorted(set(disc_refs))

    if features:
        for src, file_ext, _mime in features:
            raw = src.read_bytes() if isinstance(src, Path) else src
            f_hex = hashlib.sha256(raw).hexdigest()
            clean_ext = file_ext.lstrip(".").lower()
            require(
                re.fullmatch("[a-z0-9]{1,16}", clean_ext),
                AUDITUM_E_INVALID_MEDIA_ENTRY,
                "Invalid file extension",
            )
            fpath = root / "features" / "sha256" / f"{f_hex}.{clean_ext}"
            manifest["entries"][fpath.relative_to(root).as_posix()] = {"media_type": _mime}
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(raw)
            os.chmod(fpath, 0o644)

    layer_bytes = canonicalize_bytes(layer)
    layer_hex = hashlib.sha256(layer_bytes).hexdigest()
    new_layer_id = f"sha256:{layer_hex}"
    lpath = root / "layers" / "sha256" / f"{layer_hex}.json"
    _validate_layer_object(layer, path=f"layers/sha256/{layer_hex}.json")

    lpath.parent.mkdir(parents=True, exist_ok=True)
    lpath.write_bytes(layer_bytes)
    os.chmod(lpath, 0o644)

    if signing_private_key is not None:
        sig_rel, _sig_obj, sig_bytes = sign_layer_bytes(
            layer_bytes,
            signing_private_key,
            signed_at=layer["created_at"],
            signer_label=signer_label,
            purpose=signature_purpose,
            timestamps=signature_timestamps,
        )
        spath = root / sig_rel
        spath.parent.mkdir(parents=True, exist_ok=True)
        spath.write_bytes(sig_bytes)
        os.chmod(spath, 0o644)

    # Update head_ids: drop parents replaced by this child, keep concurrent sibling tips
    new_heads = tips({**previous, new_layer_id: layer})
    manifest["head_ids"] = sorted(new_heads)

    # Update profiles if new ext namespaces or governance/forgetting added
    prof_set = set(manifest["profiles"])
    for item in disclosures or []:
        prof_set.update(item.get("ext", {}))
    if isinstance(layer.get("ext"), dict):
        prof_set.update(layer["ext"].keys())
    if (
        layer.get("kind") in ("governance", "forgetting")
        or signing_private_key is not None
        or disclosures
    ):
        prof_set.add("auditum.governance/1")
    manifest["profiles"] = sorted(prof_set)

    keep_md = (root / MARKDOWN_NAME).exists() if include_markdown is None else include_markdown
    manifest = _sync_bundle_metadata(root, manifest, include_markdown=keep_md)
    return new_layer_id, manifest


def fork_branch(
    source_path: Path | str,
    layer_payload: dict[str, Any],
    *,
    parent_ids: list[str],
    output_dir: Path | str | None = None,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    overwrite: bool = False,
) -> tuple[Path, str, dict[str, Any]]:
    """Create a plural branch by appending a child layer off an explicit ancestor parent_id(s)."""
    if not parent_ids:
        raise AuditumError(AUDITUM_E_INVALID_LAYER, "fork requires at least one explicit parent_id")
    src = Path(source_path)
    dst = Path(output_dir) if output_dir else src
    if output_dir:
        with _staged(dst, src, overwrite=overwrite) as stage:
            lid, m = append_layer.__wrapped__(
                stage,
                layer_payload,
                parent_ids=parent_ids,
                created_at=created_at,
                signing_private_key=signing_private_key,
            )
    else:
        lid, m = append_layer(
            src,
            layer_payload,
            parent_ids=parent_ids,
            created_at=created_at,
            signing_private_key=signing_private_key,
        )
    return dst, lid, m


def project(
    source_path: Path | str,
    output_path: Path | str,
    *,
    target_projection: str,
    authority: str,
    strip_audiences: list[str] | None = None,
    strip_disclosure_ids: list[str] | None = None,
    strip_media: bool = False,
    media_absence_kind: str = "unavailable",
    context: dict | None = None,
    strip_media_sha256: list[str] | None = None,
    strip_unreleased_media: bool = False,
    approved_pruning=(),
    policies: list[Any] | None = None,
    limits: ContainerLimits = DEFAULT_LIMITS,
    external_resolvers: dict[str, list[str]] | None = None,
    media_release_layer: dict[str, Any] | None = None,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    signer_label: str | None = None,
    note: str | None = None,
    include_markdown: bool = True,
    overwrite: bool = False,
    verify_signatures: bool = True,
) -> tuple[Path, dict[str, Any], str]:
    """Create a projected snapshot (.auditum.d/ or .auditum) without mutating ancestor layer hashes.

    Strips targeted Merkle-isolated disclosures/ (by audience and/or hash) and optionally
    media/, appends a governance projection_receipt layer, and regenerates projection-safe AUDITUM.md.
    """
    src, out = Path(source_path), Path(output_path)
    require(
        target_projection in ("full", "thin", "absent", "redacted"),
        AUDITUM_E_INVALID_MANIFEST,
        "Invalid projection",
    )
    check_context(context)
    require(
        context and verify_signatures,
        AUDITUM_E_MISSING_MEDIA_RELEASE,
        "Projection requires explicit export context",
    )
    require(
        media_absence_kind == "unavailable",
        AUDITUM_E_INVALID_MEDIA_ENTRY,
        "Projection omissions use unavailable",
    )
    require(
        out.resolve() != src.resolve()
        and out.resolve() not in src.resolve().parents
        and src.resolve() not in out.resolve().parents,
        AUDITUM_E_TARGET_EXISTS,
        "Overlapping source and destination",
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".auditum-projection-") as tmp:
        root = Path(tmp) / "record"
        if src.is_dir():
            verify(src, limits=limits).raise_if_invalid()
            shutil.copytree(src, root, symlinks=True)
        else:
            unpack(src, root, limits=limits)
        verify(root, limits=limits).raise_if_invalid()
        if media_release_layer:
            append_layer(
                root,
                media_release_layer,
                created_at=created_at,
                signing_private_key=signing_private_key,
            )
        container = load_container(root, limits=limits)
        m = container.manifest
        layers = _extract_layers(container)
        objects = _objects(container, limits)

        # Preserve all governing source policies (Mode B disclosures + supplied policies) BEFORE stripping
        preserved_policies: list[dict[str, Any]] = []
        seen_policy_profs: set[str] = set()
        for p_item in [*(policies or ()), *(context.get("policies") or ())]:
            try:
                pol_doc, prof_sha = _coerce_policy(p_item)
            except ValueError as exc:
                raise AuditumError(E.AUDITUM_E_POLICY_VIOLATION, str(exc)) from exc
            if prof_sha not in seen_policy_profs:
                seen_policy_profs.add(prof_sha)
                preserved_policies.append(pol_doc)
        for obj_path, obj_val in objects.items():
            if obj_path.startswith("disclosures/") and obj_val.get("category") == "policy_constraints":
                pol_doc, prof_sha = _coerce_policy(obj_val["payload"])
                if prof_sha not in seen_policy_profs:
                    seen_policy_profs.add(prof_sha)
                    preserved_policies.append(pol_doc)
        dest_aud = context["destination_audience"]
        for pol_doc in preserved_policies:
            rp = pol_doc.get("constraints", {}).get("redaction_policy", {})
            if "allowed_projections" in rp and rp["allowed_projections"] is not None:
                if target_projection not in set(rp["allowed_projections"]):
                    raise AuditumError(
                        E.AUDITUM_E_POLICY_VIOLATION,
                        f"Target projection {target_projection!r} disallowed by policy {pol_doc['policy_id']!r}",
                    )
            if "denied_audiences" in rp and dest_aud in set(rp["denied_audiences"] or ()):
                raise AuditumError(
                    E.AUDITUM_E_POLICY_VIOLATION,
                    f"Destination audience {dest_aud!r} denied by policy {pol_doc['policy_id']!r}",
                )
            if "allowed_audiences" in rp and rp["allowed_audiences"] is not None:
                if dest_aud not in set(rp["allowed_audiences"]):
                    raise AuditumError(
                        E.AUDITUM_E_POLICY_VIOLATION,
                        f"Destination audience {dest_aud!r} excluded by policy {pol_doc['policy_id']!r}",
                    )

        omitted = {"disclosure": set(), "media": set(), "feature": set()}

        def drop(p):
            require(
                target_projection != "full",
                AUDITUM_E_MISSING_MEDIA_RELEASE,
                "Full export would require removal",
            )
            (root / p).unlink(missing_ok=True)

        feat_refs = _feature_refs_by_path(m, layers)
        media_map = {d["id"]: d for d in m["media"]}
        bindings = _all_media_bindings(layers)
        for p, e in m["entries"].items():
            role, h = e["role"], e["sha256"]
            if role not in ("disclosure", "feature", "preview", "extension"):
                continue
            keep = h in context.get("approved_" + role, ())
            if role == "disclosure":
                d = objects[p]
                keep = (
                    keep
                    and target_projection != "absent"
                    and d["audience"] == context.get("destination_audience")
                    and d["audience"] not in (strip_audiences or [])
                    and "sha256:" + h not in (strip_disclosure_ids or [])
                    and ("redaction_hint" not in d or h in context.get("approved_hints", ()))
                )
            if role == "feature" and keep:
                for _lid, layer, fref in feat_refs.get(p, ()):
                    recon = effective_reconstructability(fref)
                    bound_mids, bound_mshas = _bound_media_info(layer, fref, media_map, bindings)
                    if recon in EXPLICIT_RECONSTRUCTABLE_STATES and (
                        strip_media or target_projection == "absent"
                    ):
                        keep = False
                        break
                    if recon in RECONSTRUCTABLE_STATES and strip_unreleased_media:
                        release_ok = any(
                            active(layers, m["genesis_id"], target_sha, context)
                            for target_sha in {h, *bound_mshas}
                        )
                        if not release_ok:
                            keep = False
                            break
                    if recon == "low_res_spectral":
                        if context.get("allow_low_res_spectral") is not True:
                            keep = False
                            break
                        if target_projection == "absent" and context.get("waive_withheld_low_res_spectral") is not True:
                            # Under absent projection, all audio media become absent/withheld
                            has_audio_source = bool(bound_mids) or bool(bound_mshas)
                            if has_audio_source:
                                keep = False
                                break
            if target_projection == "absent" and (
                role == "preview" or e["media_type"].lower().startswith("audio/")
            ):
                keep = False
            if not keep:
                if role == "extension":
                    require(
                        "/".join(p.split("/")[1:3]) not in m["required_profiles"],
                        AUDITUM_E_MISSING_MEDIA_RELEASE,
                        "Required artifact",
                    )
                drop(p)
                if role in omitted:
                    omitted[role].add(h)
        media = []
        for d in m["media"]:
            h = d.get("sha256")
            if d["status"] in ("embedded", "external"):
                remove = (
                    strip_media or h in (strip_media_sha256 or ()) or target_projection == "absent"
                )
                external = target_projection == "thin" or d["status"] == "external"
                if (
                    not external
                    and strip_unreleased_media
                    and not active(layers, m["genesis_id"], h, context)
                ):
                    remove = True
                descriptor = d
                if external and d["status"] == "embedded":
                    descriptor = {k: d[k] for k in ("id", "sha256", "bytes", "mime")}
                    descriptor.update(
                        status="external", resolvers=(external_resolvers or {}).get(h, [])
                    )
                if external and sha256_jcs_hex(descriptor) not in context.get(
                    "approved_external", ()
                ):
                    remove = True
                if d["status"] == "embedded" and (external or remove):
                    drop(d["path"])
                    omitted["media"].add(h)
                if remove:
                    require(
                        target_projection != "full",
                        AUDITUM_E_MISSING_MEDIA_RELEASE,
                        "Full export would require removal",
                    )
                    d = {
                        "id": d["id"],
                        "status": "absent" if target_projection == "absent" else "withheld",
                        "absence_kind": "unavailable",
                        "attributed_to": authority,
                    }
                else:
                    d = descriptor
            elif target_projection != "full":
                allowed = {"id", "status", "absence_kind", "attributed_to"}
                if d["id"] in context.get("approved_absence_metadata", ()):
                    allowed.update(
                        ("sha256", "bytes", "mime", "duration_ms", "sample_rate_hz", "channels")
                    )
                d = {k: v for k, v in d.items() if k in allowed}
            media.append(d)
        m.update(media=media, projection=target_projection)
        receipt = {
            "kind": "governance",
            "subtype": "projection_receipt",
            "authority": authority,
            "target_projection": target_projection,
            "stripped_disclosure_ids": ["sha256:" + h for h in sorted(omitted["disclosure"])],
            "stripped_media_sha256": sorted(omitted["media"]),
            "absences": [
                {
                    "absence_kind": "unavailable",
                    "subject": role + ":sha256:" + h,
                    "attributed_to": authority,
                }
                for role, hashes in omitted.items()
                for h in sorted(hashes)
            ],
        }
        if omitted["feature"]:
            receipt["stripped_feature_sha256"] = sorted(omitted["feature"])
        if note is not None:
            receipt["note"] = note
        _sync_bundle_metadata(root, m, include_markdown=False)
        lid, m = append_layer.__wrapped__(
            root,
            receipt,
            parent_ids=sorted(m["head_ids"]),
            created_at=created_at,
            signing_private_key=signing_private_key,
            signer_label=signer_label,
            signature_purpose="governance",
            include_markdown=include_markdown,
        )
        eff_context = dict(context)
        if preserved_policies:
            eff_context["policies"] = preserved_policies
        authorize_export(root, eff_context, limits=limits, approved_pruning=approved_pruning)
        if preserved_policies:
            post_rep = verify(root, limits=limits, approved_pruning=approved_pruning, policies=preserved_policies)
            post_rep.raise_if_invalid()
        if out.suffix == ".auditum":
            pack(root, out, overwrite=overwrite, limits=limits)
        else:
            _promote(root, out, overwrite)
        return out, m, lid


@_transaction
def forget_items(
    bundle_dir: Path | str,
    *,
    pruned_layer_ids: list[str] | None = None,
    pruned_media_sha256: list[str] | None = None,
    pruned_disclosure_ids: list[str] | None = None,
    pruned_feature_sha256: list[str] | None = None,
    cascade_reconstructable_features: bool = True,
    authority: str,
    reason: str,
    created_at: str | None = None,
    signing_private_key: bytes | None = None,
    include_markdown: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """Prune specified layers/media/disclosures/features from .auditum.d/ and append a content-free forgetting tombstone."""
    root = Path(bundle_dir)
    container = load_container(root)
    if container.is_packed:
        raise AuditumError(
            AUDITUM_E_INVALID_MANIFEST,
            "Packed .auditum snapshots are immutable; unpack before applying forgetting",
            path=str(root),
        )

    for values in (pruned_layer_ids, pruned_media_sha256, pruned_disclosure_ids, pruned_feature_sha256):
        require(
            values is None or isinstance(values, list) and all(isinstance(v, str) for v in values),
            AUDITUM_E_FORGETTING_INVALID,
            "Invalid target list",
        )
    pl = sorted(set(pruned_layer_ids or []))
    pm = sorted(set(pruned_media_sha256 or []))
    pd = sorted(set(pruned_disclosure_ids or []))
    pf = set(pruned_feature_sha256 or [])
    if not (pl or pm or pd or pf):
        raise AuditumError(
            AUDITUM_E_FORGETTING_INVALID,
            "Must specify at least one layer, media, disclosure, or feature hash to prune",
        )

    manifest = dict(container.manifest)
    manifest["media"] = [dict(m) for m in manifest["media"]]

    layers, discs, _ = _load_layers_from_dir(root)
    present_feature_shas = {
        meta["sha256"]
        for meta in manifest.get("entries", {}).values()
        if meta.get("role") == "feature"
    }
    require(
        set(pl) < layers.keys()
        and set(pd) <= discs
        and set(pm)
        <= {d.get("sha256") for d in manifest["media"] if d["status"] in ("embedded", "external")}
        and pf <= present_feature_shas,
        AUDITUM_E_FORGETTING_INVALID,
        "Targets must belong to encounter and leave a parent",
    )
    require(authority and reason, AUDITUM_E_FORGETTING_INVALID, "Missing authority or reason")

    # Auto-cascade reconstructable features bound to pruned media
    if pm and cascade_reconstructable_features:
        pm_set = set(pm)
        media_map = {d["id"]: d for d in manifest["media"]}
        bindings = _all_media_bindings(layers)
        feat_refs = _feature_refs_by_path(manifest, layers)
        for fp, ref_list in feat_refs.items():
            f_sha = manifest["entries"][fp]["sha256"]
            for _lid, layer, fref in ref_list:
                if effective_reconstructability(fref) in RECONSTRUCTABLE_STATES:
                    bound_mids, bound_mshas = _bound_media_info(layer, fref, media_map, bindings)
                    if (bound_mshas & pm_set) or any(
                        mid in media_map and media_map[mid].get("sha256") in pm_set
                        for mid in bound_mids
                    ):
                        pf.add(f_sha)
                        break

    pf_sorted = sorted(pf)
    for lid in pl:
        for sig in (root / "signatures").glob(lid[7:] + ".*.sig.json"):
            sig.unlink()
    if (
        pm
        and not any(
            d["status"] in ("embedded", "external") and d["sha256"] not in pm
            for d in manifest["media"]
        )
        and not any(l.get("subtype") == "projection_receipt" for l in layers.values())
    ):
        manifest["projection"] = "redacted"
    # Remove pruned layer files
    for lid in pl:
        lhex = lid.removeprefix("sha256:")
        lfile = root / "layers" / "sha256" / f"{lhex}.json"
        if lfile.exists():
            lfile.unlink()

    # Remove pruned disclosure files
    for did in pd:
        dhex = did.removeprefix("sha256:")
        dfile = root / "disclosures" / "sha256" / f"{dhex}.json"
        if dfile.exists():
            dfile.unlink()
    disc_dir = root / "disclosures" / "sha256"
    if disc_dir.is_dir() and not any(disc_dir.iterdir()):
        disc_dir.rmdir()
        if (root / "disclosures").is_dir() and not any((root / "disclosures").iterdir()):
            (root / "disclosures").rmdir()

    # Remove pruned feature files
    if pf_sorted:
        for p, meta in list(manifest.get("entries", {}).items()):
            if meta.get("role") == "feature" and meta.get("sha256") in pf:
                ffile = root / p
                if ffile.exists():
                    ffile.unlink()
        feat_dir = root / "features" / "sha256"
        if feat_dir.is_dir() and not any(feat_dir.iterdir()):
            feat_dir.rmdir()
            if (root / "features").is_dir() and not any((root / "features").iterdir()):
                (root / "features").rmdir()

    # Remove pruned media files and mark status == absent, absence_kind == forgotten
    pm_set = set(pm)
    updated_media: list[dict[str, Any]] = []
    for m in manifest["media"]:
        if m.get("sha256") in pm_set:
            if m.get("status") == "embedded" and "path" in m:
                mfile = root / m["path"]
                if mfile.exists():
                    mfile.unlink()
            updated_media.append(
                {
                    "id": m["id"],
                    "status": "absent",
                    "absence_kind": "forgotten",
                    "attributed_to": authority,
                }
            )
        else:
            updated_media.append(m)
    manifest["media"] = updated_media

    media_dir = root / "media" / "sha256"
    if media_dir.is_dir() and not any(media_dir.iterdir()):
        media_dir.rmdir()
        if (root / "media").is_dir() and not any((root / "media").iterdir()):
            (root / "media").rmdir()

    # Keep remaining heads as parents for forgetting layer
    remaining_heads = [h for h in manifest["head_ids"] if h not in set(pl)]
    if not remaining_heads:
        # Fall back to any surviving layer
        surviving_layers, _, _ = _load_layers_from_dir(root)
        remaining_heads = tips(surviving_layers)
    if not remaining_heads:
        raise AuditumError(
            AUDITUM_E_FORGETTING_INVALID, "Cannot prune every layer without a surviving parent"
        )

    manifest["head_ids"] = sorted(remaining_heads)
    keep_md = (root / MARKDOWN_NAME).exists() if include_markdown is None else include_markdown
    manifest = _sync_bundle_metadata(root, manifest, include_markdown=keep_md)

    forgetting_layer: dict[str, Any] = {
        "schema": "auditum.layer/1",
        "kind": "forgetting",
        "parent_ids": sorted(remaining_heads),
        "pruned_layer_ids": pl,
        "pruned_media_sha256": pm,
        "pruned_disclosure_ids": pd,
        "authority": authority,
        "reason": reason,
        "content_included": False,
    }
    if pf_sorted:
        forgetting_layer["pruned_feature_sha256"] = pf_sorted
    return append_layer.__wrapped__(
        root,
        forgetting_layer,
        parent_ids=sorted(remaining_heads),
        created_at=created_at,
        signing_private_key=signing_private_key,
        signature_purpose="governance",
        include_markdown=keep_md,
    )


def _extract_layers(container: ContainerData) -> dict[str, dict[str, Any]]:
    layers: dict[str, dict[str, Any]] = {}
    for rel_path, raw in container.payloads.items():
        m = _LAYER_PATH_RE.match(rel_path)
        if m:
            _, obj = verify_canonical_jcs(raw, path=rel_path)
            layers[f"sha256:{m.group(1)}"] = obj
    return layers


def inspect_record(path: Path | str, *, verify_signatures: bool = True) -> dict[str, Any]:
    """Return a structured inspection summary of a .auditum archive or .auditum.d/ bundle."""
    report = verify(path, verify_signatures=verify_signatures)
    report.raise_if_invalid()
    container = load_container(path)
    layers = _extract_layers(container)
    topo = _topological_order(layers) if layers else []

    layer_summaries = []
    for lid in topo:
        layer = layers[lid]
        entry: dict[str, Any] = {
            "id": lid,
            "kind": layer.get("kind"),
            "parent_ids": layer.get("parent_ids", []),
            "created_at": layer.get("created_at"),
        }
        if "subtype" in layer:
            entry["subtype"] = layer["subtype"]
        if "listener" in layer:
            entry["listener"] = layer["listener"]
        if "status" in layer:
            entry["status"] = layer["status"]
        if "disclosures" in layer:
            entry["disclosures"] = layer["disclosures"]
        if "ext" in layer:
            entry["ext_profiles"] = sorted(layer["ext"].keys())
        layer_summaries.append(entry)

    return {
        "path": str(path),
        "is_packed": container.is_packed,
        "verification": report.to_dict(),
        "manifest": {
            "format": container.manifest.get("format"),
            "spec_revision": container.manifest.get("spec_revision"),
            "genesis_id": container.manifest.get("genesis_id"),
            "head_ids": container.manifest.get("head_ids"),
            "projection": container.manifest.get("projection"),
            "profiles": container.manifest.get("profiles"),
            "required_profiles": container.manifest.get("required_profiles"),
            "logical_ids": container.manifest.get("logical_ids"),
            "media": container.manifest.get("media"),
        },
        "layers": layer_summaries,
        "disclosures_present": sorted(
            f"sha256:{_DISCLOSURE_PATH_RE.match(p).group(1)}"
            for p in container.payloads
            if _DISCLOSURE_PATH_RE.match(p)
        ),
        "signatures": sorted(p for p in container.payloads if p.startswith("signatures/")),
        "has_markdown": MARKDOWN_NAME in container.payloads,
    }


def _ancestors_of(layers: dict[str, dict[str, Any]], start_id: str) -> set[str]:
    visited: set[str] = set()
    stack = [start_id]
    while stack:
        cur = stack.pop()
        if cur in visited or cur not in layers:
            continue
        visited.add(cur)
        stack.extend(layers[cur].get("parent_ids", []))
    return visited


def diff_records(
    path_a: Path | str,
    path_b: Path | str | None = None,
    *,
    layer_a: str | None = None,
    layer_b: str | None = None,
) -> dict[str, Any]:
    """Compare either two snapshots/records OR two branches/layers within one record."""
    cont_a = load_container(path_a)
    layers_a = _extract_layers(cont_a)

    if path_b is None:
        # Intra-record plural branch / layer comparison
        heads = cont_a.manifest["head_ids"]
        id_a = layer_a or (heads[0] if len(heads) >= 1 else None)
        id_b = layer_b or (heads[1] if len(heads) >= 2 else id_a)
        if not id_a or not id_b or id_a not in layers_a or id_b not in layers_a:
            raise AuditumError(
                AUDITUM_E_HEAD_INVALID,
                "Intra-record diff requires two valid layer IDs or at least two head_ids",
            )
        anc_a = _ancestors_of(layers_a, id_a)
        anc_b = _ancestors_of(layers_a, id_b)
        disputes = [
            {
                "id": lid,
                "status": lobj.get("status"),
                "target_layer_ids": lobj.get("target_layer_ids"),
                "time_range_ms": lobj.get("time_range_ms"),
            }
            for lid, lobj in sorted(layers_a.items())
            if lobj.get("kind") == "dispute"
        ]
        return {
            "mode": "branches",
            "genesis_id": cont_a.manifest["genesis_id"],
            "layer_a": id_a,
            "layer_b": id_b,
            "common_ancestors": sorted(anc_a & anc_b),
            "only_in_a": sorted(anc_a - anc_b),
            "only_in_b": sorted(anc_b - anc_a),
            "disputes": disputes,
        }

    # Cross-record snapshot diff
    cont_b = load_container(path_b)
    layers_b = _extract_layers(cont_b)
    ids_a = set(layers_a.keys())
    ids_b = set(layers_b.keys())
    shared = sorted(ids_a & ids_b)

    disc_a = {p for p in cont_a.payloads if p.startswith("disclosures/")}
    disc_b = {p for p in cont_b.payloads if p.startswith("disclosures/")}
    sig_a = {p for p in cont_a.payloads if p.startswith("signatures/")}
    sig_b = {p for p in cont_b.payloads if p.startswith("signatures/")}

    media_a = {m["id"]: m["status"] for m in cont_a.manifest["media"]}
    media_b = {m["id"]: m["status"] for m in cont_b.manifest["media"]}

    return {
        "mode": "snapshots",
        "same_genesis": cont_a.manifest["genesis_id"] == cont_b.manifest["genesis_id"],
        "genesis_a": cont_a.manifest["genesis_id"],
        "genesis_b": cont_b.manifest["genesis_id"],
        "projection_a": cont_a.manifest["projection"],
        "projection_b": cont_b.manifest["projection"],
        "head_ids_a": cont_a.manifest["head_ids"],
        "head_ids_b": cont_b.manifest["head_ids"],
        "shared_layers": shared,
        "layers_only_in_a": sorted(ids_a - ids_b),
        "layers_only_in_b": sorted(ids_b - ids_a),
        "disclosures_removed_in_b": sorted(disc_a - disc_b),
        "disclosures_added_in_b": sorted(disc_b - disc_a),
        "signatures_only_in_a": sorted(sig_a - sig_b),
        "signatures_only_in_b": sorted(sig_b - sig_a),
        "media_status_a": media_a,
        "media_status_b": media_b,
    }
