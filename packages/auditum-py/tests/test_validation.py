"""Cross-codec regression cases applied to complete, content-addressed bundles."""

import json
from pathlib import Path
from zipfile import ZipFile

import auditum as a
import pytest
from auditum import dag
from conftest import CONFORMANCE_DIR, VECTORS_DIR

CASES = json.loads((CONFORMANCE_DIR / "validation-cases.json").read_bytes())
CTX = dict(
    destination_audience="public",
    evaluation_time="2026-12-28T00:00:00Z",
    public_fields_reviewed=True,
)


def archive(n):
    return next(VECTORS_DIR.glob(f"pos-{n:02d}-*.auditum"))


def unpack(n, root):
    a.unpack(archive(n), root)
    return a.load_container(root).manifest


def sync(root, m):
    dag._sync_bundle_metadata(root, m, include_markdown=False)


def refused(root, context, **kwargs):
    with pytest.raises(a.AuditumError) as exc:
        a.authorize_export(root, context, **kwargs)
    assert exc.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE


def test_preview_requires_release_or_positive_classification(tmp_path):
    root = tmp_path / "source"
    m = unpack(1, root)
    m["projection"] = "full"
    name = "previews/sample.bin"
    file = root / name
    file.parent.mkdir()
    with ZipFile(archive(8)) as z:
        file.write_bytes(z.read(next(p for p in z.namelist() if p.startswith("media/"))))
    m["entries"][name] = dict(media_type="application/octet-stream")
    sync(root, m)
    h = m["entries"][name]["sha256"]
    ctx = dict(CTX, approved_preview=[h])
    refused(root, ctx)
    with pytest.raises(a.AuditumError) as exc:
        a.project(
            root, tmp_path / "public", target_projection="redacted", authority="gate", context=ctx
        )
    assert exc.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE
    m["entries"][name]["media_type"] = "audio/wav"
    sync(root, m)
    refused(root, dict(ctx, non_audio_previews=[h]))
    receipt, m = a.append_layer(
        root,
        dict(
            kind="governance",
            subtype="media_release",
            authority="gate",
            media_releases=[
                dict(
                    genesis_id=m["genesis_id"],
                    media_sha256=h,
                    audience="public",
                    basis="consent",
                    authorized_by="gate",
                )
            ],
        ),
        created_at="2026-12-27T12:00:00Z",
    )
    assert a.authorize_export(root, dict(ctx, approved_receipts=[receipt]))
    file.write_bytes(b"waveform diagram")
    m["entries"][name]["media_type"] = "text/plain"
    sync(root, m)
    new = m["entries"][name]["sha256"]
    refused(root, dict(CTX, approved_preview=[new], non_audio_previews=[h]))
    assert a.authorize_export(root, dict(CTX, approved_preview=[new], non_audio_previews=[new]))


def test_external_approval_binds_destination(tmp_path):
    root = tmp_path / "thin"
    m = unpack(15, root)
    d = m["media"][0]
    (root / d.pop("path")).unlink()
    d.update(status="external", resolvers=["https://archive.example.org/clip"])
    m["projection"] = "thin"
    sync(root, m)
    refused(root, dict(CTX, approved_external=[d["sha256"]]))
    ctx = dict(CTX, approved_external=[a.sha256_jcs_hex(d)])
    assert a.authorize_export(root, ctx)
    d["resolvers"] = ["https://[2606:4700:4700::1111]/clip"]
    sync(root, m)
    refused(root, ctx)
    assert a.authorize_export(root, dict(CTX, approved_external=[a.sha256_jcs_hex(d)]))


@pytest.mark.parametrize("resolver", CASES["safe_external_resolvers"])
def test_approved_external_resolvers_with_special_segments_export(tmp_path, resolver):
    root = tmp_path / "thin"
    m = unpack(15, root)
    d = m["media"][0]
    (root / d.pop("path")).unlink()
    d.update(status="external", resolvers=[resolver])
    m["projection"] = "thin"
    sync(root, m)
    ctx = dict(CTX, approved_external=[a.sha256_jcs_hex(d)])
    assert a.verify(root).ok
    assert a.authorize_export(root, ctx)
    out = tmp_path / "projected"
    a.project(root, out, target_projection="thin", authority="gate", context=ctx)
    assert a.authorize_export(out, ctx)


@pytest.mark.parametrize("value", CASES["unsafe_public_text"])
def test_scan_whole_export(tmp_path, value):
    root = tmp_path / "export"
    m = unpack(1, root)
    m["logical_ids"] = [value]
    sync(root, m)
    assert a.verify(root).ok
    refused(root, CTX)
    with pytest.raises(a.AuditumError) as exc:
        a.project(
            root, tmp_path / "redacted", target_projection="redacted", authority="gate", context=CTX
        )
    assert exc.value.code == a.AUDITUM_E_MISSING_MEDIA_RELEASE


@pytest.mark.parametrize("status", CASES["restricted_statuses"])
@pytest.mark.parametrize("uri", CASES["restricted_only_uris"])
def test_restricted_descriptor_rejects_non_opaque_uri_schemes(tmp_path, status, uri):
    root = tmp_path / "restricted"
    m = unpack(1, root)
    m["media"] = [dict(id="m0", status=status, absence_kind="unavailable", attributed_to=uri)]
    sync(root, m)
    error = a.verify(root).errors[0]
    assert error.code == (
        a.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
        if status == "ephemeral_local"
        else a.AUDITUM_E_INVALID_MEDIA_ENTRY
    )


@pytest.mark.parametrize("status", CASES["restricted_statuses"])
def test_binding_alone_cannot_alias_accessible_payload(tmp_path, status):
    root = tmp_path / "source"
    m = unpack(15, root)
    d = m["media"][0]
    layer = next(root.glob("layers/sha256/*.json"))
    obj = json.loads(layer.read_bytes())
    layer.unlink()
    obj["media_bindings"] = [
        dict(media_id="m1", sha256=d["sha256"], byte_length=d["bytes"], mime_type=d["mime"])
    ]
    h = a.sha256_jcs_hex(obj)
    layer.with_name(h + ".json").write_bytes(a.canonicalize_bytes(obj))
    m.update(genesis_id="sha256:" + h, head_ids=["sha256:" + h])
    m["media"].append(
        dict(id="m1", status=status, absence_kind="unavailable", attributed_to="gate")
    )
    for kind in ("embedded", "external"):
        if kind == "external":
            (root / d.pop("path")).unlink()
            d.update(status=kind, resolvers=["cas:sha256:" + d["sha256"]])
        sync(root, m)
        error = a.verify(root).errors[0]
        assert error.code == (
            a.AUDITUM_E_EPHEMERAL_MEDIA_EXPORT
            if status == "ephemeral_local"
            else a.AUDITUM_E_INVALID_MEDIA_ENTRY
        )
        assert "Restricted payload" in error.message


def test_relative_transactions_preserve_cwd(tmp_path, monkeypatch):
    root = tmp_path / "record"
    m = unpack(1, root)
    link = tmp_path / "link"
    link.symlink_to(root, target_is_directory=True)
    note = dict(kind="annotation", annotation_type="other", target_layer_ids=[m["genesis_id"]])
    with pytest.raises(a.AuditumError):
        a.append_layer(link, note)
    monkeypatch.chdir(root)
    lid, _ = a.append_layer(".", note)
    assert Path.cwd() == root.resolve() and a.verify(".").ok
    a.forget_items(".", pruned_layer_ids=[lid], authority="gate", reason="withdrawn")
    assert Path.cwd() == root.resolve() and a.verify(".").pruning == "declared_pruned"
    assert not list(tmp_path.rglob(".auditum-stage-*"))


def test_optional_stored_artifact_roundtrip(tmp_path):
    root = tmp_path / "record"
    m = unpack(1, root)
    m["profiles"].append("org.example/1")
    name = "extensions/org.example/1/mask.bin"
    file = root / name
    file.parent.mkdir(parents=True)
    file.write_bytes(bytes(8192))
    m["entries"][name] = dict(media_type="application/octet-stream")
    sync(root, m)
    assert "compression" not in m["entries"][name]
    packed, repacked = tmp_path / "first.auditum", tmp_path / "second.auditum"
    a.pack(root, packed)
    a.unpack(packed, tmp_path / "again")
    a.pack(tmp_path / "again", repacked)
    for bundle in (packed, repacked):
        c = a.load_container(bundle)
        assert c.zip_entries[name].method == 0 and c.payloads[name] == bytes(8192)
        assert c.manifest == m and a.verify_container(c).ok
    retained = tmp_path / "retained.auditum"
    a.pack(
        root,
        retained,
        source_records=c.zip_entries,
        limits=a.ContainerLimits(max_deflate_ratio=2000),
    )
    assert a.load_container(retained).zip_entries[name].method == 0
    m["entries"][name]["compression"] = "deflate"
    sync(root, m)
    with pytest.raises(a.AuditumError) as exc:
        a.pack(root, tmp_path / "explicit.auditum")
    assert exc.value.code == a.AUDITUM_E_LIMIT_EXCEEDED


def test_registry_only_when_evidence_needed(tmp_path):
    root = tmp_path / "record"
    m = unpack(7, root)
    layers = dag._extract_layers(a.load_container(root))
    lid, cut = next((k, l) for k, l in layers.items() if l["kind"] == "forgetting")
    g = m["genesis_id"]
    options = dict(registry={g: cut}, approved_pruning={(g, lid, "encounter")})
    ctx = dict(CTX, policy_history_confirmed=True)
    report = a.verify(root, **options)
    assert report.pruning == "authorized_pruned" and not report.registry_dependent
    assert a.authorize_export(root, ctx, **options)
    (root / "layers/sha256" / (lid[7:] + ".json")).unlink()
    m.update(head_ids=sorted([g, *cut["parent_ids"]]), projection="full")
    sync(root, m)
    assert not a.verify(root).ok
    report = a.verify(root, **options)
    assert report.ok and report.registry_dependent
    refused(root, ctx, **options)
    assert (
        a.verify(
            archive(1), registry={a.load_container(archive(1)).manifest["genesis_id"]: cut}
        ).pruning
        == "intact"
    )


def test_preparsed_limits_use_actual_zip64_records():
    c = a.load_container(archive(15))
    assert a.verify_container(c, limits=a.ContainerLimits(max_directory_bytes=537)).ok
    for key, limit in dict(
        max_entries=1,
        max_media_bytes=0,
        max_metadata_bytes=1,
        max_single_json_bytes=1,
        max_directory_bytes=536,
        max_deflate_ratio=1,
        max_tail_compressed_bytes=1,
        max_json_depth=1,
        max_path_bytes=1,
    ).items():
        limits = a.ContainerLimits(**{key: limit})
        direct = a.verify(archive(15), limits=limits)
        loaded = a.verify_container(c, limits=limits)
        assert not direct.ok and not loaded.ok, key
        assert loaded.errors[0].code == direct.errors[0].code, key


def test_signature_uri_and_base64url(tmp_path):
    root = tmp_path / "record"
    m = unpack(8, root)
    file = sorted(root.glob("signatures/*.sig.json"))[0]
    signature = json.loads(file.read_bytes())
    for valid, cases in [(True, CASES["valid_uri"]), (False, CASES["invalid_uri"])]:
        for value in cases:
            file.write_bytes(a.canonicalize_bytes(dict(signature, signer_uri=value)))
            sync(root, m)
            report = a.verify(root)
            assert report.ok == valid, value
            if not valid:
                assert report.errors[0].code == a.AUDITUM_E_INVALID_SIGNATURE
    for key, value in CASES["noncanonical_base64url"].items():
        file.write_bytes(a.canonicalize_bytes(dict(signature, **{key: value})))
        sync(root, m)
        error = a.verify(root).errors[0]
        assert error.code == a.AUDITUM_E_INVALID_SIGNATURE and "canonical" in error.message


def test_raised_depth_never_leaks_recursion_error():
    raw = b"[" * 500 + b"0" + b"]" * 500
    try:
        assert a.verify_canonical_jcs(raw, max_depth=900)[0]
    except a.AuditumError as exc:
        assert exc.code == a.AUDITUM_E_LIMIT_EXCEEDED
