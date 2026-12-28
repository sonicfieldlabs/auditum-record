"""Executable matrix checks beyond the individual structural diagnostics."""

import hashlib
import json
import os
import subprocess
import sys
from zipfile import ZipFile

import auditum as a
import pytest
from auditum import dag
from auditum.container import _compute_alignment_extra
from auditum.manifest import safe_resolver
from conftest import CONFORMANCE_DIR, REPO_ROOT, VECTORS_DIR

M = json.loads((CONFORMANCE_DIR / "matrix.json").read_bytes())
J = json.loads((CONFORMANCE_DIR / "jcs-vectors.json").read_bytes())
INDEX = json.loads((VECTORS_DIR / "vectors-index.json").read_bytes())


def path(n):
    return VECTORS_DIR / INDEX["positive"][n - 1]["file"]


def test_inventory_and_schema_embeddings():
    subprocess.run(
        [sys.executable, "-B", CONFORMANCE_DIR / "embed_schemas.py", "--check"], check=True
    )
    assert [len(M[x + "_vectors"]) for x in ("positive", "negative", "authorization")] == [
        19,
        40,
        9,
    ]
    assert [len(J["vectors"]), len(J["rejection_vectors"])] == [11, 9]
    for group in ("positive", "negative"):
        assert [v["id"] for v in INDEX[group]] == [v["id"] for v in M[group + "_vectors"]]
        for v in INDEX[group]:
            assert v["file"] == v["id"] + ".auditum"
    rows = INDEX["positive"] + INDEX["negative"] + INDEX["companions"]
    assert len(rows) == 60
    assert sorted(v["file"] for v in rows) == sorted(
        p.relative_to(VECTORS_DIR).as_posix() for p in VECTORS_DIR.rglob("*.auditum")
    )
    for v in rows:
        b = (VECTORS_DIR / v["file"]).read_bytes()
        assert (len(b), hashlib.sha256(b).hexdigest()) == (v["bytes"], v["sha256"])


@pytest.mark.parametrize("v", J["rejection_vectors"], ids=lambda v: v["id"])
def test_rejection(v):
    raw = bytes.fromhex(v["input_hex"]) if "input_hex" in v else v["input_json_raw"].encode()
    with pytest.raises(a.AuditumError):
        a.parse_json_strict(raw)


@pytest.mark.parametrize("v", M["authorization_vectors"], ids=lambda v: v["id"])
def test_authorization(v):
    src = VECTORS_DIR / (v["archive_id"] + ".auditum")
    report = a.verify(src)
    assert report.ok
    layers = dag._extract_layers(a.load_container(src))
    if v["operation"] == "assess_pruning":
        g = report.manifest["genesis_id"]
        f = next(k for k, l in layers.items() if l["kind"] == "forgetting")
        assert sorted(report.manifest["head_ids"]) == sorted([g, f])
        assert report.pruning == "declared_pruned"
        approved = {(g, f, "encounter")} if v["id"].startswith("auth-09") else set()
        assert a.verify(src, approved_pruning=approved).pruning == v["expected_result"]
        if approved:
            ledger = {g: layers[f]}
            assert a.verify(path(8), registry=ledger).ok
            assert layers[f]["pruned_media_sha256"] == [
                a.load_container(path(8)).manifest["media"][0]["sha256"]
            ]
            assert not a.verify(
                path(8), registry={a.load_container(path(8)).manifest["genesis_id"]: layers[f]}
            ).ok
        return
    context = dict(
        v["context"],
        public_fields_reviewed=True,
        approved_receipts=[
            k
            for k, l in layers.items()
            if l.get("subtype") == "media_release" and l["authority"] == "steward"
        ],
    )
    if v["expected_result"] == "authorized":
        assert a.authorize_export(src, context)
        with pytest.raises(a.AuditumError):
            a.authorize_export(src, dict(context, approved_receipts=[]))
    else:
        with pytest.raises(a.AuditumError) as exc:
            a.authorize_export(src, context)
        assert exc.value.code == v["expected_error_code"]


def test_markdown_golden_and_policy_aliases():
    for i in (12, 19):
        c = a.load_container(path(i))
        expected = "\n".join(M["markdown_contract"][f"pos-{i}"]) + "\n"
        assert (
            c.payloads["AUDITUM.md"]
            == expected.replace("<genesis_id>", c.manifest["genesis_id"])
            .replace("<sole_head_id>", c.manifest["head_ids"][0])
            .encode()
        )
    c = a.load_container(path(12))
    layers = dag._extract_layers(c)
    policy = layers.pop(c.manifest["head_ids"][0])
    for rule in (
        "no_untyped_prose",
        " structured-headers-only\t",
        "NO-FREE-TEXT",
        "suppress-free-text",
        "unrelated-free-text",
    ):
        policy["rules_applied"] = [rule]
        lid = a.sha256_jcs(policy)
        c.manifest["head_ids"] = [lid]
        text = a.render_auditum_md(c.manifest, {**layers, lid: policy})
        assert ("PUBLIC" in text) == rule.startswith("unrelated")


def test_private_markers_and_receipts():
    for n, markers in [(2, [b"6.31415", b"protected-ridge-04"]), (3, [b"PRIVATE_TRANSCRIPT_03"])]:
        with ZipFile(path(n)) as z:
            assert not any(m in p.encode() + z.read(p) for p in z.namelist() for m in markers)
            assert not any(p.startswith("disclosures/") for p in z.namelist())
        c = a.load_container(path(n))
        layers = dag._extract_layers(c)
        receipt = layers[c.manifest["head_ids"][0]]
        assert len(receipt["stripped_disclosure_ids"]) == 1
        did = receipt["stripped_disclosure_ids"][0]
        assert receipt["absences"][0]["subject"] == "disclosure:" + did
        assert receipt["absences"][0]["absence_kind"] == "unavailable"
        if n == 2:
            source = a.load_container(VECTORS_DIR / INDEX["companions"][0]["file"])
            assert all(
                c.payloads[k] == v for k, v in source.payloads.items() if k.startswith("layers/")
            )
            assert f"disclosures/sha256/{did[7:]}.json" in source.payloads
        else:
            assert did == a.sha256_jcs(
                dict(
                    schema="auditum.disclosure/1",
                    audience="private",
                    category="private_note",
                    payload=dict(text="PRIVATE_TRANSCRIPT_03"),
                )
            )
            assert c.manifest["media"][0]["absence_kind"] == "not_retained"


def test_reverse_interop(tmp_path):
    subprocess.run(
        ["node", REPO_ROOT / "packages/auditum-ts/test/emit-interop.ts", tmp_path], check=True
    )
    for name in ("signed", "projected", "wide"):
        p = tmp_path / (name + ".auditum")
        result = a.verify(p)
        assert result.ok and result.signatures_verified == 1, result.errors
        if name == "signed":
            assert result.signed_media == ["m0"] and not result.authenticated_media
        else:
            with ZipFile(p) as z, ZipFile(path(2)) as expected:
                for k in expected.namelist():
                    if k != "manifest.json":
                        assert z.read(k) == expected.read(k)
                assert all(b"protected-ridge-04" not in z.read(k) for k in z.namelist())
            if name == "wide":
                assert p.read_bytes()[-98:-94] == b"PK\x06\x06"


def test_emitter(tmp_path):
    out = tmp_path / "minimal.auditum"
    subprocess.run(
        [sys.executable, "-I", "-S", REPO_ROOT / "examples/minimal_emitter.py", out], check=True
    )
    assert a.verify(out).ok
    assert out.read_bytes() == path(1).read_bytes()


def test_transaction_and_rollback(tmp_path, monkeypatch):
    dst = tmp_path / "snapshot"
    a.unpack(path(2), dst)

    def tree():
        return {p.relative_to(dst): p.read_bytes() for p in dst.rglob("*") if p.is_file()}

    before = tree()
    with pytest.raises(a.AuditumError):
        a.forget_items(
            dst,
            pruned_layer_ids=[a.load_container(dst).manifest["genesis_id"], "sha256:" + "0" * 64],
            authority="gate",
            reason="reason",
        )
    with pytest.raises(a.AuditumError):
        a.append_layer(
            dst,
            dict(
                kind="annotation", annotation_type="other", target_layer_ids=["sha256:" + "f" * 64]
            ),
            disclosures=[
                dict(schema="auditum.disclosure/1", audience="public", category="other", payload={})
            ],
        )
    assert tree() == before
    existing = tmp_path / "existing.auditum"
    existing.write_bytes(b"preserved")
    with pytest.raises(a.AuditumError):
        a.pack(dst, existing, overwrite=True, limits=a.ContainerLimits(max_tail_compressed_bytes=8))
    assert existing.read_bytes() == b"preserved"

    def fail(*args):
        raise OSError("simulated directory exchange failure")

    monkeypatch.setattr(dag, "_promote", fail)
    with pytest.raises(OSError):
        a.unpack(path(1), dst, overwrite=True)
    assert tree() == before and not any(p.name.startswith(".auditum-") for p in tmp_path.iterdir())


def test_signature_assurance_and_historic_snapshot(tmp_path):
    for n in (8, 18):
        src = path(n)
        report = a.verify(
            src, trusted_media_keys=[a.decode_public_key(INDEX["test_ed25519_public_key_b64url"])]
        )
        assert report.current_snapshot == (n == 18)
        assert report.signed_media == report.authenticated_media == ["m0"]
        skipped = a.verify(src, verify_signatures=False)
        assert (
            skipped.assurance == "skipped"
            and not skipped.signed_media
            and not skipped.current_snapshot
        )
    root = tmp_path / "later"
    a.unpack(path(18), root)
    a.append_layer(
        root,
        dict(kind="annotation", annotation_type="other", target_layer_ids=report.verified_targets),
    )
    later = a.verify(root)
    assert later.ok and later.signatures_verified == 2 and not later.current_snapshot


def test_resolver_and_parser_limits():
    for host in [
        "127.0.0.1",
        "example.local",
        "test.home.arpa",
        "192.0.2.32",
        "100.64.0.1",
        "localhost",
        "0x7f.1",
        "[::1]",
        "[2001:db8::4]",
        "[2002::]",
        "x.invalid:65536",
    ]:
        assert not safe_resolver("https://" + host + "/a")
    for host in ["archive.example.org:443", "[2606:4700:4700::1111]", "8.8.8.8"]:
        assert safe_resolver("https://" + host + "/abc?q=1")
    a.parse_json_strict(b"[" * 128 + b"]" * 128)
    for raw in (b"[" * 129 + b"]" * 129, b"9" * 6000):
        with pytest.raises(a.AuditumError):
            a.parse_json_strict(raw)
    for opt in (
        dict(max_directory_bytes=1),
        dict(max_metadata_bytes=1),
        dict(max_media_bytes=0),
        dict(max_entries=2),
        dict(max_deflate_ratio=1),
    ):
        limits = a.ContainerLimits(**opt)
        assert not a.verify(path(15), limits=limits).ok
        with pytest.raises(a.AuditumError):
            a.locate_media_slice(path(15), "0" * 64, limits=limits)


def test_alignment_and_tail_ranges():
    for extra in (0, 20):
        for base in range(64):
            pad = _compute_alignment_extra(base + extra)
            assert (base + extra + len(pad)) % 64 == 0
            assert not pad or 4 <= len(pad) <= 67
    for n in (16, 17):
        src = path(n)
        size = src.stat().st_size
        with ZipFile(src) as z:
            start = z.getinfo("AUDITUM.md").header_offset
            cd = z.start_dir
            assert size - start > 65536 and (size - cd <= 65536) == (n == 16)
            with src.open("rb") as f:

                def read(a, b):
                    f.seek(a)
                    return f.read(b - a)

                boundary = size - 65536
                suffix = read(boundary, size)
                if cd < boundary:
                    prefix = read(max(0, cd - 1048576 - 123), boundary)
                    assert (prefix + suffix)[start:] == read(start, size)
                    suffix = read(cd, boundary) + suffix
                    boundary = cd
                assert read(start, boundary) + suffix == read(start, size)


def test_explicit_unaligned_media_repack(tmp_path):
    # 17 bytes after the aligned first file put the next payload exactly
    # on a 64-byte boundary without a local ZIP64 sizes block.
    root = tmp_path / "source"
    _, m, _ = a.init_bundle(
        root,
        subject="alignment",
        media_files=[(f"m{i}", bytes([i]) * 17, "wav", "audio/wav") for i in range(2)],
    )
    name = max(d["path"] for d in m["media"])
    meta = m["entries"][name]
    meta["aligned_64"] = False
    raw = a.canonicalize_bytes(m)
    (root / "manifest.json").write_bytes(raw)
    packed = a.pack(root, tmp_path / "unaligned.auditum")
    assert a.verify(packed).ok
    assert a.load_container(packed).manifest_raw == raw
    assert not a.locate_media_slice(packed, meta["sha256"]).aligned_64


def test_cli_private_seed_and_absence_conflicts(tmp_path):
    from auditum.cli import main

    root = tmp_path / "author"
    for flags in (
        ["--media", "clip.wav", "--media-status", "withheld"],
        ["--media-status", "ephemeral_local"],
        ["--attributed-to", "person"],
        ["--absence-kind", "refused"],
    ):
        with pytest.raises(SystemExit):
            main(["init", str(root), "--subject", "field", *flags])
        assert not root.exists()
    a.init_bundle(root, subject="field")
    key = tmp_path / "seed"
    key.write_bytes(os.urandom(32))
    key.chmod(0o644)
    append = ["append", str(root), "--kind", "observation"]
    assert main(append + ["--sign-key-file", str(key)]) != 0
    key.chmod(0o600)
    assert main(append + ["--sign-key-file", str(key)]) == 0
    with key.open("rb") as f:
        assert main(append + ["--sign-key-fd", str(f.fileno())]) == 0
    command = [
        sys.executable,
        "-I",
        "-B",
        "-c",
        f"import sys;sys.path.insert(0,{str(REPO_ROOT / 'packages/auditum-py/src')!r});from auditum.cli import main;sys.exit(main())",
    ]
    subprocess.run(
        command + append + ["--sign-key-file", "-"],
        input=key.read_bytes().hex().encode(),
        check=True,
    )
    assert a.verify(root).signatures_verified == 3


def test_shared_media_receipts_and_feature_removal(tmp_path):
    root = tmp_path / "source"
    a.init_bundle(
        root,
        subject="shared",
        media_files=[("m0", b"sample", "wav", "audio/wav"), ("m1", b"sample", "wav", "audio/wav")],
    )
    ctx = dict(
        destination_audience="public",
        evaluation_time="2026-12-28T00:00:00Z",
        public_fields_reviewed=True,
    )
    _, m, _ = a.project(
        root,
        tmp_path / "out",
        target_projection="redacted",
        authority="policy",
        context=ctx,
        strip_media=True,
    )
    assert [d["status"] for d in m["media"]] == ["withheld", "withheld"]
    receipt = dag._extract_layers(a.load_container(tmp_path / "out"))[m["head_ids"][0]]
    assert len(receipt["stripped_media_sha256"]) == len(receipt["absences"]) == 1
    h = receipt["stripped_media_sha256"][0]
    _, m, _ = a.project(
        root,
        tmp_path / "thin",
        target_projection="thin",
        authority="policy",
        context=dict(
            ctx,
            approved_external=[
                dag.sha256_jcs_hex(
                    dict(
                        id=mid,
                        sha256=h,
                        bytes=6,
                        mime="audio/wav",
                        status="external",
                        resolvers=["cas:sha256:" + h],
                    )
                )
                for mid in ("m0", "m1")
            ],
        ),
        external_resolvers={h: ["cas:sha256:" + h]},
    )
    assert all(d["status"] == "external" and "path" not in d for d in m["media"])
    _, m, _ = a.project(
        path(5), tmp_path / "feature", target_projection="absent", authority="policy", context=ctx
    )
    assert not any(p.startswith("features/") for p in m["entries"])
    assert a.verify(tmp_path / "feature").ok
    with pytest.raises(a.AuditumError):
        a.project(
            path(5), tmp_path / "full", target_projection="full", authority="policy", context=ctx
        )


def test_decisions_are_causal_and_scoped(tmp_path):
    src = tmp_path / "later"
    a.unpack(path(14), src)
    c = a.load_container(src)
    layers = dag._extract_layers(c)
    grant = next(l for l in layers.values() if len(l.get("media_releases", [])) == 2)
    receipts = [k for k, l in layers.items() if l.get("subtype") == "media_release"]
    later, _ = a.append_layer(
        src,
        dict(
            kind="governance",
            subtype="media_release",
            authority="steward",
            media_releases=grant["media_releases"],
        ),
        created_at="2026-12-27T10:30:00Z",
    )
    ctx = dict(
        destination_audience="research",
        evaluation_time="2026-12-27T10:29:59Z",
        approved_receipts=receipts + [later],
        public_fields_reviewed=True,
    )
    with pytest.raises(a.AuditumError):
        a.authorize_export(src, ctx)
    assert a.authorize_export(src, dict(ctx, evaluation_time="2026-12-27T10:30:00Z"))
    with pytest.raises(a.AuditumError):
        a.authorize_export(src, dict(ctx, trusted_authorities=["steward", "steward"]))
    assert (
        a.verify(path(7), approved_pruning={("wrong", later, "store")}).pruning == "declared_pruned"
    )


def test_opaque_profile_and_uri_policy(tmp_path):
    ctx = dict(
        destination_audience="public",
        evaluation_time="2026-12-27T10:00:00Z",
        public_fields_reviewed=True,
    )
    with pytest.raises(a.AuditumError):
        a.project(
            path(9),
            tmp_path / "unsafe",
            target_projection="redacted",
            authority="policy",
            context=ctx,
        )
    source = tmp_path / "source"
    a.init_bundle(source, subject="field", logical_ids=["file:///private/clip.wav"])
    with pytest.raises(a.AuditumError):
        a.authorize_export(source, ctx)
    assert not (tmp_path / "unsafe").exists()


def test_iterative_topology_and_deep_schema():
    layers = {str(i): dict(parent_ids=[str(i - 1)] if i else []) for i in range(10000)}
    assert dag._topological_order(layers) == list(layers)
    base = dict(
        schema="auditum.layer/1",
        kind="encounter",
        parent_ids=[],
        subject="🌳" * 2048,
        created_at="2024-02-29T12:00:00.123456789Z",
    )
    dag._validate_layer_object(base, path="layer")
    for change in [
        dict(capture_apparatus={"channels": True}),
        dict(created_at="2025-02-29T12:00:00Z"),
        dict(kind=[]),
        dict(subject="🌳" * 2049),
        dict(parent_ids=[{}]),
    ]:
        with pytest.raises(a.AuditumError):
            dag._validate_layer_object(dict(base, **change), path="layer")
