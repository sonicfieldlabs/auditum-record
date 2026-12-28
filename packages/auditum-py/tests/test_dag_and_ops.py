"""Tests for DAG semantics, governance rules, projection, forgetting, and ext preservation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from auditum.container import MANIFEST_NAME
from auditum.dag import (
    append_layer,
    diff_records,
    forget_items,
    fork_branch,
    init_bundle,
    pack,
    project,
    verify,
)
from auditum.errors import (
    AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN,
    AUDITUM_E_CYCLE_DETECTED,
    AUDITUM_E_INVALID_LAYER,
    AUDITUM_E_MISSING_MEDIA_RELEASE,
    AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE,
    AuditumError,
)
from auditum.jcs import canonicalize_bytes


def test_unknown_ext_and_extension_kind_preserved_while_required_profile_fails_closed(
    tmp_path: Path,
) -> None:
    bdir = tmp_path / "ext.auditum.d"
    _, _, gen_id = init_bundle(
        bdir,
        subject="Forward-compatibility preservation test",
        created_at="2026-12-27T00:00:00Z",
        profiles=["org.future.hydrophone/1"],
        ext={"org.future.hydrophone/1": {"depth_m": 42.5, "salinity_psu": 35.1}},
    )
    append_layer(
        bdir,
        {
            "kind": "org.future.hydrophone/calibration_ping",
            "ping_hz": 12000,
            "ext": {"org.future.hydrophone/1": {"battery_v": 3.71}},
        },
        parent_ids=[gen_id],
        created_at="2026-12-27T00:01:00Z",
    )
    out = tmp_path / "ext.auditum"
    pack(bdir, out)
    assert verify(out).ok

    # Adding an unknown profile to required_profiles MUST fail closed
    mf = json.loads((bdir / MANIFEST_NAME).read_text(encoding="utf-8"))
    mf["required_profiles"] = ["org.future.hydrophone/1"]
    (bdir / MANIFEST_NAME).write_bytes(canonicalize_bytes(mf))
    rep = verify(bdir)
    assert not rep.ok
    assert AUDITUM_E_UNSUPPORTED_REQUIRED_PROFILE in rep.error_codes


def test_media_release_revocation_fails_closed(tmp_path: Path) -> None:
    bdir = tmp_path / "rev.auditum.d"
    wav = b"RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00"
    wav_sha = hashlib.sha256(wav).hexdigest()
    _, _, gen_id = init_bundle(
        bdir,
        subject="Revocable audio release test",
        created_at="2026-12-27T00:00:00Z",
        projection="full",
        media_files=[("m0", wav, "wav", "audio/wav")],
    )
    ctx = dict(
        destination_audience="public",
        evaluation_time="2026-12-27T00:05:00Z",
        public_fields_reviewed=True,
        approved_receipts=[],
    )
    # Without a media_release, projecting embedded audio into redacted MUST fail closed
    with pytest.raises(AuditumError) as ei:
        project(
            bdir,
            tmp_path / "blocked.auditum",
            target_projection="redacted",
            context=ctx,
            authority="policy-gate",
            created_at="2026-12-27T00:01:00Z",
        )
    assert ei.value.code == AUDITUM_E_MISSING_MEDIA_RELEASE

    # Grant release, then revoke it -> projecting embedded audio MUST still fail closed!
    rel_id, _ = append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "steward",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gen_id,
                    "audience": "public",
                    "authorized_by": "steward",
                    "basis": "initial-consent",
                    "revoked": False,
                }
            ],
        },
        parent_ids=[gen_id],
        created_at="2026-12-27T00:02:00Z",
    )
    ctx["approved_receipts"].append(rel_id)
    # Works while active
    ok_out = tmp_path / "released.auditum"
    project(
        bdir,
        ok_out,
        target_projection="redacted",
        context=ctx,
        authority="steward",
        created_at="2026-12-27T00:03:00Z",
    )
    assert verify(ok_out).ok

    # Now append revocation
    revoked, _ = append_layer(
        bdir,
        {
            "kind": "governance",
            "subtype": "media_release",
            "authority": "steward",
            "media_releases": [
                {
                    "media_sha256": wav_sha,
                    "genesis_id": gen_id,
                    "audience": "public",
                    "authorized_by": "steward",
                    "basis": "consent-withdrawn",
                    "revoked": True,
                }
            ],
        },
        parent_ids=[rel_id],
        created_at="2026-12-27T00:04:00Z",
    )
    ctx["approved_receipts"].append(revoked)
    with pytest.raises(AuditumError) as ei:
        project(
            bdir,
            tmp_path / "revoked.auditum",
            target_projection="redacted",
            context=ctx,
            authority="steward",
            created_at="2026-12-27T00:05:00Z",
        )
    assert ei.value.code == AUDITUM_E_MISSING_MEDIA_RELEASE


def test_content_included_false_enforced_and_resolved_dispute_requires_note(tmp_path: Path) -> None:
    bdir = tmp_path / "gov.auditum.d"
    _, _, gen_id = init_bundle(
        bdir, subject="Governance enforcement", created_at="2026-12-27T00:00:00Z"
    )

    # policy_ref with content_included=True rejected
    with pytest.raises(AuditumError) as ei:
        append_layer(
            bdir,
            {
                "kind": "governance",
                "subtype": "policy_ref",
                "authority": "board",
                "policy_id": "pol-1",
                "policy_sha256": "a" * 64,
                "content_included": True,
            },
            parent_ids=[gen_id],
        )
    assert ei.value.code == AUDITUM_E_CONTENT_INCLUDED_FORBIDDEN

    # Resolved dispute without resolution_note rejected
    with pytest.raises(AuditumError) as ei:
        append_layer(
            bdir,
            {
                "kind": "dispute",
                "target_layer_ids": [gen_id],
                "status": "resolved",
                "actor": {"type": "human", "id": "reviewer-1"},
                "note": "Claimed resolved without note",
            },
            parent_ids=[gen_id],
        )
    assert ei.value.code == AUDITUM_E_INVALID_LAYER


def test_fork_and_forget_workflow(tmp_path: Path) -> None:
    bdir = tmp_path / "wf.auditum.d"
    _, _, gen_id = init_bundle(
        bdir,
        subject="Fork and forget workflow",
        created_at="2026-12-27T00:00:00Z",
        disclosures=[
            {
                "schema": "auditum.disclosure/1",
                "audience": "private",
                "category": "private_note",
                "payload": {"secret": "do-not-publish"},
            }
        ],
    )
    obs1, _ = append_layer(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "human", "id": "h1"},
            "time_basis": "unanchored",
            "tiers": [],
        },
        parent_ids=[gen_id],
        created_at="2026-12-27T00:01:00Z",
    )
    _, obs2, mf = fork_branch(
        bdir,
        {
            "kind": "observation",
            "listener": {"type": "model", "id": "m1"},
            "time_basis": "unanchored",
            "tiers": [],
        },
        parent_ids=[gen_id],
        created_at="2026-12-27T00:02:00Z",
    )
    assert set(mf["head_ids"]) == {obs1, obs2}
    d = diff_records(bdir)
    assert d["common_ancestors"] == [gen_id]
    assert d["only_in_a"] != d["only_in_b"]

    # Prune obs1 via forgetting tombstone
    forget_id, mf2 = forget_items(
        bdir,
        pruned_layer_ids=[obs1],
        authority="steward",
        reason="Withdrawn human pass",
        created_at="2026-12-27T00:03:00Z",
    )
    assert mf2["head_ids"] == [forget_id]
    assert verify(bdir).ok


def test_cycle_detection(tmp_path: Path) -> None:
    # A self-referencing layer cannot happen naturally via SHA-256 preimage,
    # so construct an invalid cycle check at the DAG layer directly using two mutual mocks
    # (verifying _topological_order catches cycles cleanly).
    from auditum.dag import _topological_order

    a = "sha256:" + ("1" * 64)
    b = "sha256:" + ("2" * 64)
    with pytest.raises(AuditumError) as ei:
        _topological_order({a: {"parent_ids": [b]}, b: {"parent_ids": [a]}})
    assert ei.value.code == AUDITUM_E_CYCLE_DETECTED
