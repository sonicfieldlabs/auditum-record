"""End-to-end CLI smoke tests (in-process and zero-dependency bare python3 subprocess)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from auditum.cli import main as cli_main
from conftest import PY_SRC_DIR, VECTORS_DIR


def test_cli_end_to_end_workflow(tmp_path: Path, capsys) -> None:
    bdir = tmp_path / "cli-demo.auditum.d"
    packed = tmp_path / "cli-demo.auditum"
    unpacked = tmp_path / "cli-unpacked.auditum.d"
    projected = tmp_path / "cli-redacted.auditum"

    # 1. init
    assert (
        cli_main(
            [
                "init",
                str(bdir),
                "--subject",
                "CLI end-to-end encounter",
                "--created-at",
                "2026-12-27T10:00:00Z",
                "--absence-kind",
                "non_audio",
                "--attributed-to",
                "cli-smoke-test",
                "--json",
            ]
        )
        == 0
    )
    init_out = json.loads(capsys.readouterr().out)
    genesis_id = init_out["genesis_id"]

    # 2. append observation
    assert (
        cli_main(
            [
                "append",
                str(bdir),
                "--kind",
                "observation",
                "--listener-type",
                "human",
                "--listener-id",
                "listener:cli-1",
                "--summary",
                "Initial human pass",
                "--created-at",
                "2026-12-27T10:01:00Z",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # 3. fork parallel observation off genesis
    fork_layer = json.dumps(
        {
            "listener": {"type": "model", "id": "model:cli-2"},
            "time_basis": "unanchored",
            "tiers": [],
        }
    )
    assert (
        cli_main(
            [
                "fork",
                str(bdir),
                "--parent",
                genesis_id,
                "--kind",
                "observation",
                "--layer-json",
                fork_layer,
                "--created-at",
                "2026-12-27T10:02:00Z",
                "--json",
            ]
        )
        == 0
    )
    fork_out = json.loads(capsys.readouterr().out)
    assert len(fork_out["head_ids"]) == 2

    # 4. pack + verify + inspect + unpack
    assert cli_main(["pack", str(bdir), str(packed)]) == 0
    capsys.readouterr()

    assert cli_main(["verify", str(packed), "--json"]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["ok"] is True
    assert ver_out["layer_count"] == 3

    assert cli_main(["inspect", str(packed), "--json"]) == 0
    insp_out = json.loads(capsys.readouterr().out)
    assert insp_out["manifest"]["genesis_id"] == genesis_id

    assert cli_main(["unpack", str(packed), str(unpacked)]) == 0
    capsys.readouterr()
    assert verify_exit(unpacked) == 0
    capsys.readouterr()

    # 5. project + diff
    context = tmp_path / "context.json"
    context.write_text(
        json.dumps(
            dict(
                destination_audience="public",
                evaluation_time="2026-12-27T10:03:00Z",
                public_fields_reviewed=True,
            )
        )
    )
    assert (
        cli_main(
            [
                "project",
                str(packed),
                str(projected),
                "--projection",
                "redacted",
                "--context",
                str(context),
                "--authority",
                "cli-redaction-policy",
                "--created-at",
                "2026-12-27T10:03:00Z",
                "--json",
            ]
        )
        == 0
    )
    proj_out = json.loads(capsys.readouterr().out)
    assert proj_out["projection"] == "redacted"
    assert cli_main(["verify", str(projected)]) == 0
    capsys.readouterr()

    assert cli_main(["diff", str(packed), str(projected), "--json"]) == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["same_genesis"] is True
    assert len(diff_out["shared_layers"]) == 3
    assert len(diff_out["layers_only_in_b"]) == 1

    # 6. verify fails cleanly with exit code 1 on negative vector
    neg01 = VECTORS_DIR / "neg-01-compressed-mimetype.auditum"
    assert cli_main(["verify", str(neg01), "--json"]) == 1
    neg_out = json.loads(capsys.readouterr().out)
    assert neg_out["ok"] is False
    assert neg_out["errors"][0]["code"] == "AUDITUM_E_MIMETYPE_COMPRESSED"


def verify_exit(path: Path) -> int:
    return cli_main(["verify", str(path)])


def test_zero_dependency_bare_python_cli_subprocess() -> None:
    """Confirm `python3 -m auditum verify` runs cleanly with isolated stdlib-only environment."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PY_SRC_DIR)
    pos01 = VECTORS_DIR / "pos-01-minimal-tier0-bare.auditum"
    res = subprocess.run(
        [sys.executable, "-m", "auditum", "verify", str(pos01), "--json"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
