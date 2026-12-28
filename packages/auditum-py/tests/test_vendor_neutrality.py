"""Vendor-neutrality CI test: forbid ecosystem lock-in tokens in Core src and schemas."""

from __future__ import annotations

from conftest import PY_SRC_DIR, REPO_ROOT, SCHEMAS_DIR

FORBIDDEN_TOKENS = ("akm_", "earworm", "oida", "khipu", "akouo", "masa", "akousmata")


def test_zero_vendor_lock_in_tokens_in_src_and_schemas() -> None:
    hits: list[str] = []
    for root in (PY_SRC_DIR, SCHEMAS_DIR, REPO_ROOT / "spec"):
        assert root.is_dir(), f"Missing directory {root}"
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for token in FORBIDDEN_TOKENS:
                if token in text:
                    hits.append(f"{path}: found forbidden token {token!r}")
    assert not hits, "Vendor lock-in tokens detected:\n" + "\n".join(hits)
