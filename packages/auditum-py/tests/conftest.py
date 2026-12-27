"""Shared test fixtures and repository paths."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFORMANCE_DIR = REPO_ROOT / "conformance"
VECTORS_DIR = CONFORMANCE_DIR / "vectors"
SCHEMAS_DIR = REPO_ROOT / "schemas" / "v1"
PY_SRC_DIR = REPO_ROOT / "packages" / "auditum-py" / "src"
