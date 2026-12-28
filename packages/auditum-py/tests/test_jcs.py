"""Tests for zero-dependency RFC 8785 JCS canonicalization."""

from __future__ import annotations

import json

import pytest
from auditum.errors import (
    AUDITUM_E_INVALID_JSON,
    AUDITUM_E_LIMIT_EXCEEDED,
    AuditumError,
)
from auditum.jcs import (
    canonicalize,
    canonicalize_bytes,
    parse_json_strict,
    sha256_jcs,
    sha256_jcs_hex,
    verify_canonical_jcs,
)
from conftest import CONFORMANCE_DIR


def _load_vectors() -> list[dict]:
    data = json.loads((CONFORMANCE_DIR / "jcs-vectors.json").read_text(encoding="utf-8"))
    return data["vectors"]


@pytest.mark.parametrize("vector", _load_vectors(), ids=lambda v: v["id"])
def test_conformance_jcs_vectors(vector: dict) -> None:
    if "input_json_raw" in vector:
        parsed_raw = parse_json_strict(vector["input_json_raw"].encode("utf-8"))
        assert canonicalize(parsed_raw) == vector["canonical"]
        assert len(canonicalize_bytes(parsed_raw)) == vector["utf8_byte_length"]
        assert sha256_jcs_hex(parsed_raw) == vector["sha256"]

    inp = vector["input"]
    canon = canonicalize(inp)
    canon_bytes = canonicalize_bytes(inp)
    assert canon == vector["canonical"]
    assert len(canon_bytes) == vector["utf8_byte_length"]
    assert sha256_jcs_hex(inp) == vector["sha256"]
    assert sha256_jcs(inp) == f"sha256:{vector['sha256']}"

    is_jcs, reparsed = verify_canonical_jcs(canon_bytes)
    assert is_jcs is True
    assert canonicalize_bytes(reparsed) == canon_bytes


def test_ieee754_edge_numbers() -> None:
    assert canonicalize(-0.0) == "0"
    assert canonicalize(0.0) == "0"
    assert canonicalize(1.0) == "1"
    assert canonicalize(-1.0) == "-1"
    assert canonicalize(1e20) == "100000000000000000000"
    assert canonicalize(1e21) == "1e+21"
    assert canonicalize(1e-6) == "0.000001"
    assert canonicalize(1e-7) == "1e-7"
    assert canonicalize(5e-324) == "5e-324"
    assert canonicalize(1.7976931348623157e308) == "1.7976931348623157e+308"
    assert canonicalize(9007199254740991) == "9007199254740991"
    assert canonicalize(-9007199254740991) == "-9007199254740991"
    assert canonicalize(10**21) == "1e+21"


def test_utf16_code_unit_ordering() -> None:
    # U+1F600 (surrogate 0xD83D 0xDE00) must sort BEFORE U+E000 and U+FB33
    obj = {"\ue000": 1, "\U0001f600": 2, "\ufb33": 3, "\ud7ff": 0}
    assert canonicalize(obj) == '{"\ud7ff":0,"\U0001f600":2,"\ue000":1,"\ufb33":3}'


def test_string_escaping_and_strict_rejections() -> None:
    assert canonicalize("a/b/c") == '"a/b/c"'
    assert (
        canonicalize("\x00\x01\x08\x09\x0a\x0b\x0c\x0d\x1f")
        == r'"\u0000\u0001\b\t\n\u000b\f\r\u001f"'
    )

    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(AuditumError) as ei:
            canonicalize(bad)
        assert ei.value.code == AUDITUM_E_INVALID_JSON

    with pytest.raises(AuditumError) as ei:
        canonicalize("\ud800")
    assert ei.value.code == AUDITUM_E_INVALID_JSON

    # BOM rejected
    with pytest.raises(AuditumError) as ei:
        parse_json_strict(b"\xef\xbb\xbf{}")
    assert ei.value.code == AUDITUM_E_INVALID_JSON

    # Duplicate keys rejected
    with pytest.raises(AuditumError) as ei:
        parse_json_strict(b'{"a":1,"a":2}')
    assert ei.value.code == AUDITUM_E_INVALID_JSON

    # Excessive nesting depth rejected
    deep = "[" * 130 + "]" * 130
    with pytest.raises(AuditumError) as ei:
        parse_json_strict(deep.encode("utf-8"))
    assert ei.value.code == AUDITUM_E_LIMIT_EXCEEDED
