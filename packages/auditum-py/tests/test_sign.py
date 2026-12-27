"""Tests for detached Ed25519 signing, verification, did:key, and missing-crypto handling."""

from __future__ import annotations

import builtins
import hashlib
import pytest

from auditum.errors import (
    AUDITUM_E_CRYPTO_UNAVAILABLE,
    AUDITUM_E_INVALID_SIGNATURE,
    AuditumError,
)
from auditum.jcs import canonicalize_bytes
from auditum.sign import (
    decode_public_key,
    encode_public_key_b64url,
    generate_ed25519_keypair,
    has_crypto,
    key_fingerprint,
    sign_layer_bytes,
    verify_signature_object,
)


def _base58btc_encode(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    num = int.from_bytes(raw, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(alphabet[rem])
    leading = 0
    for b in raw:
        if b == 0:
            leading += 1
        else:
            break
    return ("1" * leading) + "".join(reversed(chars))


def test_ed25519_sign_verify_and_did_key() -> None:
    if not has_crypto():
        pytest.skip("cryptography not installed")

    priv, pub = generate_ed25519_keypair()
    layer_bytes = canonicalize_bytes(
        {
            "schema": "auditum.layer/1",
            "kind": "encounter",
            "parent_ids": [],
            "created_at": "2026-12-27T00:00:00Z",
            "subject": "Signed layer test",
        }
    )
    sig_path, sig_obj, sig_bytes = sign_layer_bytes(
        layer_bytes,
        priv,
        signed_at="2026-12-27T00:00:01Z",
        signer_label="Unit Test Key",
        purpose="authorship",
    )
    layer_hex = hashlib.sha256(layer_bytes).hexdigest()
    fp = key_fingerprint(pub)
    assert sig_path == f"signatures/{layer_hex}.{fp}.sig.json"
    assert sig_bytes == canonicalize_bytes(sig_obj)

    # Verify with base64url public_key
    verify_signature_object(sig_obj, layer_bytes)

    # Verify with did:key:z... multicodec public_key
    did_key = "did:key:z" + _base58btc_encode(b"\xed\x01" + pub)
    assert decode_public_key(did_key) == pub
    sig_obj_did = dict(sig_obj, public_key=did_key)
    verify_signature_object(sig_obj_did, layer_bytes)

    # Tampered layer fails verification
    with pytest.raises(AuditumError) as ei:
        verify_signature_object(sig_obj, layer_bytes.replace(b"Signed", b"Altere"))
    assert ei.value.code == AUDITUM_E_INVALID_SIGNATURE

    # Wrong key_fingerprint rejected
    bad_fp = dict(sig_obj, key_fingerprint="0" * 16)
    with pytest.raises(AuditumError) as ei:
        verify_signature_object(bad_fp, layer_bytes)
    assert ei.value.code == AUDITUM_E_INVALID_SIGNATURE


def test_missing_cryptography_raises_explicit_error(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name: str, *args, **kwargs):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("simulated missing cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert has_crypto() is False

    with pytest.raises(AuditumError) as ei:
        generate_ed25519_keypair()
    assert ei.value.code == AUDITUM_E_CRYPTO_UNAVAILABLE
    assert "cryptography" in ei.value.message
