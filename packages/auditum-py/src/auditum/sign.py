"""Detached Ed25519 signing and verification for Auditum Record (auditum.signature/1).

Uses the optional `cryptography` package when installed and raises an explicit
AuditumError(AUDITUM_E_CRYPTO_UNAVAILABLE) if absent. Structural checks and
key-fingerprint derivation require only the Python standard library.
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from .errors import (
    AUDITUM_E_CRYPTO_UNAVAILABLE,
    AUDITUM_E_INVALID_SIGNATURE,
    AUDITUM_E_SIGNATURE_INVALID_FORMAT,
    AuditumError,
)
from .jcs import canonicalize_bytes

_SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_B64URL_PUBKEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_DID_KEY_RE = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]{40,128}$")
_KEY_FP_RE = re.compile(r"^[0-9a-f]{16}$")
_B64URL_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]+/[0-9]+(\.[0-9]+)?(-[a-z0-9.-]+)?$")
_SIG_PURPOSES = frozenset({"authorship", "attestation", "governance", "custody", "other"})
_SIG_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "alg",
        "target_layer_id",
        "public_key",
        "key_fingerprint",
        "signature",
        "signed_at",
        "signer_label",
        "signer_uri",
        "purpose",
        "ext",
    }
)
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}


def has_crypto() -> bool:
    """Return True if optional `cryptography` Ed25519 support is installed."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: F401
    except ImportError:
        return False
    return True


def _require_ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:
        raise AuditumError(
            AUDITUM_E_CRYPTO_UNAVAILABLE,
            "Ed25519 signing/verification requires the optional 'cryptography' package. "
            "Install with: pip install 'auditum[crypto]'",
        ) from exc
    return ed25519


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str, expected_len: int, *, field_name: str, path: str | None = None) -> bytes:
    pad_len = (-len(text)) % 4
    try:
        raw = base64.urlsafe_b64decode(text + ("=" * pad_len))
    except Exception as exc:
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid base64url encoding in {field_name}: {exc}",
            path=path,
        ) from exc
    if len(raw) != expected_len:
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Decoded {field_name} must be {expected_len} bytes, got {len(raw)}",
            path=path,
        )
    # Enforce canonical unpadded base64url encoding (no non-zero trailing pad bits)
    if _b64url_encode(raw) != text:
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Non-canonical base64url encoding in {field_name}",
            path=path,
        )
    return raw


def _base58btc_decode(text: str) -> bytes:
    num = 0
    for ch in text:
        idx = _BASE58_INDEX.get(ch)
        if idx is None:
            raise ValueError(f"Invalid base58btc character: {ch!r}")
        num = num * 58 + idx
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def encode_public_key_b64url(raw_public_key: bytes) -> str:
    """Encode a 32-byte raw Ed25519 public key as unpadded base64url (43 chars)."""
    if len(raw_public_key) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw_public_key)}")
    return _b64url_encode(raw_public_key)


def decode_public_key(public_key: str, *, path: str | None = None) -> bytes:
    """Decode an Ed25519 public key from 43-char base64url or did:key:z... multicodec."""
    if _B64URL_PUBKEY_RE.match(public_key):
        return _b64url_decode(public_key, 32, field_name="public_key", path=path)
    if _DID_KEY_RE.match(public_key):
        try:
            decoded = _base58btc_decode(public_key[len("did:key:z") :])
        except ValueError as exc:
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                f"Invalid did:key base58btc encoding: {exc}",
                path=path,
            ) from exc
        if len(decoded) != 34 or decoded[:2] != b"\xed\x01":
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                "did:key must carry Ed25519 multicodec prefix 0xed01 followed by 32 bytes",
                path=path,
            )
        return decoded[2:]
    raise AuditumError(
        AUDITUM_E_SIGNATURE_INVALID_FORMAT,
        "public_key must be 43-char unpadded base64url or Ed25519 did:key:z...",
        path=path,
    )


def key_fingerprint(raw_public_key: bytes) -> str:
    """Return the 16-char lowercase hex fingerprint: SHA-256(raw_32_byte_pubkey)[:16]."""
    if len(raw_public_key) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(raw_public_key)}")
    return hashlib.sha256(raw_public_key).hexdigest()[:16]


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate a new (raw_private_32, raw_public_32) Ed25519 keypair."""
    ed25519 = _require_ed25519()
    from cryptography.hazmat.primitives import serialization

    priv = ed25519.Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return raw_priv, raw_pub


def public_key_from_private(raw_private_key: bytes) -> bytes:
    """Derive the 32-byte raw Ed25519 public key from a 32-byte private key seed."""
    if len(raw_private_key) != 32:
        raise ValueError(f"Ed25519 private key seed must be 32 bytes, got {len(raw_private_key)}")
    ed25519 = _require_ed25519()
    from cryptography.hazmat.primitives import serialization

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_private_key)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def sign_layer_bytes(
    layer_jcs_bytes: bytes,
    raw_private_key: bytes,
    *,
    signed_at: str | None = None,
    signer_label: str | None = None,
    signer_uri: str | None = None,
    purpose: str | None = None,
    ext: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, dict[str, Any], bytes]:
    """Sign raw UTF-8 JCS bytes of a layer with Ed25519.

    Returns (archive_path, signature_object, canonical_jcs_bytes).
    """
    if len(raw_private_key) != 32:
        raise ValueError(f"Ed25519 private key seed must be 32 bytes, got {len(raw_private_key)}")
    ed25519 = _require_ed25519()
    from cryptography.hazmat.primitives import serialization

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_private_key)
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    raw_sig = priv.sign(layer_jcs_bytes)

    layer_hex = hashlib.sha256(layer_jcs_bytes).hexdigest()
    fp = key_fingerprint(raw_pub)
    ts = signed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    sig_obj: dict[str, Any] = {
        "schema": "auditum.signature/1",
        "alg": "Ed25519",
        "target_layer_id": f"sha256:{layer_hex}",
        "public_key": _b64url_encode(raw_pub),
        "key_fingerprint": fp,
        "signature": _b64url_encode(raw_sig),
        "signed_at": ts,
    }
    if signer_label is not None:
        sig_obj["signer_label"] = signer_label
    if signer_uri is not None:
        sig_obj["signer_uri"] = signer_uri
    if purpose is not None:
        if purpose not in _SIG_PURPOSES:
            raise ValueError(f"Invalid signature purpose: {purpose!r}")
        sig_obj["purpose"] = purpose
    if ext is not None:
        sig_obj["ext"] = ext

    sig_path = f"signatures/{layer_hex}.{fp}.sig.json"
    sig_bytes = canonicalize_bytes(sig_obj)
    return sig_path, sig_obj, sig_bytes


def validate_signature_structure(
    sig_obj: Any,
    *,
    path: str | None = None,
) -> tuple[bytes, bytes]:
    """Validate auditum.signature/1 structure and fingerprint using stdlib only.

    Returns (raw_public_key_32, raw_signature_64).
    """
    if not isinstance(sig_obj, dict):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            "Signature JSON must be an object",
            path=path,
        )

    unknown = set(sig_obj.keys()) - _SIG_ALLOWED_KEYS
    if unknown:
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Unexpected fields in signature object: {sorted(unknown)}",
            path=path,
        )

    required = ("schema", "alg", "target_layer_id", "public_key", "key_fingerprint", "signature", "signed_at")
    for req in required:
        if req not in sig_obj:
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                f"Missing required signature field {req!r}",
                path=path,
            )

    if sig_obj["schema"] != "auditum.signature/1":
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid signature schema {sig_obj['schema']!r}",
            path=path,
        )
    if sig_obj["alg"] != "Ed25519":
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Unsupported signature algorithm {sig_obj['alg']!r}",
            path=path,
        )

    target_layer_id = sig_obj["target_layer_id"]
    if not isinstance(target_layer_id, str) or not _SHA256_REF_RE.match(target_layer_id):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid target_layer_id {target_layer_id!r}",
            path=path,
        )

    public_key = sig_obj["public_key"]
    if not isinstance(public_key, str):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            "public_key must be a string",
            path=path,
        )
    raw_pub = decode_public_key(public_key, path=path)

    fp = sig_obj["key_fingerprint"]
    if not isinstance(fp, str) or not _KEY_FP_RE.match(fp):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid key_fingerprint {fp!r}",
            path=path,
        )
    computed_fp = key_fingerprint(raw_pub)
    if fp != computed_fp:
        raise AuditumError(
            AUDITUM_E_INVALID_SIGNATURE,
            f"key_fingerprint {fp} does not match SHA-256(public_key)[:16] ({computed_fp})",
            path=path,
        )

    sig_b64 = sig_obj["signature"]
    if not isinstance(sig_b64, str) or not _B64URL_SIG_RE.match(sig_b64):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            "signature must be an 86-character unpadded base64url string",
            path=path,
        )
    raw_sig = _b64url_decode(sig_b64, 64, field_name="signature", path=path)

    signed_at = sig_obj["signed_at"]
    if not isinstance(signed_at, str) or not _RFC3339_RE.match(signed_at):
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid RFC 3339 signed_at timestamp {signed_at!r}",
            path=path,
        )

    if "signer_label" in sig_obj:
        if not isinstance(sig_obj["signer_label"], str) or len(sig_obj["signer_label"]) > 256:
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                "signer_label must be a string of at most 256 characters",
                path=path,
            )
    if "signer_uri" in sig_obj:
        if not isinstance(sig_obj["signer_uri"], str) or len(sig_obj["signer_uri"]) > 2048:
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                "signer_uri must be a string of at most 2048 characters",
                path=path,
            )
    if "purpose" in sig_obj and sig_obj["purpose"] not in _SIG_PURPOSES:
        raise AuditumError(
            AUDITUM_E_SIGNATURE_INVALID_FORMAT,
            f"Invalid signature purpose {sig_obj['purpose']!r}",
            path=path,
        )
    if "ext" in sig_obj:
        ext = sig_obj["ext"]
        if not isinstance(ext, dict):
            raise AuditumError(
                AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                "signature ext must be an object",
                path=path,
            )
        for k, v in ext.items():
            if not isinstance(k, str) or len(k) > 128 or not _PROFILE_ID_RE.match(k) or not isinstance(v, dict):
                raise AuditumError(
                    AUDITUM_E_SIGNATURE_INVALID_FORMAT,
                    f"Invalid signature ext entry {k!r}",
                    path=path,
                )

    return raw_pub, raw_sig


def verify_signature_bytes(
    raw_public_key: bytes,
    layer_jcs_bytes: bytes,
    raw_signature: bytes,
    *,
    path: str | None = None,
) -> None:
    """Cryptographically verify a 64-byte Ed25519 signature over raw JCS layer bytes."""
    ed25519 = _require_ed25519()
    from cryptography.exceptions import InvalidSignature

    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(raw_public_key)
    except Exception as exc:
        raise AuditumError(
            AUDITUM_E_INVALID_SIGNATURE,
            f"Invalid Ed25519 public key bytes: {exc}",
            path=path,
        ) from exc

    try:
        pub.verify(raw_signature, layer_jcs_bytes)
    except InvalidSignature as exc:
        raise AuditumError(
            AUDITUM_E_INVALID_SIGNATURE,
            "Ed25519 signature verification failed over layer JCS bytes",
            path=path,
        ) from exc


def verify_signature_object(
    sig_obj: Any,
    layer_jcs_bytes: bytes,
    *,
    path: str | None = None,
) -> None:
    """Validate signature structure, key fingerprint, target digest, and Ed25519 signature."""
    raw_pub, raw_sig = validate_signature_structure(sig_obj, path=path)
    expected_target = f"sha256:{hashlib.sha256(layer_jcs_bytes).hexdigest()}"
    if sig_obj["target_layer_id"] != expected_target:
        raise AuditumError(
            AUDITUM_E_INVALID_SIGNATURE,
            f"Signature target_layer_id {sig_obj['target_layer_id']} does not match layer {expected_target}",
            path=path,
        )
    verify_signature_bytes(raw_pub, layer_jcs_bytes, raw_sig, path=path)
