/**
 * Native WebCrypto (SubtleCrypto) Ed25519 signing and verification helpers
 * for Auditum Record detached signatures (auditum.signature/1).
 *
 * Zero npm dependencies, zero WASM — runs natively in Node 22+ and modern browsers.
 */

import { validate } from "./schema.ts";
import { AUDITUM_ERRORS, AuditumError } from "./errors.ts";
import {
  canonicalizeJcsBytes,
  sha256BytesSync,
  sha256Hex,
  toOwnedBuffer,
  verifyCanonicalJcsBytes,
} from "./jcs.ts";
import type {
  AuditumLayer,
  AuditumSignature,
  ExtMap,
  Sha256Hex,
  SignaturePurpose,
  SignatureTimestamp,
} from "./types.ts";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i]!, i);
}

// RFC 8410 PKCS#8 DER prefix for a raw 32-byte Ed25519 private seed
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64Url(encoded: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      "Invalid base64url characters in signature or public key",
    );
  }
  const padLen = (4 - (encoded.length % 4)) % 4;
  const base64 = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  let binary: string;
  try {
    binary = atob(base64);
  } catch (cause) {
    throw new AuditumError(AUDITUM_ERRORS.INVALID_SIGNATURE, "Malformed base64url encoding", {
      cause,
    });
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  if (encodeBase64Url(out) !== encoded)
    throw new AuditumError(AUDITUM_ERRORS.INVALID_SIGNATURE, "Noncanonical base64url");
  return out;
}

function decodeBase58Btc(input: string): Uint8Array {
  if (input.length === 0) {
    return new Uint8Array(0);
  }
  const bytes: number[] = [0];
  for (let i = 0; i < input.length; i++) {
    const val = BASE58_MAP.get(input[i]!);
    if (val === undefined) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        `Invalid base58btc character "${input[i]}" in did:key public key`,
      );
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j]! * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < input.length && input[i] === "1"; i++) {
    leadingZeros++;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[leadingZeros + i] = bytes[bytes.length - 1 - i]!;
  }
  return out;
}

/**
 * Decode an Ed25519 public key from either 43-char unpadded base64url
 * or multicodec `did:key:z...` (0xed 0x01 + 32-byte key) per signature.schema.json.
 */
export function decodeEd25519PublicKey(publicKey: string): Uint8Array {
  if (/^did:key:z[1-9A-HJ-NP-Za-km-z]{40,128}$/.test(publicKey)) {
    const decoded = decodeBase58Btc(publicKey.slice("did:key:z".length));
    if (decoded.byteLength !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        "did:key public_key does not encode a 32-byte multicodec Ed25519 key (0xed01)",
      );
    }
    return decoded.subarray(2, 34);
  }

  if (/^[A-Za-z0-9_-]{43}$/.test(publicKey)) {
    const raw = decodeBase64Url(publicKey);
    if (raw.byteLength !== 32) {
      throw new AuditumError(
        AUDITUM_ERRORS.INVALID_SIGNATURE,
        `Ed25519 raw public_key must decode to 32 bytes, got ${raw.byteLength}`,
      );
    }
    return raw;
  }

  throw new AuditumError(
    AUDITUM_ERRORS.INVALID_SIGNATURE,
    "Unsupported public_key format (expected 43-char base64url or did:key:z...)",
  );
}

/**
 * Compute the 16-hex key fingerprint = first 16 hex chars of SHA-256(raw 32-byte public key).
 */
export async function computeEd25519KeyFingerprint(rawPublicKey: Uint8Array): Promise<string> {
  if (rawPublicKey.byteLength !== 32) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Ed25519 raw public key must be 32 bytes, got ${rawPublicKey.byteLength}`,
    );
  }
  return (await sha256Hex(rawPublicKey)).slice(0, 16);
}

export interface GeneratedEd25519KeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  rawPublicKey: Uint8Array;
  publicKeyBase64Url: string;
  keyFingerprint: string;
}

/**
 * Generate a new Ed25519 key pair via native WebCrypto SubtleCrypto.
 */
export async function generateEd25519KeyPair(): Promise<GeneratedEd25519KeyPair> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPublicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const publicKeyBase64Url = encodeBase64Url(rawPublicKey);
  const keyFingerprint = await computeEd25519KeyFingerprint(rawPublicKey);
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    rawPublicKey,
    publicKeyBase64Url,
    keyFingerprint,
  };
}

/**
 * Import a raw 32-byte Ed25519 private seed as a WebCrypto CryptoKey (via RFC 8410 PKCS#8).
 */
export async function importEd25519PrivateSeed(seed32: Uint8Array): Promise<CryptoKey> {
  if (seed32.byteLength !== 32) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Ed25519 private seed must be exactly 32 bytes, got ${seed32.byteLength}`,
    );
  }
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.byteLength + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed32, ED25519_PKCS8_PREFIX.byteLength);
  return crypto.subtle.importKey("pkcs8", pkcs8.buffer, { name: "Ed25519" }, true, ["sign"]);
}

export interface SignLayerOptions {
  signedAt?: string;
  signerLabel?: string;
  signerUri?: string;
  purpose?: SignaturePurpose;
  timestamps?: SignatureTimestamp[];
  ext?: ExtMap;
}

/**
 * Create a detached Ed25519 signature over the exact raw UTF-8 RFC 8785 JCS bytes of a layer.
 */
export async function signLayerEd25519(
  layerOrRawBytes: AuditumLayer | Uint8Array,
  privateKey: CryptoKey,
  publicKey: CryptoKey | Uint8Array,
  options?: SignLayerOptions,
): Promise<{
  path: string;
  layerSha256: Sha256Hex;
  signature: AuditumSignature;
  bytes: Uint8Array;
}> {
  let rawLayerBytes: Uint8Array;
  if (layerOrRawBytes instanceof Uint8Array) {
    verifyCanonicalJcsBytes(layerOrRawBytes);
    rawLayerBytes = layerOrRawBytes;
  } else {
    rawLayerBytes = canonicalizeJcsBytes(layerOrRawBytes);
  }

  validate(verifyCanonicalJcsBytes(rawLayerBytes).value, "layer", AUDITUM_ERRORS.INVALID_LAYER);
  const layerSha256 = await sha256Hex(rawLayerBytes);
  const rawPub =
    publicKey instanceof Uint8Array
      ? publicKey
      : new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));

  if (rawPub.byteLength !== 32) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Ed25519 public key must be 32 bytes, got ${rawPub.byteLength}`,
    );
  }

  const keyFingerprint = await computeEd25519KeyFingerprint(rawPub);
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    privateKey,
    toOwnedBuffer(rawLayerBytes),
  );
  const sigBytes = new Uint8Array(sigBuf);
  if (sigBytes.byteLength !== 64) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Unexpected Ed25519 signature length: ${sigBytes.byteLength}`,
    );
  }

  const sigObj: AuditumSignature = {
    schema: "auditum.signature/1",
    alg: "Ed25519",
    target_layer_id: `sha256:${layerSha256}`,
    public_key: encodeBase64Url(rawPub),
    key_fingerprint: keyFingerprint,
    signature: encodeBase64Url(sigBytes),
    signed_at: options?.signedAt ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
  };

  if (options?.signerLabel !== undefined) sigObj.signer_label = options.signerLabel;
  if (options?.signerUri !== undefined) sigObj.signer_uri = options.signerUri;
  if (options?.purpose !== undefined) sigObj.purpose = options.purpose;
  if (options?.timestamps !== undefined) sigObj.timestamps = options.timestamps;
  if (options?.ext !== undefined) sigObj.ext = options.ext;

  validateSignatureStructure(sigObj);
  const bytes = canonicalizeJcsBytes(sigObj);
  const path = `signatures/${layerSha256}.${keyFingerprint}.sig.json`;

  return { path, layerSha256, signature: sigObj, bytes };
}

/**
 * Alias matching cross-language codec naming.
 */
export const signLayerBytes = signLayerEd25519;

/**
 * Synchronously validate auditum.signature/1 schema, public_key decoding, key_fingerprint,
 * and canonical 64-byte base64url signature encoding (no WebCrypto required).
 */
export function validateSignatureStructure(
  sigObj: unknown,
  path?: string,
): { rawPublicKey: Uint8Array; rawSignature: Uint8Array } {
  validate(sigObj, "signature", AUDITUM_ERRORS.INVALID_SIGNATURE, path);
  const sig = sigObj as AuditumSignature;
  const rawPublicKey = decodeEd25519PublicKey(sig.public_key);
  const expectedFp = sha256BytesSync(rawPublicKey).slice(0, 16);
  if (sig.key_fingerprint !== expectedFp) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      "Public key fingerprint mismatch",
      { path },
    );
  }
  const rawSignature = decodeBase64Url(sig.signature);
  if (rawSignature.byteLength !== 64) {
    throw new AuditumError(
      AUDITUM_ERRORS.INVALID_SIGNATURE,
      `Decoded signature must be 64 bytes, got ${rawSignature.byteLength}`,
      { path },
    );
  }
  return { rawPublicKey, rawSignature };
}

/**
 * Verify a detached Ed25519 signature object against the exact raw UTF-8 JCS layer bytes.
 */
export async function verifyEd25519DetachedSignature(
  signature: AuditumSignature,
  targetLayerRawBytes: Uint8Array,
): Promise<boolean> {
  if (signature.schema !== "auditum.signature/1" || signature.alg !== "Ed25519") {
    return false;
  }

  let rawPub: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    rawPub = decodeEd25519PublicKey(signature.public_key);
    if (!/^[A-Za-z0-9_-]{86}$/.test(signature.signature)) {
      return false;
    }
    sigBytes = decodeBase64Url(signature.signature);
    if (sigBytes.byteLength !== 64) {
      return false;
    }
  } catch {
    return false;
  }

  const expectedFp = await computeEd25519KeyFingerprint(rawPub);
  if (expectedFp !== signature.key_fingerprint) {
    return false;
  }

  const layerHex = await sha256Hex(targetLayerRawBytes);
  if (`sha256:${layerHex}` !== signature.target_layer_id) {
    return false;
  }

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      toOwnedBuffer(rawPub),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toOwnedBuffer(sigBytes),
      toOwnedBuffer(targetLayerRawBytes),
    );
  } catch (err) {
    if (err instanceof Error && err.name === "NotSupportedError")
      throw new AuditumError(AUDITUM_ERRORS.CRYPTO_UNAVAILABLE, "Ed25519 unavailable");
    return false;
  }
}
