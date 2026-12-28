import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUDITUM_ERRORS,
  AuditumError,
  canonicalizeJcs,
  sha256Jcs,
  verifyCanonicalJcsBytes,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const JCS_VECTORS_PATH = resolve(__dirname, "../../../conformance/jcs-vectors.json");

interface JcsVector {
  id: string;
  description: string;
  input: unknown;
  input_json_raw?: string;
  canonical: string;
  utf8_byte_length: number;
  sha256: string;
}

const vectorFile = JSON.parse(readFileSync(JCS_VECTORS_PATH, "utf-8")) as {
  schema: string;
  vectors: JcsVector[];
  rejection_vectors: { id: string; input_hex?: string; input_json_raw?: string }[];
};

test("conformance/jcs-vectors.json has all 20 vectors", () => {
  assert.equal(vectorFile.rejection_vectors.length, 9);
  assert.equal(vectorFile.schema, "auditum.conformance.jcs-vectors/1");
  assert.equal(vectorFile.vectors.length, 11);
});

for (const vec of vectorFile.vectors) {
  test(`RFC 8785 JCS vector: ${vec.id}`, async () => {
    assert.equal((await sha256Jcs(vec.input)).sha256, vec.sha256);
    const inputValue =
      vec.input_json_raw !== undefined ? JSON.parse(vec.input_json_raw) : vec.input;
    const res = await sha256Jcs(inputValue);

    assert.equal(res.canonical, vec.canonical, `canonical mismatch for ${vec.id}`);
    assert.equal(
      res.bytes.byteLength,
      vec.utf8_byte_length,
      `utf8 byte length mismatch for ${vec.id}`,
    );
    assert.equal(res.sha256, vec.sha256, `sha256 mismatch for ${vec.id}`);
    assert.equal(res.ref, `sha256:${vec.sha256}`);

    // Verify canonical bytes round-trip through verifyCanonicalJcsBytes
    const verified = verifyCanonicalJcsBytes(res.bytes);
    assert.deepEqual(verified.canonicalBytes, res.bytes);
  });
}

test("RFC 8785 JCS rejects non-finite numbers, lone surrogates, BOM, trailing newline, and duplicate keys", () => {
  assert.throws(
    () => canonicalizeJcs({ bad: Number.NaN }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.JCS_ERROR,
  );
  assert.throws(
    () => canonicalizeJcs({ bad: Number.POSITIVE_INFINITY }),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.JCS_ERROR,
  );
  assert.throws(
    () => canonicalizeJcs("\uD800"),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.JCS_ERROR,
  );

  const enc = new TextEncoder();
  const validBytes = enc.encode('{"a":1,"b":2}');
  assert.deepEqual(verifyCanonicalJcsBytes(validBytes).value, { a: 1, b: 2 });

  // UTF-8 BOM rejected
  const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...validBytes]);
  assert.throws(
    () => verifyCanonicalJcsBytes(withBom),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.NON_CANONICAL_JCS,
  );

  // Trailing newline rejected
  assert.throws(
    () => verifyCanonicalJcsBytes(enc.encode('{"a":1,"b":2}\n')),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.NON_CANONICAL_JCS,
  );

  // Unsorted keys rejected
  assert.throws(
    () => verifyCanonicalJcsBytes(enc.encode('{"b":2,"a":1}')),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.NON_CANONICAL_JCS,
  );

  // Duplicate keys rejected
  assert.throws(
    () => verifyCanonicalJcsBytes(enc.encode('{"a":1,"a":2}')),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.JCS_ERROR,
  );

  // Excessive nesting (> 128) rejected
  const deepJson = "[".repeat(130) + "0" + "]".repeat(130);
  assert.throws(
    () => verifyCanonicalJcsBytes(enc.encode(deepJson)),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.LIMIT_EXCEEDED,
  );
});

for (const v of vectorFile.rejection_vectors)
  test(v.id, () => {
    const input = v.input_hex
      ? Uint8Array.from(v.input_hex.match(/../g)!, (x) => parseInt(x, 16))
      : new TextEncoder().encode(v.input_json_raw);
    assert.throws(() => verifyCanonicalJcsBytes(input), AuditumError);
  });
