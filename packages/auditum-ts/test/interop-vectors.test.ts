import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUDITUM_MIMETYPE,
  bytesEqual,
  locateMediaSlice,
  packAuditum,
  sha256Hex,
  sliceMediaBlob,
  unpackAuditum,
  verifyAuditumBytes,
} from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONFORMANCE_DIR = resolve(__dirname, "../../../conformance");
const MATRIX_PATH = join(CONFORMANCE_DIR, "matrix.json");
const VECTORS_DIR = join(CONFORMANCE_DIR, "vectors");

interface MatrixPositive {
  id: string;
  tier: string;
  expected_result: "valid";
}

interface MatrixNegative {
  id: string;
  tier: string;
  expected_result: "invalid";
  expected_error_code: string;
}

interface ConformanceMatrix {
  positive_vectors: MatrixPositive[];
  negative_vectors: MatrixNegative[];
}

function collectAuditumFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const found: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      // Do not descend into unpacked .auditum.d/ directories when scanning packed .auditum snapshots
      if (!entry.endsWith(".auditum.d")) {
        found.push(...collectAuditumFiles(full));
      }
    } else if (st.isFile() && entry.endsWith(".auditum")) {
      found.push(full);
    }
  }
  return found.sort();
}

const matrix = JSON.parse(readFileSync(MATRIX_PATH, "utf-8")) as ConformanceMatrix;
const discoveredFiles = collectAuditumFiles(VECTORS_DIR);

test("cross-language interop: conformance/vectors/*.auditum against conformance/matrix.json", async (t) => {
  assert.deepEqual([matrix.positive_vectors.length, matrix.negative_vectors.length], [19, 40]);
  const index = JSON.parse(readFileSync(join(VECTORS_DIR, "vectors-index.json"), "utf8"));
  assert.deepEqual(
    index.positive.map((r: any) => r.id),
    matrix.positive_vectors.map((r) => r.id),
  );
  assert.deepEqual(
    index.negative.map((r: any) => r.id),
    matrix.negative_vectors.map((r) => r.id),
  );
  assert.deepEqual(
    index.companions.map((r: any) => r.file),
    ["pairs/pos-02-bioacoustics-audiomoth-birdnet-full.auditum"],
  );
  const rows = [...index.positive, ...index.negative, ...index.companions];
  assert.deepEqual(discoveredFiles, rows.map((r) => join(VECTORS_DIR, r.file)).sort());
  for (const row of rows) {
    if (row.id) assert.equal(row.file, row.id + ".auditum");
    const b = readFileSync(join(VECTORS_DIR, row.file));
    assert.equal(b.length, row.bytes);
    assert.equal(await sha256Hex(b), row.sha256);
  }
  let verifiedPositive = 0;
  let verifiedNegative = 0;

  for (const filePath of discoveredFiles) {
    const stem = basename(filePath, ".auditum");
    const bytes = new Uint8Array(readFileSync(filePath));

    const posMatch =
      matrix.positive_vectors.find((v) => v.id === stem) ??
      index.companions.find((r: any) => join(VECTORS_DIR, r.file) === filePath);
    const negMatch = matrix.negative_vectors.find((v) => v.id === stem);
    if (posMatch !== undefined) {
      await t.test(`interop positive: ${stem}`, async () => {
        const res = await verifyAuditumBytes(bytes);
        assert.equal(
          res.valid,
          true,
          `Fixture ${filePath} failed TS verification: ${JSON.stringify(res.errors)}`,
        );

        if (posMatch.id) {
          assert.deepEqual([...res.manifest!.profiles].sort(), [...posMatch.profiles].sort());
          assert.equal(res.manifest!.projection, posMatch.projection);
        }
        // Verify zero-copy Blob.slice() extraction for any embedded media
        const blob = new Blob([bytes], { type: AUDITUM_MIMETYPE });
        for (const m of res.manifest?.media ?? []) {
          if (m.status === "embedded") {
            const slice = await locateMediaSlice(blob, m.sha256);
            assert.equal(slice.byteLength, m.bytes);
            assert.equal(slice.mimeType, m.mime);
            const slicedBytes = new Uint8Array(await sliceMediaBlob(blob, slice).arrayBuffer());
            assert.equal(await sha256Hex(slicedBytes), m.sha256);
          }
        }

        // Verify lossless unpack -> repack -> verify round-trip
        const unpacked = await unpackAuditum(bytes);
        const repacked = await packAuditum(unpacked.entries);
        const reVerified = await verifyAuditumBytes(repacked);
        assert.equal(reVerified.valid, true, JSON.stringify(reVerified.errors));
        const unpackedAgain = await unpackAuditum(repacked);
        for (const [k, v] of unpacked.entries.entries()) {
          assert.equal(
            bytesEqual(unpackedAgain.entries.get(k)!, v),
            true,
            `Entry "${k}" changed on round-trip`,
          );
        }
      });
      verifiedPositive++;
    } else if (negMatch !== undefined) {
      await t.test(`interop negative: ${stem} -> ${negMatch.expected_error_code}`, async () => {
        const res = await verifyAuditumBytes(bytes);
        assert.equal(
          res.valid,
          false,
          `Negative fixture ${filePath} unexpectedly passed verification`,
        );
        assert.ok(
          res.errors[0]?.code === negMatch.expected_error_code,
          `Fixture ${filePath}: expected ${negMatch.expected_error_code}, got ${JSON.stringify(res.errors)}`,
        );
      });
      verifiedNegative++;
    } else {
      assert.fail(`Skipping unclassified .auditum file: ${filePath}`);
    }
  }

  assert.equal(verifiedPositive, 20);
  assert.equal(verifiedNegative, 40);
});
