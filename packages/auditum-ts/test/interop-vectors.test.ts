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
  assert.ok(
    discoveredFiles.length > 0,
    `Expected generated .auditum conformance fixtures in ${VECTORS_DIR}, found 0`,
  );

  let verifiedPositive = 0;
  let verifiedNegative = 0;

  for (const filePath of discoveredFiles) {
    const stem = basename(filePath, ".auditum");
    const bytes = new Uint8Array(readFileSync(filePath));

    const posMatch =
      matrix.positive_vectors.find(
        (v) =>
          stem === v.id ||
          stem.startsWith(`${v.id}-`) ||
          stem.startsWith(`${v.id}_`) ||
          stem.startsWith(`${v.id}.`),
      ) ??
      (stem.startsWith("pos-")
        ? { id: stem, tier: "tier1", expected_result: "valid" as const }
        : undefined);
    const negMatch = matrix.negative_vectors.find(
      (v) => stem === v.id || stem.startsWith(`${v.id}-`) || stem.startsWith(`${v.id}_`) || stem.startsWith(`${v.id}.`),
    );

    if (posMatch !== undefined) {
      await t.test(`interop positive: ${stem}`, async () => {
        const res = await verifyAuditumBytes(bytes);
        assert.equal(
          res.valid,
          true,
          `Fixture ${filePath} failed TS verification: ${JSON.stringify(res.errors)}`,
        );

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
          assert.equal(bytesEqual(unpackedAgain.entries.get(k)!, v), true, `Entry "${k}" changed on round-trip`);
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
          res.errors.some((e) => e.code === negMatch.expected_error_code),
          `Fixture ${filePath}: expected ${negMatch.expected_error_code}, got ${JSON.stringify(res.errors)}`,
        );
      });
      verifiedNegative++;
    } else {
      t.diagnostic(`Skipping unclassified .auditum file: ${filePath}`);
    }
  }

  assert.ok(
    verifiedPositive + verifiedNegative > 0,
    "Found .auditum files in conformance/vectors/ but none matched conformance/matrix.json IDs",
  );
});
