import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUDITUM_ERRORS,
  AuditumError,
  locateMediaSlice,
  readZipArchive,
  verifyAuditumBytes,
  type RandomAccessSource,
} from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const POS02 = path.resolve(
  __dirname,
  "../../../conformance/vectors/pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum",
);

test("RandomAccessSource supports readZipArchive, locateMediaSlice, and verifyAuditumBytes", async () => {
  const raw = new Uint8Array(fs.readFileSync(POS02));
  let reads = 0;
  const source: RandomAccessSource = {
    size: raw.byteLength,
    async readRange(start, end) {
      reads += 1;
      return raw.slice(start, end);
    },
  };

  const verification = await verifyAuditumBytes(source);
  assert.equal(verification.valid, true);
  assert.ok(reads >= 1);
  const media = verification.manifest?.media[0];
  assert.ok(media && media.status === "embedded");

  const slice = await locateMediaSlice(source, media.sha256);
  assert.equal(slice.aligned64, true);
  assert.equal(slice.byteLength, media.bytes);

  const parsed = await readZipArchive(source);
  assert.ok(parsed.entries.has("manifest.json"));
});

test("RandomAccessSource rejects invalid size and short range reads", async () => {
  const badSize: RandomAccessSource = {
    size: -1,
    async readRange() {
      return new Uint8Array(0);
    },
  };
  await assert.rejects(
    () => readZipArchive(badSize),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_ZIP,
  );

  const truncated: RandomAccessSource = {
    size: 1024,
    async readRange() {
      return new Uint8Array(4);
    },
  };
  await assert.rejects(
    () => readZipArchive(truncated),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_ZIP,
  );
});
