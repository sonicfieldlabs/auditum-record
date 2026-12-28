import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUDITUM_ERRORS,
  AuditumError,
  locateMediaSlice,
  packAuditum,
  sha256Hex,
  type AuditumLayer,
} from "../../auditum-ts/src/index.ts";
import {
  createHttpRangeSource,
  fetchVerifiedMediaSlice,
  getActiveCuesAtTime,
  getPlayableMediaBlob,
  openAuditumSession,
  openRemoteAuditumSession,
  parseContentRange,
} from "../src/index.ts";
import { createPlayerServer, parseHttpRangeHeader } from "../scripts/serve.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const VECTORS_DIR = path.join(REPO_ROOT, "conformance/vectors");
const STANDARDS_DIR = path.join(REPO_ROOT, "standards");

function readVector(relPath: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(VECTORS_DIR, relPath)));
}

test("all 19 positive conformance vectors and companion open cleanly in four-mode engine", async () => {
  const index = JSON.parse(
    fs.readFileSync(path.join(VECTORS_DIR, "vectors-index.json"), "utf8"),
  ) as {
    positive: Array<{ id: string; file: string }>;
    companions: Array<{ id: string; file: string }>;
  };

  const positives = [...index.positive, ...index.companions];
  assert.equal(positives.length, 20);

  for (const item of positives) {
    const bytes = readVector(item.file);
    const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
      type: "application/vnd.auditum+zip",
    });
    const session = await openAuditumSession(blob, { sourceName: item.file });
    assert.equal(session.valid, true, `${item.id} failed: ${JSON.stringify(session.errors)}`);
    assert.ok(session.genesisId?.startsWith("sha256:"), item.id);
    assert.ok(session.dagNodes.length >= 1, item.id);
    assert.ok(session.markdown.length > 0, item.id);

    for (const track of session.tracks) {
      if (track.playableLocal) {
        const mediaBlob = await getPlayableMediaBlob(session, track.id);
        const mediaBytes = new Uint8Array(await mediaBlob.arrayBuffer());
        assert.equal(mediaBytes.byteLength, track.byteLength, `${item.id}:${track.id} length`);
        assert.equal(await sha256Hex(mediaBytes), track.sha256, `${item.id}:${track.id} sha256`);
      }
    }
  }
});

test("recommendedMode and four-mode views match acoustic/epistemic semantics across canonical specimens", async () => {
  const bare = await openAuditumSession(readVector("pos-01-minimal-tier0-bare.auditum"));
  assert.equal(bare.recommendedMode, "trajectory");
  assert.equal(bare.tracks.length, 0);

  const bio = await openAuditumSession(readVector("pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum"));
  assert.equal(bio.recommendedMode, "audio");
  assert.equal(bio.tracks[0]?.aligned64, true);
  assert.equal(bio.tracks[0]?.playableLocal, true);
  assert.ok(bio.apertures.some((a) => a.tStartMs !== null));
  const timed = bio.apertures.find((a) => a.tStartMs !== null)!;
  const active = getActiveCuesAtTime(bio, timed.tStartMs!);
  assert.ok(active.some((c) => c.id === timed.id));

  const speech = await openAuditumSession(readVector("pos-03-whisper-asr-redacted-speech.auditum"));
  assert.equal(speech.recommendedMode, "absence");
  assert.ok(speech.absences.some((a) => a.category === "withheld_media"));

  const suppressed = await openAuditumSession(readVector("pos-12-markdown-suppressed.auditum"));
  assert.equal(suppressed.proseSuppressed, true);
  assert.ok(suppressed.absences.some((a) => a.category === "prose_suppressed"));

  const refusal = await openAuditumSession(readVector("pos-04-decision-only-refusal.auditum"));
  assert.equal(refusal.recommendedMode, "absence");
  assert.ok(refusal.absences.some((a) => a.category === "refusal"));

  const nonAudio = await openAuditumSession(readVector("pos-05-non-audio-inscription.auditum"));
  assert.equal(nonAudio.recommendedMode, "inscription");
  assert.ok(nonAudio.features.length >= 1);

  const fork = await openAuditumSession(readVector("pos-06-plural-disagreement-fork.auditum"));
  assert.ok(fork.headIds.length >= 2);
  assert.ok(fork.disputes.length >= 1);
  assert.equal(fork.tracks[0]?.status, "external");
  assert.equal(fork.tracks[0]?.playableLocal, false);

  const pruned = await openAuditumSession(readVector("pos-07-pruned-ancestor-forgetting.auditum"));
  assert.equal(pruned.pruningState, "declared_pruned");
  assert.ok(pruned.dagNodes.some((n) => n.isPruned));
  assert.ok(pruned.absences.some((a) => a.category === "pruned_ancestor"));

  const signed = await openAuditumSession(readVector("pos-08-ed25519-signed-chain.auditum"));
  assert.equal(signed.recommendedMode, "audio");
  assert.ok(signed.signatures.some((s) => s.valid));
  assert.ok(signed.dagNodes.some((n) => n.signatureStatus === "verified"));
});

test("negative conformance vectors fail closed and refuse media playback", async () => {
  const negatives = [
    ["neg-01-compressed-mimetype.auditum", AUDITUM_ERRORS.MIMETYPE_COMPRESSED],
    ["neg-02-nonzero-mimetype-extra.auditum", AUDITUM_ERRORS.MIMETYPE_EXTRA_FIELD],
    ["neg-03-non-canonical-jcs.auditum", AUDITUM_ERRORS.NON_CANONICAL_JCS],
    ["neg-04-tampered-ancestor-hash.auditum", AUDITUM_ERRORS.DIGEST_MISMATCH],
    ["neg-05-unexcused-missing-parent.auditum", AUDITUM_ERRORS.MISSING_PARENT],
    ["neg-06-invalid-ed25519-signature.auditum", AUDITUM_ERRORS.INVALID_SIGNATURE],
    ["neg-07-zip-slip-traversal.auditum", AUDITUM_ERRORS.UNSAFE_PATH],
    ["neg-08-undeclared-ds-store.auditum", AUDITUM_ERRORS.UNDECLARED_ENTRY],
    ["neg-09-packed-ephemeral-local.auditum", AUDITUM_ERRORS.EPHEMERAL_MEDIA_EXPORT],
    ["neg-10-unreleased-nonlocal-audio.auditum", AUDITUM_ERRORS.MISSING_MEDIA_RELEASE],
  ] as const;

  for (const [file, expectedCode] of negatives) {
    const session = await openAuditumSession(readVector(file), { sourceName: file });
    assert.equal(session.valid, false, `${file} must be invalid`);
    assert.equal(session.recommendedMode, "absence");
    assert.equal(session.tracks.length, 0);
    assert.ok(
      session.errors.some((e) => e.code === expectedCode),
      `${file}: expected ${expectedCode}, got ${JSON.stringify(session.errors)}`,
    );
    await assert.rejects(() => getPlayableMediaBlob(session, "m0"), AuditumError);
  }
});

test("live HTTP 206 Range server supports progressive manifest inspection and verified media slicing", async () => {
  // Build a larger 512 KiB synthetic STORED WAV archive to prove progressive
  // Range reads transfer only a small fraction when locating the media slice.
  const audioPayload = new Uint8Array(512 * 1024);
  audioPayload.set(new TextEncoder().encode("RIFF\x24\x00\x08\x00WAVEfmt "), 0);
  for (let i = 16; i < audioPayload.length; i++) {
    audioPayload[i] = (i * 31) & 0xff;
  }
  const mediaSha = await sha256Hex(audioPayload);
  const encounter: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Large range progressive test recording",
    media_refs: ["m0"],
  };
  const mediaPath = `media/sha256/${mediaSha}.wav`;
  const largeArchive = await packAuditum({
    projection: "full",
    layers: [encounter],
    media: [
      {
        id: "m0",
        status: "embedded",
        sha256: mediaSha,
        bytes: audioPayload.byteLength,
        mime: "audio/wav",
        path: mediaPath,
        duration_ms: 5000,
        sample_rate_hz: 48000,
        channels: 1,
      },
    ],
    mediaFiles: { [mediaPath]: audioPayload },
  });

  const tmpDir = fs.mkdtempSync("/tmp/auditum-range-test-");
  const largeFile = path.join(tmpDir, "large-range.auditum");
  fs.writeFileSync(largeFile, largeArchive);
  fs.copyFileSync(
    path.join(VECTORS_DIR, "pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum"),
    path.join(tmpDir, "pos-02.auditum"),
  );
  fs.copyFileSync(
    path.join(VECTORS_DIR, "pos-08-ed25519-signed-chain.auditum"),
    path.join(tmpDir, "pos-08.auditum"),
  );

  const server = createPlayerServer({ staticDir: tmpDir, vectorsRoot: tmpDir });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Progressive locateMediaSlice over HTTP 206 Range downloads < 15% of 512 KiB archive!
    const largeSource = await createHttpRangeSource(`${baseUrl}/vectors/large-range.auditum`, {
      tailPrefetchBytes: 16384,
    });
    assert.equal(largeSource.rangeSupported, true);
    const slice = await locateMediaSlice(largeSource, mediaSha);
    assert.equal(slice.aligned64, true);
    assert.equal(slice.byteLength, audioPayload.byteLength);
    const statsBeforeMedia = largeSource.getStats();
    assert.ok(
      statsBeforeMedia.bytesTransferred < largeArchive.byteLength * 0.15,
      `Expected progressive Range inspection (<15% bytes), transferred ${statsBeforeMedia.bytesTransferred}/${largeArchive.byteLength}`,
    );
    assert.ok(statsBeforeMedia.requestsIssued <= 3);

    // 2. Fetch and SHA-256 verify exact media slice via HTTP 206 Range
    const fetchedAudio = await fetchVerifiedMediaSlice(largeSource, slice);
    assert.equal(await sha256Hex(fetchedAudio), mediaSha);

    // 3. Full remote session open & Ed25519 verification over live HTTP 206 Range
    const remoteSigned = await openRemoteAuditumSession(`${baseUrl}/vectors/pos-08.auditum`);
    assert.equal(remoteSigned.valid, true);
    assert.equal(remoteSigned.transport.sourceKind, "http-range");
    assert.ok(remoteSigned.signatures.some((s) => s.valid));
    const remoteWavBlob = await getPlayableMediaBlob(remoteSigned, "m0");
    assert.equal(
      await sha256Hex(new Uint8Array(await remoteWavBlob.arrayBuffer())),
      remoteSigned.tracks[0]?.sha256,
    );

    // 4. Server rejects malformed Range headers cleanly (416)
    const badRange = await fetch(`${baseUrl}/vectors/pos-02.auditum`, {
      headers: { Range: "bytes=+1-3" },
    });
    assert.equal(badRange.status, 416);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("HTTP range reader handles 200 OK fallback and rejects invalid URLs, bad Content-Range, and tampered slices", async () => {
  await assert.rejects(
    () => createHttpRangeSource("file:///etc/passwd"),
    AuditumError,
  );
  assert.equal(parseContentRange("bytes 0-64/1000")?.total, 1000);
  assert.equal(parseContentRange("bytes 50-10/1000"), null);
  assert.equal(parseContentRange("items 0-10/20"), null);
  assert.deepEqual(parseHttpRangeHeader("bytes=+1-3", 100), { invalid: true });
  assert.deepEqual(parseHttpRangeHeader("bytes=1_0-20", 100), { invalid: true });

  const pos02 = readVector("pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum");
  // Server ignoring Range and returning 200 OK
  const fullOnlyServer = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "application/vnd.auditum+zip",
      "Content-Length": String(pos02.byteLength),
    });
    res.end(pos02);
  });
  await new Promise<void>((resolve) => fullOnlyServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = fullOnlyServer.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const session = await openRemoteAuditumSession(`http://127.0.0.1:${addr.port}/pos-02.auditum`);
    assert.equal(session.valid, true);
    assert.equal(session.transport.sourceKind, "http-full");

    // Verify fetchVerifiedMediaSlice rejects wrong digest
    const track = session.tracks[0]!;
    await assert.rejects(
      () =>
        fetchVerifiedMediaSlice(
          {
            size: pos02.byteLength,
            async readRange(start, end) {
              return pos02.subarray(start, end);
            },
          },
          { ...track.slice!, sha256: "0".repeat(64) },
        ),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.DIGEST_MISMATCH,
    );
  } finally {
    fullOnlyServer.close();
  }
});

test("vendor-neutrality, license parity, and OS standards validation", () => {
  const forbidden = ["akm_", "earworm", "oida", "khipu", "akouo", "masa", "akousmata"];
  for (const rel of ["packages/auditum-player/src", "packages/auditum-player/public"]) {
    const dir = path.join(REPO_ROOT, rel);
    for (const entry of fs.readdirSync(dir)) {
      const full = path.join(dir, entry);
      if (!fs.statSync(full).isFile()) {
        continue;
      }
      const text = fs.readFileSync(full, "utf8").toLowerCase();
      for (const token of forbidden) {
        assert.equal(text.includes(token), false, `Forbidden token ${token} in ${full}`);
      }
      if (entry.endsWith(".ts")) {
        assert.equal(/\.\s*innerhtml\b/.test(text), false, `Forbidden .innerHTML usage in ${full}`);
        assert.equal(/\bouterhtml\b/.test(text), false, `Forbidden outerHTML usage in ${full}`);
        assert.equal(/\binsertadjacenthtml\b/.test(text), false, `Forbidden insertAdjacentHTML in ${full}`);
      }
    }
  }

  // Exact LICENSE & NOTICE parity
  assert.deepEqual(
    fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/LICENSE")),
    fs.readFileSync(path.join(REPO_ROOT, "LICENSE")),
  );
  assert.deepEqual(
    fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/NOTICE")),
    fs.readFileSync(path.join(REPO_ROOT, "NOTICE")),
  );

  // PWA manifest JSON shape
  const manifest = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/public/manifest.webmanifest"), "utf8"),
  ) as { file_handlers?: Array<{ accept?: Record<string, string[]> }> };
  assert.deepEqual(
    manifest.file_handlers?.[0]?.accept?.["application/vnd.auditum+zip"],
    [".auditum"],
  );

  // Standards artifacts exist and libmagic identifies pos-01 when `file` is available
  for (const rel of [
    "iana-vnd-auditum-zip.txt",
    "libmagic/auditum.magic",
    "freedesktop/application-vnd-auditum+zip.xml",
    "macos/Info-uti-snippet.plist",
    "README.md",
  ]) {
    assert.ok(fs.existsSync(path.join(STANDARDS_DIR, rel)), `Missing standards/${rel}`);
  }

  const mimeOut = execFileSync(
    "file",
    ["--mime-type", "-b", path.join(VECTORS_DIR, "pos-01-minimal-tier0-bare.auditum")],
    {
      env: { ...process.env, MAGIC: path.join(STANDARDS_DIR, "libmagic/auditum.magic") },
      encoding: "utf8",
    },
  ).trim();
  assert.equal(mimeOut, "application/vnd.auditum+zip");
});
