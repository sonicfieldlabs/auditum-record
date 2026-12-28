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
  buildEmbeddingFeature,
  computeLayerId,
  locateMediaSlice,
  packAuditum,
  sha256Hex,
  type AuditumCollection,
  type AuditumLayer,
} from "../../auditum-ts/src/index.ts";
import {
  createHttpRangeSource,
  EMPTY_MEDIA_NEUTRAL_FALLBACK,
  fetchVerifiedMediaSlice,
  getActiveCuesAtTime,
  getCuesForTrack,
  getPlayableMediaBlob,
  openAuditumCollection,
  openAuditumSession,
  openRemoteAuditumSession,
  parseContentRange,
} from "../src/index.ts";
import { mountAuditumPlayer } from "../src/ui.ts";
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

  const ianaText = fs.readFileSync(path.join(STANDARDS_DIR, "iana-vnd-auditum-zip.txt"), "utf8");
  assert.ok(ianaText.includes("Restrictions on usage: N/A"));

  // Validate Freedesktop XML and macOS UTI plist syntax & key declarations directly
  const xmlPath = path.join(STANDARDS_DIR, "freedesktop/application-vnd-auditum+zip.xml");
  const plistPath = path.join(STANDARDS_DIR, "macos/Info-uti-snippet.plist");
  const xmlText = fs.readFileSync(xmlPath, "utf8");
  assert.ok(xmlText.includes('type="application/vnd.auditum+zip"'));
  assert.ok(xmlText.includes('pattern="*.auditum"'));
  execFileSync("xmllint", ["--noout", xmlPath], { stdio: "ignore" });
  const plistText = fs.readFileSync(plistPath, "utf8");
  assert.ok(plistText.includes("<string>org.auditum.archive</string>"));
  assert.ok(plistText.includes("<string>application/vnd.auditum+zip</string>"));
  if (process.platform === "darwin") {
    execFileSync("plutil", ["-lint", plistPath], { stdio: "ignore" });
  }
});

test("security, HTTP Range, honest absence, release declarations, coalesced reads, and server hardening", async () => {
  // Skipped signature verification MUST NOT allow playback of neg-06
  const neg06Skipped = await openAuditumSession(readVector("neg-06-invalid-ed25519-signature.auditum"), {
    verifySignatures: false,
  });
  assert.equal(neg06Skipped.assurance, "skipped");
  assert.equal(neg06Skipped.tracks.every((t) => !t.playableLocal), true);
  await assert.rejects(() => getPlayableMediaBlob(neg06Skipped, "m0"), AuditumError);

  // Honest absence duration & attribution across pos-03, pos-04, pos-12, pos-19
  const pos03 = await openAuditumSession(readVector("pos-03-whisper-asr-redacted-speech.auditum"));
  assert.equal(pos03.durationMs, 3890);
  assert.ok(pos03.apertures.some((c) => c.tStartMs === 320 && c.tEndMs === 3890));

  const pos04 = await openAuditumSession(readVector("pos-04-decision-only-refusal.auditum"));
  assert.equal(pos04.durationMs, 0);

  const pos12 = await openAuditumSession(readVector("pos-12-markdown-suppressed.auditum"));
  assert.equal(pos12.proseSuppressed, true);
  assert.equal(pos12.absences.some((a) => a.category === "withheld_media"), false);
  assert.equal(pos12.absences.find((a) => a.category === "prose_suppressed")?.basis, null);
  assert.equal(pos12.emptyMediaFallback, EMPTY_MEDIA_NEUTRAL_FALLBACK);

  const pos19 = await openAuditumSession(readVector("pos-19-markdown-escaped.auditum"));
  assert.equal(pos19.durationMs, 0);
  assert.equal(pos19.absences.length, 0);
  assert.equal(pos19.emptyMediaFallback, "No media attached. No absence reason recorded.");

  // Release declarations stay unassessed without claiming host authorization
  const pos14 = await openAuditumSession(readVector("pos-14-concurrent-revocation.auditum"));
  assert.ok(pos14.tracks[0]?.releaseDeclarations.some((d) => d.audience === "research" && d.revoked));
  assert.ok(pos14.tracks[0]?.releaseDeclarationSummary.includes("unassessed without host policy"));

  // Per-track cue filtering in multi-track archive
  const wavA = new Uint8Array(64);
  wavA.set(new TextEncoder().encode("RIFF\x38\x00\x00\x00WAVEfmt "), 0);
  const wavB = new Uint8Array(64);
  wavB.set(new TextEncoder().encode("RIFF\x38\x00\x00\x00WAVEdata"), 0);
  const shaA = await sha256Hex(wavA);
  const shaB = await sha256Hex(wavB);
  const encLayer: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T12:00:00Z",
    subject: "Two-track fixture",
    media_refs: ["m0", "m1"],
  };
  const encBytes = await packAuditum({
    projection: "full",
    layers: [encLayer],
    media: [
      { id: "m0", status: "embedded", sha256: shaA, bytes: wavA.byteLength, mime: "audio/wav", path: `media/sha256/${shaA}.wav`, duration_ms: 2000 },
      { id: "m1", status: "embedded", sha256: shaB, bytes: wavB.byteLength, mime: "audio/wav", path: `media/sha256/${shaB}.wav`, duration_ms: 2000 },
    ],
    mediaFiles: { [`media/sha256/${shaA}.wav`]: wavA, [`media/sha256/${shaB}.wav`]: wavB },
  });
  const baseSess = await openAuditumSession(encBytes);
  const gId = baseSess.genesisId!;
  const twoTrackArchive = await packAuditum({
    projection: "full",
    layers: [
      encLayer,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gId],
        created_at: "2026-12-28T12:00:01Z",
        listener: { type: "human", id: "l1", label: "Listener A" },
        time_basis: "media_offset_ms",
        media_ref: "m0",
        tiers: [{ name: "events", events: [{ label: "Cue M0", start_ms: 100, end_ms: 500, basis: "observed" }] }],
      },
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gId],
        created_at: "2026-12-28T12:00:02Z",
        listener: { type: "human", id: "l2", label: "Listener B" },
        time_basis: "media_offset_ms",
        media_ref: "m1",
        tiers: [{ name: "events", events: [{ label: "Cue M1", start_ms: 100, end_ms: 500, basis: "observed" }] }],
      },
    ],
    media: [
      { id: "m0", status: "embedded", sha256: shaA, bytes: wavA.byteLength, mime: "audio/wav", path: `media/sha256/${shaA}.wav`, duration_ms: 2000 },
      { id: "m1", status: "embedded", sha256: shaB, bytes: wavB.byteLength, mime: "audio/wav", path: `media/sha256/${shaB}.wav`, duration_ms: 2000 },
    ],
    mediaFiles: { [`media/sha256/${shaA}.wav`]: wavA, [`media/sha256/${shaB}.wav`]: wavB },
  });
  const twoTrack = await openAuditumSession(twoTrackArchive);
  const m0Active = getActiveCuesAtTime(twoTrack, 250, "m0");
  assert.deepEqual(m0Active.map((c) => c.label), ["Cue M0"]);
  assert.equal(getCuesForTrack(twoTrack, "m1").some((c) => c.label === "Cue M0"), false);

  // Strong ETag change mid-session fails closed
  const pos02 = readVector("pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum");
  let callNum = 0;
  const mutatingEtagServer = http.createServer((req, res) => {
    callNum += 1;
    const range = req.headers.range;
    const parsed = parseHttpRangeHeader(range, pos02.byteLength);
    if (!parsed || "invalid" in parsed) {
      res.writeHead(416);
      res.end();
      return;
    }
    const chunk = pos02.subarray(parsed.start, parsed.end + 1);
    res.writeHead(206, {
      "Content-Type": "application/vnd.auditum+zip",
      "Content-Range": `bytes ${parsed.start}-${parsed.end}/${pos02.byteLength}`,
      "Content-Length": String(chunk.byteLength),
      ETag: callNum === 1 ? '"etag-version-1"' : '"etag-version-2"',
    });
    res.end(chunk);
  });
  await new Promise<void>((r) => mutatingEtagServer.listen(0, "127.0.0.1", () => r()));
  const eAddr = mutatingEtagServer.address();
  assert.ok(eAddr && typeof eAddr === "object");
  try {
    const src = await createHttpRangeSource(`http://127.0.0.1:${eAddr.port}/pos02.auditum`);
    await assert.rejects(
      () => src.readRange(4500, pos02.byteLength),
      (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_ZIP,
    );
  } finally {
    mutatingEtagServer.close();
  }

  // HTTP 200 fallback larger than maxCachedBytes succeeds (dedicated fullBody)
  const fullServer = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "application/vnd.auditum+zip",
      "Content-Length": String(pos02.byteLength),
    });
    res.end(pos02);
  });
  await new Promise<void>((r) => fullServer.listen(0, "127.0.0.1", () => r()));
  const fAddr = fullServer.address();
  assert.ok(fAddr && typeof fAddr === "object");
  try {
    const sess = await openRemoteAuditumSession(`http://127.0.0.1:${fAddr.port}/pos02.auditum`, {
      maxCachedBytes: 1024,
    });
    assert.equal(sess.valid, true);
  } finally {
    fullServer.close();
  }

  // Coalesced window reads on large multi-entry archives pos-16 and pos-17 (<= 10 requests)
  // plus server edge cases (bad % encoding, symlink escape, 0-byte Range, huge end Range)
  const tmpDir = fs.mkdtempSync("/tmp/auditum-player-serve-");
  const outsideFile = path.join("/tmp", `auditum-outside-${Date.now()}.txt`);
  fs.writeFileSync(outsideFile, "secret");
  fs.symlinkSync(outsideFile, path.join(tmpDir, "escape.txt"));
  fs.writeFileSync(path.join(tmpDir, "empty.auditum"), new Uint8Array(0));

  const serveInst = createPlayerServer({ staticDir: tmpDir, vectorsRoot: VECTORS_DIR });
  await new Promise<void>((r) => serveInst.listen(0, "127.0.0.1", () => r()));
  const sAddr = serveInst.address();
  assert.ok(sAddr && typeof sAddr === "object");
  const sBase = `http://127.0.0.1:${sAddr.port}`;
  try {
    const p16 = await openRemoteAuditumSession(`${sBase}/vectors/pos-16-tail-boundary.auditum`);
    assert.equal(p16.valid, true);
    assert.ok(
      (p16.transport.rangeStats?.requestsIssued ?? 999) <= 10,
      `pos-16 should coalesce into <=10 requests, got ${p16.transport.rangeStats?.requestsIssued}`,
    );

    const p17 = await openRemoteAuditumSession(`${sBase}/vectors/pos-17-zip64-large-directory.auditum`);
    assert.equal(p17.valid, true);
    assert.ok(
      (p17.transport.rangeStats?.requestsIssued ?? 999) <= 10,
      `pos-17 should coalesce into <=10 requests, got ${p17.transport.rangeStats?.requestsIssued}`,
    );

    // Server emits strong ETag directly from file bytes (same-size/same-mtime replacement changes ETag!)
    const mutablePath = path.join(tmpDir, "mutable.bin");
    fs.writeFileSync(mutablePath, Buffer.from("AAAAAAAAAAAAAAAA"));
    const fixedTime = new Date("2026-12-28T12:00:00Z");
    fs.utimesSync(mutablePath, fixedTime, fixedTime);
    const r1 = await fetch(`${sBase}/mutable.bin`, { headers: { Range: "bytes=0-3" } });
    assert.equal(r1.status, 206);
    const etag1 = r1.headers.get("etag");
    assert.ok(etag1 && etag1.startsWith('"'));
    fs.writeFileSync(mutablePath, Buffer.from("BBBBBBBBBBBBBBBB"));
    fs.utimesSync(mutablePath, fixedTime, fixedTime);
    const r2 = await fetch(`${sBase}/mutable.bin`, {
      headers: { Range: "bytes=4-7", "If-Range": etag1 },
    });
    assert.equal(r2.status, 200, "Same-size same-mtime replacement must change ETag and break If-Range");
    assert.notEqual(r2.headers.get("etag"), etag1);

    // RFC 9110 §14.1.2 explicit end >= size clamps cleanly on valid start; start >= size is 416
    assert.deepEqual(parseHttpRangeHeader("bytes=0-984", 984), { start: 0, end: 983 });
    assert.deepEqual(parseHttpRangeHeader("bytes=984-990", 984), { invalid: true });

    // Malformed percent-encoding -> 400; symlink escape -> 404; 0-byte Range -> 416; huge end -> 416
    assert.equal((await fetch(`${sBase}/%ZZ`)).status, 400);
    assert.equal((await fetch(`${sBase}/escape.txt`)).status, 404);
    assert.equal((await fetch(`${sBase}/empty.auditum`, { headers: { Range: "bytes=-5" } })).status, 416);
    assert.deepEqual(parseHttpRangeHeader("bytes=0-999999999999999999999999", 100), { invalid: true });
    assert.deepEqual(parseHttpRangeHeader("bytes=-5", 0), { invalid: true });
  } finally {
    serveInst.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(outsideFile, { force: true });
  }

  // Probe rejects out-of-bounds Content-Range, mismatched 206 Content-Length, malformed 200 Content-Length
  const badProbeServer = http.createServer((req, res) => {
    if (req.url === "/overshoot") {
      const body = new Uint8Array(5000);
      res.writeHead(206, {
        "Content-Range": `bytes 0-4999/${body.byteLength}`,
        "Content-Length": String(body.byteLength),
      });
      res.end(body);
    } else if (req.url === "/bad-cl-206") {
      res.writeHead(206, {
        "Content-Range": "bytes 0-63/1000",
        "Content-Length": "12",
      });
      res.end(new Uint8Array(64));
    } else {
      res.writeHead(200, { "Content-Length": "not-a-number" });
      res.end("abc");
    }
  });
  await new Promise<void>((r) => badProbeServer.listen(0, "127.0.0.1", () => r()));
  const bpAddr = badProbeServer.address();
  assert.ok(bpAddr && typeof bpAddr === "object");
  try {
    await assert.rejects(() => createHttpRangeSource(`http://127.0.0.1:${bpAddr.port}/overshoot`), AuditumError);
    await assert.rejects(() => createHttpRangeSource(`http://127.0.0.1:${bpAddr.port}/bad-cl-206`), AuditumError);
    await assert.rejects(
      () =>
        createHttpRangeSource("https://archive.example.org/bad-cl.auditum", {
          fetchImpl: async () =>
            new Response(new Uint8Array(64), {
              status: 200,
              headers: { "Content-Length": "not-a-number" },
            }),
        }),
      AuditumError,
    );
  } finally {
    badProbeServer.close();
  }

  // Service worker cache cleanup only touches auditum-player-shell-* prefix
  const swText = fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/public/sw.js"), "utf8");
  assert.ok(swText.includes('const CACHE_PREFIX = "auditum-player-shell-";'));
  assert.ok(swText.includes("k.startsWith(CACHE_PREFIX)"));
});

test("§8 neutral fallback: timed dispute with prose suppression, annotation-only pruning, and ASCII governance refusals", async () => {
  // Minimal DOM harness to verify renderAbsenceMode output directly
  class FakeEl {
    tagName: string;
    className = "";
    dataset: Record<string, string> = {};
    style: Record<string, string> = {};
    hidden = false;
    value = "";
    type = "";
    children: FakeEl[] = [];
    private _text = "";
    constructor(tag: string) {
      this.tagName = tag.toUpperCase();
    }
    get firstChild(): FakeEl | null {
      return this.children[0] ?? null;
    }
    get textContent(): string {
      return this._text + this.children.map((c) => c.textContent).join("\n");
    }
    set textContent(v: string | null) {
      this._text = v ?? "";
      this.children = [];
    }
    appendChild(child: FakeEl): FakeEl {
      this.children.push(child);
      return child;
    }
    removeChild(child: FakeEl): FakeEl {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      return child;
    }
    setAttribute(): void {}
    removeAttribute(): void {}
    addEventListener(): void {}
    pause(): void {}
    load(): void {}
  }

  const ids = [
    "player-root",
    "status-pill",
    "projection-pill",
    "transport-pill",
    "specimen-title",
    "specimen-meta",
    "mode-bar",
    "stage",
    "file-input",
    "remote-form",
    "remote-url",
    "sample-tray",
    "drop-overlay",
  ];
  const byId = new Map<string, FakeEl>(ids.map((id) => [id, new FakeEl("div")]));
  const prevDoc = (globalThis as Record<string, unknown>).document;
  const prevWin = (globalThis as Record<string, unknown>).window;
  const prevNav = (globalThis as Record<string, unknown>).navigator;

  (globalThis as Record<string, unknown>).document = {
    readyState: "complete",
    getElementById: (id: string) => byId.get(id) ?? null,
    createElement: (tag: string) => new FakeEl(tag),
    createElementNS: (_ns: string, tag: string) => new FakeEl(tag),
    addEventListener: () => {},
  };
  const fakeWindow: Record<string, unknown> = {
    location: { protocol: "file:", hostname: "", href: "file:///index.html", search: "" },
    addEventListener: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
  };
  (globalThis as Record<string, unknown>).window = fakeWindow;
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });

  try {
    mountAuditumPlayer();
    const api = fakeWindow.__auditumPlayer as {
      openBytes(bytes: Uint8Array, name?: string): Promise<Awaited<ReturnType<typeof openAuditumSession>>>;
      setMode(mode: "audio" | "trajectory" | "inscription" | "absence"): void;
    };
    assert.ok(api);
    const stage = byId.get("stage")!;

    // 1. Timed dispute + prose suppression, empty media -> §8 fallback MUST compute AND render
    const enc1: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:00:00Z",
      subject: "Timed dispute with suppressed prose",
      media_refs: [],
    };
    const g1 = (await computeLayerId(enc1)).id;
    const govSuppress: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      parent_ids: [g1],
      created_at: "2026-12-28T12:00:01Z",
      subtype: "policy_ref",
      authority: "host:policy",
      content_included: false,
      policy_id: "privacy",
      policy_sha256: "d".repeat(64),
      rules_applied: ["no-untyped-prose"],
    };
    const supId = (await computeLayerId(govSuppress)).id;
    const timedDispute: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "dispute",
      parent_ids: [supId],
      created_at: "2026-12-28T12:00:02Z",
      actor: { type: "human", id: "reviewer-1", label: "Reviewer" },
      target_layer_ids: [g1],
      status: "open",
      subject: "Timing disagreement",
      time_range_ms: [320, 3890],
      note: "Observed window boundary differs across transcripts.",
    };
    const archive1 = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      layers: [enc1, govSuppress, timedDispute],
      media: [],
    });
    const sess1 = await api.openBytes(archive1, "timed-dispute-suppressed.auditum");
    assert.equal(sess1.valid, true);
    assert.equal(sess1.assurance, "complete");
    assert.equal(sess1.durationMs, 3890);
    assert.equal(sess1.proseSuppressed, true);
    assert.ok(sess1.absences.length > 0);
    assert.equal(sess1.emptyMediaFallback, EMPTY_MEDIA_NEUTRAL_FALLBACK);
    api.setMode("absence");
    assert.ok(
      stage.textContent.includes(EMPTY_MEDIA_NEUTRAL_FALLBACK),
      "Rendered absence mode must display §8 neutral fallback even with timed dispute + suppressed prose",
    );
    assert.ok(stage.textContent.includes("00:00.320–00:03.890"));
    assert.ok(stage.textContent.includes("Prose suppression active"));

    // 2. Annotation-only forgetting receipt, empty media -> §8 fallback MUST compute AND render
    const enc2: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:10:00Z",
      subject: "Annotation-only pruning",
      media_refs: [],
    };
    const g2 = (await computeLayerId(enc2)).id;
    const prunedAnn: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "annotation",
      parent_ids: [g2],
      created_at: "2026-12-28T12:10:01Z",
      annotation_type: "curatorial",
      target_layer_ids: [g2],
      title: "Temporary note",
      note: "Removed later",
    };
    const annId = (await computeLayerId(prunedAnn)).id;
    const forgettingOnlyAnn: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "forgetting",
      parent_ids: [annId],
      created_at: "2026-12-28T12:10:02Z",
      authority: "owner:steward",
      content_included: false,
      reason: "Annotation withdrawn by author",
      pruned_layer_ids: [annId],
      pruned_media_sha256: [],
      pruned_disclosure_ids: [],
    };
    const archive2 = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      layers: [enc2, forgettingOnlyAnn],
      media: [],
      allowPrunedParents: true,
    });
    const sess2 = await api.openBytes(archive2, "annotation-only-pruned.auditum");
    assert.equal(sess2.valid, true);
    assert.equal(sess2.assurance, "complete");
    assert.ok(sess2.absences.some((a) => a.category === "pruned_ancestor"));
    assert.equal(sess2.emptyMediaFallback, EMPTY_MEDIA_NEUTRAL_FALLBACK);
    api.setMode("absence");
    assert.ok(
      stage.textContent.includes(EMPTY_MEDIA_NEUTRAL_FALLBACK),
      "Rendered absence mode must display §8 neutral fallback when pruning removes only an annotation",
    );
    assert.ok(stage.textContent.includes("Pruned ancestor layer"));

    // 3. Empty media + two governance refusals (no encounter media_absence) -> no neutral fallback, ASCII layer-ID order
    const enc3: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T12:20:00Z",
      subject: "Dual governance refusal",
      media_refs: [],
    };
    const g3 = (await computeLayerId(enc3)).id;
    const refA: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      parent_ids: [g3],
      created_at: "2026-12-28T12:20:01Z",
      subtype: "refusal",
      authority: "host:policy-a",
      content_included: false,
      policy_sha256: "e".repeat(64),
      rules_applied: ["explicit-prior-consent"],
      absence_kind: "refused",
      attributed_to: "host:policy-a",
      reason: "First refusal",
    };
    const refB: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "governance",
      parent_ids: [g3],
      created_at: "2026-12-28T12:20:02Z",
      subtype: "refusal",
      authority: "host:policy-b",
      content_included: false,
      policy_sha256: "f".repeat(64),
      rules_applied: ["explicit-prior-consent"],
      absence_kind: "refused",
      attributed_to: "host:policy-b",
      reason: "Second refusal",
    };
    const idA = (await computeLayerId(refA)).id;
    const idB = (await computeLayerId(refB)).id;
    const expectedOrder = [idA, idB].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const archive3 = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      layers: [enc3, refB, refA],
      media: [],
    });
    const sess3 = await api.openBytes(archive3, "dual-refusal.auditum");
    assert.equal(sess3.valid, true);
    assert.equal(sess3.emptyMediaFallback, null);
    const refusalRefs = sess3.absences.filter((a) => a.category === "refusal").map((a) => a.targetRef);
    assert.deepEqual(refusalRefs, expectedOrder);
    api.setMode("absence");
    assert.equal(stage.textContent.includes(EMPTY_MEDIA_NEUTRAL_FALLBACK), false);
  } finally {
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>).document;
    else (globalThis as Record<string, unknown>).document = prevDoc;
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>).window;
    else (globalThis as Record<string, unknown>).window = prevWin;
    Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
  }
});

test("draft2 player regressions: claim permissions, abstention, modelPasses, MIME features, and absent collection cues", async () => {
  // A2 & A9: abstained/heard_allowed=false never invents observed; human mic != model; requested_model_id-only IS model pass
  const enc: AuditumLayer = {
    schema: "auditum.layer/1",
    kind: "encounter",
    parent_ids: [],
    created_at: "2026-12-28T15:00:00Z",
    subject: "Epistemic player regression",
    media_refs: [],
  };
  const gid = (await computeLayerId(enc)).id;
  const space = {
    model: "laion/larger_clap_general",
    revision: "ada0c23a36c4e8582805bb38fec3905903f18b41",
    preprocessing_sha256: "45c177e763967b5846c3335cde454610919ebe36de26740800d7541502ca4058",
    dimensions: 4,
    pooling: "projected L2",
    metric: "cosine" as const,
  };
  const built = await buildEmbeddingFeature([0.5, 0.5, 0.5, 0.5], space);
  const altPath = `features/sha256/${built.featureRef.sha256}.bin`;
  const refNoPath = { ...built.featureRef };
  delete refNoPath.path;

  const archive = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      // Human listener with microphone apparatus -> NOT a model pass
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:01Z",
        listener: { type: "human", id: "human:field-1", label: "Field listener" },
        time_basis: "unanchored",
        apparatus: { name: "DPA 4060 stereo pair" },
        tiers: [
          {
            name: "notes",
            events: [{ label: "Distant hum", basis: "inferred" }],
          },
        ],
      },
      // Model pass declaring ONLY requested_model_id, heard_allowed=false, telemetry abstained, no explicit basis
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:02Z",
        listener: { type: "model", id: "model:abstained" },
        time_basis: "unanchored",
        apparatus: { requested_model_id: "requested-clap-v1" },
        claim_permissions: { heard_allowed: false, measured_allowed: true },
        telemetry: { status: "abstained" },
        feature_refs: [
          refNoPath,
          { sha256: built.featureRef.sha256, mime: "application/x-raw-mirror", kind: "raw_mirror" },
        ],
        tiers: [
          {
            name: "pass",
            events: [{ label: "No claim emitted" }],
          },
        ],
      },
      // Empty-tier abstained observation -> undetermined, never observed
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:03Z",
        listener: { type: "model", id: "model:empty-abstained" },
        time_basis: "unanchored",
        claim_permissions: { heard_allowed: false },
        telemetry: { status: "abstained" },
        tiers: [],
      },
    ],
    media: [],
    artifacts: [
      { path: built.path, bytes: built.bytes, mediaType: "application/octet-stream", role: "feature" },
      { path: altPath, bytes: built.bytes, mediaType: "application/x-raw-mirror", role: "feature" },
    ],
  });

  const session = await openAuditumSession(archive);
  assert.equal(session.valid, true, JSON.stringify(session.errors));
  // A2: Zero fabricated "observed" count!
  assert.equal(session.basisCounts.observed, undefined);
  assert.equal(session.basisCounts.undetermined, 2);
  // A9: Human microphone excluded; requested_model_id-only model pass included cleanly
  assert.equal(session.modelPasses.length, 2);
  assert.equal(session.modelPasses.some((p) => p.actorName === "Field listener"), false);
  const reqPass = session.modelPasses.find((p) => p.requestedModelId === "requested-clap-v1");
  assert.ok(reqPass);
  assert.equal(reqPass.modelId, null);
  // A6: Embedding space assigned ONLY to MIME-matched .f32 artifact, not mirror .bin
  const f32Feat = session.features.find((f) => f.path === built.path);
  const binFeat = session.features.find((f) => f.path === altPath);
  assert.ok(f32Feat?.embeddingSpace);
  assert.equal(binFeat?.embeddingSpace, null);

  // A3: openAuditumCollection surfaces absent member cues separately and never as audible
  const gGone = `sha256:${"7".repeat(64)}` as const;
  const col: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "player-absent-score",
    collection_kind: "listening_score",
    missing_member_policy: "surface_absence",
    title: "Player absent score",
    created_at: "2026-12-28T15:00:00Z",
    members: [{ genesis_id: gGone, status: "unavailable", absence_reason: "Offline archive" }],
    score_tracks: [
      {
        track_id: "snd",
        kind: "sound",
        cues: [{ cue_id: "c1", start_ms: 0, end_ms: 2000, member_genesis_id: gGone }],
      },
    ],
  };
  const colSess = openAuditumCollection(col);
  assert.equal(colSess.presentMemberCount, 0);
  assert.equal(colSess.absentMemberCount, 1);
  const evalRes = colSess.evaluateAt(500);
  assert.equal(evalRes.audible_sound_cues.length, 0);
  assert.equal(evalRes.absent_sound_cues.length, 1);
  assert.equal(evalRes.absent_sound_cues[0]?.member_status, "unavailable");
  assert.equal(evalRes.absent_sound_cues[0]?.absence_reason, "Offline archive");

  // Finding 3: 8-dim int16 (16-byte) feature reports int16 slots and values, NOT float32
  const i16Bytes = new Uint8Array(16);
  const i16View = new DataView(i16Bytes.buffer);
  for (let i = 0; i < 8; i++) i16View.setInt16(i * 2, (i + 1) * 100, true);
  const i16Sha = await sha256Hex(i16Bytes);
  const i16Path = `features/sha256/${i16Sha}.bin`;
  const i16Arc = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:05Z",
        listener: { type: "model", id: "model:quantized" },
        time_basis: "unanchored",
        feature_refs: [
          {
            sha256: i16Sha,
            mime: "application/octet-stream",
            kind: "embedding",
            path: i16Path,
            dtype: "int16",
            embedding_space: { ...space, dimensions: 8 },
          },
        ],
        tiers: [],
      },
    ],
    media: [],
    artifacts: [{ path: i16Path, bytes: i16Bytes, mediaType: "application/octet-stream", role: "feature" }],
  });
  const i16Sess = await openAuditumSession(i16Arc);
  assert.equal(i16Sess.valid, true, JSON.stringify(i16Sess.errors));
  assert.equal(i16Sess.features.length, 1);
  assert.ok(i16Sess.features[0]!.summary.includes("8 int16 slots"));
  assert.equal(i16Sess.features[0]!.summary.includes("float32"), false);
  assert.deepEqual(i16Sess.features[0]!.numericPreview, [100, 200, 300, 400, 500, 600, 700, 800]);

  // Conflicting refs (int16 vs float32) to same 16-byte artifact suppress ambiguous preview order-independently
  const conflictArc = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:06Z",
        listener: { type: "model", id: "model:conflict" },
        time_basis: "unanchored",
        feature_refs: [
          {
            sha256: i16Sha,
            mime: "application/octet-stream",
            kind: "embedding",
            path: i16Path,
            dtype: "int16",
            embedding_space: { ...space, dimensions: 8 },
          },
          {
            sha256: i16Sha,
            mime: "application/octet-stream",
            kind: "raw_f32",
            path: i16Path,
            dtype: "float32",
          },
        ],
        tiers: [],
      },
    ],
    media: [],
    artifacts: [{ path: i16Path, bytes: i16Bytes, mediaType: "application/octet-stream", role: "feature" }],
  });
  const conflictSess = await openAuditumSession(conflictArc);
  assert.equal(conflictSess.valid, true);
  assert.equal(conflictSess.features[0]!.embeddingSpace, null);
  assert.deepEqual(conflictSess.features[0]!.numericPreview, []);
  assert.ok(conflictSess.features[0]!.summary.includes("multiple conflicting feature declarations"));

  // Explicit float32 preserves extreme finite values and exact slot positions ([1e9, 1e-6, -1e9, 0.75])
  const extF32 = await buildEmbeddingFeature([1e9, 1e-6, -1e9, 0.75], space);
  const extArc = await packAuditum({
    projection: "absent",
    layers: [
      enc,
      {
        schema: "auditum.layer/1",
        kind: "observation",
        parent_ids: [gid],
        created_at: "2026-12-28T15:00:07Z",
        listener: { type: "model", id: "model:extreme-f32" },
        time_basis: "unanchored",
        feature_refs: [extF32.featureRef],
        tiers: [],
      },
    ],
    media: [],
    artifacts: [{ path: extF32.path, bytes: extF32.bytes, mediaType: "application/octet-stream", role: "feature" }],
  });
  const extSess = await openAuditumSession(extArc);
  assert.equal(extSess.valid, true);
  assert.equal(extSess.features[0]!.numericPreview.length, 4);
  assert.equal(extSess.features[0]!.numericPreview[0], 1e9);
  assert.ok(Math.abs(extSess.features[0]!.numericPreview[1]! - 1e-6) < 1e-11);
  assert.equal(extSess.features[0]!.numericPreview[2], -1e9);
  assert.equal(extSess.features[0]!.numericPreview[3], 0.75);
});
