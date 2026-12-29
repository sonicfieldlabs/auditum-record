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
  buildAuditumEntries,
  buildEmbeddingFeature,
  canonicalizeJcs,
  compileListeningMarkdown,
  computeLayerId,
  decodeBase64Url,
  encodeBase64Url,
  generateEd25519KeyPair,
  locateMediaSlice,
  packAuditum,
  sha256Hex,
  signCollectionEd25519,
  writeZipArchive,
  type AuditumCollection,
  type AuditumLayer,
} from "@auditum/core";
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
import { buildApertureLanes, mountAuditumPlayer, SAMPLE_SPECIMENS } from "../src/ui.ts";
import { readWaveformPeaks } from "../src/waveform.ts";
import { createPlayerServer, parseHttpRangeHeader } from "../scripts/serve.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const PKG_DIR = path.resolve(__dirname, "..");
const VECTORS_DIR = path.join(REPO_ROOT, "conformance/vectors");
const DEMOS_DIR = path.join(REPO_ROOT, "demos");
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
  const forbidden = ["sonicfield", "sf3", "akm_", "earworm", "oida", "khipu", "akouo", "masa", "akousmata"];
  for (const rel of ["src", "public", "scripts"]) {
    const dir = path.join(PKG_DIR, rel);
    for (const entry of fs.readdirSync(dir, { recursive: true, encoding: "utf8" })) {
      const full = path.join(dir, entry);
      if (!fs.statSync(full).isFile()) {
        continue;
      }
      const text = fs.readFileSync(full, "utf8").toLowerCase();
      for (const token of forbidden) {
        assert.equal(text.includes(token), false, `Forbidden token ${token} in ${full}`);
      }
      if (/\.(ts|m?js|html)$/.test(entry)) {
        assert.equal(/\.\s*innerhtml\b/.test(text), false, `Forbidden .innerHTML usage in ${full}`);
        assert.equal(/\bouterhtml\b/.test(text), false, `Forbidden outerHTML usage in ${full}`);
        assert.equal(/\binsertadjacenthtml\b/.test(text), false, `Forbidden insertAdjacentHTML in ${full}`);
      }
    }
  }

  // Keep the exact root LICENSE and NOTICE, followed only by the player font credits.
  assert.deepEqual(
    fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/LICENSE")),
    fs.readFileSync(path.join(REPO_ROOT, "LICENSE")),
  );
  assert.equal(
    fs.readFileSync(path.join(PKG_DIR, "NOTICE"), "utf8"),
    fs.readFileSync(path.join(REPO_ROOT, "NOTICE"), "utf8") +
      "\nBricolage Grotesque (The Bricolage Grotesque Project Authors), SIL OFL 1.1.\n" +
      "Geist Mono (Vercel and basement.studio), SIL OFL 1.1.\n" +
      "See public/fonts/ for the copyright notices and full license texts.\n",
  );

  // PWA manifest JSON shape
  const manifest = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "packages/auditum-player/public/manifest.webmanifest"), "utf8"),
  ) as { theme_color: string; background_color: string; file_handlers?: Array<{ accept?: Record<string, string[]> }> };
  assert.equal(manifest.theme_color, "#f5f2ff");
  assert.equal(manifest.background_color, "#f5f2ff");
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
  assert.match(swText, /\.open\(CACHE_NAME\)\s*\.then\(\(cache\) => cache\.match\(req\)\)/);
  assert.doesNotMatch(swText, /caches\.match\(/);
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
    "theme-toggle",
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
    documentElement: new FakeEl("html"),
    querySelector: () => null,
    getElementById: (id: string) => byId.get(id) ?? null,
    createElement: (tag: string) => new FakeEl(tag),
    createElementNS: (_ns: string, tag: string) => new FakeEl(tag),
    addEventListener: () => {},
  };
  const fakeWindow: Record<string, unknown> = {
    get localStorage(): never { throw new Error("Storage blocked"); },
    location: { protocol: "file:", hostname: "", href: "file:///index.html", search: "" },
    addEventListener: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
  };
  (globalThis as Record<string, unknown>).window = fakeWindow;
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });

  try {
    mountAuditumPlayer();
    assert.equal(document.documentElement.dataset.theme, "light", "Blocked storage defaults to light");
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
  const colSess = await openAuditumCollection(col);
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

test("v1.0-draft3 showcase demos (demo-01..demo-05) surface modeFrame, policyConformance, multimodal features, and coded silence", async () => {
  const readDemo = (name: string) => new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, name)));

  // demo-01: bioacoustics dawn chorus — model vs human dispute, input_rendition resampling, redacted GPS
  const d1 = await openAuditumSession(readDemo("demo-01-bioacoustics-redacted.auditum"), {
    sourceName: "demo-01-bioacoustics-redacted.auditum",
  });
  assert.equal(d1.valid, true, JSON.stringify(d1.errors));
  assert.equal(d1.recommendedMode, "audio");
  assert.equal(d1.projection, "redacted");
  assert.equal(d1.tracks[0]?.playableLocal, true);
  assert.equal(d1.tracks[0]?.aligned64, true);
  assert.equal(d1.modelPasses.length, 2);
  const avianPass = d1.modelPasses.find((p) => p.modelId === "open-bioacoustics/aviannet-2.4");
  assert.ok(avianPass);
  assert.equal(avianPass.modeFrame?.family, "signal_material_machine");
  assert.equal(avianPass.modeFrame?.mode_id, "bioacoustic-classification");
  assert.equal(avianPass.modeFrame?.role, "primary");
  assert.equal(avianPass.modeFrame?.causal_situation, "acousmatic_contextual");
  assert.equal(avianPass.sonicRegister, "electroacoustic_mediated");
  assert.equal(avianPass.evidenceLevel, "model_inferred");
  assert.equal(avianPass.claimPermissions?.heard_allowed, false);
  assert.equal(avianPass.inputRendition?.sample_rate_hz, 16000);
  assert.ok(d1.disputes.length === 1);
  assert.ok(d1.absences.some((a) => a.category === "stripped_disclosure"));
  const d1Lanes = buildApertureLanes(d1.apertures.filter((c) => c.tStartMs !== null), d1.durationMs);
  assert.ok(d1Lanes.length >= 3, `Expected >=3 distinct lanes on demo-01, got ${d1Lanes.length}`);

  // demo-02: multi-mode acoulogy — [120, 48] uint8 spectral_tensor + 8B/frame binary_code + ear_swarm
  const d2 = await openAuditumSession(readDemo("demo-02-multi-mode-acoulogy.auditum"), {
    sourceName: "demo-02-multi-mode-acoulogy.auditum",
  });
  assert.equal(d2.valid, true, JSON.stringify(d2.errors));
  assert.equal(d2.recommendedMode, "audio");
  assert.equal(d2.modelPasses.length, 3);
  assert.equal(d2.features.length, 2);
  const specFeat = d2.features.find((f) => f.representationClass === "spectral_tensor");
  const binFeat = d2.features.find((f) => f.representationClass === "binary_code");
  assert.ok(specFeat);
  assert.equal(specFeat.reconstructability, "low_res_spectral");
  assert.deepEqual(specFeat.tensor?.shape, [120, 48]);
  assert.equal(specFeat.spectral?.transform, "mel");
  assert.ok(specFeat.spectralHeatmap && specFeat.spectralHeatmap.timeCols > 0 && specFeat.spectralHeatmap.freqRows > 0);
  assert.ok(binFeat);
  assert.equal(binFeat.reconstructability, "non_invertible_summary");
  assert.equal(binFeat.binaryCode?.grammar_id, "auditum.demo.frame-state/1");
  assert.equal(binFeat.binaryCode?.record_stride_bytes, 8);
  assert.ok(d2.extensions.some((e) => e.namespace === "auditum.acoulogy/1"));

  // demo-03: CLAP 512d embedding — non_invertible_summary + canonical embedding_space
  const d3 = await openAuditumSession(readDemo("demo-03-clap-embedding-kinship.auditum"), {
    sourceName: "demo-03-clap-embedding-kinship.auditum",
  });
  assert.equal(d3.valid, true, JSON.stringify(d3.errors));
  assert.equal(d3.features.length, 1);
  const emb = d3.features[0]!;
  assert.equal(emb.representationClass, "embedding");
  assert.equal(emb.reconstructability, "non_invertible_summary");
  assert.equal(emb.embeddingSpace?.model, "laion/clap-htsat-unfused");
  assert.equal(emb.embeddingSpace?.dimensions, 512);
  assert.equal(emb.embeddingSpace?.metric, "cosine");
  assert.equal(emb.embeddingSpace?.pooling, "mean_l2");
  assert.equal(emb.numericPreview.length, 64);

  // demo-04: signed policy & custody chain — 5 Ed25519 sigs (with signed public media_release), Mode B conformant, media_sample cues
  const d4 = await openAuditumSession(readDemo("demo-04-signed-policy-custody.auditum"), {
    sourceName: "demo-04-signed-policy-custody.auditum",
  });
  assert.equal(d4.valid, true, JSON.stringify(d4.errors));
  assert.equal(d4.signatures.filter((s) => s.valid).length, 5);
  assert.equal(d4.currentSnapshot, true);
  assert.equal(d4.policyConformance?.status, "conformant");
  assert.equal(d4.policyConformance?.checked_policies[0]?.policy_id, "custody:calibration-showcase-v1");
  assert.ok(d4.apertures.some((c) => c.label.includes("1000 Hz alignment pip") && c.tStartMs !== null));
  assert.ok(d4.modelPasses[0]?.orientationSha256);

  // demo-05: playing absence & coded silence — Mode A external policy unverified offline, conformant with quiet-hours.listening.md
  const d5Bytes = readDemo("demo-05-playing-absence-refusal.auditum");
  const d5 = await openAuditumSession(d5Bytes, {
    sourceName: "demo-05-playing-absence-refusal.auditum",
  });
  assert.equal(d5.valid, true, JSON.stringify(d5.errors));
  assert.equal(d5.recommendedMode, "absence");
  assert.equal(d5.tracks.length, 0);
  assert.equal(d5.routeDecisions.length, 1);
  assert.equal(d5.routeDecisions[0]?.gate, "pre_capture_privacy_gate");
  assert.equal(d5.routeDecisions[0]?.outcome, "refuse");
  assert.equal(d5.routeDecisions[0]?.isCodedSilence, true);
  assert.ok(d5.absences.some((a) => a.category === "coded_silence"));
  assert.equal(d5.policyConformance?.status, "unverified_external_policy");

  const quietHoursMd = fs.readFileSync(path.join(DEMOS_DIR, "quiet-hours.listening.md"), "utf8");
  const d5Verified = await openAuditumSession(d5Bytes, {
    sourceName: "demo-05-playing-absence-refusal.auditum",
    policies: [quietHoursMd],
  });
  assert.equal(d5Verified.valid, true, JSON.stringify(d5Verified.errors));
  assert.equal(d5Verified.policyConformance?.status, "conformant");
});

test("waveform uses per-frame PCM peaks and skips malformed, compressed or oversized media", async () => {
  const bytes = Buffer.alloc(52);
  bytes.write("RIFF");
  bytes.writeUInt32LE(44, 4);
  bytes.write("WAVEfmt ", 8);
  bytes.writeUInt32LE(16, 16);
  bytes.writeUInt16LE(1, 20);
  bytes.writeUInt16LE(2, 22);
  bytes.writeUInt32LE(44100, 24);
  bytes.writeUInt32LE(176400, 28);
  bytes.writeUInt16LE(4, 32);
  bytes.writeUInt16LE(16, 34);
  bytes.write("data", 36);
  bytes.writeUInt32LE(8, 40);
  bytes.writeInt16LE(-32768, 46);
  bytes.writeInt16LE(16384, 48);
  assert.deepEqual(await readWaveformPeaks(new Blob([bytes])), Float32Array.of(1, 0.5));
  assert.equal(await readWaveformPeaks(new Blob([bytes.subarray(0, 51)])), null);
  bytes.writeUInt16LE(7, 20);
  assert.equal(await readWaveformPeaks(new Blob([bytes])), null);
  bytes.writeUInt16LE(1, 20);
  bytes.writeUInt32LE(0xffffffff, 40);
  assert.equal(await readWaveformPeaks(new Blob([bytes])), null);
  const large = { size: 9 * 1024 * 1024, arrayBuffer: () => assert.fail("read oversized blob") };
  assert.equal(await readWaveformPeaks(large as Blob), null);
});

test("UI renders draft3 modelPasses, policyConformance, multimodal features, multi-lane apertures, and Tier 2 collections", async () => {
  class RichFakeEl {
    tagName: string;
    className = "";
    dataset: Record<string, string> = {};
    style: Record<string, string> = {};
    attrs: Record<string, string> = {};
    hidden = false;
    value = "";
    type = "";
    min = "";
    max = "";
    step = "";
    title = "";
    controls = false;
    preload = "";
    src = "";
    playbackRate = 1;
    currentTime = 0;
    duration = 10;
    href = "";
    download = "";
    children: RichFakeEl[] = [];
    listeners = new Map<string, Array<(ev?: unknown) => void>>();
    private _text = "";
    classList = {
      toggle: (cls: string, force?: boolean) => {
        const set = new Set(this.className.split(/\s+/).filter(Boolean));
        const add = force === undefined ? !set.has(cls) : force;
        if (add) set.add(cls);
        else set.delete(cls);
        this.className = [...set].join(" ");
      },
      add: (cls: string) => {
        const set = new Set(this.className.split(/\s+/).filter(Boolean));
        set.add(cls);
        this.className = [...set].join(" ");
      },
      contains: (cls: string) => this.className.split(/\s+/).includes(cls),
    };
    constructor(tag: string) {
      this.tagName = tag.toUpperCase();
    }
    get firstChild(): RichFakeEl | null {
      return this.children[0] ?? null;
    }
    get textContent(): string {
      return this._text + this.children.map((c) => c.textContent).join("\n");
    }
    set textContent(v: string | null) {
      this._text = v ?? "";
      this.children = [];
    }
    appendChild(child: RichFakeEl): RichFakeEl {
      this.children.push(child);
      return child;
    }
    removeChild(child: RichFakeEl): RichFakeEl {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      return child;
    }
    setAttribute(k: string, v: string): void {
      this.attrs[k] = v;
      if (k === "class") this.className = v;
    }
    removeAttribute(k: string): void {
      delete this.attrs[k];
    }
    addEventListener(type: string, fn: (ev?: unknown) => void): void {
      const list = this.listeners.get(type) ?? [];
      list.push(fn);
      this.listeners.set(type, list);
    }
    click(): void {
      for (const fn of this.listeners.get("click") ?? []) fn({});
    }
    pause(): void {}
    load(): void {}
    play(): Promise<void> {
      return Promise.resolve();
    }
    findAllByClass(cls: string): RichFakeEl[] {
      const out: RichFakeEl[] = [];
      if (this.className.split(/\s+/).includes(cls)) out.push(this);
      for (const child of this.children) out.push(...child.findAllByClass(cls));
      return out;
    }
  }

  const ids = [
    "player-root",
    "theme-toggle",
    "status-pill",
    "policy-pill",
    "projection-pill",
    "transport-pill",
    "specimen-title",
    "specimen-meta",
    "banner-actions",
    "mode-bar",
    "stage",
    "file-input",
    "remote-form",
    "remote-url",
    "sample-tray",
    "drop-overlay",
  ];
  const byId = new Map<string, RichFakeEl>(ids.map((id) => [id, new RichFakeEl("div")]));
  const html = new RichFakeEl("html");
  const themeColor = new RichFakeEl("meta");
  const storage = new Map([["auditum-player-theme", "dark"]]);
  const prevDoc = (globalThis as Record<string, unknown>).document;
  const prevWin = (globalThis as Record<string, unknown>).window;
  const prevNav = (globalThis as Record<string, unknown>).navigator;

  (globalThis as Record<string, unknown>).document = {
    readyState: "complete",
    documentElement: html,
    querySelector: (selector: string) => selector === 'meta[name="theme-color"]' ? themeColor : null,
    getElementById: (id: string) => byId.get(id) ?? null,
    createElement: (tag: string) => new RichFakeEl(tag),
    createElementNS: (_ns: string, tag: string) => new RichFakeEl(tag),
    addEventListener: () => {},
  };
  const fakeWindow: Record<string, unknown> = {
    localStorage: {
      getItem: (key: string) => storage.get(key),
      setItem: (key: string, value: string) => storage.set(key, value),
    },
    location: {
      protocol: "https:",
      hostname: "localhost",
      href: "https://localhost/auditum-record/",
      search: "",
    },
    addEventListener: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 1,
  };
  (globalThis as Record<string, unknown>).window = fakeWindow;
  Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });

  try {
    mountAuditumPlayer();
    const api = fakeWindow.__auditumPlayer!;
    assert.ok(api);
    const stage = byId.get("stage")!;
    const policyPill = byId.get("policy-pill")!;
    const sampleTray = byId.get("sample-tray")!;
    const bannerActions = byId.get("banner-actions")!;
    const toggle = byId.get("theme-toggle")!;
    assert.equal(html.dataset.theme, "dark", "Saved dark preference survives remount");
    assert.equal(themeColor.attrs.content, "#050606");
    toggle.click();
    assert.equal(html.dataset.theme, "light");
    assert.equal(themeColor.attrs.content, "#f5f2ff");
    assert.equal(storage.get("auditum-player-theme"), "light");
    assert.equal(toggle.attrs["aria-label"], "Switch to dark theme");
    toggle.click();
    assert.equal(html.dataset.theme, "dark");
    assert.equal(themeColor.attrs.content, "#050606");
    assert.equal(storage.get("auditum-player-theme"), "dark");
    assert.equal(toggle.attrs["aria-label"], "Switch to light theme");

    // Showcase tray renders all 7 relative ./demos/... items (5 archives + 2 collections)
    const chips = sampleTray.findAllByClass("sample-chip");
    assert.equal(chips.length, 7);
    assert.equal(SAMPLE_SPECIMENS.every((s) => s.path.startsWith("./demos/")), true);

    // 1. demo-01: multi-lane apertures in Mode 01 + modelPasses / modeFrame / inputRendition / heard_allowed=false in Mode 02
    const d1Bytes = new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, "demo-01-bioacoustics-redacted.auditum")));
    await api.openBytes(d1Bytes, "demo-01-bioacoustics-redacted.auditum");
    assert.ok(bannerActions.textContent.includes("Download AUDITUM.md"));
    const lanes = stage.findAllByClass("aperture-lane");
    assert.ok(lanes.length >= 3, `Mode 01 must render >=3 horizontal aperture lanes, got ${lanes.length}`);
    fakeWindow.localStorage = { setItem() { throw new Error("Storage blocked"); } };
    toggle.click();
    assert.equal(html.dataset.theme, "light");
    assert.equal(themeColor.attrs.content, "#f5f2ff");
    assert.equal(stage.findAllByClass("aperture-lane")[0], lanes[0]);
    api.setMode("trajectory");
    const dagNodes = stage.findAllByClass("dag-node");
    assert.equal(dagNodes[1]?.attrs.tabindex, "0");
    dagNodes[1]!.click();
    assert.equal(dagNodes[0]?.attrs["aria-pressed"], "false");
    assert.equal(dagNodes[1]?.attrs["aria-pressed"], "true");
    assert.equal(stage.findAllByClass("dag-node")[1], dagNodes[1]);
    assert.ok(stage.textContent.includes("Model & Listening Passes (2)"));
    assert.ok(stage.textContent.includes("signal_material_machine"));
    assert.ok(stage.textContent.includes("heard_allowed: false"));
    assert.ok(stage.textContent.includes("16000 Hz"));
    assert.ok(stage.textContent.includes("resample_22050_to_16000hz"));

    // 2. demo-02 & demo-03: spectral_tensor + spectrogram + binary_code + embeddingSpace + reconstructability in Mode 03
    const d2Bytes = new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, "demo-02-multi-mode-acoulogy.auditum")));
    await api.openBytes(d2Bytes, "demo-02-multi-mode-acoulogy.auditum");
    api.setMode("inscription");
    assert.ok(stage.textContent.includes("spectral_tensor"));
    assert.ok(stage.textContent.includes("low_res_spectral"));
    assert.ok(stage.textContent.includes("[120, 48]"));
    assert.ok(stage.textContent.includes("binary_code"));
    assert.ok(stage.textContent.includes("auditum.demo.frame-state/1"));
    assert.ok(stage.textContent.includes("8 bytes/frame (120 records)"));
    assert.ok(stage.textContent.includes("onset_flag"));
    assert.ok(stage.findAllByClass("spectrogram-svg").length === 1);

    const d3Bytes = new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, "demo-03-clap-embedding-kinship.auditum")));
    await api.openBytes(d3Bytes, "demo-03-clap-embedding-kinship.auditum");
    api.setMode("inscription");
    assert.ok(stage.textContent.includes("laion/clap-htsat-unfused"));
    assert.ok(stage.textContent.includes("512d · metric cosine · pooling mean_l2"));
    assert.ok(stage.textContent.includes("non_invertible_summary"));

    // 3. demo-04: policyConformance pill + Mode 02 policy card + Ed25519 timestamps + orientationSha256
    const d4Bytes = new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, "demo-04-signed-policy-custody.auditum")));
    await api.openBytes(d4Bytes, "demo-04-signed-policy-custody.auditum");
    assert.equal(policyPill.hidden, false);
    assert.ok(policyPill.textContent.includes("POLICY CONFORMANT (1)"));
    assert.equal(policyPill.dataset.tone, "signed");
    api.setMode("trajectory");
    assert.ok(stage.textContent.includes("custody:calibration-showcase-v1"));
    assert.ok(stage.textContent.includes("rfc3161"));
    assert.ok(stage.textContent.includes("orientation:"));

    // 4. demo-05: coded silence route_decision in Mode 04 + external policy pill
    const d5Bytes = new Uint8Array(fs.readFileSync(path.join(DEMOS_DIR, "demo-05-playing-absence-refusal.auditum")));
    await api.openBytes(d5Bytes, "demo-05-playing-absence-refusal.auditum");
    assert.equal(policyPill.hidden, false);
    assert.ok(policyPill.textContent.includes("POLICY UNVERIFIED (1 EXTERNAL)"));
    assert.equal(policyPill.dataset.tone, "warn");
    assert.ok(stage.textContent.includes("pre_capture_privacy_gate"));
    assert.ok(stage.textContent.includes("sovereign -> coded-silence"));

    // 4b. Audit #1: POLICY PARTIAL (1 verified Mode B + 1 unverified external policy_ref) NEVER shows green conformant!
    const polModeB = await compileListeningMarkdown(
      '```auditum-policy-v1\n{"policy_id":"ui:mode-b","constraints":{"redaction_policy":{"allowed_projections":["full"]}}}\n```\n',
    );
    const polExtUnv = await compileListeningMarkdown(
      '```auditum-policy-v1\n{"policy_id":"ui:external-unverified","constraints":{}}\n```\n',
    );
    const encPartial: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T16:10:00Z",
      subject: "Partial policy UI specimen",
      media_refs: [],
    };
    const gPartial = (await computeLayerId(encPartial)).id;
    const discModeB = {
      schema: "auditum.disclosure/1" as const,
      audience: "research",
      category: "policy_constraints" as const,
      payload: polModeB.policy as unknown as Record<string, unknown>,
    };
    const discModeBSha = await sha256Hex(new TextEncoder().encode(canonicalizeJcs(discModeB)));
    const partialArc = await packAuditum({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        encPartial,
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "policy_ref",
          parent_ids: [gPartial],
          created_at: "2026-12-28T16:10:01Z",
          authority: "steward",
          policy_id: polModeB.policy_id,
          policy_sha256: polModeB.source_document_sha256,
          policy_profile_sha256: polModeB.policy_profile_sha256,
          disclosures: [`sha256:${discModeBSha}`],
          content_included: false,
        },
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "policy_ref",
          parent_ids: [gPartial],
          created_at: "2026-12-28T16:10:02Z",
          authority: "steward",
          policy_id: polExtUnv.policy_id,
          policy_sha256: polExtUnv.source_document_sha256,
          policy_profile_sha256: polExtUnv.policy_profile_sha256,
          content_included: false,
        },
      ],
      disclosures: [discModeB],
    });
    const partialSess = await api.openBytes(partialArc, "partial-policy.auditum");
    assert.equal(partialSess.valid, true);
    assert.equal(partialSess.policyConformance?.status, "partial");
    assert.equal(policyPill.hidden, false);
    assert.ok(policyPill.textContent.includes("POLICY PARTIAL (1 CHECKED · 1 UNVERIFIED)"));
    assert.equal(policyPill.dataset.tone, "warn");
    assert.equal(policyPill.textContent.includes("CONFORMANT"), false);
    api.setMode("trajectory");
    assert.ok(stage.findAllByClass("status-partial").length === 1);

    // 4c. Audit #1: POLICY VIOLATION renders red error badge when a policy is violated!
    const polViol = await compileListeningMarkdown(
      '```auditum-policy-v1\n{"policy_id":"ui:strict-absent","constraints":{"redaction_policy":{"allowed_projections":["absent"]}}}\n```\n',
    );
    const discViol = {
      schema: "auditum.disclosure/1" as const,
      audience: "research",
      category: "policy_constraints" as const,
      payload: polViol.policy as unknown as Record<string, unknown>,
    };
    const discViolSha = await sha256Hex(new TextEncoder().encode(canonicalizeJcs(discViol)));
    const violBuilt = await buildAuditumEntries({
      projection: "full",
      profiles: ["auditum.governance/1"],
      media: [],
      layers: [
        encPartial,
        {
          schema: "auditum.layer/1",
          kind: "governance",
          subtype: "policy_ref",
          parent_ids: [gPartial],
          created_at: "2026-12-28T16:10:01Z",
          authority: "steward",
          policy_id: polViol.policy_id,
          policy_sha256: polViol.source_document_sha256,
          policy_profile_sha256: polViol.policy_profile_sha256,
          disclosures: [`sha256:${discViolSha}`],
          content_included: false,
        },
      ],
      disclosures: [discViol],
    });
    const violZip = await writeZipArchive(
      [...violBuilt.entries.entries()].map(([p, data]) => ({ path: p, data })),
    );
    const violSess = await api.openBytes(violZip, "violated-policy.auditum");
    assert.equal(violSess.valid, false);
    assert.equal(violSess.policyConformance?.status, "non_conformant");
    assert.equal(policyPill.hidden, false);
    assert.ok(policyPill.textContent.includes("POLICY VIOLATION (1)"));
    assert.equal(policyPill.dataset.tone, "error");

    // 5. Model substitution alert renders when requested_model_id !== model_id
    const encSub: AuditumLayer = {
      schema: "auditum.layer/1",
      kind: "encounter",
      parent_ids: [],
      created_at: "2026-12-28T16:00:00Z",
      subject: "Model substitution test",
      media_refs: [],
    };
    const gSub = (await computeLayerId(encSub)).id;
    const subArc = await packAuditum({
      projection: "absent",
      layers: [
        encSub,
        {
          schema: "auditum.layer/1",
          kind: "observation",
          parent_ids: [gSub],
          created_at: "2026-12-28T16:00:01Z",
          listener: { type: "model", id: "model:router" },
          time_basis: "unanchored",
          apparatus: {
            requested_model_id: "whisper-large-v3",
            model_id: "whisper-small-fallback",
          },
          claim_permissions: { heard_allowed: false },
          telemetry: { status: "complete", latency_ms: 42, input_tokens: 120, output_tokens: 18 },
          tiers: [],
        },
      ],
      media: [],
    });
    await api.openBytes(subArc, "sub.auditum");
    api.setMode("trajectory");
    assert.ok(stage.textContent.includes("MODEL SUBSTITUTED"));
    assert.ok(stage.textContent.includes("whisper-large-v3"));
    assert.ok(stage.textContent.includes("whisper-small-fallback"));
    assert.ok(stage.textContent.includes("tokens: 120 in / 18 out"));

    // 6. Prose suppression hides Download AUDITUM.md button
    await api.openBytes(readVector("pos-12-markdown-suppressed.auditum"), "pos-12.auditum");
    assert.equal(bannerActions.textContent.includes("Download AUDITUM.md"), false);

    // 7. demo-06 listening_score: interactive score scrubber + coded silence suppression + honest absence
    const col06Doc = JSON.parse(
      fs.readFileSync(path.join(DEMOS_DIR, "demo-06-listening-score.collection.json"), "utf8"),
    ) as unknown;
    const col06 = await api.openCollection(col06Doc, "demo-06-listening-score.collection.json");
    assert.equal(col06.collectionKind, "listening_score");
    assert.equal(byId.get("specimen-title")!.textContent, col06.title.replaceAll(" \u2014 ", " · "));
    assert.equal(api.getState().title, (col06Doc as AuditumCollection).title);
    assert.equal(col06.durationMs, 34500);
    assert.equal(col06.presentMemberCount, 4);
    assert.equal(col06.absentMemberCount, 1);
    assert.equal(col06.statusCounts.withheld, 1);
    assert.equal(api.getState().isCollection, true);
    assert.equal(api.getState().collectionKind, "listening_score");
    api.setScoreTime(11500);
    assert.ok(stage.textContent.includes("CODED SILENCE ACTIVE · OVERLAPPING SOUND CUES SUPPRESSED"));
    assert.ok(stage.textContent.includes("cue-metallic-acoulogy"));
    api.setScoreTime(28500);
    assert.ok(stage.textContent.includes("HONEST ABSENCE ACTIVE (WITHHELD)"));
    assert.ok(stage.textContent.includes("cue-withheld-interlude"));

    // 8. demo-07 session_weave: moves timeline + cross-encounter ties + forgotten/withheld honest absence badges
    const col07Doc = JSON.parse(
      fs.readFileSync(path.join(DEMOS_DIR, "demo-07-session-weave.collection.json"), "utf8"),
    ) as unknown;
    const col07 = await api.openCollection(col07Doc, "demo-07-session-weave.collection.json");
    assert.equal(col07.collectionKind, "session_weave");
    assert.equal(col07.members.length, 7);
    assert.equal(col07.statusCounts.present, 5);
    assert.equal(col07.statusCounts.forgotten, 1);
    assert.equal(col07.statusCounts.withheld, 1);
    assert.equal(col07.moves.length, 6);
    assert.equal(col07.ties.length, 4);
    assert.ok(stage.textContent.includes("Session Weave Moves (6)"));
    assert.ok(stage.textContent.includes("Cross-Encounter Ties (4)"));
    assert.ok(stage.textContent.includes("methodological_contrast"));
    assert.ok(stage.textContent.includes("absence_lineage"));
    assert.ok(stage.textContent.includes("forgotten: 1"));
    assert.ok(stage.textContent.includes("withheld: 1"));
    assert.ok(stage.textContent.includes("REFUSE"));

    // 9. Remote URL specimen load highlights active sample-chip and reveals Copy ?src= link button
    const liveServer = createPlayerServer({
      staticDir: path.join(PKG_DIR, "dist/web"),
      vectorsRoot: VECTORS_DIR,
      demosRoot: DEMOS_DIR,
    });
    await new Promise<void>((r) => liveServer.listen(0, "127.0.0.1", () => r()));
    const lAddr = liveServer.address();
    assert.ok(lAddr && typeof lAddr === "object");
    try {
      const demo06Url = `http://127.0.0.1:${lAddr.port}/demos/demo-06-listening-score.collection.json`;
      await api.openRemote(demo06Url, "demo-06-listening-score.collection.json");
      const activeChip = chips.find((c) => c.dataset.specimenId === "demo-06");
      assert.ok(activeChip?.classList.contains("is-active"));
      assert.ok(bannerActions.textContent.includes("Copy ?src= link"));
    } finally {
      liveServer.close();
    }
  } finally {
    if (prevDoc === undefined) delete (globalThis as Record<string, unknown>).document;
    else (globalThis as Record<string, unknown>).document = prevDoc;
    if (prevWin === undefined) delete (globalThis as Record<string, unknown>).window;
    else (globalThis as Record<string, unknown>).window = prevWin;
    Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true });
  }
});

test("dist/web static subpath bundle, importmap decoupling, sw.js v5, and live /demos/ HTTP 206 Range serving", async () => {
  const webDir = path.join(PKG_DIR, "dist/web");
  assert.ok(
    fs.existsSync(path.join(webDir, "index.html")),
    "Missing dist/web/index.html — run `npm run build` before `npm test`",
  );

  // 1. Package decoupling: built JS and source TS use "@auditum/core", zero "../../auditum-ts"
  for (const rel of ["dist/engine.js", "dist/range-reader.js", "dist/index.js", "src/engine.ts", "src/range-reader.ts"]) {
    const content = fs.readFileSync(path.join(PKG_DIR, rel), "utf8");
    assert.equal(content.includes("auditum-ts"), false, `Unexpected monorepo relative import in ${rel}`);
  }

  // 2. index.html has browser importmap + relative ./dist/ui.js (zero leading /)
  const indexHtml = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
  assert.ok(indexHtml.includes('"@auditum/core": "./vendor/auditum-core/index.js"'));
  assert.ok(indexHtml.includes('src="./dist/ui.js"'));
  assert.ok(indexHtml.includes('data-theme="light"'));
  assert.ok(indexHtml.includes('<meta name="theme-color" content="#f5f2ff">'));
  assert.ok(indexHtml.includes('id="theme-toggle"'));
  assert.equal(indexHtml.includes('"/vectors/'), false);

  // 3. ui.js uses ./demos/... relative paths and ZERO leading /vectors/
  const uiJs = fs.readFileSync(path.join(webDir, "dist/ui.js"), "utf8");
  assert.ok(uiJs.includes("./demos/demo-01-bioacoustics-redacted.auditum"));
  assert.ok(uiJs.includes("./demos/demo-06-listening-score.collection.json"));
  assert.ok(uiJs.includes("./demos/demo-07-session-weave.collection.json"));
  assert.equal(uiJs.includes("/vectors/"), false, "Built dist/web/dist/ui.js must contain zero leading /vectors/ paths");

  // 4. Every offline shell asset exists in dist/web/.
  const swJs = fs.readFileSync(path.join(webDir, "sw.js"), "utf8");
  assert.ok(swJs.includes('const CACHE_NAME = "auditum-player-v5";'));
  const m = /const SHELL_ASSETS = (\[[\s\S]*?\]);/.exec(swJs);
  assert.ok(m, "SHELL_ASSETS array missing in dist/web/sw.js");
  const assets = JSON.parse(m[1]!) as string[];
  assert.ok(assets.includes("./dist/ui.js"));
  assert.ok(assets.includes("./dist/waveform.js"));
  assert.ok(assets.includes("./vendor/auditum-core/index.js"));
  assert.equal(assets.some((url) => url.startsWith("./demos/")), false);
  const css = fs.readFileSync(path.join(webDir, "styles.css"), "utf8");
  assert.doesNotMatch(css, /@import|https?:\/\//i);
  for (const font of [
    "bricolage-grotesque.woff2",
    "bricolage-grotesque-latin-ext.woff2",
    "geist-mono.woff2",
    "bricolage-grotesque-LICENSE.txt",
    "geist-mono-LICENSE.txt",
  ]) {
    assert.ok(assets.includes(`./fonts/${font}`), `Missing offline font asset: ${font}`);
    if (font.endsWith(".woff2")) assert.ok(css.includes(`./fonts/${font}`));
    assert.deepEqual(
      fs.readFileSync(path.join(webDir, "fonts", font)),
      fs.readFileSync(path.join(PKG_DIR, "public/fonts", font)),
    );
  }
  for (const rel of assets) {
    if (rel === "./") continue;
    const diskPath = path.join(webDir, rel.slice(2));
    assert.ok(fs.existsSync(diskPath), `Missing offline shell asset on disk: ${rel}`);
  }

  // 5. All 5 showcase .auditum + 2 .collection.json + index + policy exist in dist/web/demos/
  for (const name of [
    "demo-01-bioacoustics-redacted.auditum",
    "demo-02-multi-mode-acoulogy.auditum",
    "demo-03-clap-embedding-kinship.auditum",
    "demo-04-signed-policy-custody.auditum",
    "demo-05-playing-absence-refusal.auditum",
    "demo-06-listening-score.collection.json",
    "demo-07-session-weave.collection.json",
    "demos-index.json",
    "quiet-hours.listening.md",
  ]) {
    assert.ok(fs.existsSync(path.join(webDir, "demos", name)), `Missing dist/web/demos/${name}`);
  }

  // 6. Serve dist/web/ over HTTP and verify subpath assets, vendor core, and Range-loaded demos
  const server = createPlayerServer({ staticDir: webDir, vectorsRoot: VECTORS_DIR, demosRoot: DEMOS_DIR });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const vendorRes = await fetch(`${baseUrl}/vendor/auditum-core/index.js`);
    assert.equal(vendorRes.status, 200);
    const fontRes = await fetch(`${baseUrl}/fonts/geist-mono.woff2`);
    assert.equal(fontRes.headers.get("Content-Type"), "font/woff2");
    const colRes = await fetch(`${baseUrl}/demos/demo-06-listening-score.collection.json`);
    assert.equal(colRes.status, 200);
    const colSess = await openAuditumCollection(await colRes.json());
    assert.equal(colSess.collectionKind, "listening_score");

    const remoteDemo04 = await openRemoteAuditumSession(`${baseUrl}/demos/demo-04-signed-policy-custody.auditum`);
    assert.equal(remoteDemo04.valid, true);
    assert.equal(remoteDemo04.transport.sourceKind, "http-range");
    assert.equal(remoteDemo04.signatures.filter((s) => s.valid).length, 5);
    assert.equal(remoteDemo04.policyConformance?.status, "conformant");
  } finally {
    server.close();
  }
});

test("openAuditumCollection cryptographically verifies detached Ed25519 collection signatures", async () => {
  const kp = await generateEd25519KeyPair();
  const memberGid = `sha256:${"3".repeat(64)}` as const;
  const baseCol: AuditumCollection = {
    schema: "auditum.collection/1",
    collection_id: "player-ed25519-check",
    collection_kind: "listening_score",
    title: "Signed listening score",
    created_at: "2026-12-28T15:00:00Z",
    members: [{ genesis_id: memberGid, head_ids: [memberGid] }],
  };
  const { collection: signedCol } = await signCollectionEd25519(baseCol, kp.privateKey, kp.publicKey);
  const okSess = await openAuditumCollection(signedCol);
  assert.equal(okSess.collectionId, "player-ed25519-check");

  // Tamper signature bytes while keeping target_layer_id digest completely intact
  const rawSig = decodeBase64Url(signedCol.signature!.signature);
  rawSig[0] = (rawSig[0] ?? 0) ^ 0xff;
  const tamperedCol: AuditumCollection = {
    ...signedCol,
    signature: { ...signedCol.signature!, signature: encodeBase64Url(rawSig) },
  };
  await assert.rejects(
    () => openAuditumCollection(tamperedCol),
    (err: unknown) => err instanceof AuditumError && err.code === AUDITUM_ERRORS.INVALID_SIGNATURE,
  );
});
