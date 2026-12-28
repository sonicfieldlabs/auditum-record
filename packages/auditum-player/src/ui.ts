/**
 * Browser / PWA UI controller for the four-mode Auditum Record player.
 *
 * Security invariant: all untrusted text from `.auditum` archives is rendered
 * strictly via `textContent` / DOM element creation (zero `innerHTML`).
 */

import {
  getActiveCuesAtTime,
  getCuesForTrack,
  getPlayableMediaBlob,
  openAuditumSession,
  openRemoteAuditumSession,
  type ApertureCue,
  type DagNodeModel,
  type PlayerMode,
  type PlayerSession,
} from "./engine.ts";

interface LaunchParamsLike {
  readonly files?: ReadonlyArray<{ getFile(): Promise<File> }>;
}

interface LaunchQueueLike {
  setConsumer(consumer: (params: LaunchParamsLike) => void | Promise<void>): void;
}

declare global {
  interface Window {
    launchQueue?: LaunchQueueLike;
    __auditumPlayer?: {
      openRemote(url: string, label?: string): Promise<PlayerSession>;
      openBytes(bytes: Uint8Array, name?: string): Promise<PlayerSession>;
      setMode(mode: PlayerMode): void;
      getState(): {
        mode: PlayerMode;
        valid: boolean | null;
        title: string;
        recommendedMode: PlayerMode | null;
        trackCount: number;
        dagNodeCount: number;
        featureCount: number;
        absenceCount: number;
        signatureCount: number;
        transportKind: string | null;
      };
    };
  }
}

const SVG_NS = "http://www.w3.org/2000/svg";

const SAMPLE_SPECIMENS: ReadonlyArray<{ id: string; label: string; file: string; hint: string }> = [
  { id: "pos-01", label: "01 Bare Tier 0", file: "pos-01-minimal-tier0-bare.auditum", hint: "984 B" },
  { id: "pos-02", label: "02 Bioacoustics", file: "pos-02-bioacoustics-audiomoth-birdnet-redacted.auditum", hint: "64B WAV + Birds" },
  { id: "pos-03", label: "03 Withheld Speech", file: "pos-03-whisper-asr-redacted-speech.auditum", hint: "Withheld Speech" },
  { id: "pos-04", label: "04 Refusal", file: "pos-04-decision-only-refusal.auditum", hint: "Playing Absence" },
  { id: "pos-05", label: "05 Non-Audio", file: "pos-05-non-audio-inscription.auditum", hint: "Features" },
  { id: "pos-06", label: "06 Plural Fork", file: "pos-06-plural-disagreement-fork.auditum", hint: "Disputes + Thin" },
  { id: "pos-07", label: "07 Pruned", file: "pos-07-pruned-ancestor-forgetting.auditum", hint: "Tombstone" },
  { id: "pos-08", label: "08 Signed Chain", file: "pos-08-ed25519-signed-chain.auditum", hint: "Ed25519 + WAV" },
  { id: "pos-12", label: "12 Suppressed MD", file: "pos-12-markdown-suppressed.auditum", hint: "Prose Suppressed" },
];

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {},
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

function clear(node: Element): void {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function formatMs(ms: number): string {
  const safe = Math.max(0, Math.round(ms));
  const totalSec = Math.floor(safe / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  const millis = safe % 1000;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${String(millis).padStart(3, "0")}`;
}

function formatBytes(n: number | null): string {
  if (n === null) {
    return "n/a";
  }
  if (n < 1024) {
    return `${n} B`;
  }
  if (n < 1024 * 1024) {
    return `${(n / 1024).toFixed(1)} KiB`;
  }
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export function mountAuditumPlayer(): void {
  const root = document.getElementById("player-root");
  if (!root) {
    return;
  }

  let session: PlayerSession | null = null;
  let activeMode: PlayerMode = "audio";
  let selectedDagNodeId: string | null = null;
  let selectedTrackId: string | null = null;
  let activeAperture: ApertureCue | null = null;
  let loopAperture = false;
  let currentObjectUrl: string | null = null;
  let audioEl: HTMLAudioElement | null = null;
  let currentTimeMs = 0;
  let absencePlaying = false;
  let absenceTimerId: number | null = null;
  let absenceLastTick = 0;
  let loadGeneration = 0;

  const statusPill = document.getElementById("status-pill")!;
  const projectionPill = document.getElementById("projection-pill")!;
  const transportPill = document.getElementById("transport-pill")!;
  const specimenTitle = document.getElementById("specimen-title")!;
  const specimenMeta = document.getElementById("specimen-meta")!;
  const modeBar = document.getElementById("mode-bar")!;
  const stage = document.getElementById("stage")!;
  const fileInput = document.getElementById("file-input") as HTMLInputElement;
  const remoteForm = document.getElementById("remote-form") as HTMLFormElement;
  const remoteInput = document.getElementById("remote-url") as HTMLInputElement;
  const sampleTray = document.getElementById("sample-tray")!;
  const dropOverlay = document.getElementById("drop-overlay")!;

  function revokeMediaUrl(): void {
    if (currentObjectUrl) {
      URL.revokeObjectURL(currentObjectUrl);
      currentObjectUrl = null;
    }
    if (audioEl) {
      audioEl.pause();
      audioEl.removeAttribute("src");
      audioEl.load();
      audioEl = null;
    }
  }

  function stopAbsenceClock(): void {
    absencePlaying = false;
    if (absenceTimerId !== null) {
      window.clearInterval(absenceTimerId);
      absenceTimerId = null;
    }
  }

  function switchMode(nextMode: PlayerMode): void {
    if (activeMode !== nextMode) {
      if (activeMode === "audio") {
        revokeMediaUrl();
      }
      if (activeMode === "absence") {
        stopAbsenceClock();
      }
      activeMode = nextMode;
    }
    renderModeBar();
    void renderStage();
  }

  function setStatus(label: string, tone: "idle" | "ok" | "signed" | "warn" | "error"): void {
    statusPill.textContent = label;
    statusPill.dataset.tone = tone;
  }

  async function loadSession(next: PlayerSession): Promise<void> {
    revokeMediaUrl();
    stopAbsenceClock();
    session = next;
    activeMode = next.recommendedMode;
    selectedDagNodeId = next.genesisId;
    selectedTrackId = next.tracks.find((t) => t.playableLocal)?.id ?? next.tracks[0]?.id ?? null;
    activeAperture = null;
    loopAperture = false;
    currentTimeMs = 0;

    renderHeader();
    renderModeBar();
    await renderStage();
  }

  function renderHeader(): void {
    if (!session) {
      setStatus("AWAITING ARCHIVE", "idle");
      projectionPill.textContent = "—";
      transportPill.textContent = "OFFLINE READY";
      specimenTitle.textContent = "Auditum Record Instrument";
      specimenMeta.textContent = "Drop a .auditum archive, pick a local file, or inspect a remote Range URL.";
      return;
    }

    if (!session.valid) {
      setStatus("VERIFICATION FAILED", "error");
    } else if (session.signatures.some((s) => s.valid)) {
      const count = session.signatures.filter((s) => s.valid).length;
      setStatus(`ED25519 VERIFIED (${count})`, "signed");
    } else if (session.pruningState === "declared_pruned") {
      setStatus("VERIFIED · PRUNED", "warn");
    } else {
      setStatus("VERIFIED · SHA-256", "ok");
    }

    projectionPill.textContent = session.projection ? `PROJECTION: ${session.projection.toUpperCase()}` : "UNVERIFIED";

    const t = session.transport;
    if (t.rangeStats && t.sourceKind === "http-range") {
      transportPill.textContent = `HTTP 206 RANGE · ${t.rangeStats.requestsIssued} req · ${formatBytes(t.rangeStats.bytesTransferred)} / ${formatBytes(t.totalBytes)}`;
    } else if (t.sourceKind === "file") {
      transportPill.textContent = `LOCAL FILE.SLICE · ${formatBytes(t.totalBytes)}`;
    } else {
      transportPill.textContent = `${t.sourceKind.toUpperCase()} · ${formatBytes(t.totalBytes)}`;
    }

    specimenTitle.textContent = session.title;
    const parts: string[] = [];
    if (session.genesisId) {
      parts.push(`genesis ${session.genesisId.slice(0, 19)}…`);
    }
    if (session.headIds.length > 0) {
      parts.push(`${session.headIds.length} head${session.headIds.length === 1 ? "" : "s"}`);
    }
    if (session.createdAt) {
      parts.push(session.createdAt);
    }
    if (session.profiles.length > 0) {
      parts.push(`profiles: ${session.profiles.join(", ")}`);
    }
    specimenMeta.textContent = parts.join("  ·  ") || t.sourceName;
  }

  function renderModeBar(): void {
    clear(modeBar);
    const defs: ReadonlyArray<{ mode: PlayerMode; num: string; label: string; count: string }> = [
      {
        mode: "audio",
        num: "01",
        label: "Audio & Apertures",
        count: session ? `${session.tracks.filter((t) => t.playableLocal).length}/${session.tracks.length}` : "0",
      },
      {
        mode: "trajectory",
        num: "02",
        label: "Listening Trajectory",
        count: session ? `${session.dagNodes.length}` : "0",
      },
      {
        mode: "inscription",
        num: "03",
        label: "Trans-Register",
        count: session ? `${session.features.length + session.extensions.length}` : "0",
      },
      {
        mode: "absence",
        num: "04",
        label: "Playing Absence",
        count: session ? `${session.absences.length}` : "0",
      },
    ];

    for (const def of defs) {
      const btn = el("button", `mode-tab${activeMode === def.mode ? " is-active" : ""}`);
      btn.type = "button";
      btn.dataset.mode = def.mode;
      btn.setAttribute("aria-pressed", String(activeMode === def.mode));
      btn.appendChild(el("span", "mode-num", def.num));
      btn.appendChild(el("span", "mode-label", def.label));
      btn.appendChild(el("span", "mode-count", def.count));
      btn.addEventListener("click", () => {
        switchMode(def.mode);
      });
      modeBar.appendChild(btn);
    }
  }

  function renderEmptyLanding(): void {
    clear(stage);
    const panel = el("section", "landing-panel");
    const hero = el("div", "landing-hero");
    hero.appendChild(el("p", "eyebrow", "AUDITUM/1 · STANDALONE LISTENING INSTRUMENT"));
    hero.appendChild(
      el(
        "h2",
        "landing-heading",
        "Play, read, inspect, and witness absence inside any .auditum archive.",
      ),
    );
    hero.appendChild(
      el(
        "p",
        "landing-copy",
        "Runs entirely in your browser with zero dependencies and zero WASM. Local archives stream zero-copy via File.slice(); remote archives inspect and play over HTTP 206 Range requests.",
      ),
    );

    const grid = el("div", "mode-preview-grid");
    const cards: ReadonlyArray<[string, string, string]> = [
      ["01 · Audio & Apertures", "Zero-copy STORED media slices", "Seek and loop time-bounded observations with 64-byte alignment and SHA-256 verification."],
      ["02 · Listening Trajectory", "Merkle DAG & plural heads", "Inspect genesis, disputes, forks, Ed25519 signatures, disclosures, and canonical AUDITUM.md."],
      ["03 · Trans-Register", "Non-audio & feature artifacts", "Read feature vectors with sparklines, capture apparatus, claim bases, and extension profiles."],
      ["04 · Playing Absence", "Honest silence & refusals", "Witness pre-capture refusals, withheld speech, ephemeral slots, and forgetting tombstones."],
    ];
    for (const [title, sub, desc] of cards) {
      const c = el("article", "preview-card");
      c.appendChild(el("h3", "preview-title", title));
      c.appendChild(el("p", "preview-sub", sub));
      c.appendChild(el("p", "preview-desc", desc));
      grid.appendChild(c);
    }

    panel.appendChild(hero);
    panel.appendChild(grid);
    stage.appendChild(panel);
  }

  async function renderAudioMode(s: PlayerSession): Promise<void> {
    clear(stage);
    const grid = el("div", "mode-grid audio-layout");

    const deck = el("section", "panel audio-deck");
    deck.appendChild(el("h2", "panel-title", "01 · Audio & Aperture Deck"));

    const playableTracks = s.tracks.filter((t) => t.playableLocal);
    const currentTrack =
      playableTracks.find((t) => t.id === selectedTrackId) ?? playableTracks[0] ?? null;

    if (!currentTrack) {
      const notice = el("div", "absence-callout");
      notice.appendChild(
        el("h3", "callout-title", "No locally embedded audio in this archive"),
      );
      notice.appendChild(
        el(
          "p",
          "callout-body",
          s.emptyMediaFallback ??
            (s.tracks.length === 0
              ? "This archive declares zero audio tracks (see 04 · Playing Absence for attributed reasons)."
              : "Every declared media slot is withheld, ephemeral, absent, or external. External resolver URIs are never fetched automatically without explicit review."),
        ),
      );
      if (s.tracks.length > 0) {
        const list = el("ul", "inert-track-list");
        for (const t of s.tracks) {
          const item = el("li", "inert-track-item");
          item.appendChild(el("strong", undefined, `${t.id} (${t.status})`));
          item.appendChild(
            el(
              "span",
              "mono-muted",
              ` · ${t.mime}${t.absenceKind ? ` · ${t.absenceKind}` : ""}${t.resolvers.length ? ` · ${t.resolvers.join(", ")}` : ""}`,
            ),
          );
          list.appendChild(item);
        }
        notice.appendChild(list);
      }
      const actions = el("div", "callout-actions");
      const toAbsence = el("button", "btn btn-accent", "Open 04 · Playing Absence");
      toAbsence.type = "button";
      toAbsence.addEventListener("click", () => {
        switchMode("absence");
      });
      const toInscription = el("button", "btn", "Open 03 · Trans-Register");
      toInscription.type = "button";
      toInscription.addEventListener("click", () => {
        switchMode("inscription");
      });
      actions.appendChild(toAbsence);
      actions.appendChild(toInscription);
      notice.appendChild(actions);
      deck.appendChild(notice);
      grid.appendChild(deck);
      stage.appendChild(grid);
      return;
    }

    if (playableTracks.length > 1) {
      const switcher = el("div", "track-switcher");
      for (const track of playableTracks) {
        const b = el("button", `chip-btn${track.id === currentTrack.id ? " is-active" : ""}`, `${track.id} (${track.mime})`);
        b.type = "button";
        b.addEventListener("click", () => {
          selectedTrackId = track.id;
          activeAperture = null;
          loopAperture = false;
          void renderStage();
        });
        switcher.appendChild(b);
      }
      deck.appendChild(switcher);
    }

    const blob = await getPlayableMediaBlob(s, currentTrack.id);
    if (session !== s || activeMode !== "audio") {
      return;
    }
    revokeMediaUrl();
    currentObjectUrl = URL.createObjectURL(blob);

    const playerShell = el("div", "transport-shell");
    audioEl = el("audio", "native-audio");
    audioEl.controls = true;
    audioEl.preload = "metadata";
    audioEl.src = currentObjectUrl;

    const timeReadout = el("div", "time-readout mono", `00:00.0 / ${formatMs(currentTrack.durationMs ?? s.durationMs)}`);
    const controlsRow = el("div", "controls-row");
    const rateLabel = el("label", "rate-label", "Rate ");
    const rateSelect = el("select", "rate-select");
    for (const r of ["0.5", "0.75", "1", "1.25", "1.5", "2"]) {
      const opt = el("option", undefined, `${r}×`);
      opt.value = r;
      if (r === "1") {
        opt.selected = true;
      }
      rateSelect.appendChild(opt);
    }
    rateSelect.addEventListener("change", () => {
      if (audioEl) {
        audioEl.playbackRate = Number(rateSelect.value);
      }
    });
    rateLabel.appendChild(rateSelect);

    const loopBtn = el(
      "button",
      `chip-btn${loopAperture ? " is-active" : ""}`,
      `Loop active aperture: ${loopAperture ? "ON" : "OFF"}`,
    );
    loopBtn.type = "button";
    loopBtn.addEventListener("click", () => {
      loopAperture = !loopAperture;
      loopBtn.classList.toggle("is-active", loopAperture);
      loopBtn.textContent = `Loop active aperture: ${loopAperture ? "ON" : "OFF"}`;
    });

    controlsRow.appendChild(timeReadout);
    controlsRow.appendChild(rateLabel);
    controlsRow.appendChild(loopBtn);
    playerShell.appendChild(audioEl);
    playerShell.appendChild(controlsRow);
    deck.appendChild(playerShell);

    // Interactive acoustic aperture timeline bar
    const timelineWrap = el("div", "aperture-timeline");
    const durMs = Math.max(1, currentTrack.durationMs ?? s.durationMs ?? 1000);
    const playheadBar = el("div", "timeline-playhead");
    timelineWrap.appendChild(playheadBar);

    const trackCues = getCuesForTrack(s, currentTrack.id);
    const timedCues = trackCues.filter((c) => c.tStartMs !== null);
    for (const cue of timedCues) {
      const start = cue.tStartMs ?? 0;
      const end = cue.tEndMs ?? Math.min(durMs, start + Math.max(200, durMs * 0.06));
      const leftPct = Math.max(0, Math.min(98, (start / durMs) * 100));
      const widthPct = Math.max(2, Math.min(100 - leftPct, ((end - start) / durMs) * 100));
      const seg = el("button", `aperture-seg basis-${cue.basis}`);
      seg.type = "button";
      seg.style.left = `${leftPct}%`;
      seg.style.width = `${widthPct}%`;
      seg.title = `${cue.label} (${formatMs(start)}–${formatMs(end)})`;
      seg.appendChild(el("span", "seg-label", cue.label));
      seg.addEventListener("click", () => {
        activeAperture = cue;
        if (audioEl) {
          audioEl.currentTime = start / 1000;
          void audioEl.play().catch(() => {});
        }
      });
      timelineWrap.appendChild(seg);
    }
    deck.appendChild(timelineWrap);

    // Live active cue banner
    const liveCueBox = el("div", "live-cue-box");
    liveCueBox.appendChild(el("span", "eyebrow", "ACTIVE APERTURE"));
    const liveCueText = el("p", "live-cue-text", "Select an aperture segment or play audio to synchronize observations.");
    liveCueBox.appendChild(liveCueText);
    deck.appendChild(liveCueBox);

    audioEl.addEventListener("timeupdate", () => {
      if (!audioEl) {
        return;
      }
      currentTimeMs = audioEl.currentTime * 1000;
      const total = Number.isFinite(audioEl.duration) && audioEl.duration > 0 ? audioEl.duration * 1000 : durMs;
      timeReadout.textContent = `${formatMs(currentTimeMs)} / ${formatMs(total)}`;
      playheadBar.style.left = `${Math.max(0, Math.min(100, (currentTimeMs / Math.max(1, total)) * 100))}%`;

      if (loopAperture && activeAperture && activeAperture.tStartMs !== null && activeAperture.tEndMs !== null) {
        if (currentTimeMs >= activeAperture.tEndMs) {
          audioEl.currentTime = activeAperture.tStartMs / 1000;
        }
      }

      const active = getActiveCuesAtTime(s, currentTimeMs, currentTrack.id);
      if (active.length > 0) {
        liveCueText.textContent = active.map((c) => `${c.label} (${c.basis} · ${c.actorName})`).join("  |  ");
      } else {
        liveCueText.textContent = "No timed observation cue at current playhead.";
      }
    });

    // Byte-level media provenance card
    const prov = el("dl", "kv-grid mono");
    const metaPairs: ReadonlyArray<[string, string]> = [
      ["Media ID", currentTrack.id],
      ["MIME", currentTrack.mime],
      ["Path", currentTrack.path ?? "—"],
      ["Byte Slice", currentTrack.slice ? `${currentTrack.slice.dataStart}..${currentTrack.slice.dataEnd} (${formatBytes(currentTrack.byteLength)})` : "—"],
      ["64-Byte Aligned", currentTrack.aligned64 === null ? "—" : currentTrack.aligned64 ? "YES (zero-copy SIMD/slice ready)" : "NO"],
      ["Sample Rate / Ch", `${currentTrack.sampleRateHz ? `${currentTrack.sampleRateHz} Hz` : "—"} / ${currentTrack.channels ?? "—"}`],
      ["Release Declarations", currentTrack.releaseDeclarationSummary],
      ["SHA-256", currentTrack.sha256 ? `${currentTrack.sha256.slice(0, 24)}…` : "—"],
    ];
    for (const [k, v] of metaPairs) {
      prov.appendChild(el("dt", undefined, k));
      prov.appendChild(el("dd", undefined, v));
    }
    deck.appendChild(prov);

    // Right rail: timed aperture list scoped to the selected track
    const side = el("aside", "panel cue-rail");
    side.appendChild(el("h2", "panel-title", `Listening Apertures (${trackCues.length})`));
    const cueList = el("ul", "cue-list");
    for (const cue of trackCues) {
      const li = el("li", `cue-item basis-${cue.basis}`);
      const head = el("div", "cue-head");
      head.appendChild(el("strong", undefined, cue.label));
      const badge = el("span", "cue-badge", cue.tStartMs !== null ? `${formatMs(cue.tStartMs)}${cue.tEndMs !== null ? `–${formatMs(cue.tEndMs)}` : ""}` : cue.basis);
      head.appendChild(badge);
      li.appendChild(head);
      li.appendChild(el("p", "cue-detail", `${cue.actorName} (${cue.actorType}) · ${cue.detail}`));
      if (cue.tStartMs !== null) {
        li.classList.add("is-seekable");
        li.addEventListener("click", () => {
          activeAperture = cue;
          if (audioEl) {
            audioEl.currentTime = (cue.tStartMs ?? 0) / 1000;
            void audioEl.play().catch(() => {});
          }
        });
      }
      cueList.appendChild(li);
    }
    side.appendChild(cueList);

    grid.appendChild(deck);
    grid.appendChild(side);
    stage.appendChild(grid);
  }

  function renderDagSvg(nodes: readonly DagNodeModel[], onSelect: (node: DagNodeModel) => void): SVGSVGElement {
    const colW = 196;
    const rowH = 86;
    const padX = 24;
    const padY = 24;
    const maxDepth = nodes.reduce((m, n) => Math.max(m, n.depth), 0);
    const maxLane = nodes.reduce((m, n) => Math.max(m, n.lane), 0);
    const width = Math.max(380, (maxDepth + 1) * colW + padX * 2);
    const height = Math.max(150, (maxLane + 1) * rowH + padY * 2);

    const svg = svgEl("svg", {
      class: "dag-svg",
      viewBox: `0 0 ${width} ${height}`,
      role: "img",
      "aria-label": "Merkle DAG layer graph",
    });

    const pos = new Map<string, { x: number; y: number }>();
    for (const n of nodes) {
      pos.set(n.id, { x: padX + n.depth * colW, y: padY + n.lane * rowH });
    }

    // Draw parent edges first
    for (const n of nodes) {
      const to = pos.get(n.id);
      if (!to) {
        continue;
      }
      for (const pid of n.parentIds) {
        const from = pos.get(pid);
        if (!from) {
          continue;
        }
        const x1 = from.x + 152;
        const y1 = from.y + 28;
        const x2 = to.x;
        const y2 = to.y + 28;
        const midX = (x1 + x2) / 2;
        const path = svgEl("path", {
          d: `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
          class: `dag-edge${n.kind === "dispute" ? " is-dispute" : ""}`,
        });
        svg.appendChild(path);
      }
    }

    for (const n of nodes) {
      const p = pos.get(n.id)!;
      const g = svgEl("g", {
        class: `dag-node kind-${n.kind}${n.isHead ? " is-head" : ""}${n.isGenesis ? " is-genesis" : ""}${n.isPruned ? " is-pruned" : ""}${n.id === selectedDagNodeId ? " is-selected" : ""}`,
        transform: `translate(${p.x}, ${p.y})`,
      });
      g.appendChild(
        svgEl("rect", {
          width: 152,
          height: 56,
          rx: 6,
          class: "dag-box",
        }),
      );
      const tKind = svgEl("text", { x: 10, y: 19, class: "dag-kind" });
      tKind.textContent = `${n.kind.toUpperCase()}${n.isHead ? " ★" : ""}${n.signatureStatus === "verified" ? " ✓" : ""}`;
      g.appendChild(tKind);

      const tId = svgEl("text", { x: 10, y: 36, class: "dag-id" });
      tId.textContent = n.shortId;
      g.appendChild(tId);

      const tSub = svgEl("text", { x: 10, y: 49, class: "dag-sub" });
      tSub.textContent = n.actorName.slice(0, 20);
      g.appendChild(tSub);

      g.addEventListener("click", () => onSelect(n));
      svg.appendChild(g);
    }

    return svg;
  }

  function renderTrajectoryMode(s: PlayerSession): void {
    clear(stage);
    const layout = el("div", "mode-grid trajectory-layout");

    const left = el("section", "panel");
    left.appendChild(
      el(
        "h2",
        "panel-title",
        `02 · Merkle DAG (${s.dagNodes.length} node${s.dagNodes.length === 1 ? "" : "s"}, ${s.headIds.length} head${s.headIds.length === 1 ? "" : "s"})`,
      ),
    );

    const dagWrap = el("div", "dag-scroll");
    const inspector = el("div", "node-inspector");

    function updateInspector(node: DagNodeModel | undefined): void {
      clear(inspector);
      if (!node) {
        inspector.appendChild(el("p", "mono-muted", "Click any node in the DAG to inspect its canonical layer JSON."));
        return;
      }
      inspector.appendChild(el("h3", "inspector-title", `${node.kind} · ${node.id}`));
      inspector.appendChild(
        el(
          "p",
          "inspector-summary",
          `${node.summary}  ·  signature: ${node.signatureStatus}${node.signerLabel ? ` (${node.signerLabel})` : ""}`,
        ),
      );
      if (node.layer) {
        const pre = el("pre", "json-pre mono", JSON.stringify(node.layer, null, 2));
        inspector.appendChild(pre);
      } else {
        inspector.appendChild(el("p", "mono-muted", "Pruned ancestor layer bytes are intentionally absent from this archive."));
      }
    }

    const svg = renderDagSvg(s.dagNodes, (clicked) => {
      selectedDagNodeId = clicked.id;
      renderTrajectoryMode(s);
    });
    dagWrap.appendChild(svg);
    left.appendChild(dagWrap);

    if (s.disputes.length > 0) {
      const dispBox = el("div", "dispute-strip");
      dispBox.appendChild(el("h3", "sub-title", `Plural Disputes (${s.disputes.length})`));
      for (const d of s.disputes) {
        const card = el("div", "dispute-card");
        card.appendChild(el("strong", undefined, `${d.status.toUpperCase()} · ${d.actorName}`));
        card.appendChild(el("p", undefined, d.summary));
        if (d.resolutionNote) {
          card.appendChild(el("p", "mono-muted", `Resolution: ${d.resolutionNote}`));
        }
        dispBox.appendChild(card);
      }
      left.appendChild(dispBox);
    }

    updateInspector(s.dagNodes.find((n) => n.id === selectedDagNodeId) ?? s.dagNodes[0]);
    left.appendChild(inspector);

    const right = el("aside", "panel");
    right.appendChild(
      el(
        "h2",
        "panel-title",
        `Canonical AUDITUM.md${s.proseSuppressed ? " (Prose Suppressed)" : ""}`,
      ),
    );
    right.appendChild(el("pre", "markdown-pre mono", s.markdown || "(No summary rendered)"));

    if (s.disclosures.length > 0) {
      right.appendChild(el("h3", "sub-title", `Isolated Disclosures (${s.disclosures.length})`));
      for (const disc of s.disclosures) {
        const card = el("div", "disclosure-card");
        card.appendChild(el("strong", undefined, disc.summary));
        card.appendChild(el("pre", "json-pre mono", JSON.stringify(disc.payload, null, 2)));
        right.appendChild(card);
      }
    }

    if (s.signatures.length > 0) {
      right.appendChild(el("h3", "sub-title", `Ed25519 Detached Signatures (${s.signatures.length})`));
      for (const sig of s.signatures) {
        const card = el("div", `sig-card${sig.valid ? " is-valid" : " is-invalid"}`);
        card.appendChild(
          el(
            "strong",
            undefined,
            `${sig.valid ? "VALID" : "INVALID"} · ${sig.signature.signer_label ?? sig.signature.key_fingerprint.slice(0, 16)}`,
          ),
        );
        card.appendChild(
          el(
            "p",
            "mono-muted",
            `target ${sig.signature.target_layer_id.slice(0, 19)}… · purpose ${sig.signature.purpose ?? "unspecified"} · ${sig.signature.signed_at}`,
          ),
        );
        right.appendChild(card);
      }
    }

    layout.appendChild(left);
    layout.appendChild(right);
    stage.appendChild(layout);
  }

  function renderSparkline(values: readonly number[]): SVGSVGElement {
    const w = 260;
    const h = 48;
    const svg = svgEl("svg", { class: "sparkline-svg", viewBox: `0 0 ${w} ${h}` });
    const min = Math.min(...values);
    const max = Math.max(...values);
    const span = max - min || 1;
    const pts = values
      .map((v, i) => {
        const x = (i / Math.max(1, values.length - 1)) * (w - 8) + 4;
        const y = h - 6 - ((v - min) / span) * (h - 12);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
    svg.appendChild(svgEl("polyline", { points: pts, class: "sparkline-line" }));
    return svg;
  }

  function renderInscriptionMode(s: PlayerSession): void {
    clear(stage);
    const layout = el("div", "mode-grid inscription-layout");

    const left = el("section", "panel");
    left.appendChild(el("h2", "panel-title", `03 · Feature Artifacts & Non-Audio Inscriptions (${s.features.length})`));

    if (s.features.length === 0) {
      left.appendChild(
        el("p", "mono-muted", "No separate features/ artifacts are packed in this archive."),
      );
    } else {
      for (const feat of s.features) {
        const card = el("article", "feature-card");
        card.appendChild(el("h3", "feature-title", `${feat.path}${feat.kind ? ` (${feat.kind})` : ""}`));
        card.appendChild(
          el("p", "mono-muted", `${feat.summary} · ${formatBytes(feat.byteLength)} · sha256:${feat.sha256.slice(0, 16)}…`),
        );
        if (feat.numericPreview.length >= 4) {
          card.appendChild(renderSparkline(feat.numericPreview));
        }
        if (feat.parsedJson !== null) {
          card.appendChild(el("pre", "json-pre mono", JSON.stringify(feat.parsedJson, null, 2)));
        }
        left.appendChild(card);
      }
    }

    if (s.extensions.length > 0) {
      left.appendChild(el("h3", "sub-title", `Profile Extensions (${s.extensions.length})`));
      for (const ext of s.extensions) {
        const card = el("article", "feature-card");
        card.appendChild(el("strong", "mono", `${ext.namespace} @ ${ext.layerId.slice(0, 19)}…`));
        card.appendChild(el("pre", "json-pre mono", JSON.stringify(ext.payload, null, 2)));
        left.appendChild(card);
      }
    }

    const right = el("aside", "panel");
    right.appendChild(el("h2", "panel-title", "Apparatus, Environment & Claim Bases"));

    const basisEntries = Object.entries(s.basisCounts);
    if (basisEntries.length > 0) {
      const total = basisEntries.reduce((sum, [, c]) => sum + c, 0) || 1;
      const bars = el("div", "basis-bars");
      for (const [basis, count] of basisEntries) {
        const row = el("div", "basis-row");
        row.appendChild(el("span", "mono", `${basis} (${count})`));
        const track = el("div", "basis-track");
        const fill = el("div", `basis-fill basis-${basis}`);
        fill.style.width = `${Math.max(6, Math.round((count / total) * 100))}%`;
        track.appendChild(fill);
        row.appendChild(track);
        bars.appendChild(row);
      }
      right.appendChild(bars);
    }

    if (s.apparatusSummary) {
      right.appendChild(el("h3", "sub-title", "Capture Apparatus"));
      right.appendChild(el("pre", "json-pre mono", JSON.stringify(s.apparatusSummary, null, 2)));
    }
    if (s.environmentSummary) {
      right.appendChild(el("h3", "sub-title", "Environment"));
      right.appendChild(el("pre", "json-pre mono", JSON.stringify(s.environmentSummary, null, 2)));
    }
    if (s.logicalIds.length > 0) {
      right.appendChild(el("h3", "sub-title", "Logical Identifiers"));
      const ul = el("ul", "mono-list mono");
      for (const lid of s.logicalIds) {
        ul.appendChild(el("li", undefined, lid));
      }
      right.appendChild(ul);
    }

    layout.appendChild(left);
    layout.appendChild(right);
    stage.appendChild(layout);
  }

  function renderAbsenceMode(s: PlayerSession): void {
    clear(stage);
    const layout = el("div", "mode-grid absence-layout");

    const score = el("section", "panel silence-score");
    score.appendChild(el("h2", "panel-title", "04 · Playing Absence"));
    score.appendChild(
      el(
        "p",
        "absence-epigraph",
        "Silence, refusal, non-retention, and forgetting are structural entries of the listening record. This player never synthesizes audio or invents durations where none were recorded.",
      ),
    );

    if (s.emptyMediaFallback) {
      score.appendChild(el("p", "mono-muted empty-media-fallback", s.emptyMediaFallback));
    }

    const timedAbsenceCues = s.apertures.filter((c) => c.tStartMs !== null);
    if (s.durationMs > 0) {
      const scoreDur = s.durationMs;
      const clockBox = el("div", "silence-clock");
      const clockReadout = el("div", "clock-digits mono", `${formatMs(currentTimeMs)} / ${formatMs(scoreDur)}`);
      const barWrap = el("div", "silence-bar");
      const barFill = el("div", "silence-fill");
      barFill.style.width = `${Math.min(100, (currentTimeMs / scoreDur) * 100)}%`;
      barWrap.appendChild(barFill);

      const liveAbsenceCue = el(
        "p",
        "mono-muted",
        timedAbsenceCues.length > 0
          ? `${timedAbsenceCues.length} timed observation(s) recorded over ${formatMs(scoreDur)} without audio.`
          : `Recorded duration: ${formatMs(scoreDur)} (no embedded audio).`,
      );

      const clockControls = el("div", "callout-actions");
      const playBtn = el("button", "btn btn-accent", absencePlaying ? "Pause Silent Score" : "Play Silent Score");
      playBtn.type = "button";
      const resetBtn = el("button", "btn", "Reset");
      resetBtn.type = "button";

      playBtn.addEventListener("click", () => {
        if (absencePlaying) {
          stopAbsenceClock();
          playBtn.textContent = "Play Silent Score";
          return;
        }
        absencePlaying = true;
        playBtn.textContent = "Pause Silent Score";
        absenceLastTick = performance.now();
        absenceTimerId = window.setInterval(() => {
          const now = performance.now();
          currentTimeMs = Math.min(scoreDur, currentTimeMs + (now - absenceLastTick));
          absenceLastTick = now;
          clockReadout.textContent = `${formatMs(currentTimeMs)} / ${formatMs(scoreDur)}`;
          barFill.style.width = `${Math.min(100, (currentTimeMs / scoreDur) * 100)}%`;
          const active = getActiveCuesAtTime(s, currentTimeMs);
          if (active.length > 0) {
            liveAbsenceCue.textContent = active
              .map((c) => `${c.label} (${formatMs(c.tStartMs ?? 0)}–${formatMs(c.tEndMs ?? scoreDur)})`)
              .join("  |  ");
          }
          if (currentTimeMs >= scoreDur) {
            stopAbsenceClock();
            playBtn.textContent = "Play Silent Score";
          }
        }, 100);
      });

      resetBtn.addEventListener("click", () => {
        stopAbsenceClock();
        currentTimeMs = 0;
        playBtn.textContent = "Play Silent Score";
        clockReadout.textContent = `${formatMs(0)} / ${formatMs(scoreDur)}`;
        barFill.style.width = "0%";
      });

      clockControls.appendChild(playBtn);
      clockControls.appendChild(resetBtn);
      clockBox.appendChild(clockReadout);
      clockBox.appendChild(barWrap);
      clockBox.appendChild(liveAbsenceCue);
      clockBox.appendChild(clockControls);
      score.appendChild(clockBox);

      if (timedAbsenceCues.length > 0) {
        score.appendChild(el("h3", "sub-title", `Timed Observations Without Audio (${timedAbsenceCues.length})`));
        const ul = el("ul", "cue-list");
        for (const cue of timedAbsenceCues) {
          const li = el("li", `cue-item basis-${cue.basis}`);
          const head = el("div", "cue-head");
          head.appendChild(el("strong", undefined, cue.label));
          head.appendChild(
            el(
              "span",
              "cue-badge",
              `${formatMs(cue.tStartMs ?? 0)}${cue.tEndMs !== null ? `–${formatMs(cue.tEndMs)}` : ""}`,
            ),
          );
          li.appendChild(head);
          li.appendChild(el("p", "cue-detail", `${cue.actorName} (${cue.actorType}) · ${cue.detail}`));
          ul.appendChild(li);
        }
        score.appendChild(ul);
      }
    } else {
      const unanchored = el("div", "silence-clock");
      unanchored.appendChild(el("div", "clock-digits mono", "UNANCHORED"));
      unanchored.appendChild(
        el(
          "p",
          "mono-muted",
          "No temporal media or observation duration is recorded for this archive.",
        ),
      );
      score.appendChild(unanchored);
    }

    if (s.pruningState) {
      score.appendChild(
        el("p", "mono-muted", `Pruning state: ${s.pruningState} · Assurance: ${s.assurance}`),
      );
    }

    const ledger = el("section", "panel absence-ledger");
    ledger.appendChild(el("h2", "panel-title", `Attributed Absences & Boundaries (${s.absences.length})`));

    if (s.absences.length === 0) {
      ledger.appendChild(
        el(
          "p",
          "mono-muted",
          "No refusals, withheld media, suppressed prose, or pruned ancestors are declared in this archive.",
        ),
      );
    } else {
      for (const item of s.absences) {
        const card = el("article", `absence-card cat-${item.category}`);
        const head = el("div", "absence-card-head");
        head.appendChild(el("strong", undefined, item.title));
        head.appendChild(el("span", "cue-badge", item.basis ?? item.category));
        card.appendChild(head);
        card.appendChild(el("p", undefined, item.detail));
        const metaParts: string[] = [];
        if (item.authority) {
          metaParts.push(`authority: ${item.authority}`);
        }
        if (item.targetRef) {
          metaParts.push(`target: ${item.targetRef}`);
        }
        if (item.timestamp) {
          metaParts.push(item.timestamp);
        }
        if (metaParts.length > 0) {
          card.appendChild(el("p", "mono-muted", metaParts.join(" · ")));
        }
        ledger.appendChild(card);
      }
    }

    layout.appendChild(score);
    layout.appendChild(ledger);
    stage.appendChild(layout);
  }

  async function renderStage(): Promise<void> {
    if (!session) {
      renderEmptyLanding();
      return;
    }
    if (activeMode === "audio") {
      await renderAudioMode(session);
    } else if (activeMode === "trajectory") {
      renderTrajectoryMode(session);
    } else if (activeMode === "inscription") {
      renderInscriptionMode(session);
    } else {
      renderAbsenceMode(session);
    }
  }

  async function openFile(file: File, reservedGen?: number): Promise<void> {
    const gen = reservedGen ?? ++loadGeneration;
    setStatus("VERIFYING…", "idle");
    const next = await openAuditumSession(file, { sourceName: file.name });
    if (gen !== loadGeneration) {
      return;
    }
    await loadSession(next);
  }

  async function openRemote(url: string, label?: string): Promise<PlayerSession> {
    const gen = ++loadGeneration;
    setStatus("FETCHING RANGE…", "idle");
    try {
      const next = await openRemoteAuditumSession(url, { sourceName: label ?? url });
      if (gen !== loadGeneration) {
        return next;
      }
      await loadSession(next);
      return next;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errSession = await openAuditumSession(new Uint8Array(0), { sourceName: label ?? url });
      const patched: PlayerSession = {
        ...errSession,
        title: `Remote load failed (${label ?? url})`,
        subject: msg,
        absences: [
          {
            category: "verification_error",
            title: "REMOTE_FETCH_ERROR",
            detail: msg,
            authority: null,
            timestamp: null,
            targetRef: url,
            basis: "refused",
          },
        ],
      };
      if (gen !== loadGeneration) {
        return patched;
      }
      await loadSession(patched);
      return patched;
    }
  }

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (file) {
      void openFile(file);
    }
  });

  remoteForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const url = remoteInput.value.trim();
    if (url) {
      void openRemote(url);
    }
  });

  // Drag & drop across the entire viewport
  window.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    dropOverlay.hidden = false;
  });
  window.addEventListener("dragleave", (ev) => {
    if (ev.relatedTarget === null) {
      dropOverlay.hidden = true;
    }
  });
  window.addEventListener("drop", (ev) => {
    ev.preventDefault();
    dropOverlay.hidden = true;
    const file = ev.dataTransfer?.files?.[0];
    if (file) {
      void openFile(file);
    }
  });

  // Keyboard shortcuts 1-4 for modes
  window.addEventListener("keydown", (ev) => {
    if (ev.target instanceof HTMLInputElement || ev.target instanceof HTMLTextAreaElement || ev.target instanceof HTMLSelectElement) {
      return;
    }
    const map: Record<string, PlayerMode> = { "1": "audio", "2": "trajectory", "3": "inscription", "4": "absence" };
    const mode = map[ev.key];
    if (mode && session) {
      switchMode(mode);
    }
  });

  // PWA file_handlers LaunchQueue support
  if (window.launchQueue) {
    window.launchQueue.setConsumer(async (params) => {
      const handle = params.files?.[0];
      if (handle) {
        const gen = ++loadGeneration;
        const file = await handle.getFile();
        if (gen !== loadGeneration) {
          return;
        }
        await openFile(file, gen);
      }
    });
  }

  // Built-in sample buttons (resolved relative to /vectors/ when served over HTTP)
  if (window.location.protocol === "http:" || window.location.protocol === "https:") {
    for (const s of SAMPLE_SPECIMENS) {
      const btn = el("button", "sample-chip");
      btn.type = "button";
      btn.appendChild(el("span", "sample-label", s.label));
      btn.appendChild(el("span", "sample-hint", s.hint));
      btn.addEventListener("click", () => {
        const url = new URL(`/vectors/${s.file}`, window.location.href).toString();
        remoteInput.value = url;
        void openRemote(url, s.file);
      });
      sampleTray.appendChild(btn);
    }
  }

  // Expose programmatic hook for automated browser qualification
  window.__auditumPlayer = {
    openRemote,
    async openBytes(bytes: Uint8Array, name = "memory.auditum"): Promise<PlayerSession> {
      const gen = ++loadGeneration;
      const next = await openAuditumSession(bytes, { sourceName: name });
      if (gen !== loadGeneration) {
        return next;
      }
      await loadSession(next);
      return next;
    },
    setMode(mode: PlayerMode): void {
      switchMode(mode);
    },
    getState() {
      return {
        mode: activeMode,
        valid: session ? session.valid : null,
        title: session ? session.title : "",
        recommendedMode: session ? session.recommendedMode : null,
        trackCount: session ? session.tracks.length : 0,
        dagNodeCount: session ? session.dagNodes.length : 0,
        featureCount: session ? session.features.length : 0,
        absenceCount: session ? session.absences.length : 0,
        signatureCount: session ? session.signatures.filter((s) => s.valid).length : 0,
        transportKind: session ? session.transport.sourceKind : null,
      };
    },
  };

  renderHeader();
  renderModeBar();
  renderEmptyLanding();

  // Support deep-link query param ?src=<url>
  const querySrc = new URLSearchParams(window.location.search).get("src");
  if (querySrc) {
    remoteInput.value = querySrc;
    void openRemote(querySrc);
  }

  if ("serviceWorker" in navigator && (window.location.protocol === "https:" || window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost")) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => mountAuditumPlayer());
  } else {
    mountAuditumPlayer();
  }
}
