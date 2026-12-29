/**
 * Browser / PWA UI controller for the four-mode Auditum Record player
 * and Tier 2 collection (`listening_score` / `session_weave`) inspector.
 *
 * Security invariant: all untrusted text from `.auditum` archives and collections
 * is rendered strictly via `textContent` and DOM element creation.
 */

import {
  getActiveCuesAtTime,
  getCuesForTrack,
  getPlayableMediaBlob,
  openAuditumCollection,
  openAuditumSession,
  openRemoteAuditumSession,
  type ApertureCue,
  type CollectionMemberSummary,
  type CollectionSession,
  type DagNodeModel,
  type FeatureArtifactModel,
  type ModelPassSummary,
  type PlayerMode,
  type PlayerSession,
  type SpectralHeatmapPreview,
} from "./engine.ts";
import { readWaveformPeaks } from "./waveform.ts";

interface LaunchParamsLike {
  readonly files?: ReadonlyArray<{ getFile(): Promise<File> }>;
}

interface LaunchQueueLike {
  setConsumer(consumer: (params: LaunchParamsLike) => void | Promise<void>): void;
}

export interface SampleSpecimenDef {
  readonly id: string;
  readonly label: string;
  readonly path: string;
  readonly hint: string;
  readonly kind: "archive" | "collection";
}

export interface ApertureLaneModel {
  readonly key: string;
  readonly label: string;
  readonly subtitle: string | null;
  readonly rows: readonly (readonly ApertureCue[])[];
}

declare global {
  interface Window {
    launchQueue?: LaunchQueueLike;
    __auditumPlayer?: {
      openRemote(url: string, label?: string): Promise<PlayerSession | CollectionSession>;
      openBytes(bytes: Uint8Array, name?: string): Promise<PlayerSession>;
      openCollection(doc: unknown, name?: string): Promise<CollectionSession>;
      setMode(mode: PlayerMode): void;
      setScoreTime(timeMs: number): void;
      getState(): {
        mode: PlayerMode;
        isCollection: boolean;
        collectionKind: string | null;
        valid: boolean | null;
        title: string;
        recommendedMode: PlayerMode | null;
        trackCount: number;
        dagNodeCount: number;
        modelPassCount: number;
        featureCount: number;
        absenceCount: number;
        signatureCount: number;
        policyStatus: string | null;
        transportKind: string | null;
      };
    };
  }
}

const SVG_NS = "http://www.w3.org/2000/svg";

export const SAMPLE_SPECIMENS: ReadonlyArray<SampleSpecimenDef> = [
  {
    id: "demo-01",
    label: "01 · Bioacoustics",
    path: "./demos/demo-01-bioacoustics-redacted.auditum",
    hint: "10s WAV · Dispute · Redacted GPS",
    kind: "archive",
  },
  {
    id: "demo-02",
    label: "02 · Acoulogy Swarm",
    path: "./demos/demo-02-multi-mode-acoulogy.auditum",
    hint: "10s WAV · Tensor + Binary",
    kind: "archive",
  },
  {
    id: "demo-03",
    label: "03 · CLAP 512d",
    path: "./demos/demo-03-clap-embedding-kinship.auditum",
    hint: "8s WAV · 512d .f32",
    kind: "archive",
  },
  {
    id: "demo-04",
    label: "04 · Signed Custody",
    path: "./demos/demo-04-signed-policy-custody.auditum",
    hint: "8s WAV · 5× Ed25519 · Policy",
    kind: "archive",
  },
  {
    id: "demo-05",
    label: "05 · Playing Absence",
    path: "./demos/demo-05-playing-absence-refusal.auditum",
    hint: "0 B · Coded Silence",
    kind: "archive",
  },
  {
    id: "demo-06",
    label: "06 · Listening Score",
    path: "./demos/demo-06-listening-score.collection.json",
    hint: "34.5s Score · Coded Silence",
    kind: "collection",
  },
  {
    id: "demo-07",
    label: "07 · Session Weave",
    path: "./demos/demo-07-session-weave.collection.json",
    hint: "7 Members · Moves & Ties",
    kind: "collection",
  },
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

function makeInteractive(node: HTMLElement | SVGElement, activate: () => void): void {
  node.setAttribute("role", "button");
  node.setAttribute("tabindex", "0");
  node.addEventListener("click", activate);
  node.addEventListener("keydown", (event) => {
    if (event instanceof KeyboardEvent && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      activate();
    }
  });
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

// Only typeset the heading. The session and canonical content retain the source title.
function displayTitle(title: string): string {
  return title.replaceAll(" \u2014 ", " · ");
}

function isCollectionPath(nameOrUrl: string): boolean {
  const clean = nameOrUrl.split("?")[0]?.split("#")[0]?.toLowerCase() ?? "";
  return clean.endsWith(".collection.json") || clean.endsWith(".json");
}

function safeDownloadStem(name: string): string {
  const stem = name.replace(/\.auditum$/i, "").replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return stem || "auditum";
}

/**
 * Group timed aperture cues into non-overlapping horizontal swimlanes by
 * listener (or dispute/tier category) so concurrent observations visibly
 * diverge rather than hiding behind one another.
 */
export function buildApertureLanes(
  timedCues: readonly ApertureCue[],
  durMs: number,
): ApertureLaneModel[] {
  const groups = new Map<string, { label: string; subtitle: string | null; cues: ApertureCue[] }>();
  for (const cue of timedCues) {
    if (cue.tStartMs === null) {
      continue;
    }
    const isDispute = cue.layerKind === "dispute";
    const key = isDispute
      ? "dispute"
      : `${cue.actorName}::${cue.tierCategory ?? cue.tier ?? cue.actorType}`;
    const label = isDispute ? "Dispute" : cue.actorName;
    const subtitle = isDispute ? "open / plural" : (cue.tierCategory ?? cue.actorType);
    const group = groups.get(key) ?? { label, subtitle, cues: [] };
    group.cues.push(cue);
    groups.set(key, group);
  }

  const lanes: ApertureLaneModel[] = [];
  for (const [key, group] of groups.entries()) {
    const sorted = [...group.cues].sort((a, b) => {
      const sa = a.tStartMs ?? 0;
      const sb = b.tStartMs ?? 0;
      if (sa !== sb) return sa - sb;
      const ea = a.tEndMs ?? Math.min(durMs, sa + 200);
      const eb = b.tEndMs ?? Math.min(durMs, sb + 200);
      return ea - eb;
    });
    const rows: ApertureCue[][] = [];
    const rowEnds: number[] = [];
    for (const cue of sorted) {
      const start = cue.tStartMs ?? 0;
      const end = cue.tEndMs ?? Math.min(durMs, start + Math.max(200, durMs * 0.06));
      let placed = false;
      for (let i = 0; i < rows.length; i++) {
        if (start >= (rowEnds[i] ?? 0)) {
          rows[i]!.push(cue);
          rowEnds[i] = end;
          placed = true;
          break;
        }
      }
      if (!placed) {
        rows.push([cue]);
        rowEnds.push(end);
      }
    }
    lanes.push({ key, label: group.label, subtitle: group.subtitle, rows });
  }
  return lanes;
}

export function mountAuditumPlayer(): void {
  const root = document.getElementById("player-root");
  if (!root) {
    return;
  }

  let repaintWaveform: (() => void) | null = null;
  const themeToggle = document.getElementById("theme-toggle");
  if (themeToggle) {
    const key = "auditum-player-theme";
    const html = document.documentElement;
    const themeColor = document.querySelector('meta[name="theme-color"]');
    const applyTheme = (theme: "light" | "dark") => {
      const light = theme === "light";
      html.dataset.theme = theme;
      themeColor?.setAttribute("content", light ? "#f5f2ff" : "#050606");
      themeToggle.title = light ? "Switch to dark theme" : "Switch to light theme";
      themeToggle.setAttribute("aria-label", themeToggle.title);
      repaintWaveform?.();
    };
    let initial: "light" | "dark" = "light";
    try {
      if (window.localStorage.getItem(key) === "dark") initial = "dark";
    } catch {
      // Storage can be unavailable in private or sandboxed contexts.
    }
    applyTheme(initial);
    themeToggle.addEventListener("click", () => {
      const theme = html.dataset.theme === "light" ? "dark" : "light";
      applyTheme(theme);
      try {
        window.localStorage.setItem(key, theme);
      } catch {
        // Keep the active theme for this page even when persistence is blocked.
      }
    });
  }

  let session: PlayerSession | null = null;
  let collectionSession: CollectionSession | null = null;
  let activeMode: PlayerMode = "audio";
  let activeSpecimenId: string | null = null;
  let activeSourceUrl: string | null = null;
  let selectedDagNodeId: string | null = null;
  let selectedTrackId: string | null = null;
  let activeAperture: ApertureCue | null = null;
  let loopAperture = false;
  let currentObjectUrl: string | null = null;
  let audioEl: HTMLAudioElement | null = null;
  let currentTimeMs = 0;
  let scoreTimeMs = 0;
  let absencePlaying = false;
  let absenceTimerId: number | null = null;
  let absenceLastTick = 0;
  let scorePlaying = false;
  let scoreTimerId: number | null = null;
  let scoreLastTick = 0;
  let loadGeneration = 0;

  const statusPill = document.getElementById("status-pill")!;
  const policyPill = document.getElementById("policy-pill");
  const projectionPill = document.getElementById("projection-pill")!;
  const transportPill = document.getElementById("transport-pill")!;
  const specimenTitle = document.getElementById("specimen-title")!;
  const specimenMeta = document.getElementById("specimen-meta")!;
  const bannerActions = document.getElementById("banner-actions");
  const modeBar = document.getElementById("mode-bar")!;
  const stage = document.getElementById("stage")!;
  const fileInput = document.getElementById("file-input") as HTMLInputElement;
  const remoteForm = document.getElementById("remote-form") as HTMLFormElement;
  const remoteInput = document.getElementById("remote-url") as HTMLInputElement;
  const sampleTray = document.getElementById("sample-tray")!;
  const dropOverlay = document.getElementById("drop-overlay")!;

  const sampleButtons = new Map<string, HTMLButtonElement>();

  function revokeMediaUrl(): void {
    repaintWaveform = null;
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

  function stopScoreClock(): void {
    scorePlaying = false;
    if (scoreTimerId !== null) {
      window.clearInterval(scoreTimerId);
      scoreTimerId = null;
    }
  }

  function syncSpecimenHighlight(): void {
    for (const [id, btn] of sampleButtons.entries()) {
      const active = id === activeSpecimenId;
      btn.classList.toggle("is-active", active);
      if (active) {
        btn.setAttribute("aria-current", "true");
        if (sampleTray.scrollWidth > sampleTray.clientWidth) {
          btn.scrollIntoView({ block: "nearest", inline: "center" });
        }
      } else {
        btn.removeAttribute("aria-current");
      }
    }
  }

  function detectSpecimenId(urlOrName: string | null): string | null {
    if (!urlOrName) {
      return null;
    }
    for (const s of SAMPLE_SPECIMENS) {
      const filename = s.path.split("/").pop() ?? s.path;
      if (urlOrName === s.id || urlOrName.endsWith(filename)) {
        return s.id;
      }
    }
    return null;
  }

  function switchMode(nextMode: PlayerMode): void {
    if (!session || collectionSession) {
      return;
    }
    if (activeMode !== nextMode) {
      if (activeMode === "audio") {
        revokeMediaUrl();
      }
      if (activeMode === "absence") {
        stopAbsenceClock();
      }
      activeMode = nextMode;
    }
    const restoreFocus = document.activeElement && modeBar.contains(document.activeElement);
    renderModeBar();
    if (restoreFocus) {
      modeBar.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.focus({ preventScroll: true });
    }
    void renderStage();
  }

  function setStatus(label: string, tone: "idle" | "ok" | "signed" | "warn" | "error"): void {
    statusPill.textContent = label;
    statusPill.dataset.tone = tone;
  }

  function setPolicyBadge(
    label: string | null,
    tone: "idle" | "ok" | "signed" | "warn" | "error" = "idle",
  ): void {
    if (!policyPill) {
      return;
    }
    if (!label) {
      policyPill.hidden = true;
      policyPill.textContent = "";
      policyPill.dataset.tone = "idle";
      return;
    }
    policyPill.hidden = false;
    policyPill.textContent = label;
    policyPill.dataset.tone = tone;
  }

  async function loadSession(
    next: PlayerSession,
    meta: { sourceUrl?: string | null; specimenId?: string | null } = {},
  ): Promise<void> {
    revokeMediaUrl();
    stopAbsenceClock();
    stopScoreClock();
    collectionSession = null;
    session = next;
    activeSourceUrl = meta.sourceUrl ?? null;
    activeSpecimenId =
      meta.specimenId !== undefined
        ? meta.specimenId
        : detectSpecimenId(meta.sourceUrl ?? next.transport.sourceName);
    activeMode = next.recommendedMode;
    selectedDagNodeId = next.genesisId;
    selectedTrackId = next.tracks.find((t) => t.playableLocal)?.id ?? next.tracks[0]?.id ?? null;
    activeAperture = null;
    loopAperture = false;
    currentTimeMs = 0;

    renderHeader();
    syncSpecimenHighlight();
    renderModeBar();
    await renderStage();
  }

  function loadCollection(
    next: CollectionSession,
    meta: { sourceUrl?: string | null; specimenId?: string | null } = {},
  ): void {
    revokeMediaUrl();
    stopAbsenceClock();
    stopScoreClock();
    session = null;
    collectionSession = next;
    activeSourceUrl = meta.sourceUrl ?? null;
    activeSpecimenId =
      meta.specimenId !== undefined
        ? meta.specimenId
        : detectSpecimenId(meta.sourceUrl ?? next.sourceName);
    scoreTimeMs = 0;

    renderHeader();
    syncSpecimenHighlight();
    renderModeBar();
    renderCollectionStage(next);
  }

  function renderBannerActions(): void {
    if (!bannerActions) {
      return;
    }
    clear(bannerActions);

    if (session && session.markdown && !session.proseSuppressed) {
      const dlBtn = el("button", "btn btn-sm", "Download AUDITUM.md");
      dlBtn.type = "button";
      dlBtn.addEventListener("click", () => {
        if (!session) return;
        const blob = new Blob([session.markdown], { type: "text/markdown; charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = el("a");
        a.href = url;
        a.download = `${safeDownloadStem(session.transport.sourceName)}-AUDITUM.md`;
        a.click();
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        dlBtn.textContent = "Downloaded AUDITUM.md";
        window.setTimeout(() => {
          dlBtn.textContent = "Download AUDITUM.md";
        }, 1800);
      });
      bannerActions.appendChild(dlBtn);
    }

    if (
      activeSourceUrl &&
      (window.location.protocol === "http:" || window.location.protocol === "https:")
    ) {
      const copyBtn = el("button", "btn btn-sm", "Copy ?src= link");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => {
        const shareUrl = new URL(window.location.href);
        shareUrl.searchParams.set("src", activeSourceUrl!);
        const text = shareUrl.toString();
        const clip = navigator.clipboard;
        if (clip && typeof clip.writeText === "function") {
          void clip.writeText(text).then(
            () => {
              copyBtn.textContent = "Copied ?src= link";
              window.setTimeout(() => {
                copyBtn.textContent = "Copy ?src= link";
              }, 1800);
            },
            () => {
              copyBtn.textContent = "Copy unavailable";
            },
          );
        } else {
          remoteInput.value = text;
          copyBtn.textContent = "URL placed in input";
          window.setTimeout(() => {
            copyBtn.textContent = "Copy ?src= link";
          }, 1800);
        }
      });
      bannerActions.appendChild(copyBtn);
    }
  }

  function renderHeader(): void {
    root!.dataset.loaded = "true";
    specimenMeta.className = "specimen-meta mono";
    if (collectionSession) {
      const c = collectionSession;
      const kindLabel = c.collectionKind.replace(/_/g, " ").toUpperCase();
      setStatus(
        `COLLECTION · ${kindLabel}`,
        c.absentMemberCount > 0 ? "warn" : "ok",
      );
      if (c.collection.policy_ref) {
        setPolicyBadge(`POLICY REF: ${c.collection.policy_ref.policy_id}`, "warn");
      } else {
        setPolicyBadge(null);
      }
      projectionPill.textContent = `MISSING POLICY: ${c.missingMemberPolicy.toUpperCase()}`;
      transportPill.textContent = `${c.members.length} MEMBERS · ${c.presentMemberCount} PRESENT / ${c.absentMemberCount} ABSENT`;
      specimenTitle.textContent = displayTitle(c.title);
      const metaParts: string[] = [
        `collection ${c.collectionId}`,
        c.createdAt,
      ];
      if (c.durationMs > 0) {
        metaParts.push(`score ${formatMs(c.durationMs)}`);
      }
      if (c.moves.length > 0) {
        metaParts.push(`${c.moves.length} moves`);
      }
      if (c.ties.length > 0) {
        metaParts.push(`${c.ties.length} ties`);
      }
      if (c.profiles.length > 0) {
        metaParts.push(`profiles: ${c.profiles.join(", ")}`);
      }
      if (c.orientationSha256) {
        metaParts.push(`orientation: ${c.orientationSha256.slice(0, 12)}…`);
      }
      specimenMeta.textContent = metaParts.join("  ·  ");
      renderBannerActions();
      return;
    }

    if (!session) {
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

    const pc = session.policyConformance;
    if (!pc || pc.status === "none") {
      setPolicyBadge(null);
    } else if (pc.status === "conformant") {
      setPolicyBadge(`POLICY CONFORMANT (${pc.checked_policies.length})`, "signed");
    } else if (pc.status === "partial") {
      setPolicyBadge(
        `POLICY PARTIAL (${pc.checked_policies.length} CHECKED · ${pc.unverified_external_policies.length} UNVERIFIED)`,
        "warn",
      );
    } else if (pc.status === "non_conformant") {
      setPolicyBadge(`POLICY VIOLATION (${pc.violations.length})`, "error");
    } else {
      setPolicyBadge(
        `POLICY UNVERIFIED (${pc.unverified_external_policies.length} EXTERNAL)`,
        "warn",
      );
    }

    projectionPill.textContent = session.projection
      ? `PROJECTION: ${session.projection.toUpperCase()}`
      : "UNVERIFIED";

    const t = session.transport;
    if (t.rangeStats && t.sourceKind === "http-range") {
      transportPill.textContent = `HTTP 206 RANGE · ${t.rangeStats.requestsIssued} req · ${formatBytes(t.rangeStats.bytesTransferred)} / ${formatBytes(t.totalBytes)}`;
    } else if (t.sourceKind === "file") {
      transportPill.textContent = `LOCAL FILE.SLICE · ${formatBytes(t.totalBytes)}`;
    } else {
      transportPill.textContent = `${t.sourceKind.toUpperCase()} · ${formatBytes(t.totalBytes)}`;
    }

    specimenTitle.textContent = displayTitle(session.title);
    const parts: string[] = [];
    if (session.genesisId) {
      parts.push(`genesis ${session.genesisId.slice(0, 19)}…`);
    }
    if (session.headIds.length > 0) {
      parts.push(`${session.headIds.length} head${session.headIds.length === 1 ? "" : "s"}`);
    }
    if (session.currentSnapshot) {
      parts.push("snapshot attested");
    }
    if (session.createdAt) {
      parts.push(session.createdAt);
    }
    if (session.profiles.length > 0) {
      parts.push(`profiles: ${session.profiles.join(", ")}`);
    }
    specimenMeta.textContent = parts.join("  ·  ") || t.sourceName;
    renderBannerActions();
  }

  function renderModeBar(): void {
    clear(modeBar);

    if (collectionSession) {
      const c = collectionSession;
      const stats: ReadonlyArray<{ num: string; label: string; count: string; active: boolean }> = [
        {
          num: "C1",
          label: c.collectionKind === "listening_score" ? "Listening Score" : "Collection View",
          count: c.durationMs > 0 ? formatMs(c.durationMs) : c.collectionKind,
          active: true,
        },
        {
          num: "C2",
          label: "Present / Absent",
          count: `${c.presentMemberCount}/${c.absentMemberCount}`,
          active: false,
        },
        {
          num: "C3",
          label: "Score Tracks / Moves",
          count: `${c.scoreTracks.length || c.moves.length}`,
          active: false,
        },
        {
          num: "C4",
          label: "Cross-Encounter Ties",
          count: `${c.ties.length}`,
          active: false,
        },
      ];
      for (const st of stats) {
        const chip = el("div", `mode-tab is-static${st.active ? " is-active" : ""}`);
        chip.appendChild(el("span", "mode-num", st.num));
        chip.appendChild(el("span", "mode-label", st.label));
        chip.appendChild(el("span", "mode-count", st.count));
        modeBar.appendChild(chip);
      }
      return;
    }

    const defs: ReadonlyArray<{ mode: PlayerMode; num: string; label: string; count: string }> = [
      {
        mode: "audio",
        num: "01",
        label: "Audio & Apertures",
        count: session
          ? `${session.tracks.filter((t) => t.playableLocal).length}/${session.tracks.length}`
          : "0",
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
        const b = el(
          "button",
          `chip-btn${track.id === currentTrack.id ? " is-active" : ""}`,
          `${track.id} (${track.mime})`,
        );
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

    const timeReadout = el(
      "div",
      "time-readout mono",
      `00:00.000 / ${formatMs(currentTrack.durationMs ?? s.durationMs)}`,
    );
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
    loopBtn.setAttribute("aria-pressed", String(loopAperture));
    loopBtn.addEventListener("click", () => {
      loopAperture = !loopAperture;
      loopBtn.classList.toggle("is-active", loopAperture);
      loopBtn.setAttribute("aria-pressed", String(loopAperture));
      loopBtn.textContent = `Loop active aperture: ${loopAperture ? "ON" : "OFF"}`;
    });

    controlsRow.appendChild(timeReadout);
    controlsRow.appendChild(rateLabel);
    controlsRow.appendChild(loopBtn);
    playerShell.appendChild(audioEl);
    playerShell.appendChild(controlsRow);
    deck.appendChild(playerShell);

    // Multi-lane interactive acoustic aperture timeline
    const durMs = Math.max(1, currentTrack.durationMs ?? s.durationMs ?? 1000);
    const trackCues = getCuesForTrack(s, currentTrack.id);
    const timedCues = trackCues.filter((c) => c.tStartMs !== null);
    const lanes = buildApertureLanes(timedCues, durMs);

    const timelineContainer = el("div", "aperture-lanes-shell");
    const playheadBars: HTMLElement[] = [];

    if (currentTrack.mime === "audio/wav") {
      const canvas = el("canvas", "waveform");
      const context = canvas.getContext?.("2d");
      if (context) {
        const lane = el("div", "aperture-lane");
        lane.hidden = true;
        const gutter = el("div", "lane-gutter");
        gutter.appendChild(el("span", "lane-title", "Waveform"));
        gutter.appendChild(el("span", "lane-subtitle mono", "Peak · PCM"));
        const track = el("div", "lane-track");
        canvas.setAttribute("role", "img");
        canvas.setAttribute("aria-label", "Peak amplitude over the recording, all channels");
        track.appendChild(canvas);
        playheadBars.push(track.appendChild(el("div", "timeline-playhead")));
        lane.appendChild(gutter);
        lane.appendChild(track);
        timelineContainer.appendChild(lane);

        void readWaveformPeaks(blob).catch(() => null).then((peaks) => {
          if (!peaks || !canvas.isConnected) return;
          canvas.width = peaks.length;
          canvas.height = 128;
          lane.hidden = false;
          repaintWaveform = () => {
            context.clearRect(0, 0, canvas.width, canvas.height);
            context.fillStyle = getComputedStyle(canvas).color;
            peaks.forEach((peak, i) => {
              const half = Math.max(1, Math.round(peak * canvas.height / 2));
              context.fillRect(i, canvas.height / 2 - half, 1, half * 2);
            });
          };
          repaintWaveform();
        });
      }
    }

    if (lanes.length === 0) {
      const emptyTimeline = el("div", "aperture-timeline");
      const playheadBar = el("div", "timeline-playhead");
      playheadBars.push(playheadBar);
      emptyTimeline.appendChild(playheadBar);
      timelineContainer.appendChild(emptyTimeline);
    } else {
      for (const lane of lanes) {
        const laneEl = el("div", "aperture-lane");
        laneEl.dataset.laneKey = lane.key;

        const gutter = el("div", "lane-gutter");
        gutter.appendChild(el("span", "lane-title", lane.label));
        if (lane.subtitle) {
          gutter.appendChild(el("span", "lane-subtitle mono", lane.subtitle));
        }

        const trackArea = el("div", "lane-track");
        const playheadBar = el("div", "timeline-playhead");
        playheadBars.push(playheadBar);
        trackArea.appendChild(playheadBar);

        for (const rowCues of lane.rows) {
          const rowEl = el("div", "lane-row");
          for (const cue of rowCues) {
            const start = cue.tStartMs ?? 0;
            const end = cue.tEndMs ?? Math.min(durMs, start + Math.max(200, durMs * 0.06));
            const leftPct = Math.max(0, Math.min(98, (start / durMs) * 100));
            const widthPct = Math.max(2, Math.min(100 - leftPct, ((end - start) / durMs) * 100));
            const seg = el("button", `aperture-seg basis-${cue.basis}`);
            seg.type = "button";
            seg.style.left = `${leftPct}%`;
            seg.style.width = `${widthPct}%`;
            seg.title = `${cue.label} (${formatMs(start)}–${formatMs(end)} · ${cue.actorName} · ${cue.basis})`;
            seg.appendChild(el("span", "seg-label", cue.label));
            seg.addEventListener("click", () => {
              activeAperture = cue;
              if (audioEl) {
                audioEl.currentTime = start / 1000;
                void audioEl.play().catch(() => {});
              }
            });
            rowEl.appendChild(seg);
          }
          trackArea.appendChild(rowEl);
        }

        laneEl.appendChild(gutter);
        laneEl.appendChild(trackArea);
        timelineContainer.appendChild(laneEl);
      }
    }
    deck.appendChild(timelineContainer);

    // Live active cue banner
    const liveCueBox = el("div", "live-cue-box");
    liveCueBox.appendChild(el("span", "eyebrow", "ACTIVE APERTURE"));
    const liveCueText = el(
      "p",
      "live-cue-text",
      "Select any lane segment or play audio to synchronize plural observations.",
    );
    liveCueBox.appendChild(liveCueText);
    deck.appendChild(liveCueBox);

    audioEl.addEventListener("timeupdate", () => {
      if (!audioEl) {
        return;
      }
      currentTimeMs = audioEl.currentTime * 1000;
      const total =
        Number.isFinite(audioEl.duration) && audioEl.duration > 0 ? audioEl.duration * 1000 : durMs;
      timeReadout.textContent = `${formatMs(currentTimeMs)} / ${formatMs(total)}`;
      const pct = `${Math.max(0, Math.min(100, (currentTimeMs / Math.max(1, total)) * 100))}%`;
      for (const bar of playheadBars) {
        bar.style.left = pct;
      }

      if (
        loopAperture &&
        activeAperture &&
        activeAperture.tStartMs !== null &&
        activeAperture.tEndMs !== null
      ) {
        if (currentTimeMs >= activeAperture.tEndMs) {
          audioEl.currentTime = activeAperture.tStartMs / 1000;
        }
      }

      const active = getActiveCuesAtTime(s, currentTimeMs, currentTrack.id);
      if (active.length > 0) {
        liveCueText.textContent = active
          .map((c) => `${c.label} (${c.basis} · ${c.actorName})`)
          .join("  |  ");
      } else {
        liveCueText.textContent = "No timed observation cue at current playhead.";
      }
    });

    // Byte-level media provenance card
    const prov = el("dl", "kv-grid mono");
    const metaPairs: ReadonlyArray<[string, string]> = [
      ["Media ID", currentTrack.id],
      ["MIME", currentTrack.mime],
      ["Path", currentTrack.path ?? "n/a"],
      [
        "Byte Slice",
        currentTrack.slice
          ? `${currentTrack.slice.dataStart}..${currentTrack.slice.dataEnd} (${formatBytes(currentTrack.byteLength)})`
          : "n/a",
      ],
      [
        "64-Byte Aligned",
        currentTrack.aligned64 === null
          ? "n/a"
          : currentTrack.aligned64
            ? "YES (zero-copy SIMD/slice ready)"
            : "NO",
      ],
      [
        "Sample Rate / Ch",
        `${currentTrack.sampleRateHz ? `${currentTrack.sampleRateHz} Hz` : "n/a"} / ${currentTrack.channels ?? "n/a"}`,
      ],
      ["Release Declarations", currentTrack.releaseDeclarationSummary],
      ["SHA-256", currentTrack.sha256 ? `${currentTrack.sha256.slice(0, 24)}…` : "n/a"],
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
      const badge = el(
        "span",
        "cue-badge",
        cue.tStartMs !== null
          ? `${formatMs(cue.tStartMs)}${cue.tEndMs !== null ? `–${formatMs(cue.tEndMs)}` : ""}`
          : cue.basis,
      );
      head.appendChild(badge);
      li.appendChild(head);

      const tagBits: string[] = [];
      if (cue.tierCategory) tagBits.push(cue.tierCategory);
      if (cue.evidenceLevel) tagBits.push(cue.evidenceLevel);
      if (cue.confidence !== null) tagBits.push(`conf ${cue.confidence.toFixed(2)}`);
      if (tagBits.length > 0) {
        const tagRow = el("div", "badge-row");
        for (const bit of tagBits) {
          tagRow.appendChild(el("span", "micro-pill mono", bit));
        }
        li.appendChild(tagRow);
      }

      li.appendChild(el("p", "cue-detail", `${cue.actorName} (${cue.actorType}) · ${cue.detail}`));
      if (cue.tStartMs !== null) {
        li.classList.add("is-seekable");
        makeInteractive(li, () => {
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

  function renderModelPassCard(pass: ModelPassSummary): HTMLElement {
    const card = el("article", `pass-card${pass.modelSubstituted ? " is-substituted" : ""}`);

    const head = el("div", "pass-head");
    const titleWrap = el("div", "pass-title-wrap");
    titleWrap.appendChild(el("strong", "pass-actor", pass.actorName));
    titleWrap.appendChild(el("span", "micro-pill mono", pass.actorType));
    if (pass.contextPolicy) {
      titleWrap.appendChild(el("span", `micro-pill mono ctx-${pass.contextPolicy}`, pass.contextPolicy));
    }
    if (pass.substrate) {
      titleWrap.appendChild(el("span", "micro-pill mono", pass.substrate));
    }
    head.appendChild(titleWrap);
    head.appendChild(el("span", "cue-badge", pass.layerId.slice(0, 19) + "…"));
    card.appendChild(head);

    // Epistemic & mode_frame badge strip
    const badges = el("div", "badge-row");
    if (pass.modeFrame) {
      const mfParts = [
        pass.modeFrame.family,
        pass.modeFrame.mode_id,
        pass.modeFrame.role,
      ].filter(Boolean);
      badges.appendChild(el("span", "micro-pill mono pill-warn", `mode_frame: ${mfParts.join(" · ")}`));
      if (pass.modeFrame.causal_situation) {
        badges.appendChild(el("span", "micro-pill mono", pass.modeFrame.causal_situation));
      }
    } else if (pass.listeningMode) {
      badges.appendChild(el("span", "micro-pill mono pill-warn", `mode: ${pass.listeningMode}`));
    }
    if (pass.sonicRegister) {
      badges.appendChild(el("span", "micro-pill mono", pass.sonicRegister));
    }
    if (pass.evidenceLevel) {
      badges.appendChild(el("span", "micro-pill mono pill-ok", pass.evidenceLevel));
    }
    if (pass.claimPermissions?.heard_allowed === false) {
      badges.appendChild(el("span", "micro-pill mono pill-danger", "heard_allowed: false"));
    }
    if (pass.orientationSha256) {
      badges.appendChild(
        el("span", "micro-pill mono", `orientation: ${pass.orientationSha256.slice(0, 12)}…`),
      );
    }
    if (pass.policyLayerIds.length > 0) {
      badges.appendChild(
        el(
          "span",
          "micro-pill mono pill-ok",
          `policy_layer_ids: ${pass.policyLayerIds.length}`,
        ),
      );
    }
    if (badges.firstChild) {
      card.appendChild(badges);
    }

    // Model identity & substitution alert
    if (pass.modelSubstituted) {
      const alert = el("div", "substitution-alert mono");
      alert.appendChild(
        el(
          "strong",
          undefined,
          `MODEL SUBSTITUTED · requested "${pass.requestedModelId}" -> actual "${pass.modelId}"`,
        ),
      );
      card.appendChild(alert);
    } else if (pass.modelId || pass.requestedModelId) {
      const modelLine = pass.modelId
        ? `model_id: ${pass.modelId}`
        : `requested_model_id: ${pass.requestedModelId} (actual model_id omitted)`;
      card.appendChild(el("p", "mono-muted pass-line", modelLine));
    }

    // Input rendition disclosure
    if (pass.inputRendition) {
      const ir = pass.inputRendition;
      const irParts: string[] = [];
      if (ir.representation_form) irParts.push(ir.representation_form);
      if (typeof ir.sample_rate_hz === "number") irParts.push(`${ir.sample_rate_hz} Hz`);
      if (typeof ir.channels === "number") irParts.push(`${ir.channels}ch`);
      if (ir.encoding) irParts.push(ir.encoding);
      if (ir.binding_basis) irParts.push(`binding: ${ir.binding_basis}`);
      const irBox = el("div", "rendition-strip mono");
      irBox.appendChild(el("span", "rendition-label", "input_rendition"));
      irBox.appendChild(el("span", undefined, irParts.join(" · ") || "declared"));
      if (ir.transformations && ir.transformations.length > 0) {
        const txRow = el("div", "badge-row");
        for (const tx of ir.transformations) {
          txRow.appendChild(el("span", "micro-pill mono", tx));
        }
        irBox.appendChild(txRow);
      }
      card.appendChild(irBox);
    }

    // Telemetry strip
    if (pass.telemetry) {
      const tel = pass.telemetry;
      const telParts: string[] = [`status: ${tel.status}`];
      if (typeof tel.latency_ms === "number") telParts.push(`${tel.latency_ms} ms`);
      if (typeof tel.input_tokens === "number" || typeof tel.output_tokens === "number") {
        telParts.push(`tokens: ${tel.input_tokens ?? 0} in / ${tel.output_tokens ?? 0} out`);
      }
      if (typeof tel.cost_usd === "number") {
        telParts.push(`$${tel.cost_usd.toFixed(4)}`);
      }
      card.appendChild(el("p", "mono-muted pass-line", `telemetry · ${telParts.join(" · ")}`));
    }

    if (pass.knownBlindSpots.length > 0) {
      card.appendChild(
        el("p", "mono-muted pass-line", `blind spots: ${pass.knownBlindSpots.join("; ")}`),
      );
    }

    return card;
  }

  function renderDagSvg(
    nodes: readonly DagNodeModel[],
    onSelect: (node: DagNodeModel) => void,
  ): SVGSVGElement {
    const boxW = 208;
    const boxH = 70;
    const colW = boxW + 36;
    const rowH = boxH + 24;
    const padX = 16;
    const padY = 16;
    const maxDepth = nodes.reduce((m, n) => Math.max(m, n.depth), 0);
    const maxLane = nodes.reduce((m, n) => Math.max(m, n.lane), 0);
    const width = maxDepth * colW + boxW + padX * 2;
    const height = maxLane * rowH + boxH + padY * 2;

    const svg = svgEl("svg", {
      class: "dag-svg",
      width,
      height,
      viewBox: `0 0 ${width} ${height}`,
      role: "group",
      "aria-label": "Merkle DAG layer graph",
    });

    const pos = new Map<string, { x: number; y: number }>();
    for (const n of nodes) {
      pos.set(n.id, { x: padX + n.depth * colW, y: padY + n.lane * rowH });
    }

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
        const x1 = from.x + boxW;
        const y1 = from.y + boxH / 2;
        const x2 = to.x;
        const y2 = to.y + boxH / 2;
        const midX = (x1 + x2) / 2;
        const path = svgEl("path", {
          d: `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`,
          class: `dag-edge${n.kind === "dispute" ? " is-dispute" : ""}`,
        });
        svg.appendChild(path);
      }
    }

    let selected: SVGGElement | undefined;
    for (const n of nodes) {
      const p = pos.get(n.id)!;
      const g = svgEl("g", {
        class: `dag-node kind-${n.kind}${n.isHead ? " is-head" : ""}${n.isGenesis ? " is-genesis" : ""}${n.isPruned ? " is-pruned" : ""}${n.id === selectedDagNodeId ? " is-selected" : ""}`,
        transform: `translate(${p.x}, ${p.y})`,
        "aria-pressed": String(n.id === selectedDagNodeId),
      });
      if (n.id === selectedDagNodeId) selected = g;
      g.appendChild(
        svgEl("rect", {
          width: boxW,
          height: boxH,
          rx: 8,
          class: "dag-box",
        }),
      );
      const tKind = svgEl("text", { x: 10, y: 20, class: "dag-kind" });
      const kindDisplay = n.subtype ? `${n.kind}:${n.subtype}` : n.kind;
      tKind.textContent = `${kindDisplay.toUpperCase().slice(0, 18)}${n.isHead ? " ★" : ""}${n.signatureStatus === "verified" ? " ✓" : ""}`;
      g.appendChild(tKind);

      const tId = svgEl("text", { x: 10, y: 40, class: "dag-id" });
      tId.textContent = n.shortId;
      g.appendChild(tId);

      const tSub = svgEl("text", { x: 10, y: 59, class: "dag-sub" });
      tSub.textContent = n.actorName.slice(0, 20);
      g.appendChild(tSub);

      makeInteractive(g, () => {
        selected?.classList.toggle("is-selected", false);
        selected?.setAttribute("aria-pressed", "false");
        g.classList.add("is-selected");
        g.setAttribute("aria-pressed", "true");
        selected = g;
        onSelect(n);
      });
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
        inspector.appendChild(
          el("p", "mono-muted", "Click any node in the DAG to inspect its canonical layer JSON."),
        );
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
        inspector.appendChild(
          el(
            "p",
            "mono-muted",
            "Pruned ancestor layer bytes are intentionally absent from this archive.",
          ),
        );
      }
    }

    const svg = renderDagSvg(s.dagNodes, (clicked) => {
      selectedDagNodeId = clicked.id;
      updateInspector(clicked);
    });
    dagWrap.appendChild(svg);
    left.appendChild(dagWrap);

    if (s.modelPasses.length > 0) {
      const passesBox = el("div", "passes-section");
      passesBox.appendChild(
        el("h3", "sub-title", `Model & Listening Passes (${s.modelPasses.length})`),
      );
      for (const pass of s.modelPasses) {
        passesBox.appendChild(renderModelPassCard(pass));
      }
      left.appendChild(passesBox);
    }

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

    if (s.policyConformance && s.policyConformance.status !== "none") {
      const pc = s.policyConformance;
      const statusLabel = pc.status.replace(/_/g, " ").toUpperCase();
      right.appendChild(el("h3", "sub-title", `Policy Conformance (${statusLabel})`));
      const pcCard = el("div", `policy-card status-${pc.status}`);
      const pcHead = el("div", "absence-card-head");
      pcHead.appendChild(el("strong", undefined, `auditum.policy/1 · ${statusLabel}`));
      pcHead.appendChild(
        el(
          "span",
          "cue-badge",
          `${pc.checked_policies.length} checked · ${pc.unverified_external_policies.length} unverified · ${pc.violations.length} violations`,
        ),
      );
      pcCard.appendChild(pcHead);

      for (const cp of pc.checked_policies) {
        pcCard.appendChild(
          el(
            "p",
            "mono-muted",
            `${cp.policy_id} (${cp.mode}) · profile ${cp.policy_profile_sha256.slice(0, 14)}…`,
          ),
        );
      }
      for (const ext of pc.unverified_external_policies) {
        pcCard.appendChild(
          el(
            "p",
            "mono-muted",
            `External policy ${ext.policy_id} · digest ${ext.policy_sha256.slice(0, 14)}… (supply the policy file to verify)`,
          ),
        );
      }
      for (const v of pc.violations) {
        pcCard.appendChild(el("p", "mono-muted violation-line", `${v.rule}: ${v.message}`));
      }
      if (s.currentSnapshot) {
        pcCard.appendChild(
          el("p", "mono-muted", "Sole-head snapshot_attestation signature verified."),
        );
      }
      right.appendChild(pcCard);
    }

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
      right.appendChild(
        el("h3", "sub-title", `Ed25519 Detached Signatures (${s.signatures.length})`),
      );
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
        if (sig.signature.timestamps && sig.signature.timestamps.length > 0) {
          for (const ts of sig.signature.timestamps) {
            card.appendChild(
              el(
                "p",
                "mono-muted",
                `timestamp: ${ts.standard} (${ts.digest_alg} on ${ts.target})${ts.tsa_uri ? ` · TSA ${ts.tsa_uri}` : ""}`,
              ),
            );
          }
        }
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

  function renderSpectralHeatmap(hm: SpectralHeatmapPreview): SVGSVGElement {
    const cellW = 6;
    const cellH = 4;
    const w = hm.timeCols * cellW;
    const h = hm.freqRows * cellH;
    const svg = svgEl("svg", {
      class: "spectrogram-svg",
      viewBox: `0 0 ${w} ${h}`,
      role: "img",
      "aria-label": `Quantized spectrogram preview (${hm.timeCols}x${hm.freqRows})`,
    });
    for (let r = 0; r < hm.freqRows; r++) {
      for (let c = 0; c < hm.timeCols; c++) {
        const v = hm.cells[r * hm.timeCols + c] ?? 0;
        if (v <= 0.02) continue;
        svg.appendChild(
          svgEl("rect", {
            x: c * cellW,
            y: r * cellH,
            width: cellW - 0.4,
            height: cellH - 0.4,
            "fill-opacity": Math.min(1, Math.max(0.14, v)).toFixed(2),
          }),
        );
      }
    }
    return svg;
  }

  function renderFeatureCard(feat: FeatureArtifactModel): HTMLElement {
    const card = el("article", "feature-card");
    card.appendChild(el("h3", "feature-title", `${feat.path}${feat.kind ? ` (${feat.kind})` : ""}`));

    const badges = el("div", "badge-row");
    if (feat.representationClass) {
      badges.appendChild(el("span", "micro-pill mono pill-warn", feat.representationClass));
    }
    badges.appendChild(
      el(
        "span",
        `micro-pill mono recon-${feat.reconstructability}`,
        `reconstructability: ${feat.reconstructability}`,
      ),
    );
    if (feat.dtype) {
      badges.appendChild(el("span", "micro-pill mono", `dtype: ${feat.dtype}`));
    }
    if (feat.reidentificationRisk) {
      badges.appendChild(el("span", "micro-pill mono", `reid_risk: ${feat.reidentificationRisk}`));
    }
    if (feat.windowMs) {
      badges.appendChild(
        el("span", "micro-pill mono", `${formatMs(feat.windowMs[0])}–${formatMs(feat.windowMs[1])}`),
      );
    }
    card.appendChild(badges);

    card.appendChild(
      el(
        "p",
        "mono-muted",
        `${feat.summary} · ${formatBytes(feat.byteLength)} · sha256:${feat.sha256.slice(0, 16)}…`,
      ),
    );

    if (feat.embeddingSpace) {
      const es = feat.embeddingSpace;
      const dl = el("dl", "kv-grid compact-kv mono");
      const pairs: ReadonlyArray<[string, string]> = [
        ["Model", es.model],
        ["Revision", es.revision],
        ["Space", `${es.dimensions}d · metric ${es.metric} · pooling ${es.pooling}`],
        ["Preprocessing", `sha256:${es.preprocessing_sha256.slice(0, 20)}…`],
      ];
      for (const [k, v] of pairs) {
        dl.appendChild(el("dt", undefined, k));
        dl.appendChild(el("dd", undefined, v));
      }
      card.appendChild(dl);
    }

    if (feat.tensor || feat.spectral) {
      const dl = el("dl", "kv-grid compact-kv mono");
      if (feat.tensor) {
        dl.appendChild(el("dt", undefined, "Tensor Shape"));
        dl.appendChild(
          el(
            "dd",
            undefined,
            `[${feat.tensor.shape.join(", ")}]${feat.tensor.axes ? ` (${feat.tensor.axes.join(" × ")})` : ""}${feat.tensor.layout ? ` · ${feat.tensor.layout}` : ""}`,
          ),
        );
        if (feat.tensor.quantization) {
          const q = feat.tensor.quantization;
          dl.appendChild(el("dt", undefined, "Quantization"));
          dl.appendChild(
            el(
              "dd",
              undefined,
              `scale=${q.scale}${q.min_value !== undefined && q.max_value !== undefined ? ` · [${q.min_value}, ${q.max_value}] ${q.unit ?? ""}` : ""}`,
            ),
          );
        }
      }
      if (feat.spectral) {
        const sp = feat.spectral;
        dl.appendChild(el("dt", undefined, "Spectral"));
        dl.appendChild(
          el(
            "dd",
            undefined,
            `${sp.transform} · ${sp.sample_rate_hz} Hz${sp.n_bins ? ` · ${sp.n_bins} bins` : ""}${sp.fmin_hz !== undefined && sp.fmax_hz !== undefined ? ` · ${sp.fmin_hz}–${sp.fmax_hz} Hz` : ""}${sp.phase_preserved === false ? " · phase discarded" : ""}`,
          ),
        );
        if (sp.losses && sp.losses.length > 0) {
          dl.appendChild(el("dt", undefined, "Declared Losses"));
          dl.appendChild(el("dd", undefined, sp.losses.join("; ")));
        }
      }
      card.appendChild(dl);
    }

    if (feat.spectralHeatmap) {
      card.appendChild(renderSpectralHeatmap(feat.spectralHeatmap));
    }

    if (feat.binaryCode) {
      const bc = feat.binaryCode;
      const stride = bc.record_stride_bytes;
      const records = stride && stride > 0 ? Math.floor(feat.byteLength / stride) : null;
      const dl = el("dl", "kv-grid compact-kv mono");
      dl.appendChild(el("dt", undefined, "Grammar"));
      dl.appendChild(el("dd", undefined, `${bc.grammar_id} (${bc.encoding}, executable: false)`));
      if (stride !== undefined) {
        dl.appendChild(el("dt", undefined, "Record Stride"));
        dl.appendChild(
          el(
            "dd",
            undefined,
            `${stride} bytes/frame${records !== null ? ` (${records} records)` : ""}`,
          ),
        );
      }
      card.appendChild(dl);

      if (bc.bitfield_layout && bc.bitfield_layout.length > 0) {
        const bfList = el("ul", "bitfield-list mono");
        for (const bf of bc.bitfield_layout) {
          const item = el("li");
          item.appendChild(
            el("strong", undefined, `${bf.name} [bits ${bf.bit_offset}..${bf.bit_offset + bf.bit_width - 1}]`),
          );
          if (bf.interpretation) {
            item.appendChild(el("span", "mono-muted", ` · ${bf.interpretation}`));
          }
          bfList.appendChild(item);
        }
        card.appendChild(bfList);
      }
    }

    if (feat.numericPreview.length >= 4) {
      card.appendChild(renderSparkline(feat.numericPreview));
    }
    if (feat.parsedJson !== null) {
      card.appendChild(el("pre", "json-pre mono", JSON.stringify(feat.parsedJson, null, 2)));
    }
    return card;
  }

  function renderInscriptionMode(s: PlayerSession): void {
    clear(stage);
    const layout = el("div", "mode-grid inscription-layout");

    const left = el("section", "panel");
    left.appendChild(
      el(
        "h2",
        "panel-title",
        `03 · Feature Artifacts & Non-Audio Inscriptions (${s.features.length})`,
      ),
    );

    if (s.features.length === 0) {
      left.appendChild(
        el("p", "mono-muted", "No separate features/ artifacts are packed in this archive."),
      );
    } else {
      for (const feat of s.features) {
        left.appendChild(renderFeatureCard(feat));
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
      const clockReadout = el(
        "div",
        "clock-digits mono",
        `${formatMs(currentTimeMs)} / ${formatMs(scoreDur)}`,
      );
      const barWrap = el("div", "silence-bar");
      const barFill = el("div", "silence-fill");
      barFill.style.width = `${Math.min(100, (currentTimeMs / scoreDur) * 100)}%`;
      barWrap.appendChild(barFill);

      const liveAbsenceCue = el(
        "p",
        "mono-muted",
        timedAbsenceCues.length > 0
          ? `${timedAbsenceCues.length} timed cue(s) recorded over ${formatMs(scoreDur)} without audio.`
          : `Recorded duration: ${formatMs(scoreDur)} (no embedded audio).`,
      );

      const clockControls = el("div", "callout-actions");
      const playBtn = el(
        "button",
        "btn btn-accent",
        absencePlaying ? "Pause Silent Score" : "Play Silent Score",
      );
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
        score.appendChild(
          el("h3", "sub-title", `Timed Cues Without Audio (${timedAbsenceCues.length})`),
        );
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
          li.appendChild(
            el("p", "cue-detail", `${cue.actorName} (${cue.actorType}) · ${cue.detail}`),
          );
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

    if (s.routeDecisions.length > 0) {
      score.appendChild(
        el("h3", "sub-title", `Route Decisions & Coded Silence (${s.routeDecisions.length})`),
      );
      for (const rd of s.routeDecisions) {
        const card = el("article", `absence-card cat-${rd.isCodedSilence ? "coded_silence" : "refusal"}`);
        const head = el("div", "absence-card-head");
        head.appendChild(el("strong", undefined, `${rd.gate} -> ${(rd.outcome ?? "halt").toUpperCase()}`));
        head.appendChild(
          el("span", "cue-badge", rd.modeChain.length > 0 ? rd.modeChain.join(" -> ") : "route_decision"),
        );
        card.appendChild(head);
        if (rd.reason) {
          card.appendChild(el("p", undefined, rd.reason));
        }
        const metaBits: string[] = [`authority: ${rd.authority}`];
        if (rd.subject) metaBits.push(`subject: ${rd.subject}`);
        if (rd.controlIds.length > 0) metaBits.push(`controls: ${rd.controlIds.join(", ")}`);
        card.appendChild(el("p", "mono-muted", metaBits.join(" · ")));
        score.appendChild(card);
      }
    }

    if (s.pruningState) {
      score.appendChild(
        el("p", "mono-muted", `Pruning state: ${s.pruningState} · Assurance: ${s.assurance}`),
      );
    }

    const ledger = el("section", "panel absence-ledger");
    ledger.appendChild(
      el("h2", "panel-title", `Attributed Absences & Boundaries (${s.absences.length})`),
    );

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

  function renderCollectionMemberCard(
    member: CollectionMemberSummary,
    collectionBaseUrl: string | null,
  ): HTMLElement {
    const card = el("article", `member-card status-${member.status}`);
    const head = el("div", "absence-card-head");
    head.appendChild(el("strong", undefined, member.role ?? member.shortGenesisId));
    head.appendChild(el("span", `cue-badge status-badge-${member.status}`, member.status.toUpperCase()));
    card.appendChild(head);

    const details: string[] = [`genesis: ${member.shortGenesisId}…`];
    if (member.headCount > 0) details.push(`${member.headCount} head(s)`);
    if (member.offsetMs !== null) {
      details.push(
        `offset ${formatMs(member.offsetMs)}${member.durationMs !== null ? ` (${formatMs(member.durationMs)})` : ""}`,
      );
    }
    if (member.relativePath) details.push(member.relativePath);
    if (member.resolverUri) details.push(`resolver: ${member.resolverUri}`);
    card.appendChild(el("p", "mono-muted", details.join(" · ")));

    if (member.absenceReason) {
      card.appendChild(el("p", "member-absence-note", member.absenceReason));
    }

    if (member.status === "present" && member.relativePath && collectionBaseUrl) {
      let safeTargetUrl: string | null = null;
      try {
        const base = new URL(collectionBaseUrl);
        const candidate = new URL(member.relativePath, base);
        if (
          (candidate.protocol === "http:" || candidate.protocol === "https:") &&
          candidate.origin === base.origin
        ) {
          safeTargetUrl = candidate.toString();
        }
      } catch {
        safeTargetUrl = null;
      }
      if (safeTargetUrl) {
        const openBtn = el("button", "btn btn-sm", "Inspect Member Archive ->");
        openBtn.type = "button";
        openBtn.addEventListener("click", () => {
          remoteInput.value = safeTargetUrl!;
          void openRemote(safeTargetUrl!, member.relativePath!);
        });
        card.appendChild(openBtn);
      }
    }
    return card;
  }

  function renderCollectionStage(c: CollectionSession): void {
    clear(stage);
    const layout = el("div", "mode-grid collection-layout");
    const left = el("section", "panel collection-primary");
    const right = el("aside", "panel collection-secondary");

    const memberByGenesis = new Map<string, CollectionMemberSummary>(
      c.members.map((m) => [m.genesisId, m]),
    );

    if (c.description) {
      left.appendChild(el("p", "absence-epigraph", c.description));
    }

    // 1. Listening Score Interactive Scrubber & Coded Silence Evaluator
    if (c.scoreTracks.length > 0) {
      const dur = Math.max(1, c.durationMs);
      left.appendChild(
        el("h2", "panel-title", `Listening Score · ${c.scoreTracks.length} Tracks (${formatMs(dur)})`),
      );

      const deck = el("div", "score-deck");
      const clockRow = el("div", "controls-row");
      const clockDigits = el("div", "clock-digits mono", `${formatMs(scoreTimeMs)} / ${formatMs(dur)}`);
      const playBtn = el("button", "btn btn-accent", scorePlaying ? "Pause Score" : "Play Score");
      playBtn.type = "button";
      const resetBtn = el("button", "btn", "Reset");
      resetBtn.type = "button";
      const ctrlGroup = el("div", "callout-actions");
      ctrlGroup.appendChild(playBtn);
      ctrlGroup.appendChild(resetBtn);
      clockRow.appendChild(clockDigits);
      clockRow.appendChild(ctrlGroup);
      deck.appendChild(clockRow);

      const scrubber = el("input", "score-scrubber");
      scrubber.type = "range";
      scrubber.min = "0";
      scrubber.max = String(dur);
      scrubber.step = "100";
      scrubber.value = String(Math.round(scoreTimeMs));
      scrubber.setAttribute("aria-label", "Score playhead (ms)");
      deck.appendChild(scrubber);

      // Quick jump buttons for coded_silence & withheld cues
      const jumpRow = el("div", "track-switcher");
      const jumpPoints: Array<{ label: string; ms: number; tone: string }> = [
        { label: "Start (0.0s)", ms: 0, tone: "" },
      ];
      for (const track of c.scoreTracks) {
        for (const cue of track.cues) {
          if (track.kind === "coded_silence") {
            const mid = Math.round((cue.start_ms + cue.end_ms) / 2);
            jumpPoints.push({
              label: `Coded Silence (${(mid / 1000).toFixed(1)}s)`,
              ms: mid,
              tone: "jump-silence",
            });
          } else if (
            track.kind === "sound" &&
            cue.member_genesis_id &&
            memberByGenesis.get(cue.member_genesis_id)?.status !== "present"
          ) {
            const mid = Math.round((cue.start_ms + cue.end_ms) / 2);
            jumpPoints.push({
              label: `Withheld Window (${(mid / 1000).toFixed(1)}s)`,
              ms: mid,
              tone: "jump-absent",
            });
          }
        }
      }
      for (const jp of jumpPoints) {
        const b = el("button", `chip-btn ${jp.tone}`, jp.label);
        b.type = "button";
        b.addEventListener("click", () => {
          updateScoreCursor(jp.ms);
        });
        jumpRow.appendChild(b);
      }
      deck.appendChild(jumpRow);

      // Swimlanes for every ScoreTrack
      const lanesShell = el("div", "aperture-lanes-shell score-lanes");
      const playheads: HTMLElement[] = [];

      for (const track of c.scoreTracks) {
        const laneEl = el("div", `aperture-lane score-track-${track.kind}`);
        const gutter = el("div", "lane-gutter");
        gutter.appendChild(el("span", "lane-title", track.label ?? track.track_id));
        gutter.appendChild(el("span", "lane-subtitle mono", track.kind));

        const trackArea = el("div", "lane-track");
        const ph = el("div", "timeline-playhead");
        playheads.push(ph);
        trackArea.appendChild(ph);

        const rowEl = el("div", "lane-row");
        for (const cue of track.cues) {
          const leftPct = Math.max(0, Math.min(98, (cue.start_ms / dur) * 100));
          const widthPct = Math.max(
            2,
            Math.min(100 - leftPct, ((cue.end_ms - cue.start_ms) / dur) * 100),
          );
          const mem = cue.member_genesis_id ? memberByGenesis.get(cue.member_genesis_id) : undefined;
          const isAbsentMember = Boolean(mem && mem.status !== "present");
          const segClass =
            track.kind === "coded_silence"
              ? "aperture-seg score-cue-coded_silence"
              : isAbsentMember
                ? "aperture-seg score-cue-absent"
                : `aperture-seg score-cue-${track.kind}`;
          const seg = el("button", segClass);
          seg.type = "button";
          seg.style.left = `${leftPct}%`;
          seg.style.width = `${widthPct}%`;
          seg.title = `${cue.cue_id} (${formatMs(cue.start_ms)}–${formatMs(cue.end_ms)})${cue.text ? ` · ${cue.text}` : ""}${cue.absence_reason ? ` · ${cue.absence_reason}` : ""}`;
          seg.appendChild(el("span", "seg-label", cue.text ?? cue.cue_id));
          seg.addEventListener("click", () => {
            updateScoreCursor(Math.round((cue.start_ms + cue.end_ms) / 2));
          });
          rowEl.appendChild(seg);
        }
        trackArea.appendChild(rowEl);
        laneEl.appendChild(gutter);
        laneEl.appendChild(trackArea);
        lanesShell.appendChild(laneEl);
      }
      deck.appendChild(lanesShell);

      // Live Evaluation Box driven directly by c.evaluateAt(scoreTimeMs)
      const evalBox = el("div", "score-eval-box");
      deck.appendChild(evalBox);

      function updateScoreCursor(nextMs: number): void {
        scoreTimeMs = Math.max(0, Math.min(dur, nextMs));
        clockDigits.textContent = `${formatMs(scoreTimeMs)} / ${formatMs(dur)}`;
        scrubber.value = String(Math.round(scoreTimeMs));
        const pct = `${(scoreTimeMs / dur) * 100}%`;
        for (const ph of playheads) {
          ph.style.left = pct;
        }

        const ev = c.evaluateAt(scoreTimeMs);
        clear(evalBox);

        const stateTone = ev.coded_silence_active
          ? "state-coded-silence"
          : ev.absent_sound_cues.length > 0
            ? "state-absent"
            : ev.audible_sound_cues.length > 0
              ? "state-audible"
              : "state-quiet";
        const stateText = ev.coded_silence_active
          ? ev.sound_overridden_by_coded_silence
            ? "CODED SILENCE ACTIVE · OVERLAPPING SOUND CUES SUPPRESSED"
            : "CODED SILENCE ACTIVE · ZERO AUDIO"
          : ev.absent_sound_cues.length > 0
            ? `HONEST ABSENCE ACTIVE (${ev.absent_sound_cues.map((a) => a.member_status.toUpperCase()).join(", ")})`
            : ev.audible_sound_cues.length > 0
              ? `AUDIBLE SOUND ACTIVE (${ev.audible_sound_cues.length} cue${ev.audible_sound_cues.length === 1 ? "" : "s"})`
              : "NO ACTIVE SOUND CUE";

        evalBox.appendChild(el("div", `score-state-banner mono ${stateTone}`, stateText));

        const evalGrid = el("div", "score-eval-grid");
        const addBucket = (title: string, lines: string[], emptyText: string): void => {
          const b = el("div", "eval-bucket");
          b.appendChild(el("h4", "eval-bucket-title mono", title));
          if (lines.length === 0) {
            b.appendChild(el("p", "mono-muted", emptyText));
          } else {
            const ul = el("ul", "eval-list");
            for (const line of lines) {
              ul.appendChild(el("li", "mono-muted", line));
            }
            b.appendChild(ul);
          }
          evalGrid.appendChild(b);
        };

        addBucket(
          `Audible Sound (${ev.audible_sound_cues.length})`,
          ev.audible_sound_cues.map(
            (cue) => `${cue.cue_id} [${formatMs(cue.start_ms)}–${formatMs(cue.end_ms)}]`,
          ),
          "None audible at playhead.",
        );
        addBucket(
          `Suppressed by Coded Silence (${ev.suppressed_sound_cues.length})`,
          ev.suppressed_sound_cues.map(
            (cue) => `${cue.cue_id} (muted without skipping playhead time)`,
          ),
          "None suppressed.",
        );
        addBucket(
          `Absent / Withheld Sound (${ev.absent_sound_cues.length})`,
          ev.absent_sound_cues.map(
            (cue) =>
              `${cue.cue_id} [${cue.member_status}]${cue.absence_reason ? ` · ${cue.absence_reason}` : ""}`,
          ),
          "No absent member cues at playhead.",
        );
        addBucket(
          `Coded Silence / Listening / Text (${ev.coded_silence_cues.length + ev.listening_cues.length + ev.text_cues.length})`,
          [
            ...ev.coded_silence_cues.map(
              (cue) => `CODED SILENCE · ${cue.absence_reason ?? cue.cue_id}`,
            ),
            ...ev.listening_cues.map((cue) => `LISTENING · ${cue.text ?? cue.cue_id}`),
            ...ev.text_cues.map((cue) => `NOTE · ${cue.text ?? cue.cue_id}`),
          ],
          "No synchronized overlay cues.",
        );
        evalBox.appendChild(evalGrid);
      }

      scrubber.addEventListener("input", () => {
        updateScoreCursor(Number(scrubber.value));
      });

      playBtn.addEventListener("click", () => {
        if (scorePlaying) {
          stopScoreClock();
          playBtn.textContent = "Play Score";
          return;
        }
        scorePlaying = true;
        playBtn.textContent = "Pause Score";
        scoreLastTick = performance.now();
        scoreTimerId = window.setInterval(() => {
          const now = performance.now();
          const next = scoreTimeMs + (now - scoreLastTick);
          scoreLastTick = now;
          updateScoreCursor(next);
          if (scoreTimeMs >= dur) {
            stopScoreClock();
            playBtn.textContent = "Play Score";
          }
        }, 100);
      });

      resetBtn.addEventListener("click", () => {
        stopScoreClock();
        playBtn.textContent = "Play Score";
        updateScoreCursor(0);
      });

      updateScoreCursor(scoreTimeMs);
      left.appendChild(deck);
    }

    // 2. Session Weave Moves Timeline
    if (c.moves.length > 0) {
      left.appendChild(el("h2", "panel-title", `Session Weave Moves (${c.moves.length})`));
      const moveList = el("ol", "moves-timeline");
      for (const mv of c.moves) {
        const li = el("li", `move-card role-${mv.role}`);
        const head = el("div", "absence-card-head");
        const titleCluster = el("div", "pass-title-wrap");
        titleCluster.appendChild(el("span", `micro-pill mono move-role-${mv.role}`, mv.role.toUpperCase()));
        if (mv.decision_outcome) {
          titleCluster.appendChild(
            el(
              "span",
              `micro-pill mono ${mv.decision_outcome === "proceed" ? "pill-ok" : "pill-danger"}`,
              mv.decision_outcome.toUpperCase(),
            ),
          );
        }
        if (mv.move_id) {
          titleCluster.appendChild(el("strong", "mono", mv.move_id));
        }
        head.appendChild(titleCluster);
        head.appendChild(el("span", "cue-badge", mv.timestamp));
        li.appendChild(head);
        if (mv.summary) {
          li.appendChild(el("p", undefined, mv.summary));
        }
        const refBits: string[] = [];
        if (mv.genesis_id) {
          const m = memberByGenesis.get(mv.genesis_id);
          refBits.push(`encounter: ${m?.role ?? mv.genesis_id.slice(0, 19) + "…"}`);
        }
        if (mv.layer_id) {
          refBits.push(`layer: ${mv.layer_id.slice(0, 19)}…`);
        }
        if (refBits.length > 0) {
          li.appendChild(el("p", "mono-muted", refBits.join(" · ")));
        }
        moveList.appendChild(li);
      }
      left.appendChild(moveList);
    }

    // 3. Cross-Encounter Ties
    if (c.ties.length > 0) {
      left.appendChild(el("h3", "sub-title", `Cross-Encounter Ties (${c.ties.length})`));
      for (const tie of c.ties) {
        const fromMem = memberByGenesis.get(tie.from_genesis_id);
        const toMem = memberByGenesis.get(tie.to_genesis_id);
        const card = el("article", "tie-card");
        const head = el("div", "tie-head mono");
        head.appendChild(
          el(
            "span",
            `micro-pill status-badge-${fromMem?.status ?? "present"}`,
            `${fromMem?.role ?? tie.from_genesis_id.slice(0, 15)} (${fromMem?.status ?? "present"})`,
          ),
        );
        head.appendChild(el("span", "tie-arrow", `--[${tie.relation_type}]-->`));
        head.appendChild(
          el(
            "span",
            `micro-pill status-badge-${toMem?.status ?? "present"}`,
            `${toMem?.role ?? tie.to_genesis_id.slice(0, 15)} (${toMem?.status ?? "present"})`,
          ),
        );
        card.appendChild(head);
        if (tie.note) {
          card.appendChild(el("p", undefined, tie.note));
        }
        const rangeBits: string[] = [];
        if (tie.from_time_range_ms) {
          rangeBits.push(
            `from ${formatMs(tie.from_time_range_ms[0])}–${formatMs(tie.from_time_range_ms[1])}`,
          );
        }
        if (tie.to_time_range_ms) {
          rangeBits.push(
            `to ${formatMs(tie.to_time_range_ms[0])}–${formatMs(tie.to_time_range_ms[1])}`,
          );
        }
        if (rangeBits.length > 0) {
          card.appendChild(el("p", "mono-muted", rangeBits.join("  ->  ")));
        }
        left.appendChild(card);
      }
    }

    // Right rail: Members & Honest Absence counts + Child Collections
    right.appendChild(
      el("h2", "panel-title", `Members & Honest Absence (${c.members.length})`),
    );

    const statusStrip = el("div", "badge-row status-summary-strip");
    for (const status of ["present", "withheld", "forgotten", "unavailable"] as const) {
      statusStrip.appendChild(
        el(
          "span",
          `micro-pill mono status-badge-${status}`,
          `${status}: ${c.statusCounts[status]}`,
        ),
      );
    }
    right.appendChild(statusStrip);

    const baseUrl =
      activeSourceUrl &&
      (activeSourceUrl.startsWith("http://") || activeSourceUrl.startsWith("https://"))
        ? activeSourceUrl
        : null;
    for (const member of c.members) {
      right.appendChild(renderCollectionMemberCard(member, baseUrl));
    }

    if (c.childCollections.length > 0) {
      right.appendChild(
        el("h3", "sub-title", `Child Collections (${c.childCollections.length})`),
      );
      for (const child of c.childCollections) {
        const card = el("article", "feature-card");
        card.appendChild(el("strong", "mono", child.collection_id));
        const bits: string[] = [];
        if (child.member_count !== undefined) bits.push(`${child.member_count} members`);
        if (child.sha256) bits.push(`sha256:${child.sha256.slice(0, 14)}…`);
        if (child.relative_path) bits.push(child.relative_path);
        if (child.resolver_uri) bits.push(child.resolver_uri);
        card.appendChild(el("p", "mono-muted", bits.join(" · ")));
        right.appendChild(card);
      }
    }

    layout.appendChild(left);
    layout.appendChild(right);
    stage.appendChild(layout);
  }

  async function renderStage(): Promise<void> {
    if (collectionSession) {
      renderCollectionStage(collectionSession);
      return;
    }
    if (!session) {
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

  async function openErrorState(
    sourceName: string,
    code: string,
    message: string,
    targetRef: string | null,
  ): Promise<PlayerSession> {
    const errSession = await openAuditumSession(new Uint8Array(0), { sourceName });
    const patched: PlayerSession = {
      ...errSession,
      title: `Load failed (${sourceName})`,
      subject: message,
      absences: [
        {
          category: "verification_error",
          title: code,
          detail: message,
          authority: null,
          timestamp: null,
          targetRef,
          basis: "refused",
        },
      ],
    };
    await loadSession(patched, { sourceUrl: null, specimenId: null });
    return patched;
  }

  async function openFile(file: File, reservedGen?: number): Promise<void> {
    const gen = reservedGen ?? ++loadGeneration;
    setStatus("VERIFYING…", "idle");
    if (isCollectionPath(file.name) || file.type === "application/json") {
      try {
        const text = await file.text();
        const doc = JSON.parse(text) as unknown;
        const col = await openAuditumCollection(doc, { sourceName: file.name });
        if (gen !== loadGeneration) return;
        loadCollection(col, { sourceUrl: null, specimenId: null });
      } catch (err) {
        if (gen !== loadGeneration) return;
        const msg = err instanceof Error ? err.message : String(err);
        await openErrorState(file.name, "INVALID_COLLECTION", msg, file.name);
      }
      return;
    }
    const next = await openAuditumSession(file, { sourceName: file.name });
    if (gen !== loadGeneration) {
      return;
    }
    await loadSession(next, { sourceUrl: null, specimenId: null });
  }

  async function openRemote(
    url: string,
    label?: string,
    specimenId?: string | null,
  ): Promise<PlayerSession | CollectionSession> {
    const gen = ++loadGeneration;
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(url, window.location.href);
    } catch {
      return openErrorState(label ?? url, "INVALID_URL", "Invalid remote URL", url);
    }
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      return openErrorState(
        label ?? url,
        "INVALID_URL",
        `Remote URL must use http: or https:, got ${parsedUrl.protocol}`,
        url,
      );
    }
    const resolvedUrl = parsedUrl.toString();
    const matchedSpecimen = specimenId !== undefined ? specimenId : detectSpecimenId(url);

    if (isCollectionPath(resolvedUrl)) {
      setStatus("FETCHING COLLECTION…", "idle");
      try {
        const res = await fetch(resolvedUrl);
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} fetching collection`);
        }
        const rawText = await res.text();
        if (rawText.length > 8 * 1024 * 1024) {
          throw new Error("Collection JSON exceeds 8 MiB safety budget");
        }
        const doc = JSON.parse(rawText) as unknown;
        const col = await openAuditumCollection(doc, { sourceName: label ?? resolvedUrl });
        if (gen !== loadGeneration) return col;
        loadCollection(col, { sourceUrl: resolvedUrl, specimenId: matchedSpecimen });
        return col;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (gen !== loadGeneration) {
          return openAuditumSession(new Uint8Array(0), { sourceName: label ?? url });
        }
        return openErrorState(label ?? url, "REMOTE_COLLECTION_ERROR", msg, resolvedUrl);
      }
    }

    setStatus("FETCHING RANGE…", "idle");
    try {
      const next = await openRemoteAuditumSession(resolvedUrl, { sourceName: label ?? resolvedUrl });
      if (gen !== loadGeneration) {
        return next;
      }
      await loadSession(next, { sourceUrl: resolvedUrl, specimenId: matchedSpecimen });
      return next;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (gen !== loadGeneration) {
        return openAuditumSession(new Uint8Array(0), { sourceName: label ?? url });
      }
      return openErrorState(label ?? url, "REMOTE_FETCH_ERROR", msg, resolvedUrl);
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

  // Keyboard shortcuts 1-4 for archive modes
  window.addEventListener("keydown", (ev) => {
    if (
      ev.target instanceof HTMLInputElement ||
      ev.target instanceof HTMLTextAreaElement ||
      ev.target instanceof HTMLSelectElement
    ) {
      return;
    }
    const map: Record<string, PlayerMode> = {
      "1": "audio",
      "2": "trajectory",
      "3": "inscription",
      "4": "absence",
    };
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

  // Curated v1.0-draft3 showcase tray (relative ./demos/... URLs so GitHub Pages subpath hosting never 404s)
  if (window.location.protocol === "http:" || window.location.protocol === "https:") {
    for (const s of SAMPLE_SPECIMENS) {
      const btn = el(
        "button",
        `sample-chip${s.kind === "collection" ? " is-collection" : ""}`,
      );
      btn.type = "button";
      btn.dataset.specimenId = s.id;
      btn.title = s.hint;
      const [number, label] = s.label.split(" · ");
      btn.appendChild(el("span", "sample-num mono", number));
      btn.appendChild(el("span", "sample-label", label));
      btn.appendChild(el("span", "sample-hint", s.hint));
      btn.addEventListener("click", () => {
        const url = new URL(s.path, window.location.href).toString();
        remoteInput.value = url;
        void openRemote(url, s.path.split("/").pop() ?? s.id, s.id);
      });
      sampleButtons.set(s.id, btn);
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
      await loadSession(next, { sourceUrl: null, specimenId: null });
      return next;
    },
    async openCollection(doc: unknown, name = "collection.json"): Promise<CollectionSession> {
      const gen = ++loadGeneration;
      const next = await openAuditumCollection(doc, { sourceName: name });
      if (gen !== loadGeneration) {
        return next;
      }
      loadCollection(next, { sourceUrl: null, specimenId: null });
      return next;
    },
    setMode(mode: PlayerMode): void {
      switchMode(mode);
    },
    setScoreTime(timeMs: number): void {
      if (!collectionSession) return;
      scoreTimeMs = Math.max(0, Math.min(collectionSession.durationMs, timeMs));
      renderCollectionStage(collectionSession);
    },
    getState() {
      return {
        mode: activeMode,
        isCollection: collectionSession !== null,
        collectionKind: collectionSession ? collectionSession.collectionKind : null,
        valid: session ? session.valid : collectionSession ? true : null,
        title: session ? session.title : collectionSession ? collectionSession.title : "",
        recommendedMode: session ? session.recommendedMode : null,
        trackCount: session ? session.tracks.length : 0,
        dagNodeCount: session ? session.dagNodes.length : 0,
        modelPassCount: session ? session.modelPasses.length : 0,
        featureCount: session ? session.features.length : 0,
        absenceCount: session
          ? session.absences.length
          : collectionSession
            ? collectionSession.absentMemberCount
            : 0,
        signatureCount: session ? session.signatures.filter((s) => s.valid).length : 0,
        policyStatus: session?.policyConformance ? session.policyConformance.status : null,
        transportKind: session ? session.transport.sourceKind : null,
      };
    },
  };

  // Support deep-link query param ?src=<url> (supports both .auditum and .collection.json)
  const querySrc = new URLSearchParams(window.location.search).get("src");
  if (querySrc) {
    remoteInput.value = querySrc;
    void openRemote(querySrc);
  }

  if (
    "serviceWorker" in navigator &&
    (window.location.protocol === "https:" ||
      window.location.hostname === "127.0.0.1" ||
      window.location.hostname === "localhost")
  ) {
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
