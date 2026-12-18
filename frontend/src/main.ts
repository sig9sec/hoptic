// Entry point: renders the sidebar, the hop table, the heatmap, and the
// map view from the shared store, and re-renders when a WebSocket message
// changes it.

import { renderHeatmap } from "./heatmap";
import { renderFeed } from "./events";
import { renderStrip, createCharts } from "./charts";
import type { MapHandle } from "./map";
import { compare, comparisonText } from "./compare";
import { ClientTarget, connect, store } from "./state";
import { renderTable } from "./table";
import { Round, CapacityResult } from "./types";

const targetList = document.getElementById("target-list") as HTMLElement;
const targetHeader = document.getElementById("target-header") as HTMLElement;
const hopTable = document.getElementById("hop-table") as HTMLElement;
const heatCanvas = document.getElementById("heat-canvas") as HTMLCanvasElement;
const tooltip = document.getElementById("tooltip") as HTMLElement;
const connDot = document.getElementById("conn-dot") as HTMLElement;
const viewSwitch = document.getElementById("view-switch") as HTMLElement;
const tableSection = document.getElementById("table-section") as HTMLElement;
const heatmapSection = document.getElementById("heatmap-section") as HTMLElement;
const mapSection = document.getElementById("map-section") as HTMLElement;
const eventsSection = document.getElementById("events-section") as HTMLElement;
const eventsFilter = document.getElementById("events-filter") as HTMLInputElement;
const eventFeed = document.getElementById("event-feed") as HTMLElement;
const probeSection = document.getElementById("probe-section") as HTMLElement;
const probeHost = document.getElementById("probe-host") as HTMLInputElement;
const probeProtocol = document.getElementById("probe-protocol") as HTMLSelectElement;
const probePort = document.getElementById("probe-port") as HTMLInputElement;
const probeVantage = document.getElementById("probe-vantage") as HTMLSelectElement;
const probeRun = document.getElementById("probe-run") as HTMLButtonElement;
const probeMtu = document.getElementById("probe-mtu") as HTMLButtonElement;
const probeStatus = document.getElementById("probe-status") as HTMLElement;
const probeTable = document.getElementById("probe-table") as HTMLElement;
const capacityRun = document.getElementById("capacity-run") as HTMLButtonElement;
const capacityResult = document.getElementById("capacity-result") as HTMLElement;
const replayToggle = document.getElementById("replay-toggle") as HTMLInputElement;
const replaySlider = document.getElementById("replay-slider") as HTMLInputElement;
const replayLabel = document.getElementById("replay-label") as HTMLElement;
const routeStrip = document.getElementById("route-strip") as HTMLElement;
const chartsSection = document.getElementById("charts-section") as HTMLElement;

type View = "table" | "map" | "events" | "probe" | "charts";
let view: View = "table";
let mapHandle: MapHandle | null = null;
let chartsHandle: ReturnType<typeof createCharts> | null = null;
let highlightedTtl: number | null = null;
let lastScrolledTtl: number | null = null;
let activeProbe: string | null = null;
/** Replay window per target id, fetched from /api/rounds. */
let replayRounds: Round[] | null = null;
let replayFetchTimer: number | null = null;

async function ensureMap(): Promise<MapHandle> {
  if (!mapHandle) {
    // deck.gl and maplibre are heavy; they load only when the map view is
    // first opened.
    const { createMap } = await import("./map");
    mapHandle = createMap({
      onHover: (text, x, y) => {
        if (text === null) {
          tooltip.hidden = true;
          return;
        }
        tooltip.textContent = text;
        tooltip.style.left = `${x + 12}px`;
        tooltip.style.top = `${y + 12}px`;
        tooltip.hidden = false;
      },
      onHopClick: (ttl) => {
        highlightedTtl = ttl;
        applyRowHighlight();
        mapHandle?.highlight(ttl);
      },
    });
    mapSection.appendChild(mapHandle.el);
  }
  return mapHandle;
}

async function switchView(next: View): Promise<void> {
  view = next;
  for (const button of viewSwitch.querySelectorAll("button")) {
    button.classList.toggle("selected", button.dataset.view === view);
  }
  tableSection.hidden = view !== "table";
  heatmapSection.hidden = view !== "table";
  mapSection.hidden = view !== "map";
  eventsSection.hidden = view !== "events";
  probeSection.hidden = view !== "probe";
  chartsSection.hidden = view !== "charts";
  if (view === "map") {
    const map = await ensureMap();
    map.setVisible(true);
    const target = store.selectedTarget();
    if (target) {
      map.setPath(target.id, target.rounds);
      const others = otherVantages(target);
      map.setOverlays(
        others.map((other) => ({ vantage: other.vantage, rounds: other.rounds })),
      );
      map.setCapacity(capacityBadgeFor(target));
    }
  } else {
    mapHandle?.setVisible(false);
  }
  if (view === "events") {
    renderFeed(eventFeed, eventsFilter.checked);
  }
  if (view === "probe") {
    renderProbe();
    void loadCapacityHistory();
    renderCapacity();
  }
  if (view === "charts") {
    const target = store.selectedTarget();
    if (target) refreshCharts(target.id);
  }
}

function refreshCharts(targetId: string): void {
  if (!chartsHandle) {
    chartsHandle = createCharts(tooltip);
    chartsSection.appendChild(chartsHandle.el);
  }
  chartsHandle.refresh(targetId);
}

function applyRowHighlight(): void {
  const changed = highlightedTtl !== lastScrolledTtl;
  for (const row of hopTable.querySelectorAll("tr[data-ttl]")) {
    const ttl = Number(row.getAttribute("data-ttl"));
    const selected = ttl === highlightedTtl;
    row.classList.toggle("highlighted", selected);
    // Scroll only when the highlight moves, not on every live re-render.
    if (selected && changed) row.scrollIntoView({ block: "nearest" });
  }
  lastScrolledTtl = highlightedTtl;
}

function hookRowClicks(): void {
  for (const row of hopTable.querySelectorAll("tr[data-ttl]")) {
    row.addEventListener("click", () => {
      const ttl = Number(row.getAttribute("data-ttl"));
      highlightedTtl = ttl === highlightedTtl ? null : ttl;
      applyRowHighlight();
      if (view === "map") mapHandle?.highlight(highlightedTtl);
    });
  }
}

function render(): void {
  renderSidebar();
  renderMain();
}

function renderSidebar(): void {
  connDot.className = `dot ${store.connection}`;
  connDot.title = store.connection;
  const items = sortedTargets().map((target) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = target.id === store.selected ? "target selected" : "target";
    const dot = document.createElement("span");
    dot.className = `dot ${health(target)}`;
    const host = document.createElement("span");
    host.className = "target-host";
    host.textContent = target.host;
    const meta = document.createElement("span");
    meta.className = "target-meta";
    meta.textContent = sidebarMeta(target);
    button.append(dot, host, meta);
    button.addEventListener("click", () => {
      store.select(target.id);
      replayRounds = null;
      if (replayToggle.checked) scheduleReplayFetch();
    });
    return button;
  });
  targetList.replaceChildren(...items);
}

/** Per-second refresh of just the freshness text and health dots. */
function tickSidebar(): void {
  const buttons = targetList.querySelectorAll("button.target");
  sortedTargets().forEach((target, index) => {
    const button = buttons[index];
    if (!button) return;
    const meta = button.querySelector(".target-meta");
    if (meta) meta.textContent = sidebarMeta(target);
    const dot = button.querySelector(".dot");
    if (dot) dot.className = `dot ${health(target)}`;
  });
  connDot.className = `dot ${store.connection}`;
}

function sidebarMeta(target: ClientTarget): string {
  const mode =
    target.protocol === "icmp" ? "icmp" : `${target.protocol}:${target.port}`;
  const family = familyLabel(target);
  const last = target.rounds[target.rounds.length - 1];
  const when = last ? `${secondsAgo(last.completed_at_ms)} ago` : "waiting";
  const where =
    target.vantage === store.localVantage ? "" : `${target.vantage} - `;
  return `${where}${mode}${family ? ` ${family}` : ""} - ${when}`;
}

/** `ipv4` or `ipv6` when the target is pinned to one family, else "". */
function familyLabel(target: ClientTarget): string {
  return target.family === "auto" ? "" : target.family;
}

/**
 * Other vantages measuring the same target: same name, protocol, port and
 * address family. They draw behind the selected path on the map.
 */
function otherVantages(target: ClientTarget): ClientTarget[] {
  return store.targets.filter(
    (other) =>
      other.id !== target.id &&
      other.host === target.host &&
      other.protocol === target.protocol &&
      other.port === target.port &&
      other.family === target.family &&
      other.rounds.length > 0,
  );
}

/** Local vantage first, then satellites grouped by name. */
function sortedTargets(): ClientTarget[] {
  return [...store.targets].sort((a, b) => {
    const aLocal = a.vantage === store.localVantage ? 0 : 1;
    const bLocal = b.vantage === store.localVantage ? 0 : 1;
    return aLocal - bLocal || a.vantage.localeCompare(b.vantage);
  });
}

function health(target: ClientTarget): string {
  const last = target.rounds[target.rounds.length - 1];
  if (!last) return "gray";
  // A satellite that stopped pushing looks like a stopped clock: its
  // "last round" ages out rather than flapping red.
  if (
    target.vantage !== store.localVantage &&
    Date.now() - last.completed_at_ms > 5 * Math.max(target.round_ms, 60_000)
  ) {
    return "gray";
  }
  if (last.target_found) return "green";
  return last.hops.some((hop) => hop.addr !== null) ? "yellow" : "red";
}

function renderMain(): void {
  const target = store.selectedTarget();
  viewSwitch.hidden = target === null;
  if (!target) {
    targetHeader.replaceChildren();
    hopTable.replaceChildren(empty("no targets"));
    heatCanvas.hidden = true;
    return;
  }
  // While replaying, the table and heatmap show the fetched window instead
  // of the live ring.
  const rounds: Round[] = replayRounds ?? target.rounds;
  renderHeader(target);
  renderTable(hopTable, rounds);
  hookRowClicks();
  applyRowHighlight();
  renderHeatmap(heatCanvas, rounds, tooltip);
  if (view === "map" && mapHandle) {
    mapHandle.setPath(target.id, target.rounds);
    // other vantages measuring the same target draw behind, for comparison
    const others = otherVantages(target);
    mapHandle.setOverlays(
      others.map((other) => ({ vantage: other.vantage, rounds: other.rounds })),
    );
    mapHandle.setCapacity(capacityBadgeFor(target));
  }
  if (view === "events") renderFeed(eventFeed, eventsFilter.checked);
  if (view === "probe") {
    renderProbe();
    renderCapacity();
  }
  if (view === "charts" && chartsHandle) chartsHandle.refresh(target.id);
  void renderStrip(routeStrip, target.id, jumpReplayTo);
}

/** Replay the window ending at `untilMs` (strip clicks). */
function jumpReplayTo(untilMs: number): void {
  const minutesBack = Math.round((Date.now() - untilMs) / 60_000);
  replayToggle.checked = true;
  replaySlider.value = String(Math.min(Math.max(minutesBack, 0), 10_080));
  scheduleReplayFetch();
}

// --- ad-hoc probe ---

async function runProbe(): Promise<void> {
  const host = probeHost.value.trim();
  if (!host) {
    probeStatus.textContent = "enter a host to trace";
    return;
  }
  const body: Record<string, unknown> = { host, protocol: probeProtocol.value };
  const port = Number(probePort.value);
  if (port > 0) body.port = port;
  if (probeVantage.value) body.vantage = probeVantage.value;
  const response = await fetch("/api/probe", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) {
    probeStatus.textContent = text;
    return;
  }
  const started = JSON.parse(text) as { probe_id: string };
  activeProbe = started.probe_id;
  renderProbe();
}

/** Offer every satellite that reported rounds as a place to trace from. */
function renderVantageOptions(): void {
  const vantages = [...new Set(store.targets.map((target) => target.vantage))]
    .filter((vantage) => vantage !== store.localVantage)
    .sort();
  const current = probeVantage.value;
  probeVantage.replaceChildren(new Option("from here", ""));
  for (const vantage of vantages) {
    probeVantage.append(new Option(`from ${vantage}`, vantage));
  }
  probeVantage.hidden = vantages.length === 0;
  probeVantage.value = vantages.includes(current) ? current : "";
}

function renderProbe(): void {
  renderVantageOptions();
  const latest = activeProbe ? store.probes.get(activeProbe) : undefined;
  if (!latest) {
    probeStatus.textContent = "run a short live trace to any host; nothing is stored";
    probeTable.replaceChildren();
    return;
  }
  const mode = latest.protocol === "icmp" ? "icmp" : `${latest.protocol}:${latest.port}`;
  const base = `${latest.host} (${latest.addr}, ${mode})${
    latest.vantage ? ` from ${latest.vantage}` : ""
  }`;
  probeStatus.textContent = latest.done
    ? latest.error
      ? `${base}: ${latest.error}`
      : `${base}: ${latest.rounds.length} rounds done`
    : `${base}: round ${latest.rounds.length}/${latest.expectedRounds}`;
  renderTable(probeTable, latest.rounds);
}

// --- history replay ---

function replayUntil(): number {
  const minutesBack = Number(replaySlider.value);
  return minutesBack === 0 ? Date.now() : Date.now() - minutesBack * 60_000;
}

function replayLabel2(): string {
  const minutes = Number(replaySlider.value);
  if (minutes === 0) return "now";
  if (minutes < 60) return `${minutes}m back`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ${minutes % 60}m back`;
  return `${Math.floor(minutes / 1440)}d ${Math.floor((minutes % 1440) / 60)}h back`;
}

function scheduleReplayFetch(): void {
  if (replayFetchTimer !== null) window.clearTimeout(replayFetchTimer);
  replayFetchTimer = window.setTimeout(() => {
    replayFetchTimer = null;
    void fetchReplay();
  }, 300);
}

async function fetchReplay(): Promise<void> {
  const target = store.selectedTarget();
  if (!target || !replayToggle.checked) return;
  replayLabel.textContent = replayLabel2();
  const query = new URLSearchParams({
    target: target.id,
    until: String(replayUntil()),
    limit: "90",
  });
  const response = await fetch(`/api/rounds?${query}`);
  if (!response.ok) {
    replayRounds = null;
    replayLabel.textContent = "history unavailable";
    return;
  }
  const body = (await response.json()) as { rounds: Round[] };
  replayRounds = body.rounds;
  renderMain();
}

function renderHeader(target: ClientTarget): void {
  const reached = target.rounds.filter((round) => round.target_found).length;
  const last = target.rounds[target.rounds.length - 1];
  const parts: string[] = [];
  if (target.probed_addr) parts.push(`probing ${target.probed_addr}`);
  if (target.rounds.length > 0) {
    parts.push(`${reached}/${target.rounds.length} rounds reached the destination`);
    parts.push(`every ${Math.round(target.round_ms / 1000)}s`);
    if (last) parts.push(`last round ${secondsAgo(last.completed_at_ms)} ago`);
  }
  const h1 = document.createElement("h1");
  h1.textContent = target.host;
  if (target.vantage !== store.localVantage) {
    const vantage = document.createElement("span");
    vantage.className = "vantage-tag";
    vantage.textContent = `from ${target.vantage}`;
    h1.append(vantage);
  }
  const family = familyLabel(target);
  if (family) {
    const tag = document.createElement("span");
    tag.className = "family-tag";
    tag.textContent = family;
    h1.append(tag);
  }
  const p = document.createElement("p");
  p.textContent = parts.join(" - ");
  targetHeader.replaceChildren(h1, p);
  // When the destination is not reached here, say what the other vantages
  // see: that is what tells this side's failure from the target's.
  const comparison = compare(target, otherVantages(target));
  if (comparison) {
    const note = document.createElement("p");
    note.className = "comparison";
    note.textContent = comparisonText(target.vantage, comparison);
    targetHeader.append(note);
  }
}

function secondsAgo(atMs: number): string {
  const seconds = Math.max(0, Math.round((Date.now() - atMs) / 1000));
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  return `${Math.floor(seconds / 3600)}h`;
}

function empty(text: string): HTMLElement {
  const p = document.createElement("p");
  p.className = "empty";
  p.textContent = text;
  return p;
}

// --- line capacity ---

let capacityHistoryLoaded = false;

async function loadCapacityHistory(): Promise<void> {
  if (capacityHistoryLoaded) return;
  capacityHistoryLoaded = true;
  try {
    const response = await fetch("/api/capacity");
    if (!response.ok) return;
    const body = (await response.json()) as { runs: CapacityResult[] };
    store.capacity = body.runs;
    renderCapacity();
  } catch {
    capacityHistoryLoaded = false;
  }
}

async function runCapacity(): Promise<void> {
  if (store.capacityRunning) return;
  const host = probeHost.value.trim();
  store.capacityRunning = true;
  store.capacityError = null;
  renderCapacity();
  // The result arrives on the WebSocket; a run that never reports must
  // not leave the button disabled forever.
  window.setTimeout(() => {
    if (store.capacityRunning) {
      store.applyCapacity(null, "no result arrived");
    }
  }, 60_000);
  try {
    const response = await fetch("/api/capacity", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(host ? { host } : {}),
    });
    if (!response.ok) store.applyCapacity(null, await response.text());
  } catch {
    store.applyCapacity(null, "could not reach hoptic");
  }
  renderCapacity();
}

function renderCapacity(): void {
  capacityRun.disabled = store.capacityRunning;
  capacityRun.textContent = store.capacityRunning ? "measuring ..." : "line capacity";
  const parts: HTMLElement[] = [];
  if (store.capacityRunning) {
    const status = document.createElement("p");
    status.className = "legend";
    status.textContent =
      "measuring for about 25 s: 4 s idle, then 10 s of download and 10 s of upload. The line is saturated meanwhile, so everything else on it is slower.";
    parts.push(status);
  }
  if (store.capacityError) {
    const error = document.createElement("p");
    error.className = "capacity-error";
    error.textContent = `capacity test failed: ${store.capacityError}`;
    parts.push(error);
  }
  const latest = store.capacity.at(-1);
  if (latest && !store.capacityRunning) parts.push(renderCapacityResult(latest));
  capacityResult.hidden = parts.length === 0;
  capacityResult.replaceChildren(...parts);
}

function renderCapacityResult(latest: CapacityResult): HTMLElement {
  const box = document.createElement("div");
  const when = secondsAgo(latest.at_ms);
  const title = document.createElement("p");
  title.textContent = `Line capacity via ${latest.server}, ${
    when === "0s" ? "just now" : `${when} ago`
  }: ${rate(latest.download_bps)} down, ${rate(latest.upload_bps)} up.`;
  const latency = document.createElement("p");
  latency.textContent = latencyText(latest);
  box.append(title, latency);
  const chart = capacityChart(store.capacity);
  if (chart) box.append(chart);
  return box;
}

function latencyText(run: CapacityResult): string {
  if (run.idle_rtt_us === null || !run.probe_host) {
    return "Latency under load was not measured: the probe destination did not answer.";
  }
  const parts = [`Latency to ${run.probe_host}: ${ms(run.idle_rtt_us)} idle`];
  let worst = 0;
  if (run.download_rtt_us !== null) {
    parts.push(`${ms(run.download_rtt_us)} under download`);
    worst = Math.max(worst, run.download_rtt_us - run.idle_rtt_us);
  }
  if (run.upload_rtt_us !== null) {
    parts.push(`${ms(run.upload_rtt_us)} under upload`);
    worst = Math.max(worst, run.upload_rtt_us - run.idle_rtt_us);
  }
  return `${parts.join(", ")}. Rise under load: ${ms(worst)}.`;
}

/** Down and up capacity over time: one line each, for the runs on record. */
function capacityChart(runs: CapacityResult[]): SVGSVGElement | null {
  if (runs.length < 2) return null;
  const width = 480;
  const height = 64;
  const pad = 4;
  const max = Math.max(...runs.map((run) => Math.max(run.download_bps, run.upload_bps)), 1);
  const x = (index: number) => pad + (index / (runs.length - 1)) * (width - 2 * pad);
  const y = (bps: number) => height - pad - (bps / max) * (height - 2 * pad);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("preserveAspectRatio", "none");
  svg.setAttribute("class", "capacity-chart");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "down and up capacity over time");
  const series: Array<[number[], string]> = [
    [runs.map((run) => run.download_bps), "var(--accent)"],
    [runs.map((run) => run.upload_bps), "var(--blue)"],
  ];
  for (const [values, color] of series) {
    const line = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
    line.setAttribute(
      "points",
      values.map((value, index) => `${x(index)},${y(value)}`).join(" "),
    );
    line.style.fill = "none";
    line.style.stroke = color;
    line.style.strokeWidth = "1.5";
    line.style.vectorEffect = "non-scaling-stroke";
    svg.append(line);
  }
  return svg;
}

/** The latest line capacity for the map node of the vantage that measured it. */
function capacityBadgeFor(target: ClientTarget): string | null {
  const latest = store.capacity.at(-1);
  if (!latest || latest.vantage !== target.vantage) return null;
  return `${rate(latest.download_bps)} down / ${rate(latest.upload_bps)} up`;
}

function rate(bps: number): string {
  return bps >= 1e9
    ? `${(bps / 1e9).toFixed(2)} Gbit/s`
    : `${(bps / 1e6).toFixed(1)} Mbit/s`;
}

function ms(microseconds: number): string {
  return `${(microseconds / 1000).toFixed(1)} ms`;
}

capacityRun.addEventListener("click", () => {
  void runCapacity();
});

for (const button of viewSwitch.querySelectorAll("button")) {
  button.addEventListener("click", () => {
    void switchView(button.dataset.view as View);
  });
}

eventsFilter.addEventListener("change", () => {
  renderFeed(eventFeed, eventsFilter.checked);
});

probeRun.addEventListener("click", () => {
  void runProbe();
});
probeHost.addEventListener("keydown", (event) => {
  if (event.key === "Enter") void runProbe();
});
probeMtu.addEventListener("click", () => {
  void runMtu();
});

/** Measure the path MTU to the host in the probe form. */
async function runMtu(): Promise<void> {
  const host = probeHost.value.trim();
  if (!host) {
    probeStatus.textContent = "enter a host to measure";
    return;
  }
  probeStatus.textContent = `measuring path MTU to ${host} ...`;
  try {
    const response = await fetch("/api/mtu", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ host }),
    });
    const text = await response.text();
    if (!response.ok) {
      probeStatus.textContent = text;
      return;
    }
    const result = JSON.parse(text) as {
      addr: string;
      mtu: number;
      limited_by?: string | null;
      attempts: number;
      verified: boolean;
    };
    const limited = result.limited_by ? `, limited at ${result.limited_by}` : "";
    const verified = result.verified ? "" : ", unverified (no ICMP feedback observed)";
    probeStatus.textContent =
      `path MTU to ${host} (${result.addr}): ${result.mtu} bytes - ` +
      `${mtuContext(result.mtu)}${limited}${verified} (${result.attempts} probes)`;
  } catch (err) {
    probeStatus.textContent = `measurement failed: ${err}`;
  }
}

function mtuContext(mtu: number): string {
  if (mtu >= 1500) return "standard Ethernet";
  if (mtu === 1492) return "PPPoE (DSL)";
  if (mtu >= 1480) return "slightly reduced (VLAN or tunnel overhead)";
  if (mtu >= 1420) return "tunnel overhead (typical for VPNs)";
  if (mtu >= 1280) return "reduced below the IPv6 minimum";
  return "unusually small";
}

replayToggle.addEventListener("change", () => {
  if (replayToggle.checked) {
    scheduleReplayFetch();
  } else {
    replayRounds = null;
    replayLabel.textContent = "now";
    renderMain();
  }
});
replaySlider.addEventListener("input", () => {
  if (replayToggle.checked) scheduleReplayFetch();
});

store.subscribe(render);
// Times ("12s ago") go stale between rounds. Update only the text and the
// health dots, so a full sidebar rebuild (which would drop hover and focus
// state) happens only when the target list actually changes.
window.setInterval(tickSidebar, 1000);
// The heatmap sizes itself to its container.
window.addEventListener("resize", () => {
  if (view === "table") renderMain();
});
connect();
