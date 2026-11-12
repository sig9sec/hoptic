// Entry point: renders the sidebar, the hop table, the heatmap, and the
// map view from the shared store, and re-renders when a WebSocket message
// changes it.

import { renderHeatmap } from "./heatmap";
import { renderFeed } from "./events";
import type { MapHandle } from "./map";
import { ClientTarget, connect, store } from "./state";
import { renderTable } from "./table";
import { Round } from "./types";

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

type View = "table" | "map" | "events";
let view: View = "table";
let mapHandle: MapHandle | null = null;
let highlightedTtl: number | null = null;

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
  if (view === "map") {
    const map = await ensureMap();
    map.setVisible(true);
    const target = store.selectedTarget();
    if (target) map.setPath(target.id, target.rounds);
  } else {
    mapHandle?.setVisible(false);
  }
  if (view === "events") {
    renderFeed(eventFeed, eventsFilter.checked);
  }
}

function applyRowHighlight(): void {
  for (const row of hopTable.querySelectorAll("tr[data-ttl]")) {
    const ttl = Number(row.getAttribute("data-ttl"));
    const selected = ttl === highlightedTtl;
    row.classList.toggle("highlighted", selected);
    if (selected) row.scrollIntoView({ block: "nearest" });
  }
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
  const items = store.targets.map((target) => {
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
    button.addEventListener("click", () => store.select(target.id));
    return button;
  });
  targetList.replaceChildren(...items);
}

function sidebarMeta(target: ClientTarget): string {
  const mode =
    target.protocol === "icmp" ? "icmp" : `${target.protocol}:${target.port}`;
  const last = target.rounds[target.rounds.length - 1];
  const when = last ? `${secondsAgo(last.completed_at_ms)} ago` : "waiting";
  return `${mode} - ${when}`;
}

function health(target: ClientTarget): string {
  const last = target.rounds[target.rounds.length - 1];
  if (!last) return "gray";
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
  const rounds: Round[] = target.rounds;
  renderHeader(target);
  renderTable(hopTable, rounds);
  hookRowClicks();
  applyRowHighlight();
  renderHeatmap(heatCanvas, rounds, tooltip);
  if (view === "map" && mapHandle) mapHandle.setPath(target.id, rounds);
  if (view === "events") renderFeed(eventFeed, eventsFilter.checked);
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
  const p = document.createElement("p");
  p.textContent = parts.join(" - ");
  targetHeader.replaceChildren(h1, p);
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

for (const button of viewSwitch.querySelectorAll("button")) {
  button.addEventListener("click", () => {
    void switchView(button.dataset.view as View);
  });
}

eventsFilter.addEventListener("change", () => {
  renderFeed(eventFeed, eventsFilter.checked);
});

store.subscribe(render);
// Times ("12s ago") go stale between rounds, so refresh the sidebar cheaply.
window.setInterval(renderSidebar, 1000);
// The heatmap sizes itself to its container.
window.addEventListener("resize", () => {
  if (view === "table") renderMain();
});
connect();
