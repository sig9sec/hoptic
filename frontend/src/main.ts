// Entry point: renders the sidebar, the hop table, and the heatmap from
// the shared store, and re-renders when a WebSocket message changes it.

import { renderHeatmap } from "./heatmap";
import { ClientTarget, connect, store } from "./state";
import { renderTable } from "./table";
import { Round } from "./types";

const targetList = document.getElementById("target-list") as HTMLElement;
const targetHeader = document.getElementById("target-header") as HTMLElement;
const hopTable = document.getElementById("hop-table") as HTMLElement;
const heatCanvas = document.getElementById("heat-canvas") as HTMLCanvasElement;
const tooltip = document.getElementById("tooltip") as HTMLElement;
const connDot = document.getElementById("conn-dot") as HTMLElement;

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
  if (!target) {
    targetHeader.replaceChildren();
    hopTable.replaceChildren(empty("no targets"));
    heatCanvas.hidden = true;
    return;
  }
  const rounds: Round[] = target.rounds;
  renderHeader(target);
  renderTable(hopTable, rounds);
  renderHeatmap(heatCanvas, rounds, tooltip);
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

store.subscribe(render);
// Times ("12s ago") go stale between rounds, so refresh the sidebar cheaply.
window.setInterval(renderSidebar, 1000);
// The heatmap sizes itself to its container.
window.addEventListener("resize", renderMain);
connect();
