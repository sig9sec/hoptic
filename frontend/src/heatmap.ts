// Per-hop heatmap: one column per round (newest on the right), one row per
// hop of the current path. Rows follow the latest round, so a route change
// reshapes the grid; cells where another address answered at that ttl are
// shown in blue rather than folded into the new address's latency.

import { Hop, Round } from "./types";

const GUTTER = 236;
const ROW_H = 20;
const MIN_CELL_W = 5;
const MAX_CELL_W = 14;
const PADDING_BOTTOM = 6;

interface Cell {
  x: number;
  y: number;
  w: number;
  h: number;
  ttl: number;
  atMs: number;
  state: "reply" | "timeout" | "other" | "none";
  rttMs: number | null;
  addr: string | null;
}

export function renderHeatmap(
  canvas: HTMLCanvasElement,
  rounds: Round[],
  tooltip: HTMLElement,
): void {
  const wrap = canvas.parentElement;
  if (!wrap || rounds.length === 0) {
    canvas.hidden = true;
    return;
  }
  const latest = rounds[rounds.length - 1];
  const path: Hop[] = latest.hops;
  if (path.length === 0) {
    canvas.hidden = true;
    return;
  }
  canvas.hidden = false;

  const cssWidth = wrap.clientWidth;
  const cssHeight = path.length * ROW_H + PADDING_BOTTOM;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(cssWidth * dpr);
  canvas.height = Math.round(cssHeight * dpr);
  canvas.style.width = `${cssWidth}px`;
  canvas.style.height = `${cssHeight}px`;

  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, cssWidth, cssHeight);
  ctx.textBaseline = "middle";

  const gridWidth = cssWidth - GUTTER;
  const cellW = Math.max(
    MIN_CELL_W,
    Math.min(MAX_CELL_W, Math.floor(gridWidth / rounds.length)),
  );
  const columns = Math.max(1, Math.floor(gridWidth / cellW));
  const visible = rounds.slice(-columns);

  const maxRtt = percentile(
    visible.flatMap((round) => round.hops.map((hop) => hop.rtt_us)),
    0.95,
  );

  const cells: Cell[] = [];
  path.forEach((row, rowIndex) => {
    const y = rowIndex * ROW_H + 2;
    drawLabel(ctx, row, y);

    visible.forEach((round, columnIndex) => {
      const hop = round.hops.find((item) => item.ttl === row.ttl);
      const x = GUTTER + columnIndex * cellW;
      const cell: Cell = {
        x,
        y,
        w: cellW - 1,
        h: ROW_H - 4,
        ttl: row.ttl,
        atMs: round.completed_at_ms,
        state: "none",
        rttMs: null,
        addr: null,
      };
      if (hop) {
        if (hop.addr === null) {
          cell.state = "timeout";
        } else {
          cell.addr = hop.addr;
          cell.rttMs = hop.rtt_us !== null ? hop.rtt_us / 1000 : null;
          cell.state = hop.addr === row.addr ? "reply" : "other";
        }
      }
      cells.push(cell);
      ctx.fillStyle = cellColor(cell, maxRtt);
      if (cell.state !== "none") {
        ctx.fillRect(x, y, cell.w, cell.h);
      }
    });
  });

  attachHover(canvas, cells, tooltip);
}

function drawLabel(ctx: CanvasRenderingContext2D, hop: Hop, y: number): void {
  ctx.font = hop.destination
    ? "600 12px ui-monospace, monospace"
    : "12px ui-monospace, monospace";
  ctx.fillStyle = hop.destination ? "#7fe0b6" : "#9a9aa5";
  ctx.textAlign = "right";
  ctx.fillText(String(hop.ttl), 18, y + (ROW_H - 4) / 2);

  ctx.textAlign = "left";
  const label = hop.addr ?? "???";
  const maxChars = 30;
  const text = label.length > maxChars ? `${label.slice(0, maxChars - 1)}…` : label;
  ctx.fillStyle = hop.addr === null ? "#5a5a64" : "#c9c9d2";
  ctx.fillText(text, 26, y + (ROW_H - 4) / 2);
}

function cellColor(cell: Cell, maxRtt: number): string {
  switch (cell.state) {
    case "timeout":
      return "#26262c";
    case "other":
      return "#4c7fd0";
    case "reply": {
      if (cell.rttMs === null || maxRtt <= 0) return "#3f9e6c";
      const ratio = Math.min(cell.rttMs / maxRtt, 1);
      return `hsl(${Math.round(130 * (1 - ratio))} 62% 45%)`;
    }
    default:
      return "transparent";
  }
}

function attachHover(
  canvas: HTMLCanvasElement,
  cells: Cell[],
  tooltip: HTMLElement,
): void {
  canvas.onmousemove = (event) => {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const cell = cells.find(
      (item) => x >= item.x && x < item.x + item.w && y >= item.y && y < item.y + item.h,
    );
    if (!cell || cell.state === "none") {
      tooltip.hidden = true;
      return;
    }
    const at = new Date(cell.atMs).toLocaleTimeString();
    const lines: string[] = [`${at} - ttl ${cell.ttl}`];
    if (cell.state === "reply" && cell.rttMs !== null && cell.addr !== null) {
      lines.push(`${cell.addr} answered in ${cell.rttMs.toFixed(1)}ms`);
    } else if (cell.state === "reply" && cell.addr !== null) {
      lines.push(`${cell.addr} answered (no rtt)`);
    } else if (cell.state === "timeout") {
      lines.push("no reply");
    } else if (cell.state === "other" && cell.addr !== null) {
      lines.push(`another address answered: ${cell.addr}`);
    }
    tooltip.textContent = lines.join("\n");
    tooltip.style.left = `${event.clientX + 12}px`;
    tooltip.style.top = `${event.clientY + 12}px`;
    tooltip.hidden = false;
  };
  canvas.onmouseleave = () => {
    tooltip.hidden = true;
  };
}

function percentile(values: Array<number | null>, p: number): number {
  const sorted = values
    .filter((value): value is number => value !== null)
    .sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  const rank = Math.min(sorted.length, Math.ceil(p * sorted.length));
  return sorted[Math.max(0, rank - 1)] / 1000;
}
