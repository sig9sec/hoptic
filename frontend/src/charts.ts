// History views over the database: the route strip (consecutive runs of
// an unchanged path, clickable to jump replay) and the long-term hop
// latency chart from the hourly aggregates.

import { HopSeriesPoint, RouteRun } from "./types";

/** Render the route history strip. `onJump(untilMs)` replays that time. */
export async function renderStrip(
  container: HTMLElement,
  targetId: string,
  onJump: (untilMs: number) => void,
): Promise<void> {
  let runs: RouteRun[] = [];
  try {
    const response = await fetch(`/api/routes?target=${encodeURIComponent(targetId)}`);
    if (!response.ok) return;
    runs = ((await response.json()) as { runs: RouteRun[] }).runs;
  } catch {
    return;
  }
  if (runs.length === 0) {
    container.replaceChildren();
    return;
  }
  // Cap the run count: with one-run-per-round flapping the blocks would
  // overflow the strip width, clipping the newest runs out of view.
  const shown = runs.slice(-200);
  // The strip spans from the first shown run to now; a run's width follows
  // its time coverage, so a long-stable path reads as one wide block.
  const first = shown[0].start_ms;
  const now = Date.now();
  const span = Math.max(now - first, 1);
  const strip = document.createElement("div");
  strip.className = "route-strip";
  for (const run of shown) {
    const left = Math.min(((run.start_ms - first) / span) * 100, 100);
    const width = Math.max(((run.end_ms - run.start_ms) / span) * 100, 0.6);
    const block = document.createElement("button");
    block.type = "button";
    block.className = "route-run";
    block.style.left = `${Math.min(left, 100 - width)}%`;
    block.style.width = `${width}%`;
    // A stable hue from the hash keeps recurring paths recognizable.
    block.style.setProperty("--run-hue", String(hashHue(run.hash)));
    const from = new Date(run.start_ms).toLocaleString();
    const to = new Date(run.end_ms).toLocaleString();
    block.title = `${from} - ${to}\n${run.rounds} rounds, ${run.hop_count} hops\nclick to replay around this path`;
    block.addEventListener("click", () => {
      const middle = run.start_ms + (run.end_ms - run.start_ms) / 2;
      onJump(Math.min(middle, now));
    });
    strip.appendChild(block);
  }
  container.replaceChildren(strip);
}

function hashHue(hash: string): number {
  let value = 0;
  for (const byte of hash.slice(0, 8)) {
    value = (value * 31 + byte.charCodeAt(0)) % 360;
  }
  return value;
}

export interface ChartsHandle {
  el: HTMLElement;
  setHours: (hours: number) => void;
  refresh: (targetId: string) => void;
}

/** Build the long-term per-hop latency chart. */
export function createCharts(tooltip: HTMLElement): ChartsHandle {
  const el = document.createElement("div");
  el.className = "charts";
  const bar = document.createElement("div");
  bar.className = "charts-bar";
  const canvas = document.createElement("canvas");
  canvas.className = "charts-canvas";
  const legend = document.createElement("div");
  legend.className = "charts-legend";
  el.append(bar, canvas, legend);

  let hours = 24;
  let target: string | null = null;
  let points: HopSeriesPoint[] = [];
  let series: Array<{ addr: string; points: HopSeriesPoint[] }> = [];
  let hover: Array<{ x: number; y: number; point: HopSeriesPoint }> = [];

  for (const option of [24, 72, 168]) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = option === 24 ? "24h" : option === 72 ? "3d" : "7d";
    button.addEventListener("click", () => setHours(option));
    bar.appendChild(button);
  }

  function setHours(next: number): void {
    hours = next;
    for (const button of bar.querySelectorAll("button")) {
      button.classList.toggle(
        "selected",
        button.textContent === (hours === 24 ? "24h" : hours === 72 ? "3d" : "7d"),
      );
    }
    void refresh();
  }

  async function refresh(): Promise<void> {
    if (!target) return;
    try {
      const response = await fetch(
        `/api/hopseries?target=${encodeURIComponent(target)}&hours=${hours}`,
      );
      if (!response.ok) return;
      points = ((await response.json()) as { points: HopSeriesPoint[] }).points;
    } catch {
      return;
    }
    // group by address, oldest first
    const byAddr = new Map<string, HopSeriesPoint[]>();
    for (const point of points) {
      byAddr.set(point.addr, [...(byAddr.get(point.addr) ?? []), point]);
    }
    series = [...byAddr.entries()].map(([addr, pts]) => ({ addr, points: pts }));
    draw();
  }
  function draw(): void {
    const wrap = canvas.parentElement;
    const width = Math.max(wrap?.clientWidth ?? 600, 300);
    const height = 280;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const now = Date.now();
    const start = now - hours * 3_600_000;
    const gutterLeft = 6;
    const gutterRight = 8;
    const top = 10;
    const bottom = height - 24;
    const values = points.flatMap((point) =>
      [point.p50_us, point.p95_us].filter((value): value is number => value !== null),
    );
    const maxMs = values.length > 0 ? Math.max(...values) / 1000 : 10;
    const x = (ms: number) => gutterLeft + ((ms - start) / (hours * 3_600_000)) * (width - gutterLeft - gutterRight);
    const y = (ms: number) => bottom - (ms / maxMs) * (bottom - top);

    // grid: three horizontal lines with ms labels
    ctx.font = "10px ui-monospace, monospace";
    ctx.fillStyle = "#5a5a64";
    ctx.strokeStyle = "#232329";
    ctx.textAlign = "left";
    for (const fraction of [0, 0.5, 1]) {
      const value = maxMs * fraction;
      const yy = y(value * 1000);
      ctx.beginPath();
      ctx.moveTo(gutterLeft, yy);
      ctx.lineTo(width - gutterRight, yy);
      ctx.stroke();
      ctx.fillText(`${Math.round(value)}ms`, gutterLeft + 2, yy - 3);
    }

    hover = [];
    series.forEach((serie, index) => {
      const hue = (index * 47) % 360;
      ctx.lineWidth = 1.5;
      ctx.strokeStyle = `hsl(${hue} 62% 60%)`;
      ctx.beginPath();
      let penDown = false;
      for (const point of serie.points) {
        const p50 = point.p50_us;
        if (p50 === null) {
          penDown = false;
          continue;
        }
        const px = x(point.hour_ms);
        const py = y(p50 / 1000);
        if (penDown) {
          ctx.lineTo(px, py);
        } else {
          ctx.moveTo(px, py);
          penDown = true;
        }
        hover.push({ x: px, y: py, point });
      }
      ctx.stroke();
      for (const point of serie.points) {
        const p50 = point.p50_us;
        if (p50 === null) continue;
        const px = x(point.hour_ms);
        const py = y(p50 / 1000);
        const loss = point.timeouts / Math.max(point.samples + point.timeouts, 1);
        if (loss > 0.02) {
          ctx.fillStyle = loss > 0.25 ? "#d95d5d" : "#d9b45d";
          ctx.fillRect(px - 1.5, py - 1.5, 3, 3);
        }
      }
    });

    legend.replaceChildren(
      ...series.slice(0, 24).map((serie, index) => {
        const item = document.createElement("span");
        item.className = "legend-item";
        const swatch = document.createElement("i");
        swatch.className = "swatch";
        swatch.style.background = `hsl(${(index * 47) % 360} 62% 60%)`;
        const label = document.createElement("span");
        label.textContent = serie.addr;
        item.append(swatch, label);
        return item;
      }),
    );
  }

  canvas.onmousemove = (event) => {
    const rect = canvas.getBoundingClientRect();
    const mx = event.clientX - rect.left;
    const my = event.clientY - rect.top;
    const near = hover.find(
      (point) => Math.abs(point.x - mx) < 6 && Math.abs(point.y - my) < 8,
    );
    if (!near) {
      tooltip.hidden = true;
      return;
    }
    const { point } = near;
    const loss = point.timeouts / Math.max(point.samples + point.timeouts, 1);
    const fmt = (us: number | null) => (us === null ? "-" : `${(us / 1000).toFixed(1)}ms`);
    tooltip.textContent = [
      new Date(point.hour_ms).toLocaleString(),
      point.addr,
      `p50 ${fmt(point.p50_us)} - p95 ${fmt(point.p95_us)} - p99 ${fmt(point.p99_us)}`,
      `loss ${(loss * 100).toFixed(0)}% of ${point.samples + point.timeouts} rounds`,
    ].join("\n");
    tooltip.style.left = `${event.clientX + 12}px`;
    tooltip.style.top = `${event.clientY + 12}px`;
    tooltip.hidden = false;
  };
  canvas.onmouseleave = () => {
    tooltip.hidden = true;
  };
  window.addEventListener("resize", draw);

  return {
    el,
    setHours,
    refresh: (targetId: string) => {
      target = targetId;
      void refresh();
    },
  };
}
