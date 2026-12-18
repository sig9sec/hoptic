// The map view: MapLibre for the basemap, deck.gl for the path overlays.
//
// One segment per consecutive pair of located hops. Adjacent located hops
// draw a latency-colored arc; a pair that spans silent (or unlocated) hops
// draws a dashed gray line instead, so an unknown stretch never looks like
// a measured link. Hop placements that fail a speed-of-light sanity check
// are drawn hollow and their segments grayed, rather than pretending the
// geometry is trustworthy.

import { Map as MlMap, addProtocol, setWorkerUrl } from "maplibre-gl";
import "maplibre-gl/dist/maplibre-gl.css";
import type {
  AddProtocolResponseData,
  GetResourceResponse,
  StyleSpecification,
} from "maplibre-gl";
import * as pmtiles from "pmtiles";
import { MapboxOverlay } from "@deck.gl/mapbox";
import { ArcLayer, PathLayer, ScatterplotLayer, TextLayer } from "@deck.gl/layers";
import { PathStyleExtension } from "@deck.gl/extensions";
import type { Layer, PickingInfo } from "@deck.gl/core";
import { hopticMapStyle } from "./mapstyle";
import { Hop, Round } from "./types";

export interface MapCallbacks {
  onHover: (text: string | null, x: number, y: number) => void;
  onHopClick: (ttl: number) => void;
}

/** One vantage's path for the overlay comparison. */
export interface OverlayPath {
  vantage: string;
  rounds: Round[];
}

export interface MapHandle {
  el: HTMLElement;
  setPath: (targetId: string, rounds: Round[]) => void;
  /** Other vantages' paths to the same host, drawn behind the primary. */
  setOverlays: (paths: OverlayPath[]) => void;
  /** The latest line capacity of the vantage that measured the shown
   * path, written at the path's first node; `null` hides it. */
  setCapacity: (label: string | null) => void;
  setVisible: (visible: boolean) => void;
  highlight: (ttl: number | null) => void;
  destroy: () => void;
}

/** Light in fiber travels roughly 200 km per ms one way, so the round-trip
 * floor for d km is d/100 ms. A claimed placement is suspect when the RTT
 * is below half that floor. */
const KM_PER_MS = 200;
const SUSPECT_FACTOR = 0.5;

const LABEL_STACK_PX = 15;
const PULSE_PERIOD_MS = 2600;

interface LocatedHop {
  hop: Hop;
  position: [number, number];
  rttMs: number | null;
  suspect: boolean;
  stack: number;
}

interface Segment {
  from: LocatedHop;
  to: LocatedHop;
  spansUnknown: boolean;
}

export function createMap(callbacks: MapCallbacks): MapHandle {
  // maplibre v6 derives its worker URL from the bundle location, which does
  // not survive bundling; vite emits the worker next to the build instead.
  setWorkerUrl("/maplibre-gl-worker.mjs");
  // maplibre v6's addProtocol takes a plain async loader; the pmtiles
  // Protocol class provides it through its `tile` method.
  const protocol = new pmtiles.Protocol();
  const tile = protocol.tile.bind(protocol);
  addProtocol("pmtiles", (params, controller) =>
    tile(params, controller) as Promise<GetResourceResponse<AddProtocolResponseData>>,
  );

  const el = document.createElement("div");
  el.className = "map-canvas";

  const map = new MlMap({
    container: el,
    style: hopticMapStyle() as StyleSpecification,
    center: [10, 45],
    zoom: 3,
    attributionControl: { compact: true },
  });
  // deck.gl hides the tooltip when the pointer is over empty map; this
  // covers leaving the map entirely.
  el.addEventListener("mouseleave", () => callbacks.onHover(null, 0, 0));

  const overlay = new MapboxOverlay({ layers: [] });
  map.addControl(overlay);

  let lastTargetId: string | null = null;
  let located: LocatedHop[] = [];
  let segments: Segment[] = [];
  let overlays: Array<{ vantage: string; color: [number, number, number]; segments: Segment[] }> = [];
  let pathPolyline: Array<[number, number]> = [];
  let pathLengths: number[] = [];
  let colorScaleMs = 1;
  let highlightTtl: number | null = null;
  let capacityLabel: string | null = null;
  let visible = false;
  let frame = 0;

  /// Fixed palette for comparison vantages, so the same vantage keeps its
  /// color while paths change.
  const VANTAGE_COLORS: Array<[number, number, number]> = [
    [86, 140, 245],
    [245, 166, 35],
    [120, 220, 232],
    [186, 120, 232],
    [140, 232, 60],
  ];
  const vantageColor = (name: string): [number, number, number] => {
    let hash = 0;
    for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
    return VANTAGE_COLORS[hash % VANTAGE_COLORS.length];
  };

  const hopColor = (rttMs: number | null, suspect: boolean): [number, number, number] => {
    if (suspect || rttMs === null) return [110, 110, 122];
    const ratio = Math.min(rttMs / colorScaleMs, 1);
    return hslToRgb((1 - ratio) * 0.36, 0.62, 0.45);
  };

  const buildLayers = (timeMs: number): Layer[] => {
    const layers: Layer[] = [];
    // Comparison vantages draw first, dimmed, behind the primary path.
    overlays.forEach((overlay, index) => {
      const arcs = overlay.segments.filter(
        (s) => !s.spansUnknown && !s.from.suspect && !s.to.suspect && !colocated(s),
      );
      layers.push(
        new ArcLayer<Segment>({
          id: `overlay-${index}`,
          data: arcs,
          getSourcePosition: (s) => s.from.position,
          getTargetPosition: (s) => s.to.position,
          getSourceColor: [...overlay.color, 120],
          getTargetColor: [...overlay.color, 120],
          getWidth: 1.2,
          widthUnits: "pixels",
          pickable: true,
          onHover: (info: PickingInfo<Segment>) =>
            callbacks.onHover(
              info.object ? `path from ${overlay.vantage}` : null,
              info.x ?? 0,
              info.y ?? 0,
            ),
        }) as Layer,
      );
    });
    if (located.length === 0) return layers;

    const arcs = segments.filter(
      (s) => !s.spansUnknown && !s.from.suspect && !s.to.suspect && !colocated(s),
    );
    const unknowns = segments.filter((s) => !arcs.includes(s));

    layers.push(
      new ArcLayer<Segment>({
        id: "arcs",
        data: arcs,
        getSourcePosition: (s) => s.from.position,
        getTargetPosition: (s) => s.to.position,
        getSourceColor: (s) => hopColor(s.from.rttMs, false),
        getTargetColor: (s) => hopColor(s.to.rttMs, false),
        getWidth: 2,
        widthUnits: "pixels",
        pickable: true,
        onHover: (info: PickingInfo<Segment>) =>
          callbacks.onHover(
            info.object ? segmentText(info.object) : null,
            info.x ?? 0,
            info.y ?? 0,
          ),
      }) as Layer,
      new PathLayer<Segment, { getDashArray: () => [number, number]; dashJustified: boolean }>({
        id: "unknown-segments",
        data: unknowns,
        getPath: (s) => [s.from.position, s.to.position],
        getColor: (s) => (s.from.suspect || s.to.suspect ? [90, 90, 100] : [110, 110, 122]),
        getWidth: 1.6,
        widthUnits: "pixels",
        getDashArray: () => [5, 3],
        dashJustified: true,
        extensions: [new PathStyleExtension({ dash: true })],
        pickable: true,
        onHover: (info: PickingInfo<Segment>) =>
          callbacks.onHover(
            info.object ? segmentText(info.object) : null,
            info.x ?? 0,
            info.y ?? 0,
          ),
      }) as Layer,
      new ScatterplotLayer<LocatedHop>({
        id: "nodes",
        data: located,
        getPosition: (h) => h.position,
        getRadius: (h) => (h.hop.destination ? 6 : 4),
        radiusUnits: "pixels",
        getFillColor: (h) => hopColor(h.rttMs, h.suspect),
        getLineColor: (h) => (h.suspect ? [220, 220, 230] : [17, 17, 23]),
        lineWidthUnits: "pixels",
        getLineWidth: (h) => (h.suspect ? 1.5 : 1),
        stroked: true,
        pickable: true,
        onHover: (info: PickingInfo<LocatedHop>) =>
          callbacks.onHover(
            info.object ? nodeText(info.object) : null,
            info.x ?? 0,
            info.y ?? 0,
          ),
        onClick: (info: PickingInfo<LocatedHop>) => {
          if (info.object) callbacks.onHopClick(info.object.hop.ttl);
          return true;
        },
      }) as Layer,
      new TextLayer<LocatedHop>({
        id: "labels",
        data: located,
        getPosition: (h) => h.position,
        getText: (h) => labelText(h),
        getPixelOffset: (h) => [12, -10 - h.stack * LABEL_STACK_PX],
        getSize: 11,
        getColor: [201, 201, 210],
        outlineColor: [11, 11, 15],
        outlineWidth: 2,
        fontSettings: { sdf: true },
        fontFamily: "ui-monospace, monospace",
        characterSet: "auto",
        pickable: false,
      }) as Layer,
    );

    // The vantage's latest line capacity, next to where its path starts.
    if (capacityLabel !== null && located.length > 0) {
      layers.push(
        new TextLayer<LocatedHop>({
          id: "capacity",
          data: [located[0]],
          getPosition: (h) => h.position,
          getText: () => capacityLabel ?? "",
          getPixelOffset: [12, 12],
          getSize: 12,
          getColor: [57, 196, 143],
          outlineColor: [11, 11, 15],
          outlineWidth: 3,
          fontSettings: { sdf: true },
          fontFamily: "ui-monospace, monospace",
          characterSet: "auto",
          pickable: false,
        }) as Layer,
      );
    }
    if (highlightTtl !== null) {
      const hop = located.find((h) => h.hop.ttl === highlightTtl);
      if (hop) {
        layers.push(
          new ScatterplotLayer<LocatedHop>({
            id: "highlight",
            data: [hop],
            getPosition: (h) => h.position,
            getRadius: 10,
            radiusUnits: "pixels",
            getFillColor: [255, 255, 255, 0],
            getLineColor: [127, 224, 182],
            getLineWidth: 2,
            lineWidthUnits: "pixels",
            stroked: true,
            filled: false,
          }) as Layer,
        );
      }
    }

    const pulse = pulsePosition(timeMs);
    if (pulse) {
      layers.push(
        new ScatterplotLayer<{ position: [number, number]; alpha: number }>({
          id: "pulse",
          data: pulse,
          getPosition: (d) => d.position,
          getRadius: (d) => 4 * d.alpha + 1,
          radiusUnits: "pixels",
          getFillColor: (d) => [235, 245, 240, Math.round(255 * d.alpha)],
          pickable: false,
        }) as Layer,
      );
    }
    return layers;
  };

  const render = (timeMs?: number) => {
    overlay.setProps({ layers: buildLayers(timeMs ?? performance.now()) });
  };

  const tick = (timeMs: number) => {
    if (!visible || located.length === 0) {
      frame = 0;
      return;
    }
    render(timeMs);
    frame = requestAnimationFrame(tick);
  };

  const setPath = (targetId: string, rounds: Round[]) => {
    computePath(rounds);
    render();
    if (targetId !== lastTargetId) {
      lastTargetId = targetId;
      fitToPath();
    }
    if (visible && frame === 0) frame = requestAnimationFrame(tick);
  };

  const setOverlays = (paths: OverlayPath[]) => {
    overlays = paths.map((path) => ({
      vantage: path.vantage,
      color: vantageColor(path.vantage),
      segments: segmentsOf(path.rounds).segments,
    }));
    render();
  };

  const setCapacity = (label: string | null) => {
    capacityLabel = label;
    render();
  };

  return {
    el,
    setPath,
    setOverlays,
    setCapacity,
    setVisible(next: boolean) {
      visible = next;
      if (visible) {
        map.resize();
        if (frame === 0 && located.length > 0) frame = requestAnimationFrame(tick);
      } else if (frame !== 0) {
        cancelAnimationFrame(frame);
        frame = 0;
      }
    },
    highlight(ttl: number | null) {
      highlightTtl = ttl;
      render();
    },
    destroy() {
      if (frame !== 0) cancelAnimationFrame(frame);
      map.remove();
    },
  };

  // --- path computation ---

  interface ComputedPath {
    located: LocatedHop[];
    segments: Segment[];
    polyline: Array<[number, number]>;
    lengths: number[];
  }

  function segmentsOf(rounds: Round[]): ComputedPath {
    const latest = rounds[rounds.length - 1];
    const located: LocatedHop[] = [];
    const segments: Segment[] = [];
    const polyline: Array<[number, number]> = [];
    const lengths: number[] = [];
    if (!latest) return { located, segments, polyline, lengths };

    const placed = latest.hops.filter((hop) => hop.latitude !== null && hop.longitude !== null);
    const placedTtls = new Set(placed.map((hop) => hop.ttl));
    // Colocated hops stack their labels instead of drawing zero-length arcs.
    const byCell = new Map<string, number>();
    for (const hop of placed) {
      const key = `${hop.latitude!.toFixed(3)},${hop.longitude!.toFixed(3)}`;
      const stack = byCell.get(key) ?? 0;
      byCell.set(key, stack + 1);
      located.push({
        hop,
        position: [hop.longitude!, hop.latitude!],
        rttMs: hop.rtt_us !== null ? hop.rtt_us / 1000 : null,
        suspect: false,
        stack,
      });
    }

    // Speed-of-light check: an RTT is measured from the probing host, so
    // compare each hop's RTT with its distance from the first located hop,
    // not with the polyline length between neighbors.
    const anchor = located[0]?.position;
    if (anchor) {
      for (const item of located) {
        const floorMs = (haversineKm(anchor, item.position) / KM_PER_MS) * SUSPECT_FACTOR;
        if (item.rttMs !== null && item.rttMs < floorMs) item.suspect = true;
      }
    }

    for (let i = 1; i < located.length; i += 1) {
      const from = located[i - 1];
      const to = located[i];
      const between = latest.hops.filter(
        (hop) => hop.ttl > from.hop.ttl && hop.ttl < to.hop.ttl,
      );
      segments.push({
        from,
        to,
        spansUnknown: between.some((hop) => hop.addr === null || !placedTtls.has(hop.ttl)),
      });
    }

    for (const item of located) polyline.push(item.position);
    for (let i = 1; i < polyline.length; i += 1) {
      lengths.push(haversineKm(polyline[i - 1], polyline[i]));
    }
    return { located, segments, polyline, lengths };
  }


  function computePath(rounds: Round[]) {
    const computed = segmentsOf(rounds);
    located = computed.located;
    segments = computed.segments;
    pathPolyline = computed.polyline;
    pathLengths = computed.lengths;
    if (computed.located.length > 0) {
      const rtts = computed.located
        .filter((h) => !h.suspect && h.rttMs !== null)
        .map((h) => h.rttMs!);
      colorScaleMs = Math.max(percentile(rtts, 0.95), 1);
    }
  }

  function fitToPath() {
    if (located.length === 0) return;
    if (located.length === 1) {
      map.jumpTo({ center: located[0].position, zoom: 5 });
      return;
    }
    const lons = located.map((h) => h.position[0]);
    const lats = located.map((h) => h.position[1]);
    map.fitBounds(
      [
        [Math.min(...lons), Math.min(...lats)],
        [Math.max(...lons), Math.max(...lats)],
      ],
      { padding: 80, maxZoom: 7, duration: 600 },
    );
  }

  function pulsePosition(timeMs: number): Array<{ position: [number, number]; alpha: number }> | null {
    if (pathPolyline.length < 2) return null;
    const total = pathLengths.reduce((acc, value) => acc + value, 0);
    if (total <= 0) return null;
    const phase = (timeMs % PULSE_PERIOD_MS) / PULSE_PERIOD_MS;
    const dots: Array<{ position: [number, number]; alpha: number }> = [];
    for (let trail = 0; trail < 4; trail += 1) {
      const fraction = (phase - trail * 0.015 + 1) % 1;
      const target = fraction * total;
      let acc = 0;
      for (let i = 0; i < pathLengths.length; i += 1) {
        const length = pathLengths[i];
        if (acc + length >= target) {
          const local = length > 0 ? (target - acc) / length : 0;
          dots.push({
            position: [
              pathPolyline[i][0] + (pathPolyline[i + 1][0] - pathPolyline[i][0]) * local,
              pathPolyline[i][1] + (pathPolyline[i + 1][1] - pathPolyline[i][1]) * local,
            ],
            alpha: 1 - trail * 0.22,
          });
          break;
        }
        acc += length;
      }
    }
    return dots.length > 0 ? dots : null;
  }
}

function segmentText(s: Segment): string {
  const { from, to, spansUnknown } = s;
  const lines = [`${from.hop.ttl} -> ${to.hop.ttl}`];
  if (spansUnknown) lines.push("unknown stretch (silent or unlocated hops in between)");
  if (from.suspect || to.suspect) {
    lines.push("placement suspect: rtt below the speed-of-light minimum");
  }
  return lines.join("\n");
}

function nodeText(h: LocatedHop): string {
  const parts = [`ttl ${h.hop.ttl}`];
  if (h.rttMs !== null) parts.push(`${h.rttMs.toFixed(1)}ms`);
  if (h.hop.city) parts.push(h.hop.city);
  else if (h.hop.hostname) parts.push(h.hop.hostname);
  if (h.hop.ix) parts.push(h.hop.ix);
  if (h.suspect) parts.push("location suspect");
  return parts.join(" - ");
}

function labelText(h: LocatedHop): string {
  if (h.hop.asn_org) return h.hop.asn_org;
  if (h.hop.hostname) return h.hop.hostname;
  if (h.hop.city) return `${h.hop.city}, ${h.hop.country ?? ""}`;
  return h.hop.addr ?? "???";
}

function colocated(s: Segment): boolean {
  return (
    Math.abs(s.from.position[0] - s.to.position[0]) < 1e-4 &&
    Math.abs(s.from.position[1] - s.to.position[1]) < 1e-4
  );
}

function haversineKm(a: [number, number], b: [number, number]): number {
  const toRad = Math.PI / 180;
  const lat1 = a[1] * toRad;
  const lat2 = b[1] * toRad;
  const dLat = (b[1] - a[1]) * toRad;
  const dLon = (b[0] - a[0]) * toRad;
  const h =
    Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}

function percentile(sortedable: number[], p: number): number {
  const sorted = [...sortedable].sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  const rank = Math.min(sorted.length, Math.ceil(p * sorted.length));
  return sorted[Math.max(0, rank - 1)];
}

/** hsl(h in 0..1, s, l) to an rgb triple, deck.gl wants 0..255. */
function hslToRgb(h01: number, s: number, l: number): [number, number, number] {
  const h = h01;
  const to = (n: number) => {
    const k = (n + h * 12) % 12;
    const a = s * Math.min(l, 1 - l);
    return Math.round(255 * (l - a * Math.max(-1, Math.min(k - 3, Math.min(9 - k, 1)))));
  };
  return [to(0), to(8), to(4)];
}
