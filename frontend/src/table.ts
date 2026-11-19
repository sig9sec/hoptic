// The MTR-style hop table: per-ttl statistics over the rounds the client
// is holding. A ttl counts as "sent" in every round that reported it; a
// missing ttl inside a probed range was already filled in as a timeout by
// the server, so the stored hops are the probed range.

import { Round } from "./types";

export interface RowStats {
  ttl: number;
  sent: number;
  recv: number;
  lastMs: number | null;
  avgMs: number | null;
  bestMs: number | null;
  worstMs: number | null;
  jitterMs: number | null;
  stdevMs: number | null;
  lossPct: number;
  /** Answering addresses seen at this ttl, most seen first. */
  addrs: { addr: string; count: number }[];
  hostname: string | null;
  asn: number | null;
  asnOrg: string | null;
  country: string | null;
  city: string | null;
  ix: string | null;
  destination: boolean;
}

export function hopStats(rounds: Round[]): RowStats[] {
  const byTtl = new Map<
    number,
    {
      sent: number;
      recv: number;
      rtts: number[];
      addrs: Map<string, number>;
      hostname: string | null;
      asn: number | null;
      asnOrg: string | null;
      country: string | null;
      city: string | null;
      ix: string | null;
      destination: boolean;
    }
  >();

  for (const round of rounds) {
    for (const hop of round.hops) {
      let row = byTtl.get(hop.ttl);
      if (!row) {
        byTtl.set(hop.ttl, {
          sent: 0,
          recv: 0,
          rtts: [],
          addrs: new Map(),
          hostname: null,
          asn: null,
          asnOrg: null,
          country: null,
          city: null,
          ix: null,
          destination: false,
        });
        row = byTtl.get(hop.ttl);
      }
      if (!row) continue;
      row.sent += 1;
      row.destination = hop.destination;
      if (hop.addr !== null && hop.hostname !== null) row.hostname = hop.hostname;
      if (hop.addr !== null && hop.country !== null) {
        row.country = hop.country;
        row.city = hop.city;
      }
      if (hop.addr !== null && hop.ix != null) row.ix = hop.ix;
      if (hop.addr !== null && hop.asn !== null) {
        row.asn = hop.asn;
        row.asnOrg = hop.asn_org;
      }
      if (hop.addr !== null) {
        row.recv += 1;
        row.addrs.set(hop.addr, (row.addrs.get(hop.addr) ?? 0) + 1);
        if (hop.rtt_us !== null) row.rtts.push(hop.rtt_us / 1000);
      }
    }
  }

  const rows: RowStats[] = [];
  for (const [ttl, row] of byTtl) {
    const rtts = row.rtts;
    const sum = rtts.reduce((acc, value) => acc + value, 0);
    const avg = rtts.length > 0 ? sum / rtts.length : null;
    const stdev =
      avg !== null && rtts.length > 0
        ? Math.sqrt(
            rtts.reduce((acc, value) => acc + (value - avg) ** 2, 0) / rtts.length,
          )
        : null;
    let jitter: number | null = null;
    if (rtts.length > 1) {
      let diff = 0;
      for (let i = 1; i < rtts.length; i += 1) diff += Math.abs(rtts[i] - rtts[i - 1]);
      jitter = diff / (rtts.length - 1);
    }
    rows.push({
      ttl,
      sent: row.sent,
      recv: row.recv,
      lastMs: rtts.length > 0 ? rtts[rtts.length - 1] : null,
      avgMs: avg,
      bestMs: rtts.length > 0 ? Math.min(...rtts) : null,
      worstMs: rtts.length > 0 ? Math.max(...rtts) : null,
      jitterMs: jitter,
      stdevMs: stdev,
      lossPct: row.sent > 0 ? ((row.sent - row.recv) / row.sent) * 100 : 0,
      addrs: [...row.addrs.entries()]
        .map(([addr, count]) => ({ addr, count }))
        .sort((a, b) => b.count - a.count),
      hostname: row.hostname,
      asn: row.asn,
      asnOrg: row.asnOrg,
      country: row.country,
      city: row.city,
      ix: row.ix,
      destination: row.destination,
    });
  }
  rows.sort((a, b) => a.ttl - b.ttl);
  return rows;
}

export function renderTable(container: HTMLElement, rounds: Round[]): void {
  const rows = hopStats(rounds);
  if (rows.length === 0) {
    container.replaceChildren(emptyNote("no rounds yet"));
    return;
  }
  const table = document.createElement("table");
  table.innerHTML = `
    <thead>
      <tr>
        <th>ttl</th><th>address</th><th>hostname</th><th>asn</th><th>geo</th>
        <th>loss</th><th>sent</th><th>recv</th><th>last</th><th>avg</th>
        <th>best</th><th>worst</th><th>jitter</th><th>stdev</th>
      </tr>
    </thead>
    <tbody></tbody>
  `;
  const body = table.tBodies[0];
  for (const row of rows) {
    body.appendChild(renderRow(row));
  }
  container.replaceChildren(table);
}

function renderRow(row: RowStats): HTMLTableRowElement {
  const tr = document.createElement("tr");
  tr.setAttribute("data-ttl", String(row.ttl));
  if (row.destination) tr.classList.add("destination");
  tr.title = "click to highlight this hop on the map";
  const addr =
    row.addrs.length === 0
      ? "???"
      : row.addrs.length === 1
        ? row.addrs[0].addr
        : `${row.addrs[0].addr} (+${row.addrs.length - 1})`;
  const asn = row.asn !== null ? `AS${row.asn}` : "";
  const cells: Array<{ text: string; node?: Node; title?: string; loss?: boolean }> = [
    { text: String(row.ttl) },
    { text: addr, title: row.addrs.map((item) => item.addr).join("\n") },
    { text: row.hostname ?? "" },
    { text: asn, title: row.asnOrg ?? undefined },
    geoCell(row),
    { text: `${row.lossPct.toFixed(1)}%`, loss: row.lossPct > 0 },
    { text: String(row.sent) },
    { text: String(row.recv) },
    { text: fmtMs(row.lastMs) },
    { text: fmtMs(row.avgMs) },
    { text: fmtMs(row.bestMs) },
    { text: fmtMs(row.worstMs) },
    { text: fmtMs(row.jitterMs) },
    { text: fmtMs(row.stdevMs) },
  ];
  for (const cell of cells) {
    const td = document.createElement("td");
    if (cell.node) td.appendChild(cell.node);
    td.appendChild(document.createTextNode(cell.text));
    if (cell.title) td.title = cell.title;
    if (cell.loss) td.classList.add("loss");
    tr.appendChild(td);
  }
  return tr;
}

/** The geo cell: a flag image from the ISO code, the code itself, and the
 * country name (plus city) as the tooltip. */
function geoCell(row: RowStats): { text: string; node?: Node; title?: string } {
  if (!row.country) return { text: "" };
  const img = document.createElement("img");
  img.className = "flag";
  img.src = `/flags/${row.country.toLowerCase()}.svg`;
  img.alt = row.country;
  img.decoding = "async";
  img.addEventListener("error", () => img.remove());
  const place = [regionName(row.country), row.city, row.ix]
    .filter(Boolean)
    .join(" - ");
  return { text: ` ${row.country}`, node: img, title: place || undefined };
}

let regionNames: Intl.DisplayNames | undefined;
function regionName(code: string): string {
  regionNames ??= (() => {
    try {
      return new Intl.DisplayNames(undefined, { type: "region" });
    } catch {
      return undefined;
    }
  })();
  try {
    return regionNames?.of(code) ?? code;
  } catch {
    return code;
  }
}

function fmtMs(value: number | null): string {
  if (value === null) return "-";
  return `${value.toFixed(1)}ms`;
}

function emptyNote(text: string): HTMLElement {
  const p = document.createElement("p");
  p.className = "empty";
  p.textContent = text;
  return p;
}
