# hoptic - implementation plan and roadmap

hoptic is a Linux network path monitor and visualizer. It continuously traceroutes
a configured set of targets, enriches each hop (reverse DNS, ASN, geolocation),
stores history in SQLite, analyzes the stream for route changes and performance
anomalies, and serves a real-time web UI: a world map with animated route arcs,
a live hop table, a per-hop latency heatmap, and an event feed.

Design principles:

- One self-contained Rust binary. The web UI is embedded in the binary at build
  time; the only external data is the MaxMind databases (downloaded with the
  user's license key) and the TOML config file.
- The probing layer is `trippy-core`, not our own ICMP stack. Everything trippy
  already does well (protocols, ECMP strategies, MPLS extensions, NAT detection)
  is used as-is and isolated behind one adapter module.
- The map is a secondary, approximate view. The ASN-level path is the primary
  representation of "where am I going", because router geolocation is unreliable
  (databases often place router IPs at the operator's HQ).

## Decisions (locked with the author, 2026-11-05)

| Topic          | Decision                                                        |
|----------------|-----------------------------------------------------------------|
| Backend        | Rust + `trippy-core` (pinned exact version, see Risks)          |
| UI delivery    | Web app served by hoptic on localhost, WebSocket push           |
| Map            | MapLibre GL JS + deck.gl ArcLayer                               |
| Geo/ASN data   | MaxMind GeoLite2 City + ASN, auto-downloaded with license key   |
| Probe protocol | ICMP by default; TCP 443 available as "real traffic" mode       |
| Privileges     | No root. Binary gets `CAP_NET_RAW` via setcap at install time.  |
| Alerting       | UI event feed only, for now                                     |
| Frontend build | Vite + npm, vanilla TypeScript (no framework)                   |
| Network scope  | Bind localhost only, no auth                                    |
| Retention      | Raw rounds ~7 days, hourly aggregates kept forever              |
| License        | MIT OR Apache-2.0                                               |

## Architecture

```
hoptic (single binary, tokio runtime)
├── probe        one trippy-core Tracer thread per target; rounds -> mpsc
├── enrich       rdns (hickory-resolver), ASN + geo (maxminddb), cached
├── store        SQLite writer (WAL, batched inserts), queries for the API
├── analyze      baselines, route-change detection, loss classification
└── web          axum: REST for history + /ws for live push
    └── UI       Vite/TS SPA embedded via rust-embed
```

Data flow: `probe -> mpsc -> {aggregate (memory), store (disk), analyze (events)}`
and `analyze/UI <- WebSocket broadcast`. One writer thread owns SQLite; the
aggregator keeps a ring buffer of the last N rounds per target for instant
live views without hitting the database.

### Probe layer

- One `trippy_core::Tracer` per target, spawned on its own thread
  (`Tracer::spawn`), supervised and restarted on error.
- ICMP + Paris ECMP strategy by default (Paris keeps the flow identifier
  constant so ECMP does not fabricate paths that never existed). TCP tracing
  falls back to the classic strategy with a fixed destination port: trippy does
  not support Paris/Dublin for TCP.
- Per-target config: host, protocol (icmp/tcp), port, first/max TTL, probe
  count, round interval, read timeout.
- Ad-hoc single-shot traces reuse the same adapter with `MaxRounds(1)`.

### Enrichment

- `maxminddb` crate reads GeoLite2-City and GeoLite2-ASN `.mmdb` files from
  hoptic's data dir. `hoptic update-geo` (and a periodic check at startup)
  downloads fresh copies using the license key from config. Databases are
  never redistributed, only fetched per installation (MaxMind terms).
- Reverse DNS via `hickory-resolver`, 2s timeout, negative caching.
- Enrichment results are cached by IP (TTL ~1 day) and snapshotted into stored
  hop rows, so history stays stable even when the geo database changes later.

### Storage (SQLite, WAL mode)

- `targets` - config snapshot of monitored targets (config file remains the
  source of truth; this table is the DB-side identity for foreign keys)
- `rounds` - one row per completed trace round: timestamps, duration,
  completion reason, hop count, route hashes (see Analysis)
- `hops` - one row per (round, ttl): address, hostname snapshot, ASN, geo
  snapshot, probes sent/received, loss pct, last/best/avg RTT, jitter
- `events` - route changes, latency anomalies, loss episodes, unreachability
- `agg_hourly` - hourly per-(target, hop) percentiles (p50/p95/p99), loss,
  jitter; raw rounds purged after ~7 days by a retention task

### Analysis (v1 heuristics, all local)

- Route change detection: hash the per-round hop IP sequence and the ASN
  sequence. ASN path change -> warning event; IP change with same ASN path ->
  informational event. Silent hops (`* * *`) are treated as "unknown" slots
  that do not break hash comparison by themselves.
- Latency anomalies: per (target, hop) EWMA baseline + MAD-based deviation,
  alert only after k consecutive abnormal rounds (k configurable, default 3).
  Uses percentiles from the ring buffer, never means.
- Loss classification: hop loss counts only if it carries through to the final
  hop. A mid-path hop with loss/latency spike while downstream hops are clean
  is marked "rate-limited ICMP" (informational), not an anomaly. This is the
  classic traceroute false positive.
- Unreachability: destination stops replying for k rounds while earlier hops
  still respond -> critical event.
- Known hard limits (documented in the UI, not "fixed"): the reverse path is
  invisible, ICMP/TCP probes can be treated differently from real traffic,
  MPLS tunnels hide hops, and per-hop RTT deltas across asymmetric routes are
  not link latencies. Comparing vantage points (future work) is the only real
  answer to the reverse path.

### Web API

REST (localhost):

- `GET /api/targets` - targets with live status and current path summary
- `GET /api/targets/:id/rounds?since=` - history for replay
- `GET /api/targets/:id/hopseries?ttl=&window=` - per-hop time series
- `GET /api/targets/:id/events`, `GET /api/events` - event history
- `POST /api/probe` - run an ad-hoc single-shot trace to any host, results
  streamed on the same WebSocket

`GET /ws` broadcasts JSON messages: `round` (live hop data), `event`,
`probe_result`. Config is read-only in the UI for v1: edit TOML, then SIGHUP
to reload.

### Frontend (single page, tabs per view)

- Map view: MapLibre GL + deck.gl ArcLayer. One arc per consecutive located
  hop pair, colored by per-hop latency (green -> yellow -> red by deviation
  from baseline), animated flow. Unlocated or silent hops render as dashed
  "unknown segment" lines. ASN labels on nodes. Clicking a hop syncs with the
  table and charts.
- Table view: MTR-style live hop table (ttl, addr, hostname, ASN, loss%,
  last/avg/best RTT, jitter) with per-hop heatmap timeline of recent rounds
  (uPlot or canvas grid: color = RTT, gray = loss, dark = no reply).
- Event feed: chronological anomalies with severity, plus a route-change
  history strip (timeline of distinct paths).

## Repository layout

```
hoptic/
├── Cargo.toml            single crate (split to workspace only if it hurts)
├── Makefile              build, setcap, install, frontend build
├── config.toml           example config
├── src/
│   ├── main.rs           CLI (clap): serve | trace <host> | update-geo
│   ├── config.rs
│   ├── probe.rs          trippy-core adapter + per-target supervisor
│   ├── enrich.rs         rdns + mmdb + cache
│   ├── store.rs          schema, migrations, writer, retention
│   ├── analyze.rs        baselines, route hashes, event emitters
│   └── web/              axum router, REST, WebSocket broadcast
└── frontend/             Vite + TypeScript SPA
```

`hoptic trace <host>` is a permanent debug subcommand: it prints rounds to
stdout and exercises the full probe path without any server, database, or UI.
It doubles as the M0 acceptance test.

## Roadmap

Each milestone ends with something runnable and manually verifiable.

### M0 - walking skeleton
- Cargo project, pinned deps, CLI skeleton with `trace` subcommand.
- trippy-core adapter: single ICMP trace to a host, rounds to stdout.
- Makefile target documenting `setcap cap_net_raw+ep` on the binary.
- Done when: `hoptic trace 1.1.1.1` prints hops and RTTs as a normal user
  after setcap, and fails with a clear message when the capability is missing.
- Status (2026-11-06): missing-capability error path verified. A setcap'd
  TCP trace to 1.1.1.1 reaches the destination. ICMP and UDP on that same
  run saw only the gateway; `--round-duration` exists so that can be retested
  with a round longer than the observed ~1.3s ICMP echo. A rebuild drops the
  file capability, so that retest needs `make setcap-debug` again.
  `hoptic trace` supports icmp/paris (default), tcp classic to a fixed port
  and udp/paris, cumulative mtr-style stats, multi-address hop marking and a
  tty live-refresh mode. The table stops at the first destination reply.

### M1 - engine
- TOML config load/validate; multi-target tracer supervision; mpsc ingestion.
- SQLite schema, migrations, batched writer, retention task.
- Enrichment: GeoLite2 City + ASN lookup, rdns, IP cache, snapshot into hops.
- `hoptic update-geo` downloader; `hoptic serve` runs headless with tracing logs.
- Done when: an overnight run against 3+ targets leaves complete rounds, hops
  and snapshots in the DB with stable memory and no unbounded growth.

### M2 - live UI
- axum server, WebSocket broadcast, Vite/TS scaffold embedded via rust-embed.
- Target list with health chips; live hop table; per-hop heatmap timeline.
- On reload, the UI reconstructs the recent past from the DB.
- Done when: it works as a better-MTR dashboard in two browser tabs at once,
  updating live every round.

### M3 - the map
- MapLibre + deck.gl integration, arcs per hop pair, latency coloring,
  animation, ASN labels, unknown-segment handling, map/table cross-linking.
- Done when: route changes are visibly followed live and the UI stays smooth
  on the author's machine with all targets active.

### M4 - analysis
- EWMA + MAD baselines, k-consecutive-round alerting, route hashes with
  IP/ASN two-tier events, loss carry-through logic, ICMP rate-limit
  classification, unreachability detection, event feed and history views.
- Done when: toggling VPN or restarting the router produces a route-change
  event; an induced outage produces the right classification; known
  rate-limited routers (tested on a real path) do not produce false alarms.

### M5 - polish and packaging
- Ad-hoc probes from the UI (POST /api/probe + live view), TCP 443 real-traffic
  mode per target and on demand, historical replay with a time slider,
  systemd user unit, install docs, release build with embedded frontend.

### Post-1.0 ideas (not committed)
- Push notifications via a generic webhook/ntfy.
- Multi-vantage: a second probe host to compare forward and reverse paths.
- RIPE Atlas integration for external vantage points.
- Path MTU detection (tracepath-style), PeeringDB IXP enrichment.

## Risks and honest caveats

- `trippy-core` is 0.x and documented as unstable. Mitigation: pin the exact
  version in Cargo.lock, wrap every use behind `src/probe.rs` so an upgrade
  touches one file, and follow its releases.
- `trippy-core` 0.13.0 unprivileged mode does not work on Linux (verified
  empirically, and still present on upstream master as of 2026-11-05): the
  icmp path sets `IP_HDRINCL` on a datagram socket, which the kernel rejects
  with `EOPNOTSUPP`, and the udp path sends probes from plain udp sockets
  whose ICMP errors are never received (the receive side is a datagram icmp
  socket that only sees probes sent through itself). Consequence: hoptic
  requires `CAP_NET_RAW` on Linux, which is the planned privilege model
  anyway. An unprivileged fallback would need an upstream fix (skip
  `IP_HDRINCL` for dgram sockets) or a patched fork; worth filing upstream.
- Router geolocation is approximate by nature; the UI labels it as such and
  keeps the ASN view primary. Sanity check: an RTT below the speed-of-light
  minimum for the claimed distance means the location is wrong, so the map
  renderer will down-rank impossible placements rather than draw absurd arcs.
- One vantage point cannot see the reverse path or the real application flow.
  This is a physical limit of the method, not a missing feature.
- CAP_NET_RAW on the binary means anything that can execute it can forge raw
  packets; acceptable for a personal tool, worth remembering anyway.
