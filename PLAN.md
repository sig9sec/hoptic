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
| Map            | MapLibre GL JS + deck.gl ArcLayer, local PMTiles basemap        |
| Geo/ASN data   | MaxMind GeoLite2 City + ASN, auto-downloaded with license key   |
| Probe protocol | ICMP by default; TCP 443 available as "real traffic" mode       |
| Address family | IPv4, then IPv6 if the name has no A record                     |
| Round interval | 1s for `hoptic trace`; 30s default for the daemon, per target   |
| Privileges     | `setcap cap_net_raw+p`. Held for the process lifetime.          |
| Alerting       | UI event feed only, for now                                     |
| Frontend build | Vite + npm, vanilla TypeScript (no framework)                   |
| Network scope  | Bind localhost only, no auth                                    |
| Retention      | Raw rounds ~7 days, hourly aggregates kept forever              |
| License        | MIT OR Apache-2.0                                               |

## Architecture

```
hoptic (single binary)
├── probe        one trippy-core Tracer thread per target; rounds -> mpsc
├── enrich       rdns (system resolver), ASN + geo (maxminddb), cached
├── store        SQLite writer (WAL, batched inserts), queries for the API
├── live         ring buffer of the last N rounds per target (the live view)
├── analyze      baselines, route-change detection, loss classification
└── web          axum (own tokio runtime): /api/targets + /ws live push
    └── UI       Vite/TS SPA embedded via rust-embed
```

Data flow: `probe -> mpsc -> {live (memory), store (disk), analyze (events)}`
and `live/analyze/UI <- WebSocket broadcast`. One writer thread owns SQLite
and is the only producer for the live view and the broadcast bus; probes stay
plain OS threads, and only the web layer runs on tokio. The live ring (90
rounds per target) is hydrated from the database when the target list is
set, so a browser connecting right after a hoptic restart still sees the
recent past.

### Probe layer

- One `trippy_core::Tracer` per target, spawned on its own thread
  (`Tracer::spawn`), supervised and restarted on error.
- ICMP + Paris ECMP strategy by default (Paris keeps the flow identifier
  constant so ECMP does not fabricate paths that never existed). TCP tracing
  falls back to the classic strategy with a fixed destination port: trippy does
  not support Paris/Dublin for TCP. Because of that, TCP traces can still
  split across equal-cost paths; a hop that answers from more than one address
  is a sign of that, not a measurement error.
- One probe per TTL per round. trippy has no "N probes per hop" knob, so a
  round is the sample. There is no separate probe-count setting.
- Each tracer gets its own ICMP identifier and sequence window, from a
  counter seeded per process with the process id and the clock: two hoptic
  processes on one machine (a daemon and `hoptic trace`) would otherwise
  start at the same identifier and accept each other's replies. Linux hands
  every ICMP reply to every raw socket, and trippy's default identifier is 0,
  which means "accept any". Concurrent ICMP traces with that default accept
  each other's replies.
- Per-target config: host, protocol (icmp/tcp/udp), port, address family,
  first/max TTL, round duration, read timeout.
- Round duration defaults to 1s for `hoptic trace` (interactive) and 30s for
  the daemon. A daemon watching several targets at 1 round/second is a lot of
  probe traffic, and it is what makes ICMP rate-limits look like outages.
- Hostnames resolve IPv4 first, then IPv6. The first address from the resolver
  is often IPv6, and a broken v6 path should not win by accident.
- The address family is part of a target's identity
  (`vantage|host|protocol|port|family`). An `ipv4` entry and an `ipv6` entry
  for one name are two targets with separate history and analysis, and
  `family = "both"` is shorthand for that pair. This is what makes IPv6
  breakage on a dual-stack name visible.
- A reply ends the path even when its source address is not the probed
  address (NAT, or a reply from another interface). Hops past that TTL are
  not part of the path: a TCP SYN with spare TTL still gets an answer from
  the target.
- Ad-hoc single-shot traces reuse the same adapter with `MaxRounds(1)`.
- `CAP_NET_RAW` is granted as permitted only (`cap_net_raw+p`). The process
  raises it to effective at startup. It is held for the process lifetime:
  a SIGHUP that adds a target has to open new sockets. Dropping the capability
  after the first connect, or splitting a privileged helper, is not worth a
  second architecture for a personal localhost tool. A rebuild replaces the
  binary, so setcap must be re-run after every build.

### Enrichment

- `maxminddb` crate reads GeoLite2-City and GeoLite2-ASN `.mmdb` files from
  hoptic's data dir. `hoptic update-geo` (and a check at startup) downloads
  fresh copies. Databases are never redistributed, only fetched per
  installation (MaxMind terms).
- The download uses MaxMind's permalink API: account id and license key as
  HTTP basic auth, not a license key in the query string. A HEAD request
  checks `Last-Modified` and does not count against the daily download limit;
  the archive is fetched only when the build is newer, then checked against
  the published sha256. The license key lives in `config.toml`, which is
  gitignored. The repo ships `config.toml.example` only. Without credentials,
  serve still runs and leaves geo columns empty.
- Reverse DNS via the system resolver (`getnameinfo`), 2s timeout, negative
  caching in hoptic. The current `hickory-resolver` wants a tokio runtime for
  a PTR lookup the system resolver already does, and the system resolver is
  the machine's own DNS view.
- Enrichment results are cached by IP (TTL ~1 day) and snapshotted into stored
  hop rows, so history stays stable even when the geo database changes later.
- Internet exchange membership comes from PeeringDB: the exchange LAN
  prefixes and names are downloaded anonymously at startup (weekly
  refresh, no key), and a hop inside a LAN prefix is labeled with the
  exchange in the geo tooltip and on the map. The API throttles large
  anonymous responses to about one per hour, so a failed or impolite
  refresh can leave the labels off until the next hoptic start; nothing
  else depends on it.

### Storage (SQLite, WAL mode)

- `targets` - config snapshot of monitored targets (config file remains the
  source of truth; this table is the DB-side identity for foreign keys)
- `rounds` - one row per completed trace round: timestamps, duration,
  completion reason, hop count, route hashes (see Analysis)
- `hops` - one sample per (round, ttl), never a running total. Columns:
  address or timeout, reply kind (echo, time exceeded, unreachable, or a
  direct TCP/UDP answer), whether this hop is the destination, RTT, and
  snapshotted hostname, ASN, and geo. Loss, averages, and jitter are computed
  when read. Storing those cumulatively and summing rows would double-count.
- `events` - route changes, latency anomalies, loss episodes, unreachability.
  Pruned with the same retention window as raw rounds; the live feed keeps
  the last 100 and rehydrates from the table after a restart.
- `agg_hourly` - the only cumulative table. Keyed by (target, hop IP, UTC
  hour), not by TTL. TTL is a position: insert a hop and every later TTL
  slides, so a TTL series mixes unrelated routers. An IP that moves is a new
  series. Columns: samples (replies), timeouts, p50/p95/p99, jitter. Loss is
  `timeouts / (samples + timeouts)`. A timeout is attributed to an IP only
  when every reply at that TTL in the same hour came from that IP. A split
  TTL, or a TTL that never answered, leaves its timeouts unattributed. Raw
  rounds are purged after ~7 days, and only after the hour has been rolled up.

### Analysis (v1 heuristics, all local)

- Route change detection hashes the hop sequence and the ASN sequence, with
  a silent hop stored as unknown. Unknown is not a wildcard and not an
  omitted hop, so `A * C` and `A B C` are different hashes. A new hash alerts
  only after it repeats for k consecutive rounds (default 3); one missed
  probe is not a route change.
  - Filling an unknown (`A * C` becomes `A B C`, and stays that way) is
    informational: a hop was learned.
  - `A B C` becoming `A * C` is a miss, not a change. If the next stable hash
    differs, that later hash is what gets classified.
  - An observed address changing is a route change. ASN-path change is a
    warning. An IP change with the same ASN path is informational.
- Latency anomalies: per (target, hop IP) EWMA baseline + MAD-based deviation,
  alert only after k consecutive abnormal rounds (k configurable, default 3).
  Uses percentiles from the ring buffer, never means. Keying this by TTL would
  follow the wrong router after a route change.
- Episodes open and close with the same evidence: k consecutive rounds in
  each direction. One contradictory observation never flips a state, which
  matters most for rate limiting, where a rate-limited router answering
  occasionally is the normal pattern, not a recovery.
- On (re)start the analyzer adopts each target's last stored path as its
  route reference, so a change that happened while hoptic was down is
  classified against the old path instead of silently becoming the new one.
- Loss classification: hop loss counts only if it carries through to the final
  hop. A mid-path hop with loss/latency spike while downstream hops are clean
  is marked "rate-limited ICMP" (informational), not an anomaly. This is the
  classic traceroute false positive.
- Unreachability: destination stops replying for k rounds while earlier hops
  still respond -> critical event.
- Probe failures are a signal of their own: a resolve or send error
  produces no rounds, so a local outage (no route, no DNS) is invisible to
  every round-based detector. The probe loop reports failures to the
  analyzer at most once per round duration; k consecutive reports become a
  `probe_failed` warning, closed by a `probe_recovered` info event on the
  next stored round. A round that could not start is not "the destination
  is not answering", and the messages say so.
- Known hard limits (documented in the UI, not "fixed"): the reverse path is
  invisible, ICMP/TCP probes can be treated differently from real traffic,
  MPLS tunnels hide hops, and per-hop RTT deltas across asymmetric routes are
  not link latencies. Comparing vantage points (future work) is the only real
  answer to the reverse path.

### Web API

The UI is served from the same binary (loopback only, default
`127.0.0.1:7700`, configured by `[web] listen`; the address must be
loopback because the UI has no authentication). Satellite rounds arrive
on a second listener (`[receive] listen`) that serves a single route, so
nothing but that token-checked route is ever reachable from another
machine.

- `GET /` and any static path - the embedded Vite build (rust-embed). In
  debug builds the files are read from `frontend/dist` at runtime, so UI
  iteration does not rebuild hoptic.
- `GET /api/targets` - the full live snapshot as JSON (same payload the
  WebSocket sends on connect).
- `GET /api/rounds?target=&until=&limit=` - stored rounds for replay.
- `GET /api/routes?target=` - consecutive runs of an unchanged path, the
  route history strip.
- `GET /api/events?before=&limit=` - stored events, newest first; `before`
  (an event id) pages back behind what the live feed holds.
- `GET /api/hopseries?target=&hours=` - hourly per-hop aggregates for the
  long-term charts.
- `POST /api/probe` - run an ad-hoc single-shot trace to any host, results
  streamed on the same WebSocket.
- `GET /metrics` - Prometheus exposition (round counters, destination
  reachability and RTT quantiles per target, event counters, process
  memory). Unconditional: it is loopback-bound like the rest of the UI.
- `POST /api/ingest` - satellite rounds, bearer-token checked. Lives on
  the separate ingest listener (`[receive] listen`) and nowhere else.
- `GET /basemap/world.pmtiles` - the embedded basemap, with 206 range
  replies.
- `GET /ws` - WebSocket. Messages are JSON, tagged with `type`:
  - `snapshot` - every target with its ring of recent rounds plus the
    recent events. Sent on connect, when a client falls behind (broadcast
    lag), and whenever the target list changes (SIGHUP).
  - `round` - one stored round for a known target, enrichment included.
  - `event` - one analysis event.

Later milestones add REST history endpoints (`rounds?since=`,
`hopseries?addr=`, `events`) for replay and analysis views, and `POST
/api/probe` for ad-hoc traces. Config stays read-only in the UI for v1:
edit TOML, then SIGHUP to reload.

### Frontend (single page, tabs per view)

- Sidebar: target list with health chips (destination reached, partial
  path, no path) and per-target live hop table plus heatmap. `npm run dev`
  inside `frontend/` proxies `/api` and `/ws` to hoptic for iteration.
- Table view: MTR-style live hop table (ttl, addr, hostname, ASN, country
  flag + code, loss%, last/avg/best RTT, jitter) computed client-side from
  the live ring, with per-hop heatmap timeline of recent rounds (canvas
  grid: color = RTT, dark = no reply, blue = another address answered at
  that ttl, empty = ttl not probed; one column per round, newest on the
  right, rows follow the current path). Flags are vendored flag-icons
  SVGs loaded per ISO code.
- Map view (M3): MapLibre GL over a coarse world basemap vendored into the
  repo (3.8MB PMTiles from `maplibre/demotiles`, Natural Earth data; see
  `assets/basemap/README.md`), served by hoptic at `/basemap/world.pmtiles`
  with HTTP range support - no public tile CDN, keeping the "one binary plus
  local data" shape. The path draws as deck.gl layers over the map: one arc
  per consecutive located hop pair colored by per-hop latency (the same
  green-to-red scale as the heatmap); a pair that spans silent or
  unlocated hops draws a dashed gray segment instead, so an unknown stretch
  never looks like a measured link; ASN/org labels on nodes; colocated hops
  stack labels and draw no zero-length arc; a pulse travels the current
  path; clicking a hop highlights its table row and vice versa; the view
  switches lazily (deck.gl and maplibre load on first open). Hop placements
  are sanity-checked against the speed of light (rtt below half the fiber
  minimum for the claimed distance): suspect hops render hollow and their
  segments gray, rather than drawing absurd geometry. Known limits
  documented in the view: the reverse path is invisible, and per-hop RTT
  deltas across asymmetric routes are not link latencies.
- Event feed (M4): chronological anomalies with severity (info / warning /
  critical), newest first, with a filter that follows the selected target.
  Events persist in the `events` table and rehydrate into the feed after a
  restart.

## Repository layout

```
hoptic/
├── Cargo.toml            single crate (split to workspace only if it hurts)
├── Makefile              build, setcap, install, frontend build
├── config.toml.example   committed example; real config.toml is gitignored
├── src/
│   ├── main.rs           CLI (clap): serve | trace <host> | update-geo
│   ├── config.rs
│   ├── probe.rs          trippy-core adapter
│   ├── serve.rs          per-target supervisor, writer thread, headless serve
│   ├── enrich.rs         rdns + mmdb + cache
│   ├── geo.rs            GeoLite2 download
│   ├── store.rs          schema, migrations, writer, retention
│   ├── live.rs           live ring buffers + WebSocket message types
│   ├── analyze.rs        baselines, route hashes, event emitters
│   └── web.rs            axum router, embedded assets, WebSocket broadcast
└── frontend/             Vite + TypeScript SPA (build output embedded)
```

`hoptic trace <host>` is a permanent debug subcommand: it prints rounds to
stdout and exercises the full probe path without any server, database, or UI.
It doubles as the M0 acceptance test.

## Roadmap

Each milestone ends with something runnable and manually verifiable.

### M0 - walking skeleton
- Cargo project, pinned deps, CLI skeleton with `trace` subcommand.
- trippy-core adapter: single ICMP trace to a host, rounds to stdout.
- Makefile target documenting `setcap cap_net_raw+p` on the binary.
- Done when: `hoptic trace 1.1.1.1` prints hops and RTTs as a normal user
  after setcap, and fails with a clear message when the capability is missing.
- Status (2026-11-06): done. The missing-capability path fails with a clear
  message. After setcap, ICMP, UDP, and TCP to 1.1.1.1 all reach the
  destination (about 12 ms on this path). An earlier ICMP/UDP run that stopped
  at the gateway did not reproduce, including at the default 1s round; a 1.3s
  ping from that same session was not the steady RTT. `--round-duration`
  remains for slow paths. The table stops at the first destination reply.
  Not done, and not blocking later milestones: an alternate screen restored
  on Ctrl-C. The clap enum has moved off `ProbeProtocol`.

### M1 - engine
- TOML config load/validate; multi-target tracer supervision; mpsc ingestion.
  Daemon round interval defaults to 30s, overridable per target.
- SQLite schema as specified above (per-round samples, not cumulative hop
  stats; hourly aggregates keyed by hop IP), migrations, batched writer,
  retention task.
- Enrichment: GeoLite2 City + ASN lookup, rdns, IP cache, snapshot into hops.
- `hoptic update-geo` downloader; `hoptic serve` runs headless with tracing logs.
- Done when: an overnight run against 3+ targets leaves complete rounds, hops
  and snapshots in the DB with stable memory and no unbounded growth.
- Status (2026-11-06): code complete. `hoptic serve` supervises one one-round
  tracer thread per target (trippy cannot be cancelled mid-round) and a writer
  thread owns SQLite. SIGHUP reloads the target list between rounds. The
  `events` table exists and stays empty until M4. tokio is not a dependency
  yet; it arrives with axum in M2. A rebuild drops the file capability, so
  that run needs `make setcap-debug` first.
- Soak (2026-11-12): an 8-hour continuous run with all five targets stored
  rounds at exact cadence with no gap longer than one round duration, kept
  RSS flat at 83MB (mostly the mmapped GeoLite2 reader) with exactly eight
  threads, rolled every completed hour exactly once, and kept enriching
  (74% rdns, 64% ASN, 76% geo coverage across 41k hop samples; the rest have
  no records). No unbounded growth in memory, threads, or database size.

### M2 - live UI
- axum server, WebSocket broadcast, Vite/TS scaffold embedded via rust-embed.
- Target list with health chips; live hop table; per-hop heatmap timeline.
- On reload, the UI reconstructs the recent past from the DB.
- Done when: it works as a better-MTR dashboard in two browser tabs at once,
  updating live every round.
- Status (2026-11-08): done and verified live. The web layer runs on its own
  single-worker tokio runtime; probes and the writer remain OS threads. The
  writer thread enriches and stores each round, appends it to the live ring
  (90 rounds per target, hydrated from SQLite whenever the target list is
  set), and publishes it once on a broadcast bus that every browser
  subscribes to. The UI (sidebar with health chips, MTR-style table, canvas
  heatmap) is a no-framework Vite/TS app; `make frontend` builds it into
  `frontend/dist` where rust-embed picks it up (at runtime in debug builds).
  Verified: hydration from a pre-M2 database, live rounds over two browser
  tabs at once with independent selections, target switching, SIGHUP
  target-list broadcast, static assets, and heatmap rendering. Unit tests
  cover the writer pipeline (store + ring + broadcast + hydration) and the
  router.

### M3 - the map
- MapLibre + deck.gl over a local PMTiles basemap. Arcs per hop pair, latency
  coloring, animation, ASN labels, unknown-segment handling, no zero-length
  arcs for colocated hops, map/table cross-linking.
- Done when: route changes are visibly followed live and the UI stays smooth
  on the author's machine with all targets active.
- Status (2026-11-11): done and verified in a browser. The basemap is a
  3.8MB world PMTiles vendored from maplibre/demotiles (committed under
  `assets/basemap/`), served by hoptic with 206 range replies; the UI reads
  it with the pmtiles client protocol. maplibre v6 needs its separate
  worker file next to the bundle, which the Vite config emits and `map.ts`
  points at with `setWorkerUrl`. Verified: tiles load over range requests,
  country fills/boundaries render, deck arcs and dashed unknown segments
  draw in the same palette as the heatmap, live rounds redraw the path with
  the map open, and the console is clean. The map module is a lazy chunk,
  so the dashboard loads before deck.gl/maplibre (~550KB gzipped) arrive.

### M4 - analysis
- EWMA + MAD baselines, k-consecutive-round alerting, route hashes with
  IP/ASN two-tier events, loss carry-through logic, ICMP rate-limit
  classification, unreachability detection, event feed and history views.
- Done when: toggling VPN or restarting the router produces a route-change
  event; an induced outage produces the right classification; known
  rate-limited routers (tested on a real path) do not produce false alarms.
- Status (2026-11-12): code complete and verified live on real paths.
  `src/analyze.rs` runs inside the writer thread (rounds arrive in order,
  no locking): route changes use k-consecutive hysteresis with the
  learned/missed rules from the plan and the two-tier ASN/IP split;
  latency baselines are per-hop-address EWMA + MAD, frozen for the duration
  of an episode so a sustained shift cannot mask its own recovery, pruned
  when an address leaves the path; mid-path silence with clean downstream
  is informational rate limiting keyed by segment; k rounds without a
  destination reply is a critical unreachability event with an info
  recovery event. Events land in the `events` table, the live feed ring
  (100), and a `event` WebSocket message; a restart rehydrates the feed.
  k is `[analyze] rounds` (default 3). Verified live: the known silent
  Fastweb and Hetzner hops produced rate-limit notices within three rounds
  and the feed pushed them to the browser in real time. The physical
  acceptance checks (VPN toggle, router restart, induced outage) need the
  author's hands; the classifier paths are unit-covered.

### M5 - polish and packaging
- Ad-hoc probes from the UI (POST /api/probe + live view), TCP 443 real-traffic
  mode per target and on demand, historical replay with a time slider,
  systemd user unit, install docs, release build with embedded frontend.
- Status (2026-11-12): done and verified live. POST /api/probe runs 10
  one-second rounds with full enrichment (own enricher, nothing stored) and
  streams them as probe_started/probe_round/probe_done WebSocket messages;
  at most two run at once. GET /api/rounds serves a stored window through a
  read-only SQLite connection (readers coexist with the writer in WAL); the
  table view has a history toggle with a 24h slider, and live updates keep
  accumulating while a window is displayed. make install produces the
  release binary with the UI embedded plus the capability, hoptic.service
  is a systemd user unit, README.md covers quickstart through limits.
  Verified live: a UI-run trace to 1.1.1.1 completed all rounds in the
  probe view; the replay slider fetched a 2h-old window; the probe-failure
  fix produced its warning within three reports for an unresolvable
  target.

### Post-1.0 ideas (not committed)
- Push notifications via a generic webhook/ntfy. (done in 2026-11: local
  popups, webhook, and ntfy behind `[notify.*]`)
- Multi-vantage: a second probe host to compare forward and reverse paths.
  (done in 2026-11: push model - satellites forward rounds to a central
  instance; schema v3 keys targets by vantage; the map overlays every
  vantage's path; analysis stays on the satellite. Verified live with two
  instances on one machine: ingest auth, restart hydration, backlog
  drain across a central outage, vantage labels, and the overlay.)
- PeeringDB IXP enrichment (done in 2026-11: hop addresses inside an
  exchange LAN prefix are labeled with the exchange name - geo tooltip in
  the table and map node hover - from a locally cached, weekly-refreshed
  anonymous API dump; no key, no runtime dependency on their service)
- Outage attribution across vantages (done in 2026-12: when the selected
  vantage cannot reach a destination, the header states what the other
  vantages measuring it see. A pure function over the live snapshot,
  `frontend/src/compare.ts`, unit-tested with node:test)
- Line capacity and latency under load (done in 2026-12: an on-demand
  test in `src/capacity.rs` saturates the line for ten seconds per
  direction against Cloudflare's speed endpoints with four streams, while
  a one-second traceroute measures the latency rise. Results are stored
  per vantage in `capacity_runs` (schema version 5), charted in the probe
  view and written on the map at the start of the vantage's path. The
  analyzer is paused for the run, so the expected latency rise is not an
  event.)
- The reverse path through satellites (done in 2026-12: a satellite with
  `[push.remote]` long-polls the central's ingest listener for trace
  requests, behind the same token; the central's probe view can delegate a
  trace to it, and the satellite returns the probe messages, which the
  central publishes under the satellite's name. The satellite traces only
  hosts whose resolved addresses all fall in its `allow` networks
  (`src/allowlist.rs`). Nothing is stored.)
- A daily summary notification (done in 2026-12: `[notify.daily]` sends
  one message a day at a local time through every enabled channel,
  unfiltered by `min_severity`: per target the rounds that reached the
  destination, the p95 latency and the route changes, latency anomalies,
  outages and probe failures of the last 24 hours. The writer thread
  computes it from the store; nothing is persisted, and a restart after
  the day's time waits for the next day, so it is never sent twice.)
- BGP context on route changes (done in 2026-12: with `[bgp]` enabled a
  thread watches the event bus, and on a route change asks RIPEstat
  whether RIS saw BGP updates for the destination's prefix within 15
  minutes; the answer joins the feed as an info `bgp_context` event.
  `src/bgp.rs`.)
- RIPE Atlas integration for external vantage points.
- Path MTU detection (tracepath-style). (done in 2026-11: probe view and
  `hoptic mtu`)

### M6 - multi-vantage and enrichment round
- Multi-vantage push model (satellites forward rounds to a central
  instance), schema squashed to a single definition at version 3,
  PeeringDB IXP enrichment.
- Status (2026-11-20): done. See the Architecture and Enrichment sections
  for how each works. The development database was deleted before this
  release; a database is created from the single schema or rejected with
  instructions, and real migrations return only with the first schema
  change after a public release.
- Follow-up (2026-12-18): satellite ingest moved to its own listener
  (`[receive] listen`), so the UI never leaves loopback; see Web API.
- Follow-up (2026-12-18): the address family joined the target identity
  and the schema moved to version 4; see Probe layer.

## Risks and honest caveats

- `trippy-core` is 0.x and documented as unstable. Mitigation: pin the exact
  version in Cargo.lock, wrap every use behind `src/probe.rs` so an upgrade
  touches one file, and follow its releases.
- `trippy-core` 0.13.0 unprivileged mode does not work on Linux. The CLI docs
  already say it is macOS-only (#741, #101). The library does not refuse it:
  IPv4 ICMP crashes during socket setup (`IP_HDRINCL` on a datagram socket,
  errno 92), and UDP runs and records total loss because replies are read
  from a socket that cannot see those probes. Skipping `IP_HDRINCL` is not a
  fix: IPv4 ICMP also sends a crafted IP header and never sets `IP_TTL`. The
  IPv6 ICMP path is shaped differently and was not tested. hoptic requires
  `CAP_NET_RAW` on Linux, which is the planned privilege model anyway.
- Holding `CAP_NET_RAW` for the process lifetime means the same process that
  serves the UI can forge raw packets. Accepted for a personal tool bound to
  localhost. Revisit only if hoptic is ever exposed beyond that.
- Router geolocation is approximate by nature; the UI labels it as such and
  keeps the ASN view primary. Sanity check: an RTT below the speed-of-light
  minimum for the claimed distance means the location is wrong, so the map
  renderer will down-rank impossible placements rather than draw absurd arcs.
- One vantage point cannot see the reverse path or the real application flow.
  This is a physical limit of the method, not a missing feature.
- A file capability does not survive `cargo build`. `make setcap` has to be
  run again after every rebuild.
- `CAP_NET_RAW` is held for the process lifetime, including across SIGHUP.
  A reload that adds a target opens new sockets. A removed target finishes
  the round it is in (up to the round duration) and is not replaced until
  that thread exits, so a config change does not probe the same target twice.
