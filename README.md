# hoptic

A Linux network path monitor: it continuously traceroutes a set of targets,
enriches every hop (reverse DNS, ASN, geolocation), stores history in
SQLite, watches for route changes and anomalies, and serves a real-time
dashboard on localhost - a live hop table, a per-round heatmap, a world map
of the current path, an event feed, one-shot probes, and history replay.

One self-contained binary. The only external data is the MaxMind GeoLite2
databases (downloaded with your free license key) and the TOML config.

## Quickstart

```sh
make frontend            # build the web UI into frontend/dist (node 20+)
make setcap-debug        # cargo build + grant CAP_NET_RAW (asks for sudo)
cp config.toml.example config.toml   # add your MaxMind account id and key
./target/debug/hoptic serve          # probes and the UI
```

Then open <http://127.0.0.1:7700>. The UI binds loopback only and has no
authentication: it can see your network paths, so keep it that way.

`hoptic trace <host>` prints a live MTR-style table to the terminal without
touching the database; `hoptic update-geo` refreshes the MaxMind databases.

## How it works

- Every target in `config.toml` gets a probe thread (one traceroute round
  per interval, 30s by default). Rounds flow through one writer thread into
  SQLite (WAL) and out to every connected browser over a WebSocket.
- A target is watched over one address family: `auto` picks IPv4 whenever
  the name has an A record. To watch both, set `family = "both"` (or write
  one `ipv4` and one `ipv6` entry): each family becomes its own target with
  its own history, so IPv6 breakage shows up while IPv4 still works.
- Hops are enriched once, when stored: reverse DNS via the system resolver,
  ASN and city-level geolocation from GeoLite2. History keeps the snapshot
  it was stored with.
- Analysis (route changes, latency shifts, ICMP rate limiting,
  unreachability) needs `k` consecutive rounds before it fires an event
  (`[analyze] rounds`, default 3). One odd round is never an event.
- Raw rounds are kept for a week (configurable), hourly aggregates forever.
- `SIGHUP` reloads the target list between rounds; everything else needs a
  restart.

## Installing as a systemd user service

```sh
make install             # release build + setcap + ~/.local/bin/hoptic
mkdir -p ~/.config/systemd/user
cp hoptic.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now hoptic
```

The unit assumes the config at `~/hoptic/config.toml`; edit the service file
if yours lives elsewhere. Logs: `journalctl --user -u hoptic -f`.

## Multi-vantage

Several hoptics can watch the same targets from different networks and
give you the comparison one vantage point cannot: where paths diverge,
and whether an outage is on your side or the target's.

- Every instance has a `vantage` name (default: hostname).
- A **satellite** sets `[push] url` and `token`, and forwards each of its
  stored rounds - enrichment already applied - to the central instance.
  Delivery is best-effort with a bounded backlog, so a central outage
  does not gap its database.
- The **central** instance sets `[receive] enabled`, `listen` and `token`.
  That is a second listener which answers one route only, `/api/ingest`,
  behind the token; the web UI itself never leaves loopback. The token
  travels in a plain HTTP header, so put WireGuard or a reverse proxy in
  front. Ingested rounds are stored and shown like local ones - table,
  heatmap, map, replay, charts, metrics - and the map overlays every
  vantage's current path for the selected host. Analysis stays on the
  satellite: events fire where the target is configured.
- **The reverse path.** A satellite that enables `[push.remote]` also runs
  traces the central instance asks for. In the central's probe view, pick
  "from `<satellite>`" to trace a host from that network: the path the
  central itself can never see. The satellite traces only hosts whose
  addresses all fall inside its `allow` list.
- When the selected vantage cannot reach a destination, the header says
  what the other vantages measuring it see. Reached from the server means
  the problem is on this vantage's side; missed from both means the
  destination, or something they share, is failing.

## Notifications

Events can reach you outside the browser. All channels are configured in
`config.toml` and filter by `min_severity` (default `warning`):

- **Local popups** (`[notify.local]`, on by default) via `notify-send`.
  They need a notification daemon (dunst, etc.); on a headless box hoptic
  logs one warning and skips them.
- **Webhook** (`[notify.webhook]`): POSTs
  `{"severity","kind","target","message","at"}` as JSON, with an optional
  `bearer_token`.
- **ntfy** (`[notify.ntfy]`): pushes to a `topic` on ntfy.sh or your own
  server, with severity mapped to ntfy priority.
- **Daily summary** (`[notify.daily]`, off by default): once a day at a
  local time, one message with a line per target: how many rounds reached
  the destination, the 95th percentile latency, and the route changes,
  latency anomalies, outages and probe failures of the last 24 hours. It
  goes to every enabled channel whatever its `min_severity`, since you
  asked for it, with the worst severity of the day as its priority.

Notifications are best-effort and never delay round storage.

## BGP context on route changes

A route change seen from your side has two possible causes: the path
toward the destination moved, or the destination's own announcement moved
in the global table, which reroutes everybody. With `[bgp] enabled`, every
route-change event is followed in the feed by a `bgp_context` line that
says which: RIPE RIS saw no update for the destination's prefix within 15
minutes (the change is on the path), or it saw some (the destination's
announcement moved). It is off by default because it sends the target's
address to RIPE, and it is best-effort: when RIPEstat does not answer, no
line appears.

## Path MTU

The probe view and `hoptic mtu <host>` measure the largest unfragmented
packet the path carries, and name the router that enforces the limit. The
measurement rides the kernel's own path-MTU discovery (UDP with
don't-fragment), so it works even without the capability; attribution of
the limiting hop uses the raw ICMP listener and needs it. A result marked
*unverified* means no ICMP feedback came back - the number is then an
upper bound, which is all a PMTU black hole reveals.

## Development

`make check` runs the Rust format check, clippy, and the tests; `make
frontend-check` type-checks the UI and `make frontend-test` runs its unit
tests. CI (`.github/workflows/ci.yml`) runs
both on every push, audits the Rust and npm dependencies, and builds the
release binary with the UI embedded as an artifact. The artifact arrives
without its file capability, so run `setcap` on it before starting it.

## Line capacity

The **line capacity** button in the probe view loads your line for about
half a minute and reports two things: the throughput down and up, and how
far the latency to a destination rises while the line is loaded. That rise
is the bufferbloat number. A line can be fast and still feel slow when an
upload fills the router's queue.

- The test server is Cloudflare's public speed endpoints, which need no
  account. Four parallel streams run for ten seconds in each direction.
- Meanwhile a one-second traceroute measures the latency to the host in the
  probe form, or to the first configured target when the form is empty. The
  result shows the idle latency, the latency under download and under
  upload, and the rise.
- Results are kept per vantage: the latest one is written on the map at
  the start of that vantage's path, and the probe view charts the runs so
  far.
- The analyzer is paused for the duration, because the latency rise is the
  point of the test and not an anomaly. Rounds measured meanwhile are
  stored but not analyzed.
- A run moves as much traffic as the line carries in twenty seconds, and
  everything else on the line is slower meanwhile. That is why it only
  runs when you click, one at a time.

## Notes and limits

- A rebuild replaces the binary and drops its file capability; re-run
  `make setcap` (or `make setcap-debug`).
- Router geolocation is approximate and sometimes plainly wrong; the map
  grays out hops whose RTT is below the speed-of-light minimum for the
  claimed distance, and the ASN view stays primary.
- One vantage point cannot see the reverse path. Mid-path loss with clean
  hops below is reported as ICMP rate limiting, not as an outage.
- The license is MIT OR Apache-2.0. Map data: (c) MapLibre demotiles
  (BSD-3), Natural Earth (public domain); flags: flag-icons (MIT); IXP
  data: PeeringDB (their API terms); databases: MaxMind GeoLite2
  (their EULA).
