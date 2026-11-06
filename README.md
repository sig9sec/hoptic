# hoptic

Linux network path monitor and visualizer. hoptic continuously traceroutes a
set of targets, enriches each hop with reverse DNS, ASN and geolocation data,
detects route changes and performance anomalies, and serves a real-time web UI:
a world map with animated route arcs, a live MTR-style hop table, per-hop
latency timelines, and an event feed.

Single self-contained Rust binary (probing powered by
[trippy-core](https://crates.io/crates/trippy-core)), no root required at
runtime (`CAP_NET_RAW` via setcap), history in SQLite, UI on localhost.

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE),
at your option.

Status: M1 (engine). `hoptic trace <host>` prints a live table.
`hoptic serve` probes the targets in `config.toml` and stores each round in
SQLite. See [PLAN.md](PLAN.md) for the architecture, decisions, roadmap and
known caveats.
