//! The `hoptic trace` subcommand: continuous tracing of a single host with a
//! live results table on stdout.

use std::collections::{BTreeMap, HashMap};
use std::io::{IsTerminal, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::probe::{self, ProbeConfig, ProbeProtocol, RoundData};

/// Arguments for the `trace` subcommand.
#[derive(Debug, Clone)]
pub struct TraceArgs {
    pub target: String,
    pub protocol: ProbeProtocol,
    pub port: Option<u16>,
    pub rounds: Option<usize>,
    pub first_ttl: u8,
    pub max_ttl: u8,
    pub round_duration: Duration,
}

pub fn run(args: TraceArgs) -> anyhow::Result<()> {
    let target = resolve(&args.target)?;
    let target_port = args.port.unwrap_or(match args.protocol {
        ProbeProtocol::Icmp => 0,
        ProbeProtocol::Tcp => probe::DEFAULT_TCP_PORT,
        ProbeProtocol::Udp => probe::DEFAULT_UDP_PORT,
    });
    let config = ProbeConfig {
        target,
        protocol: args.protocol,
        target_port,
        first_ttl: args.first_ttl,
        max_ttl: args.max_ttl,
        max_rounds: args.rounds,
        round_duration: args.round_duration,
    };
    let mut view = TraceView::new(target, args.protocol, target_port);
    {
        let view = std::cell::RefCell::new(&mut view);
        probe::run(&config, |round| view.borrow_mut().on_round(round))?;
    }
    view.finish();
    Ok(())
}

fn resolve(host: &str) -> anyhow::Result<IpAddr> {
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("could not resolve host {host}: {e}"))?;
    prefer_ipv4(addrs.map(|addr| addr.ip()))
        .ok_or_else(|| anyhow::anyhow!("could not resolve host {host}: no addresses"))
}

/// Prefer IPv4 when a name has both. A broken IPv6 path should not win just
/// because it was listed first.
fn prefer_ipv4(addrs: impl IntoIterator<Item = IpAddr>) -> Option<IpAddr> {
    let addrs: Vec<IpAddr> = addrs.into_iter().collect();
    if let Some(ipv4) = addrs.iter().copied().find(IpAddr::is_ipv4) {
        return Some(ipv4);
    }
    addrs.into_iter().next()
}

/// Cumulative statistics for one ttl across all observed rounds.
#[derive(Debug, Default)]
struct HopAgg {
    sent: usize,
    recv: usize,
    last: Option<Duration>,
    best: Option<Duration>,
    worst: Option<Duration>,
    jitter: Option<Duration>,
    /// Running stats in milliseconds, for average and standard deviation.
    sum_ms: f64,
    sumsq_ms: f64,
    addrs: HashMap<IpAddr, usize>,
}

impl HopAgg {
    fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        (self.sent - self.recv) as f64 / self.sent as f64 * 100.0
    }

    fn avg_ms(&self) -> Option<f64> {
        (self.recv > 0).then(|| self.sum_ms / self.recv as f64)
    }

    fn stdev_ms(&self) -> Option<f64> {
        if self.recv == 0 {
            return None;
        }
        let n = self.recv as f64;
        let variance = (self.sumsq_ms / n - (self.sum_ms / n).powi(2)).max(0.0);
        Some(variance.sqrt())
    }

    /// The most seen address, with a hint when the ttl answered from
    /// multiple addresses (a sign of ECMP or a changing path).
    fn addr_display(&self) -> String {
        if self.addrs.is_empty() {
            return "???".to_string();
        }
        let mut addrs: Vec<_> = self.addrs.iter().collect();
        addrs.sort_unstable_by_key(|(_, count)| std::cmp::Reverse(**count));
        let top = addrs[0].0.to_string();
        if addrs.len() > 1 {
            format!("{top} (+{})", addrs.len() - 1)
        } else {
            top
        }
    }
}

/// Aggregates rounds and re-renders the live table after each one.
struct TraceView {
    target: IpAddr,
    protocol: ProbeProtocol,
    port: u16,
    start: Instant,
    rounds: usize,
    hops: BTreeMap<u8, HopAgg>,
    last_round_target_found: bool,
    last_round_reason: probe::RoundReason,
    is_tty: bool,
}

impl TraceView {
    fn new(target: IpAddr, protocol: ProbeProtocol, port: u16) -> Self {
        Self {
            target,
            protocol,
            port,
            start: Instant::now(),
            rounds: 0,
            hops: BTreeMap::new(),
            last_round_target_found: false,
            last_round_reason: probe::RoundReason::TimeLimitExceeded,
            is_tty: std::io::stdout().is_terminal(),
        }
    }

    fn on_round(&mut self, round: &RoundData) {
        self.rounds += 1;
        self.last_round_target_found = round.target_found;
        self.last_round_reason = round.reason;
        // A ttl inside this round's probed range that the round does not
        // mention was not a sample. Count it as a timeout, or the old row
        // keeps looking healthy forever.
        if let (Some(low), Some(high)) = (
            round.hops.first().map(|hop| hop.ttl),
            round.hops.last().map(|hop| hop.ttl),
        ) {
            for ttl in low..=high {
                if !round.hops.iter().any(|hop| hop.ttl == ttl) {
                    self.hops.entry(ttl).or_default().sent += 1;
                }
            }
        }
        for hop in &round.hops {
            let agg = self.hops.entry(hop.ttl).or_default();
            agg.sent += 1;
            if let (Some(addr), Some(rtt)) = (hop.addr, hop.rtt) {
                agg.recv += 1;
                *agg.addrs.entry(addr).or_insert(0) += 1;
                let ms = rtt.as_secs_f64() * 1000.0;
                agg.sum_ms += ms;
                agg.sumsq_ms += ms * ms;
                if let Some(prev) = agg.last {
                    agg.jitter = Some(rtt.abs_diff(prev));
                }
                agg.last = Some(rtt);
                agg.best = Some(agg.best.map_or(rtt, |best| best.min(rtt)));
                agg.worst = Some(agg.worst.map_or(rtt, |worst| worst.max(rtt)));
            }
        }
        // A previous round may have probed past the destination before the
        // target TTL was known. Drop those rows once this round ends at it.
        if round.target_found
            && let Some(destination_ttl) = round
                .hops
                .iter()
                .filter(|hop| hop.destination)
                .map(|hop| hop.ttl)
                .min()
        {
            self.hops.retain(|ttl, _| *ttl <= destination_ttl);
        }
        self.render();
    }

    fn finish(&self) {
        println!(
            "completed {} rounds to {} in {}",
            self.rounds,
            self.target,
            fmt_elapsed(self.start.elapsed())
        );
    }

    fn render(&self) {
        let mut out = std::io::stdout().lock();
        if self.is_tty {
            // Move the cursor home and clear the screen before redrawing.
            let _ = write!(out, "\x1b[H\x1b[2J");
        }
        let mode = mode_label(self.protocol, self.port);
        let reached = if self.last_round_target_found {
            "yes".to_string()
        } else {
            match self.last_round_reason {
                probe::RoundReason::TargetFound => "no".to_string(),
                probe::RoundReason::TimeLimitExceeded => {
                    "no (round hit the time limit)".to_string()
                }
            }
        };
        let _ = writeln!(
            out,
            "hoptic trace {} [{}] | round {} | up {} | destination reached: {}",
            self.target,
            mode,
            self.rounds,
            fmt_elapsed(self.start.elapsed()),
            reached
        );
        let addr_width = self
            .hops
            .values()
            .map(|agg| agg.addr_display().len())
            .max()
            .unwrap_or(3)
            .max(3);
        let _ = writeln!(
            out,
            "{:>3}  {:<addr_w$}  {:>5}  {:>4}  {:>4}  {:>9}  {:>9}  {:>9}  {:>9}  {:>9}  {:>9}",
            "ttl",
            "address",
            "loss",
            "sent",
            "recv",
            "last",
            "avg",
            "best",
            "worst",
            "jitter",
            "stdev",
            addr_w = addr_width
        );
        for (ttl, agg) in &self.hops {
            let _ = writeln!(
                out,
                "{:>3}  {:<addr_w$}  {:>4.1}%  {:>4}  {:>4}  {:>9}  {:>9}  {:>9}  {:>9}  {:>9}  {:>9}",
                ttl,
                agg.addr_display(),
                agg.loss_pct(),
                agg.sent,
                agg.recv,
                fmt_ms(agg.last),
                fmt_opt(agg.avg_ms()),
                fmt_ms(agg.best),
                fmt_ms(agg.worst),
                fmt_ms(agg.jitter),
                fmt_opt(agg.stdev_ms()),
                addr_w = addr_width
            );
        }
        let _ = out.flush();
    }
}

fn mode_label(protocol: ProbeProtocol, port: u16) -> String {
    match protocol {
        ProbeProtocol::Icmp => "icmp/paris".to_string(),
        ProbeProtocol::Tcp => format!("tcp:{port}"),
        ProbeProtocol::Udp => format!("udp/paris:{port}"),
    }
}

/// Parse a round duration from `5s`, `1500ms`, or a bare millisecond count.
pub fn parse_round_duration(input: &str) -> Result<Duration, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("duration is empty; use 1s or 1500ms".to_string());
    }
    if let Some(millis) = input.strip_suffix("ms") {
        let millis = parse_u64(millis, input)?;
        return positive_millis(millis, input);
    }
    if let Some(seconds) = input.strip_suffix('s') {
        let seconds: f64 = seconds
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration {input}; use 1s or 1500ms"))?;
        if !seconds.is_finite() || seconds <= 0.0 {
            return Err(format!("duration must be positive, got {input}"));
        }
        return Ok(Duration::from_secs_f64(seconds));
    }
    positive_millis(parse_u64(input, input)?, input)
}

fn parse_u64(value: &str, original: &str) -> Result<u64, String> {
    value
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration {original}; use 1s or 1500ms"))
}

fn positive_millis(millis: u64, original: &str) -> Result<Duration, String> {
    if millis == 0 {
        return Err(format!("duration must be positive, got {original}"));
    }
    Ok(Duration::from_millis(millis))
}

fn fmt_ms(value: Option<Duration>) -> String {
    match value {
        Some(value) => format!("{:.1}ms", value.as_secs_f64() * 1000.0),
        None => "-".to_string(),
    }
}

fn fmt_opt(value: Option<f64>) -> String {
    match value {
        Some(ms) => format!("{ms:.1}ms"),
        None => "-".to_string(),
    }
}

fn fmt_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    format!("{}:{:02}", secs / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::HopSample;
    use std::net::Ipv4Addr;

    fn hop(ttl: u8, addr: Option<IpAddr>, rtt: Option<Duration>) -> HopSample {
        HopSample {
            ttl,
            addr,
            rtt,
            destination: false,
        }
    }

    fn destination(ttl: u8, addr: IpAddr, rtt: Duration) -> HopSample {
        HopSample {
            ttl,
            addr: Some(addr),
            rtt: Some(rtt),
            destination: true,
        }
    }

    fn addr(a: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(a))
    }

    #[test]
    fn aggregation_counts_sent_recv_and_loss() {
        let mut agg = HopAgg::default();
        for rtt in [Duration::from_millis(10), Duration::from_millis(30)] {
            agg.sent += 1;
            agg.recv += 1;
            let ms = rtt.as_secs_f64() * 1000.0;
            agg.sum_ms += ms;
            agg.sumsq_ms += ms * ms;
        }
        agg.sent += 1; // one lost probe
        let loss = agg.loss_pct();
        assert!((loss - 100.0 / 3.0).abs() < 1e-9, "loss was {loss}");
        assert_eq!(agg.avg_ms(), Some(20.0));
        let stdev = agg.stdev_ms().unwrap();
        assert!((stdev - 10.0).abs() < 1e-9, "stdev was {stdev}");
    }

    #[test]
    fn addr_display_marks_multi_address_hops() {
        let mut agg = HopAgg::default();
        *agg.addrs.entry(addr([1, 1, 1, 1])).or_insert(0) += 1;
        *agg.addrs.entry(addr([1, 1, 1, 1])).or_insert(0) += 1;
        *agg.addrs.entry(addr([2, 2, 2, 2])).or_insert(0) += 1;
        assert_eq!(agg.addr_display(), "1.1.1.1 (+1)");
    }

    #[test]
    fn addr_display_marks_silent_hops() {
        assert_eq!(HopAgg::default().addr_display(), "???");
    }

    #[test]
    fn view_aggregates_across_rounds() {
        let mut view = TraceView::new(addr([9, 9, 9, 9]), ProbeProtocol::Icmp, 0);
        view.is_tty = false;
        view.on_round(&RoundData {
            target_found: false,
            reason: probe::RoundReason::TimeLimitExceeded,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(1)),
                ),
                hop(2, None, None),
            ],
        });
        view.on_round(&RoundData {
            target_found: false,
            reason: probe::RoundReason::TimeLimitExceeded,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(3)),
                ),
                hop(2, Some(addr([9, 9, 9, 9])), Some(Duration::from_millis(20))),
            ],
        });

        assert_eq!(view.rounds, 2);
        let hop1 = &view.hops[&1];
        assert_eq!((hop1.sent, hop1.recv), (2, 2));
        assert_eq!(hop1.last, Some(Duration::from_millis(3)));
        assert_eq!(hop1.best, Some(Duration::from_millis(1)));
        assert_eq!(hop1.worst, Some(Duration::from_millis(3)));
        assert_eq!(hop1.jitter, Some(Duration::from_millis(2)));
        let hop2 = &view.hops[&2];
        assert_eq!(hop2.loss_pct(), 50.0);
    }

    #[test]
    fn view_drops_hops_past_the_destination() {
        let mut view = TraceView::new(addr([9, 9, 9, 9]), ProbeProtocol::Tcp, 80);
        view.is_tty = false;
        view.on_round(&RoundData {
            target_found: false,
            reason: probe::RoundReason::TimeLimitExceeded,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(1)),
                ),
                destination(2, addr([9, 9, 9, 9]), Duration::from_millis(10)),
                destination(3, addr([9, 9, 9, 9]), Duration::from_millis(11)),
            ],
        });
        view.on_round(&RoundData {
            target_found: true,
            reason: probe::RoundReason::TargetFound,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(1)),
                ),
                destination(2, addr([9, 9, 9, 9]), Duration::from_millis(10)),
            ],
        });

        assert!(view.hops.contains_key(&1));
        assert!(view.hops.contains_key(&2));
        assert!(!view.hops.contains_key(&3));
    }

    #[test]
    fn missing_ttl_inside_the_probed_range_counts_as_a_timeout() {
        let mut view = TraceView::new(addr([9, 9, 9, 9]), ProbeProtocol::Icmp, 0);
        view.is_tty = false;
        view.on_round(&RoundData {
            target_found: false,
            reason: probe::RoundReason::TimeLimitExceeded,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(1)),
                ),
                hop(3, Some(addr([9, 9, 9, 9])), Some(Duration::from_millis(10))),
            ],
        });
        let gap = &view.hops[&2];
        assert_eq!((gap.sent, gap.recv), (1, 0));

        view.on_round(&RoundData {
            target_found: false,
            reason: probe::RoundReason::TimeLimitExceeded,
            hops: vec![
                hop(
                    1,
                    Some(addr([192, 168, 0, 1])),
                    Some(Duration::from_millis(1)),
                ),
                hop(2, Some(addr([10, 0, 0, 1])), Some(Duration::from_millis(4))),
                hop(3, Some(addr([9, 9, 9, 9])), Some(Duration::from_millis(10))),
            ],
        });
        let gap = &view.hops[&2];
        assert_eq!((gap.sent, gap.recv), (2, 1));
    }

    #[test]
    fn prefer_ipv4_when_both_families_are_present() {
        use std::net::Ipv6Addr;
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4 = addr([1, 1, 1, 1]);
        assert_eq!(prefer_ipv4([v6, v4]), Some(v4));
        assert_eq!(prefer_ipv4([v6]), Some(v6));
        assert_eq!(prefer_ipv4([]), None);
    }

    #[test]
    fn mode_label_uses_the_configured_port() {
        assert_eq!(mode_label(ProbeProtocol::Icmp, 0), "icmp/paris");
        assert_eq!(mode_label(ProbeProtocol::Tcp, 80), "tcp:80");
        assert_eq!(mode_label(ProbeProtocol::Udp, 33434), "udp/paris:33434");
    }

    #[test]
    fn parse_round_duration_accepts_seconds_and_millis() {
        assert_eq!(parse_round_duration("1s").unwrap(), Duration::from_secs(1));
        assert_eq!(
            parse_round_duration("1.5s").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_round_duration("1500ms").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_round_duration("250").unwrap(),
            Duration::from_millis(250)
        );
        assert!(parse_round_duration("0s").is_err());
        assert!(parse_round_duration("0ms").is_err());
        assert!(parse_round_duration("nope").is_err());
    }
}
