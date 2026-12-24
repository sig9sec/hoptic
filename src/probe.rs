//! Probe adapter over `trippy-core`.
//!
//! Every direct use of the trippy API lives in this module. trippy-core is
//! 0.x with an unstable API; keeping it behind this adapter means an upgrade
//! touches only this file. The rest of hoptic works with the plain types
//! defined here.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, SystemTime};

use trippy_core::{
    Builder, CompletionReason, MultipathStrategy, Port, PortDirection, ProbeStatus,
    Protocol as TrippyProtocol, Round,
};

/// Default destination port for the "real traffic" tcp mode.
pub const DEFAULT_TCP_PORT: u16 = 443;

/// Default destination port for udp probing.
pub const DEFAULT_UDP_PORT: u16 = 33434;

/// The protocol used to send probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeProtocol {
    Icmp,
    Tcp,
    Udp,
}

impl ProbeProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl FromStr for ProbeProtocol {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "icmp" => Ok(Self::Icmp),
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            _ => Err(format!(
                "unknown protocol {value}; expected icmp, tcp, or udp"
            )),
        }
    }
}

/// Configuration for a single continuous trace.
#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub target: IpAddr,
    pub protocol: ProbeProtocol,
    /// Destination port, ignored for icmp.
    pub target_port: u16,
    pub first_ttl: u8,
    pub max_ttl: u8,
    /// Stop after this many rounds; `None` runs until interrupted.
    pub max_rounds: Option<usize>,
    /// How long each round waits for replies. trippy's own default is 1s,
    /// which is shorter than a slow ICMP echo on some paths.
    pub round_duration: Duration,
    /// How long a socket read waits. `None` keeps trippy's default.
    pub read_timeout: Option<Duration>,
}

/// Raise `CAP_NET_RAW` to the effective set, if the binary has it permitted.
///
/// The capability is held for the process lifetime. Nothing in hoptic calls
/// `drop_privileges`.
pub fn ensure_privileges() -> Result<(), ProbeError> {
    let privilege = trippy_privilege::Privilege::acquire_privileges()?;
    if !privilege.has_privileges() {
        return Err(ProbeError::MissingPrivilege);
    }
    Ok(())
}

/// An error starting or running a probe.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error(
        "missing CAP_NET_RAW: grant it once with `sudo setcap cap_net_raw+p <path-to-hoptic>` \
         (or run `make setcap`)"
    )]
    MissingPrivilege,
    #[error("failed to inspect process capabilities: {0}")]
    Privilege(#[from] trippy_privilege::Error),
    #[error(transparent)]
    Tracer(#[from] trippy_core::Error),
}

/// The outcome for one ttl within a round.
#[derive(Debug, Clone)]
pub struct HopSample {
    pub ttl: u8,
    /// The address that replied; `None` when the probe got no reply.
    pub addr: Option<IpAddr>,
    /// Round-trip time; `None` when the probe got no reply.
    pub rtt: Option<Duration>,
    /// This reply is the destination, not an intermediate router.
    pub destination: bool,
    /// How this hop answered. `None` for a timeout or a send failure.
    pub reply: Option<ReplyKind>,
}

/// How a hop answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    TimeExceeded,
    EchoReply,
    Unreachable,
    /// A direct TCP or UDP answer, not an ICMP error from a router.
    Transport,
}

impl ReplyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimeExceeded => "time_exceeded",
            Self::EchoReply => "echo",
            Self::Unreachable => "unreachable",
            Self::Transport => "transport",
        }
    }
}

/// The outcome of one complete trace round, independent of trippy types.
#[derive(Debug, Clone)]
pub struct RoundData {
    /// Whether any probe in the round was answered by the target itself.
    pub target_found: bool,
    /// Why the round ended.
    pub reason: RoundReason,
    /// Observed hops, ordered by ttl.
    pub hops: Vec<HopSample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundReason {
    TargetFound,
    TimeLimitExceeded,
}

/// Run a trace and invoke `on_round` for every completed round.
///
/// This blocks until `max_rounds` rounds are done (or forever when
/// `max_rounds` is `None`, until the process is interrupted).
pub fn run<F>(config: &ProbeConfig, on_round: F) -> Result<(), ProbeError>
where
    F: Fn(&RoundData),
{
    ensure_privileges()?;

    let mut builder = Builder::new(config.target)
        .first_ttl(config.first_ttl)
        .max_ttl(config.max_ttl)
        .max_rounds(config.max_rounds)
        .min_round_duration(config.round_duration)
        .max_round_duration(config.round_duration);
    if let Some(read_timeout) = config.read_timeout {
        builder = builder.read_timeout(read_timeout);
    }

    // Each tracer needs its own ICMP identifier and sequence window. Linux
    // delivers ICMP replies to every raw socket, and trippy accepts a reply
    // whose identifier is 0 or matches the tracer. The default identifier is
    // 0, so concurrent ICMP traces all accept each other's replies. A reply
    // for a sequence this tracer has not sent yet trips a debug assertion
    // and kills the thread. A fresh id per run also drops a late reply from
    // the previous round, which would otherwise land in the reset window.
    let (trace_id, initial_sequence) = next_probe_identity();
    builder = builder
        .trace_identifier(trace_id)
        .initial_sequence(initial_sequence);

    // Strategy notes:
    // - paris keeps the flow id constant so ECMP hashing does not scatter
    //   probes of one trace across parallel paths
    // - tcp has no paris/dublin support in trippy, so it stays classic
    builder = match config.protocol {
        ProbeProtocol::Icmp => builder
            .protocol(TrippyProtocol::Icmp)
            .multipath_strategy(MultipathStrategy::Paris),
        ProbeProtocol::Tcp => builder
            .protocol(TrippyProtocol::Tcp)
            .multipath_strategy(MultipathStrategy::Classic)
            .port_direction(PortDirection::FixedDest(Port(config.target_port))),
        ProbeProtocol::Udp => builder
            .protocol(TrippyProtocol::Udp)
            .multipath_strategy(MultipathStrategy::Paris)
            .port_direction(PortDirection::FixedDest(Port(config.target_port))),
    };

    builder
        .build()?
        .run_with(|round| on_round(&to_round_data(round, config.target)))?;
    Ok(())
}

/// trippy's per-round sequence span. Windows this far apart do not overlap.
const SEQUENCE_WINDOW: u16 = 512;

/// Highest initial sequence trippy accepts: two windows below `u16::MAX`.
const MAX_INITIAL_SEQUENCE: u16 = u16::MAX - (SEQUENCE_WINDOW * 2);

/// A non-zero ICMP identifier and a sequence window that does not overlap
/// another live tracer. Identifier 0 is trippy's "accept any" value.
fn next_probe_identity() -> (u16, u16) {
    // Seeded per process. A counter starting at 1 in every process gives
    // two hoptic processes on one machine (a daemon and `hoptic trace`)
    // the same identifiers and sequence windows, so they accept each
    // other's replies.
    static NEXT: OnceLock<AtomicU16> = OnceLock::new();
    let next = NEXT.get_or_init(|| AtomicU16::new(seed()));
    let id = loop {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            break id;
        }
    };
    let windows = u32::from(MAX_INITIAL_SEQUENCE) / u32::from(SEQUENCE_WINDOW);
    let window = u32::from(id) % windows;
    let initial = window * u32::from(SEQUENCE_WINDOW) + 1;
    let initial = u16::try_from(initial).unwrap_or(1);
    (id, initial)
}

/// Where this process's identifiers start: its id and the clock, mixed.
fn seed() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() as u64);
    mix(u64::from(std::process::id()), nanos)
}

/// splitmix64's finalizer over `a ^ b`: outputs that look unrelated for
/// inputs that are close together.
fn mix(a: u64, b: u64) -> u16 {
    let mut mixed = a ^ b;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^= mixed >> 31;
    mixed as u16
}

fn reply_kind(icmp: trippy_core::IcmpPacketType) -> ReplyKind {
    match icmp {
        trippy_core::IcmpPacketType::TimeExceeded(_) => ReplyKind::TimeExceeded,
        trippy_core::IcmpPacketType::EchoReply(_) => ReplyKind::EchoReply,
        trippy_core::IcmpPacketType::Unreachable(_) => ReplyKind::Unreachable,
        trippy_core::IcmpPacketType::NotApplicable => ReplyKind::Transport,
    }
}

/// A reply ends the path when it is the destination, not a router reporting
/// that the probe expired.
///
/// Echo replies and direct TCP/UDP answers are the destination even when the
/// source address is not the address we probed (NAT, or another interface).
/// ICMP time exceeded and unreachable end the path only when they come from
/// the target address. That is the same split trippy uses internally.
fn ends_path(kind: ReplyKind, host: IpAddr, target: IpAddr) -> bool {
    match kind {
        ReplyKind::EchoReply | ReplyKind::Transport => true,
        ReplyKind::TimeExceeded | ReplyKind::Unreachable => host == target,
    }
}

/// Convert a trippy round into our own round view.
///
/// A round normally holds one probe per ttl. The tcp strategy can re-issue
/// probes (for example when a local source port is in use), which leaves
/// several entries for the same ttl; the most informative status wins:
/// a reply beats a timeout, a timeout beats a send failure, and a destination
/// reply beats another reply at the same ttl.
///
/// Hops past the first destination reply are dropped. A TCP SYN with a TTL
/// above the target still gets an answer from the target, and those extra
/// replies are not extra routers.
///
/// A ttl inside the probed range that trippy did not report is filled in as
/// a timeout. The stored path has to keep that unknown, not skip it.
fn to_round_data(round: &Round<'_>, target: IpAddr) -> RoundData {
    let mut hops: BTreeMap<u8, (u8, HopSample)> = BTreeMap::new();
    for status in round.probes {
        let (rank, sample) = match status {
            ProbeStatus::Complete(probe) => {
                let rtt = probe.received.duration_since(probe.sent).ok();
                let kind = reply_kind(probe.icmp_packet_type);
                let destination = ends_path(kind, probe.host, target);
                (
                    2,
                    HopSample {
                        ttl: probe.ttl.0,
                        addr: Some(probe.host),
                        rtt,
                        destination,
                        reply: Some(kind),
                    },
                )
            }
            ProbeStatus::Awaited(probe) => (
                1,
                HopSample {
                    ttl: probe.ttl.0,
                    addr: None,
                    rtt: None,
                    destination: false,
                    reply: None,
                },
            ),
            ProbeStatus::Failed(probe) => (
                0,
                HopSample {
                    ttl: probe.ttl.0,
                    addr: None,
                    rtt: None,
                    destination: false,
                    reply: None,
                },
            ),
            ProbeStatus::NotSent | ProbeStatus::Skipped => continue,
        };
        let slot = hops.entry(sample.ttl).or_insert((rank, sample.clone()));
        let prefer_incoming =
            rank > slot.0 || (rank == slot.0 && sample.destination && !slot.1.destination);
        if prefer_incoming {
            *slot = (rank, sample);
        }
    }
    let destination_ttl = hops
        .values()
        .filter(|(_, sample)| sample.destination)
        .map(|(_, sample)| sample.ttl)
        .min();
    if let Some(destination_ttl) = destination_ttl {
        hops.retain(|ttl, _| *ttl <= destination_ttl);
    }
    let mut hops: Vec<HopSample> = hops.into_values().map(|(_, sample)| sample).collect();
    fill_gaps(&mut hops);
    RoundData {
        target_found: destination_ttl.is_some(),
        reason: match round.reason {
            CompletionReason::TargetFound => RoundReason::TargetFound,
            CompletionReason::RoundTimeLimitExceeded => RoundReason::TimeLimitExceeded,
        },
        hops,
    }
}

/// Insert a timeout sample for every ttl between two reported hops.
fn fill_gaps(hops: &mut Vec<HopSample>) {
    if hops.len() < 2 {
        return;
    }
    let mut filled = Vec::with_capacity(hops.len());
    for pair in hops.windows(2) {
        let current = &pair[0];
        let next = &pair[1];
        filled.push(current.clone());
        let mut ttl = current.ttl.saturating_add(1);
        while ttl < next.ttl {
            filled.push(HopSample {
                ttl,
                addr: None,
                rtt: None,
                destination: false,
                reply: None,
            });
            ttl = ttl.saturating_add(1);
        }
    }
    if let Some(last) = hops.last() {
        filled.push(last.clone());
    }
    *hops = filled;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::SystemTime;
    use trippy_core::{
        Flags, IcmpPacketType, Port, Probe, ProbeComplete, RoundId, Sequence, TimeToLive, TraceId,
    };

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    fn complete(ttl: u8, host: IpAddr, rtt: Duration) -> ProbeStatus {
        let sent = SystemTime::now();
        ProbeStatus::Complete(ProbeComplete {
            sequence: Sequence(ttl as u16),
            identifier: TraceId(0),
            src_port: Port(0),
            dest_port: Port(0),
            ttl: TimeToLive(ttl),
            round: RoundId(0),
            sent,
            host,
            received: sent + rtt,
            icmp_packet_type: IcmpPacketType::NotApplicable,
            tos: None,
            expected_udp_checksum: None,
            actual_udp_checksum: None,
            extensions: None,
        })
    }

    fn awaited(ttl: u8) -> ProbeStatus {
        ProbeStatus::Awaited(Probe {
            sequence: Sequence(ttl as u16),
            identifier: TraceId(0),
            src_port: Port(0),
            dest_port: Port(0),
            ttl: TimeToLive(ttl),
            round: RoundId(0),
            sent: SystemTime::now(),
            flags: Flags::empty(),
        })
    }

    #[test]
    fn round_data_orders_hops_and_skips_unsent() {
        let probes = [
            awaited(1),
            ProbeStatus::NotSent,
            ProbeStatus::Skipped,
            complete(2, TARGET, Duration::from_millis(12)),
        ];
        let round = Round::new(&probes, TimeToLive(2), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert!(data.target_found);
        assert_eq!(data.reason, RoundReason::TargetFound);
        assert_eq!(data.hops.len(), 2);
        assert_eq!(data.hops[0].ttl, 1);
        assert_eq!(data.hops[0].addr, None, "timeout hop must have no address");
        assert!(!data.hops[0].destination);
        assert_eq!(data.hops[1].addr, Some(TARGET));
        assert!(data.hops[1].destination);
        assert_eq!(data.hops[1].reply, Some(ReplyKind::Transport));
    }

    #[test]
    fn round_data_fills_a_missing_ttl_with_a_timeout() {
        let probes = [awaited(1), complete(3, TARGET, Duration::from_millis(10))];
        let round = Round::new(&probes, TimeToLive(3), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert_eq!(data.hops.len(), 3);
        assert_eq!(data.hops[1].ttl, 2);
        assert_eq!(data.hops[1].addr, None);
        assert_eq!(data.hops[1].reply, None);
        assert!(!data.hops[1].destination);
    }

    #[test]
    fn probe_identities_do_not_share_a_window() {
        let (first_id, first_seq) = next_probe_identity();
        let (second_id, second_seq) = next_probe_identity();
        assert_ne!(first_id, 0);
        assert_ne!(second_id, 0);
        assert_ne!(first_id, second_id);
        assert_ne!(first_seq, second_seq);
        assert!(first_seq <= MAX_INITIAL_SEQUENCE);
        assert!(second_seq <= MAX_INITIAL_SEQUENCE);
        assert!(first_seq.abs_diff(second_seq) >= SEQUENCE_WINDOW);
    }

    #[test]
    fn protocol_parses_the_config_names() {
        assert_eq!("icmp".parse(), Ok(ProbeProtocol::Icmp));
        assert_eq!("tcp".parse(), Ok(ProbeProtocol::Tcp));
        assert_eq!("udp".parse(), Ok(ProbeProtocol::Udp));
        assert!("ICMP".parse::<ProbeProtocol>().is_err());
        assert!("foo".parse::<ProbeProtocol>().is_err());
    }

    #[test]
    fn round_data_cuts_replies_past_the_destination() {
        // A TCP SYN with TTL above the target still gets an answer from the
        // target. Those later replies are the same host, not extra routers.
        // NotApplicable is the type trippy reports for a direct TCP/UDP answer.
        let elsewhere = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let probes = [
            awaited(1),
            complete(2, elsewhere, Duration::from_millis(8)),
            complete(4, TARGET, Duration::from_millis(20)),
        ];
        let round = Round::new(&probes, TimeToLive(4), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert!(data.target_found);
        assert_eq!(data.hops.len(), 2);
        assert_eq!(data.hops[1].ttl, 2);
        assert_eq!(data.hops[1].addr, Some(elsewhere));
        assert!(data.hops[1].destination);
    }

    #[test]
    fn round_data_prefers_reply_over_timeout_for_same_ttl() {
        let probes = [awaited(1), complete(1, TARGET, Duration::from_millis(2))];
        let round = Round::new(&probes, TimeToLive(1), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert_eq!(data.hops.len(), 1);
        assert_eq!(data.hops[0].addr, Some(TARGET));
        assert!(data.hops[0].destination);
        assert_eq!(data.hops[0].rtt, Some(Duration::from_millis(2)));
    }

    #[test]
    fn round_data_keeps_reply_when_reissue_follows() {
        let probes = [complete(1, TARGET, Duration::from_millis(2)), awaited(1)];
        let round = Round::new(&probes, TimeToLive(1), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert_eq!(data.hops.len(), 1);
        assert_eq!(data.hops[0].addr, Some(TARGET));
    }

    #[test]
    fn round_data_reports_time_limit_without_target_reply() {
        let probes = [awaited(1)];
        let round = Round::new(
            &probes,
            TimeToLive(1),
            CompletionReason::RoundTimeLimitExceeded,
        );
        let data = to_round_data(&round, TARGET);

        assert!(!data.target_found);
        assert_eq!(data.reason, RoundReason::TimeLimitExceeded);
        assert!(!data.hops[0].destination);
    }

    #[test]
    fn ends_path_treats_echo_and_transport_as_destination() {
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert!(ends_path(ReplyKind::EchoReply, other, TARGET));
        assert!(ends_path(ReplyKind::Transport, other, TARGET));
        assert!(ends_path(ReplyKind::TimeExceeded, TARGET, TARGET));
        assert!(!ends_path(ReplyKind::TimeExceeded, other, TARGET));
        assert!(ends_path(ReplyKind::Unreachable, TARGET, TARGET));
        assert!(!ends_path(ReplyKind::Unreachable, other, TARGET));
    }

    /// Identifiers start from a per-process seed, so two hoptic processes
    /// on one machine do not hand their tracers the same identifiers.
    #[test]
    fn the_seed_depends_on_the_process_and_the_clock() {
        assert_ne!(mix(42, 1_000), mix(43, 1_000), "another process");
        assert_ne!(mix(42, 1_000), mix(42, 2_000), "another moment");
        // neighbouring seeds spread over the identifier space instead of
        // running in lockstep with each other
        let seeds: Vec<u16> = (0..64).map(|pid| mix(pid, 7)).collect();
        let distinct = seeds.iter().collect::<std::collections::HashSet<_>>().len();
        assert!(
            distinct > 32,
            "only {distinct} distinct seeds among 64: {seeds:?}"
        );
    }
}
