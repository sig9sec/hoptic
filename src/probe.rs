//! Probe adapter over `trippy-core`.
//!
//! Every direct use of the trippy API lives in this module. trippy-core is
//! 0.x with an unstable API; keeping it behind this adapter means an upgrade
//! touches only this file. The rest of hoptic works with the plain types
//! defined here.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use trippy_core::{
    Builder, CompletionReason, MultipathStrategy, Port, PortDirection, ProbeStatus,
    Protocol as TrippyProtocol, Round,
};

/// Default destination port for the "real traffic" tcp mode.
pub const DEFAULT_TCP_PORT: u16 = 443;

/// Default destination port for udp probing.
pub const DEFAULT_UDP_PORT: u16 = 33434;

/// The protocol used to send probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ProbeProtocol {
    Icmp,
    Tcp,
    Udp,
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
}

/// An error starting or running a probe.
#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error(
        "missing CAP_NET_RAW: grant it once with `sudo setcap cap_net_raw+ep <path-to-hoptic>` \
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
    let privilege = trippy_privilege::Privilege::acquire_privileges()?;
    if !privilege.has_privileges() {
        return Err(ProbeError::MissingPrivilege);
    }

    let mut builder = Builder::new(config.target)
        .first_ttl(config.first_ttl)
        .max_ttl(config.max_ttl)
        .max_rounds(config.max_rounds);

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

/// Convert a trippy round into our own round view.
///
/// A round normally holds one probe per ttl. The tcp strategy can re-issue
/// probes (for example when a local source port is in use), which leaves
/// several entries for the same ttl; the most informative status wins:
/// a reply beats a timeout, a timeout beats a send failure.
fn to_round_data(round: &Round<'_>, target: IpAddr) -> RoundData {
    let mut target_found = false;
    let mut hops: BTreeMap<u8, (u8, HopSample)> = BTreeMap::new();
    for status in round.probes {
        let (rank, sample) = match status {
            ProbeStatus::Complete(probe) => {
                if probe.host == target {
                    target_found = true;
                }
                let rtt = probe.received.duration_since(probe.sent).ok();
                (
                    2,
                    HopSample {
                        ttl: probe.ttl.0,
                        addr: Some(probe.host),
                        rtt,
                    },
                )
            }
            ProbeStatus::Awaited(probe) => (
                1,
                HopSample {
                    ttl: probe.ttl.0,
                    addr: None,
                    rtt: None,
                },
            ),
            ProbeStatus::Failed(probe) => (
                0,
                HopSample {
                    ttl: probe.ttl.0,
                    addr: None,
                    rtt: None,
                },
            ),
            ProbeStatus::NotSent | ProbeStatus::Skipped => continue,
        };
        let slot = hops.entry(sample.ttl).or_insert((rank, sample.clone()));
        if rank > slot.0 {
            *slot = (rank, sample);
        }
    }
    RoundData {
        target_found,
        reason: match round.reason {
            CompletionReason::TargetFound => RoundReason::TargetFound,
            CompletionReason::RoundTimeLimitExceeded => RoundReason::TimeLimitExceeded,
        },
        hops: hops.into_values().map(|(_, sample)| sample).collect(),
    }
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
            complete(
                1,
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                Duration::from_millis(1),
            ),
            awaited(2),
            ProbeStatus::NotSent,
            ProbeStatus::Skipped,
            complete(3, TARGET, Duration::from_millis(12)),
        ];
        let round = Round::new(&probes, TimeToLive(3), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert!(data.target_found);
        assert_eq!(data.reason, RoundReason::TargetFound);
        assert_eq!(data.hops.len(), 3);
        assert_eq!(data.hops[0].ttl, 1);
        assert_eq!(
            data.hops[0].addr,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(data.hops[1].addr, None, "timeout hop must have no address");
        assert_eq!(data.hops[2].addr, Some(TARGET));
    }

    #[test]
    fn round_data_prefers_reply_over_timeout_for_same_ttl() {
        let probes = [awaited(1), complete(1, TARGET, Duration::from_millis(2))];
        let round = Round::new(&probes, TimeToLive(1), CompletionReason::TargetFound);
        let data = to_round_data(&round, TARGET);

        assert_eq!(data.hops.len(), 1);
        assert_eq!(data.hops[0].addr, Some(TARGET));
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
        let probes = [complete(
            1,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            Duration::from_millis(1),
        )];
        let round = Round::new(
            &probes,
            TimeToLive(1),
            CompletionReason::RoundTimeLimitExceeded,
        );
        let data = to_round_data(&round, TARGET);

        assert!(!data.target_found);
        assert_eq!(data.reason, RoundReason::TimeLimitExceeded);
    }
}
