//! Live view state: a ring buffer of recent rounds per target, shared
//! between the store writer (the only producer) and the web layer.
//!
//! The ring is hydrated from the database when the target list is set, so a
//! browser that connects right after a hoptic restart still sees the recent
//! past. Rounds for targets that are no longer configured are dropped: the
//! target list message always precedes any rounds in the channel, so an
//! unknown id belongs to a removed target finishing its last round.

use std::collections::VecDeque;

use serde::Serialize;

use crate::config::TargetConfig;
use crate::enrich::HopEnrichment;
use crate::serve::RoundReport;

/// How many recent rounds each target keeps in memory and ships to the UI.
/// At the 30s default that is 45 minutes of heatmap.
pub const RING_ROUNDS: usize = 90;

/// Everything the UI knows about a target, except its rounds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TargetInfo {
    /// Identity: `{vantage}|{host}|{protocol}|{port}|{family}`, stable
    /// across restarts.
    pub id: String,
    /// The vantage this target is measured from; the local instance's
    /// name for its own targets, the satellite's name for ingested ones.
    pub vantage: String,
    pub host: String,
    pub protocol: String,
    pub port: u16,
    /// Configured address family: `auto`, `ipv4`, or `ipv6`. It is part of
    /// the identity, so one name can be watched over both families.
    pub family: String,
    /// Configured round duration, for display only.
    pub round_ms: u64,
    /// Address of the most recent round, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probed_addr: Option<String>,
}

impl TargetInfo {
    pub fn from_config(vantage: &str, target: &TargetConfig) -> Self {
        Self {
            id: identity(
                vantage,
                &target.host,
                target.protocol.as_str(),
                target.port,
                target.family.as_str(),
            ),
            vantage: vantage.to_string(),
            host: target.host.clone(),
            protocol: target.protocol.as_str().to_string(),
            port: target.port,
            family: target.family.as_str().to_string(),
            round_ms: target.round_duration.as_millis() as u64,
            probed_addr: None,
        }
    }

    /// A target announced by a satellite, whose round cadence the central
    /// instance does not know.
    pub fn remote(vantage: &str, host: &str, protocol: &str, port: u16, family: &str) -> Self {
        Self {
            id: identity(vantage, host, protocol, port, family),
            vantage: vantage.to_string(),
            host: host.to_string(),
            protocol: protocol.to_string(),
            port,
            family: family.to_string(),
            round_ms: 0,
            probed_addr: None,
        }
    }
}

/// The identity string shared by the config, the store, and the UI:
/// `vantage|host|protocol|port|family`.
pub fn identity(vantage: &str, host: &str, protocol: &str, port: u16, family: &str) -> String {
    format!("{vantage}|{host}|{protocol}|{port}|{family}")
}

/// A target identity as plain values: (vantage, host, protocol, port,
/// family).
pub type Identity = (String, String, String, u16, String);

/// Split an identity string back into its parts.
pub fn split_identity(id: &str) -> Option<Identity> {
    let mut parts = id.splitn(5, '|');
    let vantage = parts.next()?;
    let host = parts.next()?;
    let protocol = parts.next()?;
    let port = parts.next()?.parse().ok()?;
    let family = parts.next()?;
    if vantage.is_empty() || host.is_empty() || protocol.is_empty() || family.is_empty() {
        return None;
    }
    Some((
        vantage.to_string(),
        host.to_string(),
        protocol.to_string(),
        port,
        family.to_string(),
    ))
}

/// One round as the UI receives it: the probe outcome with enrichment
/// zipped in. Enrichment is snapshotted at store time, so a later geo
/// database update does not rewrite history. It deserializes too, because
/// satellites push rounds to a central instance in this exact shape.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct LiveRound {
    pub completed_at_ms: i64,
    pub duration_ms: i64,
    /// `target_found` or `time_limit`.
    pub reason: String,
    pub target_found: bool,
    pub probed_addr: String,
    pub hops: Vec<LiveHop>,
}

impl LiveRound {
    pub fn from_report(report: &RoundReport, enrichment: &[HopEnrichment]) -> Self {
        Self {
            completed_at_ms: unix_ms(report.completed_at),
            duration_ms: report.duration.as_millis() as i64,
            reason: report.round.reason.as_str().to_string(),
            target_found: report.round.target_found,
            probed_addr: report.probed_addr.to_string(),
            hops: report
                .round
                .hops
                .iter()
                .zip(enrichment)
                .map(|(hop, enrich)| LiveHop {
                    ttl: hop.ttl,
                    addr: hop.addr.map(|addr| addr.to_string()),
                    rtt_us: hop.rtt.map(|rtt| rtt.as_micros() as i64),
                    destination: hop.destination,
                    reply: hop.reply.map(|reply| reply.as_str().to_string()),
                    hostname: enrich.hostname.clone(),
                    asn: enrich.asn,
                    asn_org: enrich.asn_org.clone(),
                    city: enrich.city.clone(),
                    country: enrich.country.clone(),
                    latitude: enrich.latitude,
                    longitude: enrich.longitude,
                    ix: enrich.ix.clone(),
                })
                .collect(),
        }
    }

    /// Convert back into probe and enrichment types, for storing an
    /// ingested round. Address and reply strings round-trip our own
    /// serialization, so parsing cannot fail in practice; anything that
    /// does becomes a timeout hop rather than an error.
    pub fn into_parts(self) -> (crate::probe::RoundData, Vec<HopEnrichment>) {
        let hops = self
            .hops
            .iter()
            .map(|hop| crate::probe::HopSample {
                ttl: hop.ttl,
                addr: hop.addr.as_deref().and_then(|addr| addr.parse().ok()),
                rtt: hop
                    .rtt_us
                    .map(|us| std::time::Duration::from_micros(us.max(0) as u64)),
                destination: hop.destination,
                reply: hop.reply.as_deref().and_then(parse_reply_kind),
            })
            .collect();
        let reason = match self.reason.as_str() {
            "target_found" => crate::probe::RoundReason::TargetFound,
            _ => crate::probe::RoundReason::TimeLimitExceeded,
        };
        let round = crate::probe::RoundData {
            target_found: self.target_found,
            reason,
            hops,
        };
        let enrichment = self
            .hops
            .into_iter()
            .map(|hop| HopEnrichment {
                hostname: hop.hostname,
                asn: hop.asn,
                asn_org: hop.asn_org,
                latitude: hop.latitude,
                longitude: hop.longitude,
                city: hop.city,
                country: hop.country,
                ix: hop.ix,
            })
            .collect();
        (round, enrichment)
    }
}

fn parse_reply_kind(raw: &str) -> Option<crate::probe::ReplyKind> {
    match raw {
        "time_exceeded" => Some(crate::probe::ReplyKind::TimeExceeded),
        "echo" => Some(crate::probe::ReplyKind::EchoReply),
        "unreachable" => Some(crate::probe::ReplyKind::Unreachable),
        "transport" => Some(crate::probe::ReplyKind::Transport),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct LiveHop {
    pub ttl: u8,
    pub addr: Option<String>,
    pub rtt_us: Option<i64>,
    pub destination: bool,
    pub reply: Option<String>,
    pub hostname: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub city: Option<String>,
    pub country: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    /// The internet exchange this port belongs to, when it is an IXP
    /// peering port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ix: Option<String>,
}

/// One analysis event, as the UI receives it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventInfo {
    pub id: i64,
    pub at_ms: i64,
    pub severity: String,
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Wire identity of the target, `None` for global events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
}

/// A WebSocket message from server to client.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsOut {
    /// The full state: every target with its recent rounds plus recent
    /// events. Sent on connect and whenever the target list changes
    /// (SIGHUP).
    Snapshot {
        now_ms: i64,
        /// This instance's vantage name, so the UI can label the others.
        local_vantage: String,
        targets: Vec<SnapshotTarget>,
        events: Vec<EventInfo>,
    },
    /// One stored round for a known target.
    Round { target_id: String, round: LiveRound },
    /// One analysis event.
    Event { event: EventInfo },
    /// An ad-hoc probe requested from the UI started.
    ProbeStarted {
        probe_id: String,
        host: String,
        addr: String,
        protocol: String,
        port: u16,
        rounds: usize,
        /// The satellite that runs it, when the trace was delegated.
        #[serde(skip_serializing_if = "Option::is_none")]
        vantage: Option<String>,
    },
    /// One round of a running ad-hoc probe.
    ProbeRound { probe_id: String, round: LiveRound },
    /// An ad-hoc probe finished; `error` is set when it never ran.
    ProbeDone {
        probe_id: String,
        error: Option<String>,
    },
    /// A line capacity test finished on this instance; `error` is set when
    /// it could not measure.
    Capacity {
        result: Option<crate::capacity::CapacityResult>,
        error: Option<String>,
    },
}

/// A target plus its rounds, oldest first.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SnapshotTarget {
    #[serde(flatten)]
    pub info: TargetInfo,
    pub rounds: Vec<LiveRound>,
}

#[derive(Debug)]
pub struct LiveState {
    local_vantage: String,
    targets: Vec<LiveTarget>,
    events: std::collections::VecDeque<EventInfo>,
    /// Counters for the /metrics endpoint. Reset on restart; counters,
    /// not gauges, so scrapes see increases.
    rounds_total: std::collections::HashMap<String, u64>,
    events_total: std::collections::HashMap<(String, String), u64>,
}

impl Default for LiveState {
    fn default() -> Self {
        Self::new("local")
    }
}

#[derive(Debug)]
struct LiveTarget {
    info: TargetInfo,
    rounds: VecDeque<LiveRound>,
}

impl LiveState {
    /// This instance's vantage name.
    pub fn vantage(&self) -> &str {
        &self.local_vantage
    }

    /// The address the target's latest round probed, if any.
    pub fn probed_addr(&self, target_id: &str) -> Option<String> {
        self.targets
            .iter()
            .find(|target| target.info.id == target_id)?
            .info
            .probed_addr
            .clone()
    }

    /// The host of the first target this vantage measures itself.
    pub fn first_local_host(&self) -> Option<String> {
        self.targets
            .iter()
            .find(|target| target.info.vantage == self.local_vantage)
            .map(|target| target.info.host.clone())
    }

    pub fn new(local_vantage: &str) -> Self {
        Self {
            local_vantage: local_vantage.to_string(),
            targets: Vec::new(),
            events: std::collections::VecDeque::new(),
            rounds_total: std::collections::HashMap::new(),
            events_total: std::collections::HashMap::new(),
        }
    }

    /// Announce the local target list. Local targets are replaced by the
    /// list (removed ones disappear); remote targets - ingested from
    /// satellites - are preserved, since only their own instance decides
    /// when they stop. Returns newly created ids, for hydration.
    pub fn set_targets(&mut self, infos: Vec<TargetInfo>) -> Vec<String> {
        let mut added = Vec::new();
        let mut next = Vec::with_capacity(infos.len());
        for info in infos {
            if info.vantage != self.local_vantage {
                match self
                    .targets
                    .iter()
                    .position(|target| target.info.id == info.id)
                {
                    Some(position) => {
                        let mut existing = self.targets.remove(position);
                        let probed_addr = existing.info.probed_addr.clone();
                        existing.info = info;
                        existing.info.probed_addr = probed_addr;
                        next.push(existing);
                    }
                    None => {
                        added.push(info.id.clone());
                        next.push(LiveTarget {
                            info,
                            rounds: VecDeque::new(),
                        });
                    }
                }
                continue;
            }
            match self
                .targets
                .iter()
                .position(|target| target.info.id == info.id)
            {
                Some(position) => {
                    let mut existing = self.targets.remove(position);
                    // A known target keeps its rounds and last address; only
                    // the config-sourced fields move.
                    let probed_addr = existing.info.probed_addr.clone();
                    existing.info = info;
                    existing.info.probed_addr = probed_addr;
                    next.push(existing);
                }
                None => {
                    added.push(info.id.clone());
                    next.push(LiveTarget {
                        info,
                        rounds: VecDeque::new(),
                    });
                }
            }
        }
        // Local entries not in the list are dropped; remote ones survive.
        let mut kept: Vec<LiveTarget> = self
            .targets
            .drain(..)
            .filter(|target| target.info.vantage != self.local_vantage)
            .collect();
        next.append(&mut kept);
        self.targets = next;
        added
    }

    /// Seed a target's ring with history read from the store. Only applied
    /// when the ring is still empty (live rounds always win).
    pub fn attach_history(&mut self, id: &str, rounds: VecDeque<LiveRound>) {
        let Some(target) = self.targets.iter_mut().find(|target| target.info.id == id) else {
            return;
        };
        if target.rounds.is_empty() {
            if let Some(last) = rounds.back() {
                target.info.probed_addr = Some(last.probed_addr.clone());
            }
            target.rounds = rounds;
        }
    }

    /// Append a stored round. A round for an unknown *local* id is
    /// dropped: it belongs to a removed target finishing its last round
    /// (still stored on disk, just no longer shown live). A round for an
    /// unknown *remote* id creates that satellite target on demand -
    /// ingest is the only way remote targets appear.
    pub fn push_round(&mut self, target_id: &str, round: LiveRound) {
        let is_known = self
            .targets
            .iter()
            .any(|target| target.info.id == target_id);
        if !is_known {
            let Some((vantage, host, protocol, port, family)) = split_identity(target_id) else {
                return;
            };
            if vantage == self.local_vantage {
                return;
            }
            self.targets.push(LiveTarget {
                info: TargetInfo::remote(&vantage, &host, &protocol, port, &family),
                rounds: VecDeque::new(),
            });
        }
        if let Some(target) = self
            .targets
            .iter_mut()
            .find(|target| target.info.id == target_id)
        {
            *self.rounds_total.entry(target_id.to_string()).or_insert(0) += 1;
            target.info.probed_addr = Some(round.probed_addr.clone());
            target.rounds.push_back(round);
            while target.rounds.len() > RING_ROUNDS {
                target.rounds.pop_front();
            }
        }
    }

    /// Append an event to the feed, keeping the last `crate::analyze::EVENT_RING`.
    pub fn push_event(&mut self, event: EventInfo) {
        *self
            .events_total
            .entry((event.kind.clone(), event.severity.clone()))
            .or_insert(0) += 1;
        self.events.push_back(event);
        while self.events.len() > crate::analyze::EVENT_RING {
            self.events.pop_front();
        }
    }

    /// Seed the feed with events read from the store after a restart.
    pub fn attach_events(&mut self, mut events: Vec<EventInfo>) {
        if self.events.is_empty() {
            events.reverse(); // newest first from the store, oldest first here
            self.events = events.into();
        }
    }

    /// The full snapshot message for a new UI connection.
    pub fn snapshot(&self) -> WsOut {
        WsOut::Snapshot {
            now_ms: unix_ms(std::time::SystemTime::now()),
            local_vantage: self.local_vantage.clone(),
            targets: self
                .targets
                .iter()
                .map(|target| SnapshotTarget {
                    info: target.info.clone(),
                    rounds: target.rounds.iter().cloned().collect(),
                })
                .collect(),
            events: self.events.iter().cloned().collect(),
        }
    }

    /// The snapshot serialized once, for subscribers that forward it as-is.
    pub fn snapshot_json(&self) -> String {
        serde_json::to_string(&self.snapshot())
            .unwrap_or_else(|_| r#"{"type":"snapshot","now_ms":0,"targets":[]}"#.to_string())
    }

    /// Everything the /metrics endpoint needs, computed in one lock hold.
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        let mut targets = Vec::with_capacity(self.targets.len());
        for target in &self.targets {
            let rounds: Vec<&LiveRound> = target.rounds.iter().collect();
            let last = rounds.last().copied();
            let mut dest_rtts: Vec<f64> = rounds
                .iter()
                .filter_map(|round| {
                    round
                        .hops
                        .iter()
                        .rev()
                        .find(|hop| hop.destination)
                        .and_then(|hop| hop.rtt_us)
                })
                .map(|us| us as f64 / 1000.0)
                .collect();
            dest_rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let reached = rounds.iter().filter(|round| round.target_found).count();
            targets.push(TargetMetrics {
                id: target.info.id.clone(),
                rounds_total: self.rounds_total.get(&target.info.id).copied().unwrap_or(0),
                last_round_ms: last.map(|round| round.completed_at_ms),
                destination_reachable: last.is_some_and(|round| round.target_found),
                hops: last.map(|round| round.hops.len()).unwrap_or(0),
                dest_rtt_p50_ms: nearest_rank(&dest_rtts, 0.50),
                dest_rtt_p95_ms: nearest_rank(&dest_rtts, 0.95),
                loss_ratio: if rounds.is_empty() {
                    f64::NAN
                } else {
                    1.0 - reached as f64 / rounds.len() as f64
                },
            });
        }
        MetricsSnapshot {
            targets,
            events: self
                .events_total
                .iter()
                .map(|((kind, severity), count)| (kind.clone(), severity.clone(), *count))
                .collect(),
        }
    }
}

fn nearest_rank(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    Some(sorted[(rank.saturating_sub(1)).min(sorted.len() - 1)])
}

/// The /metrics view of the live state.
#[derive(Debug)]
pub struct MetricsSnapshot {
    pub targets: Vec<TargetMetrics>,
    /// (kind, severity, count)
    pub events: Vec<(String, String, u64)>,
}

#[derive(Debug)]
pub struct TargetMetrics {
    pub id: String,
    pub rounds_total: u64,
    pub last_round_ms: Option<i64>,
    pub destination_reachable: bool,
    pub hops: usize,
    pub dest_rtt_p50_ms: Option<f64>,
    pub dest_rtt_p95_ms: Option<f64>,
    pub loss_ratio: f64,
}

pub(crate) fn unix_ms(time: std::time::SystemTime) -> i64 {
    i64::try_from(
        time.duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

/// Milliseconds since the epoch for "now".
pub(crate) fn now_ms() -> i64 {
    unix_ms(std::time::SystemTime::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(host: &str, round_ms: u64) -> TargetInfo {
        TargetInfo {
            id: identity("desk", host, "icmp", 0, "auto"),
            vantage: "desk".to_string(),
            host: host.to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            family: "auto".to_string(),
            round_ms,
            probed_addr: None,
        }
    }

    fn round(completed_at_ms: i64, addr: &str) -> LiveRound {
        LiveRound {
            completed_at_ms,
            duration_ms: 30_000,
            reason: "target_found".to_string(),
            target_found: true,
            probed_addr: addr.to_string(),
            hops: vec![LiveHop {
                ttl: 1,
                addr: Some(addr.to_string()),
                rtt_us: Some(1_000),
                destination: true,
                reply: Some("echo".to_string()),
                hostname: None,
                asn: None,
                asn_org: None,
                city: None,
                country: None,
                latitude: None,
                longitude: None,
                ix: None,
            }],
        }
    }

    #[test]
    fn set_targets_keeps_rounds_and_reports_new_ids() {
        let mut state = LiveState::new("desk");
        let added = state.set_targets(vec![info("1.1.1.1", 30_000)]);
        assert_eq!(added, vec![identity("desk", "1.1.1.1", "icmp", 0, "auto")]);
        state.push_round(
            &identity("desk", "1.1.1.1", "icmp", 0, "auto"),
            round(1, "1.1.1.1"),
        );

        // Same id, new round_ms: rounds and last address survive.
        let added = state.set_targets(vec![info("1.1.1.1", 60_000)]);
        assert!(added.is_empty());
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].info.round_ms, 60_000);
        assert_eq!(targets[0].rounds.len(), 1);
        assert_eq!(targets[0].info.probed_addr.as_deref(), Some("1.1.1.1"));

        // A removed target disappears; a new one is reported for hydration.
        let added = state.set_targets(vec![info("8.8.8.8", 30_000)]);
        assert_eq!(added, vec![identity("desk", "8.8.8.8", "icmp", 0, "auto")]);
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets.len(), 1);
        assert!(targets[0].rounds.is_empty());
    }

    #[test]
    fn ingested_rounds_create_remote_targets_that_local_reloads_preserve() {
        let mut state = LiveState::new("desk");
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        // a satellite round arrives for a target never announced
        let sat_id = identity("sat", "1.1.1.1", "icmp", 0, "auto");
        state.push_round(&sat_id, round(1, "1.1.1.1"));
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets.len(), 2, "the remote ring appears on demand");
        assert_eq!(targets[1].info.vantage, "sat");
        assert_eq!(targets[1].rounds.len(), 1);

        // a config reload (SIGHUP) replaces local targets but keeps remote
        state.set_targets(vec![info("9.9.9.9", 30_000)]);
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        let ids: Vec<&String> = targets.iter().map(|t| &t.info.id).collect();
        assert_eq!(
            ids,
            vec![&identity("desk", "9.9.9.9", "icmp", 0, "auto"), &sat_id]
        );
        assert_eq!(targets[1].rounds.len(), 1, "the remote ring survives");
    }

    #[test]
    fn a_local_round_never_creates_its_own_target() {
        let mut state = LiveState::new("desk");
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        state.push_round(
            &identity("desk", "9.9.9.9", "icmp", 0, "auto"),
            round(1, "9.9.9.9"),
        );
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert!(
            targets.iter().all(|t| t.rounds.is_empty()),
            "a removed local target's last round creates nothing"
        );
    }

    #[test]
    fn rounds_for_unknown_targets_are_dropped() {
        let mut state = LiveState::new("desk");
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        state.push_round(
            &identity("desk", "9.9.9.9", "icmp", 0, "auto"),
            round(1, "9.9.9.9"),
        );
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert!(
            targets[0].rounds.is_empty(),
            "unknown target is not created"
        );
    }

    #[test]
    fn the_ring_is_bounded_and_history_is_attached_once() {
        let mut state = LiveState::new("desk");
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        for i in 0..(RING_ROUNDS + 10) {
            state.push_round(
                &identity("desk", "1.1.1.1", "icmp", 0, "auto"),
                round(i as i64, "1.1.1.1"),
            );
        }
        state.attach_history(
            &identity("desk", "1.1.1.1", "icmp", 0, "auto"),
            VecDeque::from(vec![round(-1, "1.1.1.1")]),
        );
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets[0].rounds.len(), RING_ROUNDS);
        assert_eq!(
            targets[0].rounds.first().unwrap().completed_at_ms,
            10,
            "live rounds are never replaced by history"
        );
    }

    #[test]
    fn snapshot_json_is_valid_and_tagged() {
        let mut state = LiveState::new("desk");
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        let json: serde_json::Value = serde_json::from_str(&state.snapshot_json()).unwrap();
        assert_eq!(json["type"], "snapshot");
        assert_eq!(json["local_vantage"], "desk");
        assert!(json["now_ms"].is_i64());
        assert_eq!(
            json["targets"][0]["id"],
            identity("desk", "1.1.1.1", "icmp", 0, "auto")
        );

        let round = WsOut::Round {
            target_id: identity("desk", "1.1.1.1", "icmp", 0, "auto"),
            round: round(1, "1.1.1.1"),
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&round).unwrap()).unwrap();
        assert_eq!(json["type"], "round");
        assert_eq!(json["round"]["hops"][0]["ttl"], 1);
    }

    #[test]
    fn identity_round_trips_and_rejects_the_old_four_part_form() {
        let id = identity("desk", "example.com", "icmp", 0, "ipv6");
        assert_eq!(id, "desk|example.com|icmp|0|ipv6");
        assert_eq!(
            split_identity(&id),
            Some((
                "desk".to_string(),
                "example.com".to_string(),
                "icmp".to_string(),
                0,
                "ipv6".to_string()
            ))
        );
        assert_eq!(split_identity("desk|example.com|icmp|0"), None);
    }
}
