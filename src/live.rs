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
    /// Identity: `{host}|{protocol}|{port}`, stable across restarts.
    pub id: String,
    pub host: String,
    pub protocol: String,
    pub port: u16,
    /// Configured round duration, for display only.
    pub round_ms: u64,
    /// Address of the most recent round, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probed_addr: Option<String>,
}

impl TargetInfo {
    pub fn from_config(target: &TargetConfig) -> Self {
        Self {
            id: identity(&target.host, target.protocol.as_str(), target.port),
            host: target.host.clone(),
            protocol: target.protocol.as_str().to_string(),
            port: target.port,
            round_ms: target.round_duration.as_millis() as u64,
            probed_addr: None,
        }
    }
}

/// The identity string shared by the config, the store, and the UI.
pub fn identity(host: &str, protocol: &str, port: u16) -> String {
    format!("{host}|{protocol}|{port}")
}

/// One round as the UI receives it: the probe outcome with enrichment
/// zipped in. Enrichment is snapshotted at store time, so a later geo
/// database update does not rewrite history.
#[derive(Debug, Clone, PartialEq, Serialize)]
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
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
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
    },
    /// One round of a running ad-hoc probe.
    ProbeRound { probe_id: String, round: LiveRound },
    /// An ad-hoc probe finished; `error` is set when it never ran.
    ProbeDone {
        probe_id: String,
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

#[derive(Debug, Default)]
pub struct LiveState {
    targets: Vec<LiveTarget>,
    events: std::collections::VecDeque<EventInfo>,
    /// Counters for the /metrics endpoint. Reset on restart; counters,
    /// not gauges, so scrapes see increases.
    rounds_total: std::collections::HashMap<String, u64>,
    events_total: std::collections::HashMap<(String, String), u64>,
}

#[derive(Debug)]
struct LiveTarget {
    info: TargetInfo,
    rounds: VecDeque<LiveRound>,
}

impl LiveState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the target list. Rounds of known ids are kept; entries that
    /// are gone from the list are dropped. Returns the ids that were newly
    /// added, so the caller can hydrate them from the store.
    pub fn set_targets(&mut self, infos: Vec<TargetInfo>) -> Vec<String> {
        let mut added = Vec::new();
        let mut next = Vec::with_capacity(infos.len());
        for info in infos {
            if let Some(position) = self
                .targets
                .iter()
                .position(|target| target.info.id == info.id)
            {
                let mut existing = self.targets.remove(position);
                // A known target keeps its rounds and last address; only
                // the config-sourced fields move.
                let probed_addr = existing.info.probed_addr.clone();
                existing.info = info;
                existing.info.probed_addr = probed_addr;
                next.push(existing);
            } else {
                added.push(info.id.clone());
                next.push(LiveTarget {
                    info,
                    rounds: VecDeque::new(),
                });
            }
        }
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

    /// Append a stored round. Rounds for targets that are not in the list
    /// are dropped: they belong to a removed target finishing its last
    /// round (still stored on disk, just no longer shown live).
    pub fn push_round(&mut self, target_id: &str, round: LiveRound) {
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
            id: identity(host, "icmp", 0),
            host: host.to_string(),
            protocol: "icmp".to_string(),
            port: 0,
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
            }],
        }
    }

    #[test]
    fn set_targets_keeps_rounds_and_reports_new_ids() {
        let mut state = LiveState::new();
        let added = state.set_targets(vec![info("1.1.1.1", 30_000)]);
        assert_eq!(added, vec![identity("1.1.1.1", "icmp", 0)]);
        state.push_round(&identity("1.1.1.1", "icmp", 0), round(1, "1.1.1.1"));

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
        assert_eq!(added, vec![identity("8.8.8.8", "icmp", 0)]);
        let WsOut::Snapshot { targets, .. } = state.snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets.len(), 1);
        assert!(targets[0].rounds.is_empty());
    }

    #[test]
    fn rounds_for_unknown_targets_are_dropped() {
        let mut state = LiveState::new();
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        state.push_round(&identity("9.9.9.9", "icmp", 0), round(1, "9.9.9.9"));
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
        let mut state = LiveState::new();
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        for i in 0..(RING_ROUNDS + 10) {
            state.push_round(&identity("1.1.1.1", "icmp", 0), round(i as i64, "1.1.1.1"));
        }
        state.attach_history(
            &identity("1.1.1.1", "icmp", 0),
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
        let mut state = LiveState::new();
        state.set_targets(vec![info("1.1.1.1", 30_000)]);
        let json: serde_json::Value = serde_json::from_str(&state.snapshot_json()).unwrap();
        assert_eq!(json["type"], "snapshot");
        assert!(json["now_ms"].is_i64());
        assert_eq!(json["targets"][0]["id"], identity("1.1.1.1", "icmp", 0));

        let round = WsOut::Round {
            target_id: identity("1.1.1.1", "icmp", 0),
            round: round(1, "1.1.1.1"),
        };
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&round).unwrap()).unwrap();
        assert_eq!(json["type"], "round");
        assert_eq!(json["round"]["hops"][0]["ttl"], 1);
    }
}
