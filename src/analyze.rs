//! Heuristic analysis of the round stream: route changes, latency
//! anomalies, ICMP rate-limiting, and unreachability.
//!
//! All detectors share one rule from the plan: a single odd round proves
//! nothing. A pattern must hold for `k` consecutive rounds before it
//! becomes an event (k defaults to 3 and is configurable in `[analyze]`).
//! Opening *and* closing an episode both take k rounds, so one
//! contradictory observation never flips a state and a flapping hop
//! cannot re-fire the same event forever.
//!
//! The analyzer runs inside the writer thread and sees each target's
//! rounds in order, so its state needs no locking. Latency baselines are
//! keyed by hop address, never by ttl: ttl is a position, and a route
//! change slides every later hop.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::SystemTime;

use crate::enrich::HopEnrichment;
use crate::probe::RoundData;

/// How many samples the latency baseline keeps per hop.
const LATENCY_WINDOW: usize = 20;

/// A hop's RTT is abnormal when it deviates from its EWMA baseline by more
/// than this many MADs (median absolute deviation of the recent window).
/// Four MADs is loose on purpose: the goal is sustained, real shifts, not
/// jitter.
const LATENCY_MAD_MULTIPLIER: f64 = 4.0;

/// A floor for the deviation threshold, in milliseconds. Without it a
/// perfectly stable hop (MAD ~ 0) would flag every sub-millisecond wiggle.
const LATENCY_MIN_DEVIATION_MS: f64 = 2.0;

/// How far the EWMA moves per sample (smaller = smoother baseline).
const LATENCY_EWMA_ALPHA: f64 = 0.3;

/// A hop address leaves the latency baselines after this many rounds
/// without being seen, so state stays bounded.
const LATENCY_PRUNE_AFTER_ROUNDS: u64 = 30;

/// How many events the live feed keeps, and how many a restart re-loads
/// from the database.
pub const EVENT_RING: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// Parse a config string; the empty string means the lowest severity.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// An event to store, push to the UI, and broadcast.
#[derive(Debug, Clone)]
pub struct NewEvent {
    pub severity: Severity,
    pub kind: &'static str,
    pub message: String,
    /// Extra context as serialized JSON, for forensics.
    pub detail: Option<String>,
}

pub struct Analyzer {
    consecutive: usize,
    targets: HashMap<String, TargetState>,
    /// Rounds completing up to this unix millisecond are not analyzed: a
    /// capacity test is loading the line, and the latency rise is the
    /// point of the test rather than an anomaly.
    load_until_ms: Option<i64>,
}

impl Analyzer {
    /// `consecutive` is k: the rounds a pattern must hold before it
    /// becomes an event. Clamped to at least 1.
    pub fn new(consecutive: usize) -> Self {
        Self {
            consecutive: consecutive.max(1),
            targets: HashMap::new(),
            load_until_ms: None,
        }
    }

    /// Pause or resume analysis: `Some(until_ms)` holds it for a load test.
    pub fn set_load_window(&mut self, until_ms: Option<i64>) {
        self.load_until_ms = until_ms;
    }

    /// Drop the state of targets that are no longer configured (SIGHUP).
    pub fn retain(&mut self, live: &[String]) {
        self.targets.retain(|id, _| live.contains(id));
    }

    /// The configured k: rounds (or throttled failure reports) a pattern
    /// must hold before it becomes an event.
    pub fn consecutive_rounds(&self) -> usize {
        self.consecutive
    }

    /// Whether this target already has state, used to decide seeding.
    pub fn has_state(&self, target_id: &str) -> bool {
        self.targets.contains_key(target_id)
    }

    /// Adopt the last stored path as the route reference, so a route
    /// change that happened while hoptic was down is classified against
    /// it instead of silently becoming the new reference.
    pub fn seed_route(
        &mut self,
        target_id: &str,
        path: Vec<Option<IpAddr>>,
        asn: Vec<Option<u32>>,
    ) {
        let state = self.targets.entry(target_id.to_string()).or_default();
        if state.stable.is_none() {
            state.stable = Some(StablePath { path, asn });
        }
    }

    /// Feed one stored round. Returns the events it produced.
    pub fn on_round(
        &mut self,
        target_id: &str,
        host: &str,
        round: &RoundData,
        enrichment: &[HopEnrichment],
        _completed_at: SystemTime,
    ) -> Vec<NewEvent> {
        let consecutive = self.consecutive;
        let state = self.targets.entry(target_id.to_string()).or_default();
        state.round_index += 1;
        let mut events = Vec::new();
        // A stored round means probing works again.
        if state.probe_failures > 0 {
            let recovered = probe_recovery_event(state, host);
            state.probe_failures = 0;
            state.probe_failed_open = false;
            if let Some(event) = recovered {
                events.push(event);
            }
        }
        // A round measured under a synthetic load is stored but not
        // analyzed. The window ends by itself once that time has passed.
        if let Some(until) = self.load_until_ms {
            let at_ms = _completed_at
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|since| since.as_millis() as i64)
                .unwrap_or(i64::MAX);
            if at_ms <= until {
                return events;
            }
            self.load_until_ms = None;
        }
        events.extend(route_events(state, host, round, enrichment, consecutive));
        events.extend(latency_events(state, host, round, consecutive));
        events.extend(rate_limit_events(state, host, round, consecutive));
        events.extend(reachability_events(state, host, round, consecutive));
        events
    }

    /// Feed one probe failure (a resolve or send error: no round was
    /// produced). The probe loop reports failures at most once per round
    /// duration, so `k` consecutive reports means the same wall time as
    /// `k` consecutive rounds.
    pub fn on_probe_failure(
        &mut self,
        target_id: &str,
        host: &str,
        reason: &str,
        consecutive: usize,
    ) -> Vec<NewEvent> {
        let state = self.targets.entry(target_id.to_string()).or_default();
        state.probe_failures += 1;
        state.probe_last_reason = reason.to_string();
        if state.probe_failures >= consecutive as u32 && !state.probe_failed_open {
            state.probe_failed_open = true;
            return vec![NewEvent {
                severity: Severity::Warning,
                kind: "probe_failed",
                message: format!(
                    "{host}: probing has failed for {} attempts ({reason})",
                    state.probe_failures
                ),
                detail: None,
            }];
        }
        Vec::new()
    }
}

fn probe_recovery_event(state: &TargetState, host: &str) -> Option<NewEvent> {
    if !state.probe_failed_open {
        return None;
    }
    Some(NewEvent {
        severity: Severity::Info,
        kind: "probe_recovered",
        message: format!(
            "{host}: probing recovered after failing for {} attempts ({})",
            state.probe_failures, state.probe_last_reason
        ),
        detail: None,
    })
}

#[derive(Debug, Default)]
struct TargetState {
    round_index: u64,
    /// The classified, stable reference path (per-ttl addresses).
    stable: Option<StablePath>,
    /// A different path being confirmed before it can be classified.
    pending: Option<PendingPath>,
    latency: HashMap<IpAddr, HopBaseline>,
    /// Abnormal-round bookkeeping per hop. While an episode is open the
    /// baseline is frozen at `baseline_ms`; it thaws when a sample lands
    /// back within the threshold, so returning to normal can never look
    /// like a deviation in the other direction.
    latency_bad: HashMap<IpAddr, Episode>,
    /// Consecutive rounds each silent segment stayed silent.
    silent_segments: HashMap<String, SegmentSilence>,
    /// Consecutive rounds the destination did not answer.
    dest_missing: u32,
    unreachable_open: bool,
    unreachable_any_hop_replied: bool,
    /// Consecutive probe-failure reports (resolve or send errors, which
    /// produce no rounds at all). Without this, a local outage - no route,
    /// no DNS - is invisible to every round-based detector.
    probe_failures: u32,
    probe_failed_open: bool,
    probe_last_reason: String,
}

#[derive(Debug, Clone)]
struct StablePath {
    path: Vec<Option<IpAddr>>,
    asn: Vec<Option<u32>>,
}

#[derive(Debug, Clone)]
struct PendingPath {
    path: Vec<Option<IpAddr>>,
    asn: Vec<Option<u32>>,
    count: usize,
}

#[derive(Debug, Default)]
struct HopBaseline {
    ewma_ms: f64,
    window_ms: VecDeque<f64>,
    last_seen_round: u64,
}

#[derive(Debug, Clone, Default)]
struct Episode {
    bad_streak: u32,
    open: bool,
    baseline_ms: f64,
    /// Consecutive in-threshold rounds while open. One quiet round is as
    /// little evidence as one loud one, so closing an episode takes the
    /// same k rounds as opening it.
    clean_streak: u32,
}

#[derive(Debug, Default)]
struct SegmentSilence {
    consecutive: u32,
    open: bool,
    /// Consecutive answering rounds while open; closing takes k of them,
    /// because a rate-limited router answers occasionally by nature.
    clean: u32,
}

// --- route changes ---

fn route_events(
    state: &mut TargetState,
    host: &str,
    round: &RoundData,
    enrichment: &[HopEnrichment],
    consecutive: usize,
) -> Vec<NewEvent> {
    let path: Vec<Option<IpAddr>> = round.hops.iter().map(|hop| hop.addr).collect();
    let asn: Vec<Option<u32>> = enrichment
        .iter()
        .map(|item| item.asn)
        .take(round.hops.len())
        .collect();

    // The first round becomes the reference without a confirmation period:
    // there is nothing to compare it against.
    let Some(stable) = state.stable.take() else {
        state.stable = Some(StablePath { path, asn });
        return Vec::new();
    };
    if stable.path == path {
        state.pending = None;
        state.stable = Some(stable);
        return Vec::new();
    }
    match state.pending.take() {
        Some(mut pending) if pending.path == path => {
            pending.count += 1;
            if pending.count < consecutive {
                state.pending = Some(pending);
                state.stable = Some(stable);
                return Vec::new();
            }
            let event = classify(&stable, &pending, host);
            state.stable = Some(StablePath { path, asn });
            event.into_iter().collect()
        }
        _ => {
            state.pending = Some(PendingPath {
                path,
                asn,
                count: 1,
            });
            state.stable = Some(stable);
            Vec::new()
        }
    }
}

/// Classify a candidate that held for k consecutive rounds against the
/// path it replaces, following the plan's rules:
/// - only unknown positions filled (`A * C` -> `A B C`): a hop was
///   learned, informational.
/// - only replies lost (`A B C` -> `A * C`): a miss, not a change; the
///   candidate silently becomes the reference so the *next* stable path
///   is classified against it.
/// - otherwise a route change: warning when the ASN path changed,
///   informational when only addresses moved within the same ASNs.
fn classify(stable: &StablePath, pending: &PendingPath, host: &str) -> Option<NewEvent> {
    if only_fills_unknowns(&stable.path, &pending.path) {
        let learned: Vec<String> = stable
            .path
            .iter()
            .zip(&pending.path)
            .filter_map(|(was, now)| match (was, now) {
                (None, Some(addr)) => Some(addr.to_string()),
                _ => None,
            })
            .collect();
        return Some(NewEvent {
            severity: Severity::Info,
            kind: "hop_learned",
            message: format!("{host}: hop learned at ttl {}", learned.join(", ")),
            detail: None,
        });
    }
    if only_loses_replies(&stable.path, &pending.path) {
        return None;
    }
    let detail = format!(
        "{{\"from\":\"{}\",\"to\":\"{}\"}}",
        key_of(&stable.path),
        key_of(&pending.path)
    );
    if stable.asn != pending.asn {
        Some(NewEvent {
            severity: Severity::Warning,
            kind: "route_change_asn",
            message: format!(
                "{host}: route changed (AS path {})",
                asn_change_text(&stable.asn, &pending.asn)
            ),
            detail: Some(detail),
        })
    } else {
        Some(NewEvent {
            severity: Severity::Info,
            kind: "route_change_ip",
            message: format!("{host}: route changed within the same AS path"),
            detail: Some(detail),
        })
    }
}

/// `A * C` -> `A B C`: same length, every known position unchanged, at
/// least one unknown filled.
fn only_fills_unknowns(old: &[Option<IpAddr>], new: &[Option<IpAddr>]) -> bool {
    old.len() == new.len()
        && old.iter().zip(new).all(|(was, now)| match (was, now) {
            (Some(was), Some(now)) => was == now,
            (Some(_), None) => false,
            (None, _) => true,
        })
        && old
            .iter()
            .zip(new)
            .any(|(was, now)| was.is_none() && now.is_some())
}

/// `A B C` -> `A * C`: same length, nothing gained, at least one reply
/// lost, every still-known position unchanged.
fn only_loses_replies(old: &[Option<IpAddr>], new: &[Option<IpAddr>]) -> bool {
    old.len() == new.len()
        && !old
            .iter()
            .zip(new)
            .any(|(was, now)| was.is_none() && now.is_some())
        && old.iter().zip(new).all(|(was, now)| match (was, now) {
            (Some(was), Some(now)) => was == now,
            (Some(_), None) => true,
            (None, None) => true,
            (None, Some(_)) => unreachable!("covered by nothing-gained above"),
        })
        && old
            .iter()
            .zip(new)
            .any(|(was, now)| was.is_some() && now.is_none())
}

fn key_of(path: &[Option<IpAddr>]) -> String {
    path.iter()
        .map(|addr| {
            addr.map(|addr| addr.to_string())
                .unwrap_or_else(|| "*".to_string())
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn asn_change_text(old: &[Option<u32>], new: &[Option<u32>]) -> String {
    let mut changes = Vec::new();
    for (index, (was, now)) in old.iter().zip(new.iter()).enumerate() {
        if was != now {
            changes.push(format!(
                "ttl {}: {} -> {}",
                index + 1,
                was.map(|asn| asn.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
                now.map(|asn| asn.to_string())
                    .unwrap_or_else(|| "unknown".to_string()),
            ));
        }
    }
    if old.len() != new.len() {
        changes.push("path length changed".to_string());
    }
    if changes.is_empty() {
        "changed".to_string()
    } else {
        changes.join(", ")
    }
}

// --- latency anomalies ---

fn latency_events(
    state: &mut TargetState,
    host: &str,
    round: &RoundData,
    consecutive: usize,
) -> Vec<NewEvent> {
    let round_index = state.round_index;
    let mut events = Vec::new();
    for hop in &round.hops {
        let (Some(addr), Some(rtt)) = (hop.addr, hop.rtt) else {
            continue;
        };
        let ms = rtt.as_secs_f64() * 1000.0;
        let baseline = state.latency.entry(addr).or_insert_with(|| HopBaseline {
            ewma_ms: ms,
            window_ms: VecDeque::new(),
            last_seen_round: round_index,
        });
        baseline.last_seen_round = round_index;

        // Warm-up: no judgment until the window has enough history.
        if baseline.window_ms.len() >= LATENCY_WINDOW / 2 {
            let ewma = baseline.ewma_ms;
            let threshold = (LATENCY_MAD_MULTIPLIER * mad_of(&baseline.window_ms))
                .max(LATENCY_MIN_DEVIATION_MS);
            let episode = state.latency_bad.entry(addr).or_default();
            if (ms - ewma).abs() > threshold {
                episode.bad_streak += 1;
                episode.clean_streak = 0;
                if episode.bad_streak >= consecutive as u32 && !episode.open {
                    episode.open = true;
                    episode.baseline_ms = ewma;
                    events.push(NewEvent {
                        severity: Severity::Warning,
                        kind: "latency_anomaly",
                        message: format!(
                            "{host}: {addr} answered in {:.1}ms against a {:.1}ms baseline for {} rounds",
                            ms, ewma, episode.bad_streak
                        ),
                        detail: Some(format!(
                            "{{\"addr\":\"{addr}\",\"rtt_ms\":{ms:.3},\"baseline_ms\":{ewma:.3},\"rounds\":{}}}",
                            episode.bad_streak
                        )),
                    });
                }
                // While the episode is open the baseline stays frozen, so a
                // sustained shift cannot mask its own recovery.
                continue;
            }
            if episode.open {
                // Back within the frozen baseline. Closing an episode takes
                // the same k rounds as opening it: one quiet sample is as
                // little evidence as one loud one, and flapping hops would
                // otherwise re-fire the event forever.
                episode.clean_streak += 1;
                if episode.clean_streak < consecutive as u32 {
                    continue;
                }
                *episode = Episode::default();
            } else {
                episode.bad_streak = 0;
            }
        }

        baseline.window_ms.push_back(ms);
        while baseline.window_ms.len() > LATENCY_WINDOW {
            baseline.window_ms.pop_front();
        }
        // The sample moves the baseline; a small alpha keeps single odd
        // rounds from dragging it much.
        baseline.ewma_ms += LATENCY_EWMA_ALPHA * (ms - baseline.ewma_ms);
    }
    // Addresses that left the path drop out of the baselines, so state
    // stays bounded no matter how often the route changes.
    state.latency.retain(|_, baseline| {
        round_index.saturating_sub(baseline.last_seen_round) <= LATENCY_PRUNE_AFTER_ROUNDS
    });
    state
        .latency_bad
        .retain(|addr, _| state.latency.contains_key(addr));
    events
}

fn mad_of(window: &VecDeque<f64>) -> f64 {
    if window.is_empty() {
        return 0.0;
    }
    let mut sorted = window.iter().copied().collect::<Vec<_>>();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = sorted[sorted.len() / 2];
    let mut deviations: Vec<f64> = sorted.iter().map(|value| (value - median).abs()).collect();
    deviations.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    deviations[deviations.len() / 2]
}

// --- ICMP rate limiting ---

/// A silent hop with clean hops below it is the classic traceroute false
/// positive: the router deprioritizes ICMP replies but forwards traffic.
/// It becomes an informational event after k consecutive rounds, and this
/// silence never feeds the unreachability detector.
fn rate_limit_events(
    state: &mut TargetState,
    host: &str,
    round: &RoundData,
    consecutive: usize,
) -> Vec<NewEvent> {
    let mut events = Vec::new();
    let mut silent_now = Vec::new();
    for (index, hop) in round.hops.iter().enumerate() {
        if hop.addr.is_some() {
            continue;
        }
        // does the path continue below this ttl?
        if !round.hops[index + 1..]
            .iter()
            .any(|later| later.addr.is_some())
        {
            continue;
        }
        let before = round.hops[..index]
            .iter()
            .rev()
            .find_map(|h| h.addr.map(|addr| addr.to_string()))
            .unwrap_or_else(|| "start".to_string());
        let after = round.hops[index + 1..]
            .iter()
            .find_map(|h| h.addr.map(|addr| addr.to_string()))
            .unwrap_or_else(|| "end".to_string());
        let key = format!("{before}>{after}");
        silent_now.push(key.clone());
        let silence = state.silent_segments.entry(key).or_default();
        silence.consecutive += 1;
        silence.clean = 0;
        if silence.consecutive >= consecutive as u32 && !silence.open {
            silence.open = true;
            events.push(NewEvent {
                severity: Severity::Info,
                kind: "icmp_rate_limited",
                message: format!(
                    "{host}: the hop between {before} and {after} has not answered for {} rounds while the path continues (likely ICMP rate limiting)",
                    silence.consecutive
                ),
                detail: None,
            });
        }
    }
    // Segments that answered again count clean rounds; an open episode
    // closes only after k of them, because a rate-limited router answers
    // occasionally by nature and one reply proves nothing.
    for (key, silence) in state.silent_segments.iter_mut() {
        if !silent_now.contains(key) {
            silence.consecutive = 0;
            if silence.open {
                silence.clean += 1;
                if silence.clean >= consecutive as u32 {
                    silence.open = false;
                    silence.clean = 0;
                }
            }
        }
    }
    state
        .silent_segments
        .retain(|_, silence| silence.consecutive > 0 || silence.open);
    events
}

// --- unreachability ---

fn reachability_events(
    state: &mut TargetState,
    host: &str,
    round: &RoundData,
    consecutive: usize,
) -> Vec<NewEvent> {
    let mut events = Vec::new();
    let any_hop_replied = round.hops.iter().any(|hop| hop.addr.is_some());
    if round.target_found {
        state.dest_missing = 0;
        if state.unreachable_open {
            state.unreachable_open = false;
            let upstream = if state.unreachable_any_hop_replied {
                "while earlier hops kept answering"
            } else {
                "with no replies from any hop"
            };
            state.unreachable_any_hop_replied = false;
            events.push(NewEvent {
                severity: Severity::Info,
                kind: "reachable",
                message: format!("{host}: destination answered again ({upstream} before recovery)"),
                detail: None,
            });
        }
        return events;
    }
    state.dest_missing += 1;
    if any_hop_replied {
        state.unreachable_any_hop_replied = true;
    }
    if state.dest_missing >= consecutive as u32 && !state.unreachable_open {
        state.unreachable_open = true;
        let upstream = if any_hop_replied {
            "earlier hops still answer"
        } else {
            "no hop answers at all"
        };
        events.push(NewEvent {
            severity: Severity::Critical,
            kind: "unreachable",
            message: format!(
                "{host}: destination has not answered for {} rounds ({upstream})",
                state.dest_missing
            ),
            detail: Some(format!("{{\"rounds\":{}}}", state.dest_missing)),
        });
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{HopSample, ReplyKind, RoundReason};

    const K: usize = 3;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn analyzer() -> Analyzer {
        Analyzer::new(K)
    }

    fn feed(
        analyzer: &mut Analyzer,
        hops: &[(Option<IpAddr>, Option<f64>)],
        asns: &[Option<u32>],
        found: bool,
    ) -> Vec<NewEvent> {
        let round = test_round(hops, found);
        analyzer.on_round(
            "t|icmp|0",
            "t",
            &round,
            &enrichment(asns),
            SystemTime::now(),
        )
    }

    fn enrichment(asns: &[Option<u32>]) -> Vec<HopEnrichment> {
        asns.iter()
            .map(|asn| HopEnrichment {
                asn: *asn,
                ..HopEnrichment::default()
            })
            .collect()
    }

    /// A path like `["1.0.0.1", "*", "1.0.0.3"]` at a steady 10ms.
    fn path(keys: &[&str]) -> Vec<(Option<IpAddr>, Option<f64>)> {
        keys.iter()
            .map(|key| {
                if *key == "*" {
                    (None, None)
                } else {
                    (Some(ip(key)), Some(10.0))
                }
            })
            .collect()
    }

    fn test_round(hops: &[(Option<IpAddr>, Option<f64>)], target_found: bool) -> RoundData {
        let samples: Vec<HopSample> = hops
            .iter()
            .enumerate()
            .map(|(index, (addr, ms))| HopSample {
                ttl: index as u8 + 1,
                addr: *addr,
                rtt: ms.map(|ms| std::time::Duration::from_secs_f64(ms / 1000.0)),
                destination: target_found && index == hops.len() - 1,
                reply: addr.map(|_| ReplyKind::TimeExceeded),
            })
            .collect();
        RoundData {
            target_found,
            reason: if target_found {
                RoundReason::TargetFound
            } else {
                RoundReason::TimeLimitExceeded
            },
            hops: samples,
        }
    }

    const A: &str = "1.0.0.1";
    const B: &str = "1.0.0.2";
    const C: &str = "1.0.0.3";
    const X: &str = "2.0.0.1";
    const Y: &str = "3.0.0.1";

    #[test]
    fn a_stable_route_change_needs_k_rounds_and_is_tiered_by_asn() {
        let mut an = analyzer();
        let asns = [Some(100), Some(100), Some(200)];
        for _ in 0..K {
            assert!(feed(&mut an, &path(&[A, B, C]), &asns, true).is_empty());
        }
        // one or two odd rounds are noise
        assert!(feed(&mut an, &path(&[A, X, C]), &asns, true).is_empty());
        assert!(feed(&mut an, &path(&[A, X, C]), &asns, true).is_empty());
        // flapping back to stable resets the candidate
        assert!(feed(&mut an, &path(&[A, B, C]), &asns, true).is_empty());

        // k consecutive rounds of a new address, same AS path: info
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &path(&[A, X, C]), &asns, true).is_empty());
        }
        let events = feed(&mut an, &path(&[A, X, C]), &asns, true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "route_change_ip");
        assert_eq!(events[0].severity, Severity::Info);

        // an AS path change is a warning
        let asns_new = [Some(100), Some(300), Some(200)];
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &path(&[A, B, C]), &asns_new, true).is_empty());
        }
        let events = feed(&mut an, &path(&[A, B, C]), &asns_new, true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "route_change_asn");
        assert_eq!(events[0].severity, Severity::Warning);
        assert!(events[0].message.contains("300"), "{}", events[0].message);
    }

    #[test]
    fn filling_an_unknown_is_learning_and_losing_a_reply_is_not_a_change() {
        let mut an = analyzer();
        let asns = [Some(100), None, Some(200)];
        // A path with a silent middle hop is route-wise stable; the only
        // events it can produce are the rate-limiting notices.
        for _ in 0..K {
            let events = feed(&mut an, &path(&[A, "*", C]), &asns, true);
            assert!(
                events.iter().all(|e| e.kind == "icmp_rate_limited"),
                "{events:?}"
            );
        }
        // A * C -> A B C: informational hop learned
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &path(&[A, B, C]), &asns, true).is_empty());
        }
        let events = feed(&mut an, &path(&[A, B, C]), &asns, true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "hop_learned");
        assert!(events[0].message.contains(B));

        // A B C -> A * C: a miss, silently promoted; only the rate-limit
        // notice may appear, never a route event
        for _ in 0..K {
            let events = feed(&mut an, &path(&[A, "*", C]), &asns, true);
            assert!(
                events.iter().all(|e| e.kind == "icmp_rate_limited"),
                "{events:?}"
            );
        }

        // the next genuine change is classified against the star version:
        // an existing address moves and the AS path changes with it
        let asns_new = [Some(100), None, Some(999)];
        for _ in 0..(K - 1) {
            let events = feed(&mut an, &path(&[Y, "*", C]), &asns_new, true);
            assert!(
                events.iter().all(|e| e.kind == "icmp_rate_limited"),
                "{events:?}"
            );
        }
        let events = feed(&mut an, &path(&[Y, "*", C]), &asns_new, true);
        let route = events
            .iter()
            .find(|e| e.kind == "route_change_asn")
            .expect("route change against the star reference");
        assert!(route.message.contains("999"), "{}", route.message);
        assert!(
            events
                .iter()
                .all(|e| e.kind == "route_change_asn" || e.kind == "icmp_rate_limited"),
            "{events:?}"
        );
    }

    #[test]
    fn latency_anomaly_needs_a_warmup_then_k_sustained_rounds() {
        let mut an = analyzer();
        let hops = |ms: f64| {
            path(&[A, B, C])
                .iter()
                .map(|(a, _)| (*a, Some(ms)))
                .collect::<Vec<_>>()
        };
        // warmup fills the baseline
        for _ in 0..(LATENCY_WINDOW / 2) {
            assert!(feed(&mut an, &hops(10.0), &[None, None, None], true).is_empty());
        }
        // one and two slow rounds stay quiet
        assert!(feed(&mut an, &hops(80.0), &[None, None, None], true).is_empty());
        assert!(feed(&mut an, &hops(80.0), &[None, None, None], true).is_empty());
        // the third sustained round alerts, once per abnormal hop
        let events = feed(&mut an, &hops(80.0), &[None, None, None], true);
        assert_eq!(events.len(), 3, "{events:?}");
        assert!(events.iter().all(|e| e.kind == "latency_anomaly"));
        // still slow: no repeat while the episode is open
        assert!(feed(&mut an, &hops(80.0), &[None, None, None], true).is_empty());
        // one quiet round does not close the episode
        assert!(feed(&mut an, &hops(11.0), &[None, None, None], true).is_empty());
        for _ in 0..K {
            assert!(feed(&mut an, &hops(80.0), &[None, None, None], true).is_empty());
        }
        // k quiet rounds close it and thaw the baseline
        for _ in 0..K {
            assert!(feed(&mut an, &hops(11.0), &[None, None, None], true).is_empty());
        }
        // a new episode can alert again
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &hops(90.0), &[None, None, None], true).is_empty());
        }
        assert_eq!(
            feed(&mut an, &hops(90.0), &[None, None, None], true).len(),
            3
        );
    }

    #[test]
    fn a_silent_mid_hop_with_clean_downstream_is_rate_limiting() {
        let mut an = analyzer();
        let asns = [Some(100), Some(100), Some(200)];
        let silent = [
            (Some(ip(A)), Some(10.0)),
            (None, None),
            (Some(ip(C)), Some(12.0)),
        ];
        for _ in 0..(K - 1) {
            let events = feed(&mut an, &silent, &asns, true);
            assert!(!events.iter().any(|e| e.kind == "icmp_rate_limited"));
        }
        let events = feed(&mut an, &silent, &asns, true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "icmp_rate_limited");
        assert_eq!(events[0].severity, Severity::Info);
        // stays silent: one event per episode
        assert!(feed(&mut an, &silent, &asns, true).is_empty());
        // one reply does not close the episode
        assert!(feed(&mut an, &path(&[A, B, C]), &asns, true).is_empty());
        for _ in 0..K {
            assert!(feed(&mut an, &silent, &asns, true).is_empty());
        }
        // k answering rounds close the rate episode. The hop answering
        // again for k rounds is also, correctly, a hop_learned route
        // event; what must not appear is another rate-limit notice.
        let mut learned = 0;
        for _ in 0..K {
            let events = feed(&mut an, &path(&[A, B, C]), &asns, true);
            learned += events.iter().filter(|e| e.kind == "hop_learned").count();
            assert!(
                !events.iter().any(|e| e.kind == "icmp_rate_limited"),
                "{events:?}"
            );
        }
        assert_eq!(learned, 1, "the returning hop is learned once");
        // and can alert again after another k silent rounds
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &silent, &asns, true).is_empty());
        }
        assert_eq!(feed(&mut an, &silent, &asns, true).len(), 1);
    }

    #[test]
    fn a_seeded_reference_classifies_changes_across_a_restart() {
        let mut an = analyzer();
        an.seed_route(
            "t|icmp|0",
            vec![Some(ip(A)), Some(ip(B))],
            vec![Some(100), Some(200)],
        );
        // the path changed while hoptic was down: k rounds of the new path
        // classify against the seeded reference
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &path(&[A, C]), &[Some(100), Some(200)], true).is_empty());
        }
        let events = feed(&mut an, &path(&[A, C]), &[Some(100), Some(200)], true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "route_change_ip");
    }

    #[test]
    fn probe_failures_fire_once_and_recover_on_the_next_round() {
        let mut an = analyzer();
        // fewer than k throttled reports stay quiet
        for _ in 0..(K - 1) {
            assert!(
                an.on_probe_failure("t|icmp|0", "t", "Network is unreachable", K)
                    .is_empty()
            );
        }
        let events = an.on_probe_failure("t|icmp|0", "t", "Network is unreachable", K);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "probe_failed");
        assert_eq!(events[0].severity, Severity::Warning);
        assert!(events[0].message.contains("Network is unreachable"));
        // still failing: one event per episode
        assert!(
            an.on_probe_failure("t|icmp|0", "t", "Network is unreachable", K)
                .is_empty()
        );
        // the next stored round closes the episode
        let events = feed(&mut an, &path(&[A]), &[None], true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "probe_recovered");
        assert_eq!(events[0].severity, Severity::Info);
        // and a later failure episode can alert again
        for _ in 0..(K - 1) {
            assert!(
                an.on_probe_failure("t|icmp|0", "t", "resolve failed", K)
                    .is_empty()
            );
        }
        let events = an.on_probe_failure("t|icmp|0", "t", "resolve failed", K);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "probe_failed");
    }

    #[test]
    fn a_short_probe_failure_burst_never_alerts() {
        let mut an = analyzer();
        for _ in 0..(K - 1) {
            assert!(
                an.on_probe_failure("t|icmp|0", "t", "no route", K)
                    .is_empty()
            );
        }
        // a round arrives: the counter resets without a recovery event
        let events = feed(&mut an, &path(&[A]), &[None], true);
        assert!(events.is_empty(), "{events:?}");
        assert!(
            an.on_probe_failure("t|icmp|0", "t", "no route", K)
                .is_empty()
        );
    }

    #[test]
    fn unreachable_fires_critical_then_recovers_with_info() {
        let mut an = analyzer();
        let asns = [Some(100), Some(200)];
        let black = [(Some(ip(A)), Some(10.0)), (None, None)];
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &black, &asns, false).is_empty());
        }
        let events = feed(&mut an, &black, &asns, false);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "unreachable");
        assert_eq!(events[0].severity, Severity::Critical);
        assert!(events[0].message.contains("still answer"));
        // still down: no repeat
        assert!(feed(&mut an, &black, &asns, false).is_empty());
        // recovery
        let events = feed(&mut an, &path(&[A, C]), &asns, true);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "reachable");
        assert_eq!(events[0].severity, Severity::Info);
    }

    #[test]
    fn total_blackout_also_reports_unreachable() {
        let mut an = analyzer();
        let black: Vec<(Option<IpAddr>, Option<f64>)> = vec![(None, None), (None, None)];
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &black, &[None, None], false).is_empty());
        }
        let events = feed(&mut an, &black, &[None, None], false);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "unreachable");
        assert!(events[0].message.contains("no hop answers"));
    }

    #[test]
    fn latency_state_is_pruned_when_hops_leave_the_path() {
        let mut an = analyzer();
        let full = path(&[A, B, C]);
        for _ in 0..K {
            feed(&mut an, &full, &[None, None, None], true);
        }
        let short = path(&[A, C]);
        for _ in 0..(LATENCY_PRUNE_AFTER_ROUNDS + 1) {
            feed(&mut an, &short, &[None, None], true);
        }
        let state = &an.targets["t|icmp|0"];
        assert!(!state.latency.contains_key(&ip(B)), "B left the path");
        assert!(state.latency.contains_key(&ip(A)));
        assert!(state.latency.contains_key(&ip(C)));
    }

    #[test]
    fn retain_drops_removed_targets() {
        let mut an = analyzer();
        feed(&mut an, &path(&[A]), &[None], true);
        an.retain(&["other|icmp|0".to_string()]);
        // feeding the dropped target starts from scratch: a first round
        // never alerts even if the path differs
        let events = feed(&mut an, &path(&[X]), &[None], true);
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn an_early_latency_shift_during_warmup_never_alerts() {
        // A route change mid-warmup must not fire on the stale baseline:
        // new hops start cold.
        let mut an = analyzer();
        for _ in 0..(LATENCY_WINDOW / 2) {
            feed(&mut an, &path(&[A, B, C]), &[None, None, None], true);
        }
        let slow_new_path: Vec<(Option<IpAddr>, Option<f64>)> = path(&[A, X, C])
            .iter()
            .map(|(a, _)| (*a, Some(500.0)))
            .collect();
        for _ in 0..K {
            // A and C are slow too now (500ms); they have warm baselines
            // and would alert - X is new and must stay quiet.
            let events = feed(&mut an, &slow_new_path, &[None, Some(300), None], true);
            assert!(
                !events.iter().any(|e| e.message.contains(X)),
                "a cold hop must not alert: {events:?}"
            );
        }
    }

    /// A capacity test loads the line on purpose, so the latency rise it
    /// causes is not an event: rounds inside the window are not analyzed.
    #[test]
    fn rounds_inside_a_load_window_are_not_analyzed() {
        let mut an = analyzer();
        let asns = [Some(100), Some(200)];
        let black = [(Some(ip(A)), Some(10.0)), (None, None)];
        let an_hour_ahead = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
            + 3_600_000;
        an.set_load_window(Some(an_hour_ahead));
        for _ in 0..(K + 2) {
            assert!(feed(&mut an, &black, &asns, false).is_empty());
        }
        // the window closes: counting starts from here, not from the
        // rounds it covered
        an.set_load_window(None);
        for _ in 0..(K - 1) {
            assert!(feed(&mut an, &black, &asns, false).is_empty());
        }
        let events = feed(&mut an, &black, &asns, false);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, "unreachable");
    }
}
