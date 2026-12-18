//! Ad-hoc probes requested from the UI: a short one-shot trace whose
//! rounds stream to the requesting browser over the shared WebSocket.
//!
//! These reuse the same probe adapter as the monitored targets, with the
//! interactive cadence from `hoptic trace` (1s rounds) and their own
//! enricher, so the ad-hoc table shows names, ASNs, and flags like the
//! monitored ones. At most a couple run at once: they are a debugging
//! tool, not a second monitor.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use tokio::sync::broadcast;

use crate::enrich::Enricher;
use crate::live::{LiveRound, WsOut};
use crate::probe::{self, ProbeConfig, ProbeProtocol};
use crate::resolve::{self, AddressFamily};
use crate::serve::RoundReport;

/// Rounds per ad-hoc probe at the 1s interactive cadence.
pub const ROUNDS: usize = 10;

/// Concurrent ad-hoc probes allowed.
const MAX_CONCURRENT: usize = 2;

#[derive(Debug, Clone, Deserialize)]
pub struct ProbeRequest {
    pub host: String,
    /// icmp, tcp, or udp.
    pub protocol: Option<String>,
    pub port: Option<u16>,
    /// Satellite vantage to run the trace on; absent means here.
    pub vantage: Option<String>,
}

impl ProbeRequest {
    pub(crate) fn validate(&self) -> Result<(String, ProbeProtocol, Option<u16>), String> {
        let host = self.host.trim().to_ascii_lowercase();
        if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control()) {
            return Err(format!("invalid host {:?}", self.host));
        }
        let protocol = match self.protocol.as_deref().unwrap_or("icmp") {
            "icmp" => ProbeProtocol::Icmp,
            "tcp" => ProbeProtocol::Tcp,
            "udp" => ProbeProtocol::Udp,
            other => return Err(format!("unknown protocol {other:?}")),
        };
        Ok((host, protocol, self.port))
    }
}

/// Why an ad-hoc probe could not start. The HTTP status differs: a bad
/// request is the caller's fault, too many probes is a temporary refusal.
#[derive(Debug)]
pub enum SpawnError {
    Invalid(String),
    Busy,
    Thread,
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => f.write_str(message),
            Self::Busy => write!(f, "too many concurrent probes (max {MAX_CONCURRENT})"),
            Self::Thread => f.write_str("could not spawn the probe thread"),
        }
    }
}

/// Spawn the probe thread; the caller hands the probe id straight back to
/// the browser, which then watches for it on the WebSocket.
pub fn spawn(
    request: ProbeRequest,
    geo: Arc<(PathBuf, PathBuf)>,
    bus: broadcast::Sender<String>,
    running: Arc<AtomicUsize>,
) -> Result<String, SpawnError> {
    let (host, protocol, port) = request.validate().map_err(SpawnError::Invalid)?;
    if running.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT {
        running.fetch_sub(1, Ordering::Relaxed);
        return Err(SpawnError::Busy);
    }
    let probe_id = format!(
        "probe-{}",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );
    let id = probe_id.clone();
    let guard = Arc::clone(&running);
    let spawned = std::thread::Builder::new()
        .name(format!("adhoc-{host}"))
        .spawn(move || {
            let error = run_probe(&id, &host, protocol, port, &geo, &bus).err();
            publish(
                &bus,
                &WsOut::ProbeDone {
                    probe_id: id.clone(),
                    error,
                },
            );
            guard.fetch_sub(1, Ordering::Relaxed);
        });
    if spawned.is_err() {
        running.fetch_sub(1, Ordering::Relaxed);
        return Err(SpawnError::Thread);
    }
    Ok(probe_id)
}

/// Run the probe, publishing its messages on `bus`. The caller chooses
/// where that bus goes: the UI's for a local probe, a forwarding loop for
/// one the central instance asked for.
pub(crate) fn run_probe(
    probe_id: &str,
    host: &str,
    protocol: ProbeProtocol,
    port: Option<u16>,
    geo: &(PathBuf, PathBuf),
    bus: &broadcast::Sender<String>,
) -> Result<(), String> {
    let addr = resolve::resolve(host, AddressFamily::Auto).map_err(|err| err.to_string())?;
    let target_port = port.unwrap_or(match protocol {
        ProbeProtocol::Icmp => 0,
        ProbeProtocol::Tcp => probe::DEFAULT_TCP_PORT,
        ProbeProtocol::Udp => probe::DEFAULT_UDP_PORT,
    });
    publish(
        bus,
        &WsOut::ProbeStarted {
            probe_id: probe_id.to_string(),
            host: host.to_string(),
            addr: addr.to_string(),
            protocol: protocol.as_str().to_string(),
            port: target_port,
            rounds: ROUNDS,
            vantage: None,
        },
    );
    let started = std::time::Instant::now();
    let config = ProbeConfig {
        target: addr,
        protocol,
        target_port,
        first_ttl: 1,
        max_ttl: 30,
        max_rounds: Some(ROUNDS),
        round_duration: Duration::from_secs(1),
        read_timeout: None,
    };
    let enricher = RefCell::new(Enricher::open(&geo.0, &geo.1));
    let result = probe::run(&config, |round| {
        let report = RoundReport {
            host: host.to_string(),
            protocol,
            port: target_port,
            family: AddressFamily::Auto,
            probed_addr: addr,
            completed_at: SystemTime::now(),
            duration: started.elapsed(),
            round: round.clone(),
        };
        let enrichment = round
            .hops
            .iter()
            .map(|hop| enricher.borrow_mut().enrich(hop.addr))
            .collect::<Vec<_>>();
        let round = LiveRound::from_report(&report, &enrichment);
        publish(
            bus,
            &WsOut::ProbeRound {
                probe_id: probe_id.to_string(),
                round,
            },
        );
    });
    result.map_err(|err| err.to_string())
}

fn publish(bus: &broadcast::Sender<String>, message: &WsOut) {
    if let Ok(json) = serde_json::to_string(message) {
        let _ = bus.send(json);
    }
}
