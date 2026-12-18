//! Web UI: axum on a loopback port, static assets embedded at build time,
//! and a WebSocket that pushes every stored round. Satellite rounds arrive
//! on a second listener that answers one route; see `ingest_router`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::Query;
use axum::extract::Request;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{SinkExt, StreamExt};
use rust_embed::RustEmbed;
use serde::Deserialize;
use tokio::sync::broadcast;

use crate::live::LiveState;

/// Shared web state: the live view, the bus every round and event is
/// published to, a read-only database connection for history queries, and
/// the ad-hoc probe guard. The message on the bus is already serialized
/// JSON, so each round is encoded once no matter how many browsers are
/// attached.
#[derive(Clone)]
pub struct AppState {
    pub live: Arc<Mutex<LiveState>>,
    pub events: broadcast::Sender<String>,
    pub read: Arc<Mutex<crate::store::Store>>,
    pub geo: Arc<(PathBuf, PathBuf)>,
    pub ad_hoc: Arc<AtomicUsize>,
    /// Set while a capacity test runs: the line can only be loaded by one.
    pub capacity_running: Arc<std::sync::atomic::AtomicBool>,
    /// Traces queued for satellites, shared with the ingest listener.
    pub commands: Arc<CommandQueue>,
    /// The writer thread's channel: capacity tests tell it to hold its
    /// analysis while the line is loaded, and hand it their result.
    pub writer: std::sync::mpsc::SyncSender<crate::serve::WriterMsg>,
}

/// State of the ingest listener: the only listener a satellite can reach.
/// It holds the writer channel that satellite rounds queue on and the token
/// every request has to present.
#[derive(Clone)]
pub struct IngestState {
    pub writer: std::sync::mpsc::SyncSender<crate::serve::WriterMsg>,
    pub token: String,
    /// Traces the UI queued for satellites; their long polls read it.
    pub commands: Arc<CommandQueue>,
    /// The UI's bus: a satellite's probe messages are published here.
    pub bus: broadcast::Sender<String>,
}

/// How long a queued trace may wait for its satellite's first answer.
const PICKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

/// Traces the UI has queued for satellites, by vantage, and the ones still
/// waiting for the satellite's first answer.
#[derive(Default)]
pub struct CommandQueue {
    waiting: Mutex<HashMap<String, VecDeque<crate::push::Command>>>,
    awaited: Mutex<HashSet<String>>,
    updated: tokio::sync::Notify,
}

impl CommandQueue {
    /// Queue a trace for a satellite and wake its long poll.
    pub fn enqueue(&self, vantage: &str, command: crate::push::Command) {
        self.awaited
            .lock()
            .expect("command queue poisoned")
            .insert(command.id.clone());
        self.waiting
            .lock()
            .expect("command queue poisoned")
            .entry(vantage.to_string())
            .or_default()
            .push_back(command);
        self.updated.notify_waiters();
    }

    /// Everything queued for this satellite, waiting up to `wait` for the
    /// first request. Empty when none arrived in time.
    pub async fn take(
        &self,
        vantage: &str,
        wait: std::time::Duration,
    ) -> Vec<crate::push::Command> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Registered before the queue is checked, so a request queued
            // in between still wakes this wait.
            let woken = self.updated.notified();
            {
                let mut waiting = self.waiting.lock().expect("command queue poisoned");
                if let Some(queue) = waiting.get_mut(vantage)
                    && let Some(first) = queue.pop_front()
                {
                    return std::iter::once(first).chain(queue.drain(..)).collect();
                }
            }
            if tokio::time::timeout_at(deadline, woken).await.is_err() {
                return Vec::new();
            }
        }
    }

    /// The satellite answered for this trace, so nothing is awaited.
    pub fn answered(&self, probe_id: &str) {
        self.awaited
            .lock()
            .expect("command queue poisoned")
            .remove(probe_id);
    }

    pub fn is_awaited(&self, probe_id: &str) -> bool {
        self.awaited
            .lock()
            .expect("command queue poisoned")
            .contains(probe_id)
    }
}

/// The vantage rules shared by every ingest body: a short name without the
/// separator that the wire identity uses.
fn valid_vantage(vantage: &str) -> bool {
    !vantage.is_empty() && !vantage.contains('|') && vantage.len() <= 63
}

#[derive(RustEmbed)]
#[folder = "frontend/dist"]
struct Assets;

/// The coarse world basemap, vendored into the repo (see
/// assets/basemap/README.md). The PMTiles client reads it with HTTP
/// range requests, so the handler answers 206 slices.
#[derive(RustEmbed)]
#[folder = "assets/basemap"]
struct Basemap;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/targets", get(api_targets))
        .route("/api/rounds", get(api_rounds))
        .route("/api/routes", get(api_routes))
        .route("/api/events", get(api_events))
        .route("/api/hopseries", get(api_hopseries))
        .route("/api/probe", post(api_probe))
        .route("/api/mtu", post(api_mtu))
        .route(
            "/api/capacity",
            get(api_capacity_history).post(api_capacity_start),
        )
        .route("/metrics", get(metrics))
        .route("/basemap/world.pmtiles", get(basemap))
        .route("/ws", get(ws_upgrade))
        .fallback(static_file)
        .with_state(state)
}

/// The ingest listener serves this route and nothing else. Keeping it apart
/// from `router` is what lets it bind beyond loopback: the UI has no
/// authentication, so it must never share a listener with anything a
/// remote machine can reach.
pub fn ingest_router(state: IngestState) -> Router {
    Router::new()
        .route("/api/ingest", post(api_ingest))
        .route("/api/commands", get(api_commands))
        .route("/api/results", post(api_results))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct RoundsQuery {
    /// Wire identity of the target: `vantage|host|protocol|port|family`.
    target: String,
    /// Only rounds completed at or before this unix millisecond.
    until: Option<i64>,
    limit: Option<usize>,
}

/// History for the replay view: the rounds of one target ending at `until`.
async fn api_rounds(State(state): State<AppState>, Query(query): Query<RoundsQuery>) -> Response {
    let Some((vantage, host, protocol, port, family)) = crate::live::split_identity(&query.target)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "target must be vantage|host|protocol|port|family",
        )
            .into_response();
    };
    let limit = query.limit.unwrap_or(crate::live::RING_ROUNDS).min(500);
    let store = state.read.lock().expect("read store poisoned");
    match store.rounds_before(
        &vantage,
        &host,
        &protocol,
        port,
        &family,
        query.until,
        limit,
    ) {
        Ok(rounds) => (
            [(header::CONTENT_TYPE, "application/json")],
            [(header::CACHE_CONTROL, "no-store")],
            serde_json::json!({ "rounds": rounds }).to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    /// Only events stored before this event id: the page behind the feed.
    before: Option<i64>,
    limit: Option<usize>,
}

/// Stored events, newest first. Without `before` this is what a restart
/// shows; with it, the page behind what the feed already has.
async fn api_events(State(state): State<AppState>, Query(query): Query<EventsQuery>) -> Response {
    let limit = query.limit.unwrap_or(100).min(500);
    let store = state.read.lock().expect("read store poisoned");
    match store.events_before(query.before, limit) {
        Ok(events) => (
            [(header::CONTENT_TYPE, "application/json")],
            [(header::CACHE_CONTROL, "no-store")],
            serde_json::json!({ "events": events }).to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct RoutesQuery {
    /// Wire identity of the target: `vantage|host|protocol|port|family`.
    target: String,
    /// How many recent rounds the strip may compress (default 2000).
    limit: Option<usize>,
}

/// The route history strip: consecutive runs of an unchanged path.
async fn api_routes(State(state): State<AppState>, Query(query): Query<RoutesQuery>) -> Response {
    let Some((vantage, host, protocol, port, family)) = crate::live::split_identity(&query.target)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "target must be vantage|host|protocol|port|family",
        )
            .into_response();
    };
    let limit = query.limit.unwrap_or(2000).min(10_000);
    let store = state.read.lock().expect("read store poisoned");
    match store.route_runs(&vantage, &host, &protocol, port, &family, limit) {
        Ok(runs) => (
            [(header::CONTENT_TYPE, "application/json")],
            [(header::CACHE_CONTROL, "no-store")],
            serde_json::json!({ "runs": runs }).to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct HopSeriesQuery {
    /// Wire identity of the target: `vantage|host|protocol|port|family`.
    target: String,
    /// Window in hours, 1 to 168 (default 24).
    hours: Option<i64>,
}

/// Long-term per-hop latency from the hourly aggregates.
async fn api_hopseries(
    State(state): State<AppState>,
    Query(query): Query<HopSeriesQuery>,
) -> Response {
    let Some((vantage, host, protocol, port, family)) = crate::live::split_identity(&query.target)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "target must be vantage|host|protocol|port|family",
        )
            .into_response();
    };
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let since = crate::live::now_ms() - hours * 3_600_000;
    let store = state.read.lock().expect("read store poisoned");
    match store.hop_series(&vantage, &host, &protocol, port, &family, since) {
        Ok(points) => (
            [(header::CONTENT_TYPE, "application/json")],
            [(header::CACHE_CONTROL, "no-store")],
            serde_json::json!({ "hours": hours, "points": points }).to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

async fn api_probe(
    State(state): State<AppState>,
    Json(request): Json<crate::adhoc::ProbeRequest>,
) -> Response {
    use crate::adhoc::SpawnError;
    // A trace for a satellite is queued for it and answered over the
    // ingest listener, as ordinary probe messages carrying its name.
    if let Some(vantage) = request
        .vantage
        .as_deref()
        .map(str::trim)
        .filter(|vantage| !vantage.is_empty())
    {
        return queue_remote_probe(&state, &request, vantage);
    }
    match crate::adhoc::spawn(
        request,
        Arc::clone(&state.geo),
        state.events.clone(),
        Arc::clone(&state.ad_hoc),
    ) {
        Ok(probe_id) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::json!({ "probe_id": probe_id, "rounds": crate::adhoc::ROUNDS }).to_string(),
        )
            .into_response(),
        Err(err) => {
            let status = match err {
                SpawnError::Invalid(_) => StatusCode::BAD_REQUEST,
                SpawnError::Busy => StatusCode::TOO_MANY_REQUESTS,
                SpawnError::Thread => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, err.to_string()).into_response()
        }
    }
}

/// Prometheus exposition of the live state. The endpoint is unconditional:
/// like the rest of the UI it is loopback-bound with no authentication.
/// Counters reset when hoptic restarts, which scrapers handle natively.
async fn metrics(State(state): State<AppState>) -> Response {
    let snapshot = state
        .live
        .lock()
        .expect("live state poisoned")
        .metrics_snapshot();
    let mut out = String::with_capacity(2048);
    out.push_str("# HELP hoptic_targets Monitored targets.\n# TYPE hoptic_targets gauge\n");
    out.push_str(&format!("hoptic_targets {}\n", snapshot.targets.len()));
    if !snapshot.targets.is_empty() {
        out.push_str(
            "# HELP hoptic_target_rounds_total Rounds stored since hoptic started.\n\
             # TYPE hoptic_target_rounds_total counter\n",
        );
    }
    for target in &snapshot.targets {
        let label = escape_label(&target.id);
        out.push_str(&format!(
            "hoptic_target_rounds_total{{target=\"{label}\"}} {}\n",
            target.rounds_total
        ));
        if let Some(at) = target.last_round_ms {
            out.push_str(&format!(
                "hoptic_target_last_round_timestamp_seconds{{target=\"{label}\"}} {:.3}\n",
                at as f64 / 1000.0
            ));
        }
        out.push_str(&format!(
            "hoptic_target_destination_reachable{{target=\"{label}\"}} {}\n",
            u8::from(target.destination_reachable)
        ));
        out.push_str(&format!(
            "hoptic_target_hops{{target=\"{label}\"}} {}\n",
            target.hops
        ));
        if let Some(p50) = target.dest_rtt_p50_ms {
            out.push_str(&format!(
                "hoptic_target_rtt_seconds{{target=\"{label}\",quantile=\"0.5\"}} {:.6}\n",
                p50 / 1000.0
            ));
        }
        if let Some(p95) = target.dest_rtt_p95_ms {
            out.push_str(&format!(
                "hoptic_target_rtt_seconds{{target=\"{label}\",quantile=\"0.95\"}} {:.6}\n",
                p95 / 1000.0
            ));
        }
        if !target.loss_ratio.is_nan() {
            out.push_str(&format!(
                "hoptic_target_loss_ratio{{target=\"{label}\"}} {:.4}\n",
                target.loss_ratio
            ));
        }
    }
    if !snapshot.events.is_empty() {
        out.push_str(
            "# HELP hoptic_events_total Analysis events emitted since hoptic started.\n\
             # TYPE hoptic_events_total counter\n",
        );
        for (kind, severity, count) in &snapshot.events {
            out.push_str(&format!(
                "hoptic_events_total{{kind=\"{}\",severity=\"{}\"}} {count}\n",
                escape_label(kind),
                escape_label(severity)
            ));
        }
    }
    if let Some(rss) = resident_memory_bytes() {
        out.push_str(&format!(
            "# HELP hoptic_process_resident_memory_bytes Resident memory of the hoptic process.\n\
             # TYPE hoptic_process_resident_memory_bytes gauge\n\
             hoptic_process_resident_memory_bytes {rss}\n"
        ));
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        [(header::CACHE_CONTROL, "no-store")],
        out,
    )
        .into_response()
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn resident_memory_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    line.split_whitespace()
        .nth(1)
        .and_then(|kb| kb.parse::<u64>().ok())
        .map(|kb| kb * 1024)
}

/// Discover the path MTU to a host, on demand. The measurement blocks for
/// up to a few seconds, so it runs on the blocking pool under the same
/// concurrency guard as ad-hoc probes.
async fn api_mtu(
    State(state): State<AppState>,
    Json(request): Json<crate::adhoc::ProbeRequest>,
) -> Response {
    use crate::adhoc::SpawnError;
    let host = match request.validate() {
        Ok((host, _, _)) => host,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };
    if state
        .ad_hoc
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        >= 2
    {
        state
            .ad_hoc
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        return (StatusCode::TOO_MANY_REQUESTS, SpawnError::Busy.to_string()).into_response();
    }
    let addr = match crate::resolve::resolve(&host, crate::resolve::AddressFamily::Auto) {
        Ok(addr) => addr,
        Err(err) => {
            state
                .ad_hoc
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            return (StatusCode::BAD_REQUEST, format!("{err}")).into_response();
        }
    };
    let guard = Arc::clone(&state.ad_hoc);
    let result = tokio::task::spawn_blocking(move || {
        let result = crate::mtu::probe(addr, std::time::Duration::from_secs(4));
        guard.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        result
    })
    .await;
    match result {
        Ok(Ok(mtu)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_string(&mtu).unwrap_or_default(),
        )
            .into_response(),
        Ok(Err(err)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct CapacityRequest {
    /// Destination the latency probe traces during the test. Defaults to
    /// the first target of this vantage.
    host: Option<String>,
}

/// Start a line capacity test. It saturates the line for about half a
/// minute, so only one runs at a time.
/// The result arrives on the WebSocket as a `capacity` message.
async fn api_capacity_start(
    State(state): State<AppState>,
    Json(request): Json<CapacityRequest>,
) -> Response {
    let host = match request.host {
        Some(host) => {
            let probe = crate::adhoc::ProbeRequest {
                host,
                protocol: None,
                port: None,
                vantage: None,
            };
            match probe.validate() {
                Ok((host, _, _)) => Some(host),
                Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
            }
        }
        None => state
            .live
            .lock()
            .expect("live state poisoned")
            .first_local_host(),
    };
    let Some(host) = host else {
        return (
            StatusCode::BAD_REQUEST,
            "no host given and no local target to default to",
        )
            .into_response();
    };
    // Loading the line twice at once measures nothing, so this is a flag
    // of its own rather than a slot shared with the ad-hoc probes.
    if state
        .capacity_running
        .swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "a capacity test is already running",
        )
            .into_response();
    }
    let vantage = state
        .live
        .lock()
        .expect("live state poisoned")
        .vantage()
        .to_string();
    let started = crate::capacity::spawn(
        &host,
        &vantage,
        state.writer.clone(),
        state.events.clone(),
        Arc::clone(&state.capacity_running),
    );
    match started {
        Ok(()) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            format!("{{\"seconds\":{}}}", crate::capacity::TOTAL.as_secs()),
        )
            .into_response(),
        Err(error) => {
            state
                .capacity_running
                .store(false, std::sync::atomic::Ordering::Relaxed);
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        }
    }
}

/// Past capacity tests of this vantage, oldest first.
async fn api_capacity_history(State(state): State<AppState>) -> Response {
    let vantage = state
        .live
        .lock()
        .expect("live state poisoned")
        .vantage()
        .to_string();
    let store = state.read.lock().expect("read store poisoned");
    match store.recent_capacity(&vantage, 200) {
        Ok(runs) => (
            [(header::CONTENT_TYPE, "application/json")],
            [(header::CACHE_CONTROL, "no-store")],
            serde_json::json!({ "runs": runs }).to_string(),
        )
            .into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{err}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct IngestBody {
    vantage: String,
    rounds: Vec<IngestRound>,
}

#[derive(Debug, Deserialize)]
struct IngestRound {
    host: String,
    protocol: String,
    port: u16,
    family: String,
    round: crate::live::LiveRound,
}

/// Receive rounds from a satellite hoptic. Rounds go through the writer
/// like local ones - single writer, ordered with everything else - except
/// they are never analyzed: events fire on the satellite that measured
/// them. `try_send` gives natural backpressure: a busy writer answers 503
/// and the satellite retries with its backlog intact.
async fn api_ingest(
    State(state): State<IngestState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // The token is checked before anything is parsed, so a caller without
    // it learns nothing about what a valid body looks like.
    if !bearer_matches(&headers, &state.token) {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    let Ok(body) = serde_json::from_slice::<IngestBody>(&body) else {
        return (StatusCode::BAD_REQUEST, "malformed body").into_response();
    };
    let vantage = body.vantage.trim();
    if !valid_vantage(vantage) {
        return (StatusCode::BAD_REQUEST, "invalid vantage").into_response();
    }
    if body.rounds.len() > 128 {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too many rounds").into_response();
    }
    let mut items = Vec::with_capacity(body.rounds.len());
    for round in body.rounds {
        // The family becomes part of the stored identity, so only the
        // three known names pass; anything else could not be displayed.
        if !matches!(round.family.as_str(), "auto" | "ipv4" | "ipv6") {
            return (StatusCode::BAD_REQUEST, "invalid family").into_response();
        }
        items.push(crate::push::PushItem {
            vantage: vantage.to_string(),
            host: round.host,
            protocol: round.protocol,
            port: round.port,
            family: round.family,
            round: round.round,
        });
    }
    let count = items.len();
    match state
        .writer
        .try_send(crate::serve::WriterMsg::Ingest(items))
    {
        Ok(()) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            format!("{{\"stored\":{count}}}"),
        )
            .into_response(),
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            (StatusCode::SERVICE_UNAVAILABLE, "writer busy, retry").into_response()
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "writer gone").into_response()
        }
    }
}

/// Queue a trace for a satellite. The probe id is the command id on both
/// sides, so it can never clash with a local probe. A satellite that does
/// not answer in time ends the probe with an error instead of leaving the
/// UI waiting.
fn queue_remote_probe(
    state: &AppState,
    request: &crate::adhoc::ProbeRequest,
    vantage: &str,
) -> Response {
    let (host, protocol, port) = match request.validate() {
        Ok(request) => request,
        Err(message) => return (StatusCode::BAD_REQUEST, message).into_response(),
    };
    if !valid_vantage(vantage)
        || vantage == state.live.lock().expect("live state poisoned").vantage()
    {
        return (
            StatusCode::BAD_REQUEST,
            "unknown vantage, or this instance: leave vantage out to trace from here",
        )
            .into_response();
    }
    let command = crate::push::Command {
        id: format!(
            "remote-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ),
        host,
        protocol: protocol.as_str().to_string(),
        port: port.unwrap_or(0),
    };
    let probe_id = command.id.clone();
    state.commands.enqueue(vantage, command);
    let (queue, bus, vantage) = (
        Arc::clone(&state.commands),
        state.events.clone(),
        vantage.to_string(),
    );
    let awaited = probe_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(PICKUP_TIMEOUT).await;
        if queue.is_awaited(&awaited) {
            queue.answered(&awaited);
            let message = crate::live::WsOut::ProbeDone {
                probe_id: awaited.clone(),
                error: Some(format!("{vantage} did not answer the request")),
            };
            if let Ok(json) = serde_json::to_string(&message) {
                let _ = bus.send(json);
            }
        }
    });
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({ "probe_id": probe_id, "rounds": crate::adhoc::ROUNDS }).to_string(),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct CommandsQuery {
    vantage: String,
}

/// A satellite's long poll: the traces queued for it, or an empty list
/// once the wait runs out.
async fn api_commands(
    State(state): State<IngestState>,
    headers: axum::http::HeaderMap,
    Query(query): Query<CommandsQuery>,
) -> Response {
    if !bearer_matches(&headers, &state.token) {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    let vantage = query.vantage.trim();
    if !valid_vantage(vantage) {
        return (StatusCode::BAD_REQUEST, "invalid vantage").into_response();
    }
    let commands = state
        .commands
        .take(vantage, crate::push::COMMAND_WAIT)
        .await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        [(header::CACHE_CONTROL, "no-store")],
        serde_json::json!({ "commands": commands }).to_string(),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct ResultsBody {
    vantage: String,
    probe_id: String,
    /// The probe messages the satellite published while running the trace.
    messages: Vec<serde_json::Value>,
}

/// A satellite's answer to a requested trace. Its messages are published
/// as they are, with the satellite's name attached, so the UI shows the
/// trace as coming from it. Nothing is stored.
async fn api_results(
    State(state): State<IngestState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !bearer_matches(&headers, &state.token) {
        return (StatusCode::UNAUTHORIZED, "bad token").into_response();
    }
    let Ok(body) = serde_json::from_slice::<ResultsBody>(&body) else {
        return (StatusCode::BAD_REQUEST, "malformed body").into_response();
    };
    let vantage = body.vantage.trim();
    if !valid_vantage(vantage) {
        return (StatusCode::BAD_REQUEST, "invalid vantage").into_response();
    }
    if body.messages.len() > 32 {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too many messages").into_response();
    }
    // Only the three probe messages, and only for the trace they answer:
    // anything else could not be shown, and must not reach the UI.
    for message in &body.messages {
        let kind = message.get("type").and_then(serde_json::Value::as_str);
        let mine = message.get("probe_id") == Some(&serde_json::json!(body.probe_id));
        if !matches!(kind, Some("probe_started" | "probe_round" | "probe_done")) || !mine {
            return (StatusCode::BAD_REQUEST, "unexpected message").into_response();
        }
    }
    state.commands.answered(&body.probe_id);
    let count = body.messages.len();
    for mut message in body.messages {
        message["vantage"] = serde_json::Value::String(vantage.to_string());
        if let Ok(json) = serde_json::to_string(&message) {
            let _ = state.bus.send(json);
        }
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{{\"published\":{count}}}"),
    )
        .into_response()
}

/// Bearer-token check that does not leak the expected value through
/// timing: compare digest-folded bytes.
fn bearer_matches(headers: &axum::http::HeaderMap, expected: &str) -> bool {
    let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(provided) = value.strip_prefix("Bearer ") else {
        return false;
    };
    // Fold the difference over both strings; equal strings fold to zero.
    let mut difference = u8::try_from(provided.len() ^ expected.len()).unwrap_or(u8::MAX);
    for (a, b) in provided.bytes().zip(expected.bytes()) {
        difference |= a ^ b;
    }
    difference == 0
}

async fn index() -> Response {
    match Assets::get("index.html") {
        Some(file) => no_cache("text/html; charset=utf-8", &file.data),
        None => no_cache(
            "text/plain; charset=utf-8",
            "the UI is not built; run `make frontend` and restart hoptic".as_bytes(),
        ),
    }
}

/// Serve the embedded basemap. `Range: bytes=a-b` is answered with 206 and
/// a single slice, which is all the PMTiles client uses. Unsupported range
/// forms fall back to the full body, which is valid HTTP.
async fn basemap(request: Request<Body>) -> Response {
    let Some(file) = Basemap::get("world.pmtiles") else {
        return (StatusCode::NOT_FOUND, "no basemap in this build").into_response();
    };
    let data = file.data;
    let total = data.len();
    let mut response = Response::new(Body::from(data.clone()));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    headers.insert(
        header::CACHE_CONTROL,
        "public, max-age=86400".parse().unwrap(),
    );
    let range = request
        .headers()
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_byte_range);
    let Some((start, end)) = range.map(|(start, end)| (start, end.min(total - 1))) else {
        return response;
    };
    if start >= total {
        let mut unsatisfiable = Response::new(Body::empty());
        *unsatisfiable.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
        unsatisfiable.headers_mut().insert(
            header::CONTENT_RANGE,
            format!("bytes */{total}").parse().unwrap(),
        );
        return unsatisfiable;
    }
    *response.body_mut() = Body::from(data[start..=end].to_vec());
    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_RANGE,
        format!("bytes {start}-{end}/{total}").parse().unwrap(),
    );
    headers.insert(
        header::CONTENT_LENGTH,
        format!("{}", end - start + 1).parse().unwrap(),
    );
    response
}

/// Parse `bytes=a-b` or `bytes=a-`. Returns `None` for anything else.
fn parse_byte_range(value: &str) -> Option<(usize, usize)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    let (start, end) = spec.split_once('-')?;
    if start.is_empty() {
        // Suffix ranges (last N bytes) are not used by the PMTiles client.
        return None;
    }
    let start: usize = start.parse().ok()?;
    let end: usize = if end.is_empty() {
        usize::MAX
    } else {
        end.parse().ok()?
    };
    (end >= start).then_some((start, end))
}

/// Any other path is looked up in the embedded build output: Vite's
/// fingerprinted assets, the favicon, and everything else it emits.
async fn static_file(request: Request<Body>) -> Response {
    let path = request.uri().path().trim_start_matches('/');
    match Assets::get(path) {
        Some(file) => (
            [
                (header::CONTENT_TYPE, content_type(path)),
                (header::CACHE_CONTROL, "public, max-age=86400"),
            ],
            file.data,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn api_targets(State(state): State<AppState>) -> Response {
    let json = state
        .live
        .lock()
        .expect("live state poisoned")
        .snapshot_json();
    (
        [(header::CONTENT_TYPE, "application/json")],
        [(header::CACHE_CONTROL, "no-store")],
        json,
    )
        .into_response()
}

async fn ws_upgrade(State(state): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| ws_loop(state, socket))
}

async fn ws_loop(state: AppState, socket: WebSocket) {
    let mut events = state.events.subscribe();
    let (mut sender, mut receiver) = socket.split();
    let snapshot = state
        .live
        .lock()
        .expect("live state poisoned")
        .snapshot_json();
    if sender.send(Message::Text(snapshot.into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            from_client = receiver.next() => match from_client {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(Message::Ping(payload))) => {
                    if sender.send(Message::Pong(payload)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(_)) => {}
            },
            event = events.recv() => match event {
                Ok(json) => {
                    if sender.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // The client fell behind. Catch it up in one move
                    // instead of replaying a partial history.
                    let snapshot = state
                        .live
                        .lock()
                        .expect("live state poisoned")
                        .snapshot_json();
                    if sender.send(Message::Text(snapshot.into())).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
        }
    }
    let _ = sender.close().await;
}

fn no_cache(content_type: &str, body: &[u8]) -> Response {
    (
        [(header::CONTENT_TYPE, content_type)],
        [(header::CACHE_CONTROL, "no-cache")],
        body.to_vec(),
    )
        .into_response()
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::{LiveState, TargetInfo};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn app() -> Router {
        state().1
    }

    fn state() -> (AppState, Router) {
        let state = AppState {
            live: Arc::new(Mutex::new(LiveState::new("desk"))),
            events: broadcast::channel(8).0,
            read: Arc::new(Mutex::new(crate::store::Store::open_in_memory().unwrap())),
            geo: Arc::new((PathBuf::new(), PathBuf::new())),
            ad_hoc: Arc::new(AtomicUsize::new(0)),
            capacity_running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            commands: Arc::new(CommandQueue::default()),
            writer: std::sync::mpsc::sync_channel(64).0,
        };
        let router = router(state.clone());
        (state, router)
    }

    /// The ingest listener: token-checked, writer wired.
    fn receiving(token: &str) -> (Router, std::sync::mpsc::Receiver<crate::serve::WriterMsg>) {
        let (router, rx, _tap, _commands) = receiving_with_bus(token);
        (router, rx)
    }

    /// The ingest listener, with its command queue and a tap on the UI's bus.
    fn receiving_with_bus(
        token: &str,
    ) -> (
        Router,
        std::sync::mpsc::Receiver<crate::serve::WriterMsg>,
        broadcast::Receiver<String>,
        Arc<CommandQueue>,
    ) {
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let (bus, tap) = broadcast::channel(16);
        let commands = Arc::new(CommandQueue::default());
        let router = ingest_router(IngestState {
            writer: tx,
            token: token.to_string(),
            commands: Arc::clone(&commands),
            bus,
        });
        (router, rx, tap, commands)
    }

    fn command(id: &str) -> crate::push::Command {
        crate::push::Command {
            id: id.to_string(),
            host: "192.0.2.1".to_string(),
            protocol: "icmp".to_string(),
            port: 0,
        }
    }

    fn post(uri: &str, body: String) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", "Bearer secret")
            .body(Body::from(body))
            .unwrap()
    }

    async fn text_of(response: axum::response::Response) -> String {
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8_lossy(&body).into_owned()
    }

    fn info(host: &str) -> TargetInfo {
        TargetInfo {
            id: format!("desk|{host}|icmp|0|auto"),
            vantage: "desk".to_string(),
            host: host.to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            family: "auto".to_string(),
            round_ms: 30_000,
            probed_addr: None,
        }
    }

    #[tokio::test]
    async fn api_targets_serves_the_live_snapshot() {
        let (state, router) = state();
        state
            .live
            .lock()
            .unwrap()
            .set_targets(vec![info("1.1.1.1")]);
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/targets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["type"], "snapshot");
        assert_eq!(json["targets"][0]["host"], "1.1.1.1");
        assert_eq!(json["targets"][0]["rounds"], serde_json::json!([]));
        assert!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("no-store"),
            "live data is never cached"
        );
    }

    #[tokio::test]
    async fn api_rounds_rejects_a_malformed_identity() {
        for bad in [
            "1.1.1.1",
            "1.1.1.1|icmp",
            "1.1.1.1|icmp|zero",
            "desk|1.1.1.1|icmp|0",
        ] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/rounds?target={bad}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[tokio::test]
    async fn api_rounds_returns_the_stored_window() {
        use crate::enrich::HopEnrichment;
        use crate::probe::{HopSample, ProbeProtocol, RoundData, RoundReason};
        use crate::store::CompletedRound;
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::{Duration, UNIX_EPOCH};

        let (state, router) = state();
        {
            let mut store = state.read.lock().unwrap();
            for i in 0..5u64 {
                store
                    .insert_round(&CompletedRound {
                        vantage: "desk".to_string(),
                        host: "1.1.1.1".to_string(),
                        protocol: ProbeProtocol::Icmp,
                        port: 0,
                        family: "auto".to_string(),
                        probed_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                        completed_at: UNIX_EPOCH
                            + Duration::from_millis(1_700_000_000_000 + i * 30_000),
                        duration: Duration::from_secs(1),
                        round: RoundData {
                            target_found: true,
                            reason: RoundReason::TargetFound,
                            hops: vec![HopSample {
                                ttl: 1,
                                addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i as u8 + 1))),
                                rtt: Some(Duration::from_millis(5)),
                                destination: true,
                                reply: Some(crate::probe::ReplyKind::EchoReply),
                            }],
                        },
                        enrichment: vec![HopEnrichment::default()],
                    })
                    .unwrap();
            }
        }

        // all rounds, oldest first
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/rounds?target=desk%7C1.1.1.1%7Cicmp%7C0%7Cauto")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["rounds"].as_array().unwrap().len(), 5);

        // until= plus limit= selects the replay window, oldest first
        let until: i64 = 1_700_000_000_000 + 3 * 30_000;
        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/rounds?target=desk%7C1.1.1.1%7Cicmp%7C0%7Cauto&until={until}&limit=2"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rounds = json["rounds"].as_array().unwrap();
        assert_eq!(rounds.len(), 2, "limit applies");
        assert_eq!(rounds[0]["hops"][0]["addr"], "192.0.2.3");
    }

    #[tokio::test]
    async fn api_probe_validates_before_spawning() {
        for body in [
            serde_json::json!({ "host": "" }),
            serde_json::json!({ "host": "example.org", "protocol": "sctp" }),
        ] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/probe")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }
    }

    #[tokio::test]
    async fn api_probe_refuses_with_429_when_the_limit_is_reached() {
        let (state, router) = state();
        state.ad_hoc.store(2, std::sync::atomic::Ordering::Relaxed);
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/probe")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "host": "1.1.1.1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn index_answers_even_without_the_frontend_built() {
        let response = app()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        assert!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("no-cache"),
            "index is revalidated on every load"
        );
    }

    #[tokio::test]
    async fn unknown_assets_are_not_found() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/assets/does-not-exist.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn metrics_renders_the_live_state() {
        let (state, router) = state();
        {
            let mut live = state.live.lock().unwrap();
            live.set_targets(vec![info("1.1.1.1")]);
            live.push_event(crate::live::EventInfo {
                id: 1,
                at_ms: 1,
                severity: "critical".to_string(),
                kind: "unreachable".to_string(),
                message: "m".to_string(),
                detail: None,
                target_id: Some("desk|1.1.1.1|icmp|0|auto".to_string()),
            });
        }
        let response = router
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers().clone();
        assert!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/plain"))
        );
        let text = String::from_utf8(
            axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("hoptic_targets 1\n"), "{text}");
        assert!(
            text.contains(r#"hoptic_target_rounds_total{target="desk|1.1.1.1|icmp|0|auto"} 0"#),
            "{text}"
        );
        assert!(
            text.contains(r#"hoptic_events_total{kind="unreachable",severity="critical"} 1"#),
            "{text}"
        );
        assert!(
            text.contains("hoptic_process_resident_memory_bytes"),
            "{text}"
        );
    }

    #[test]
    fn prometheus_labels_are_escaped() {
        assert_eq!(escape_label("a|b.c"), "a|b.c");
        assert_eq!(escape_label("q\"uote"), "q\\\"uote");
        assert_eq!(escape_label("back\\slash"), "back\\\\slash");
        assert_eq!(escape_label("new\nline"), "new\\nline");
    }

    #[tokio::test]
    async fn api_routes_rejects_a_malformed_identity() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/routes?target=nonsense")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn api_hopseries_returns_the_window() {
        use crate::enrich::HopEnrichment;
        use crate::probe::{HopSample, ProbeProtocol, RoundData, RoundReason};
        use crate::store::CompletedRound;
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::{Duration, UNIX_EPOCH};

        let (state, router) = state();
        // one round, rolled up into yesterday's hour
        let hour = (crate::live::now_ms() / 3_600_000 - 1) * 3_600_000;
        {
            let mut store = state.read.lock().unwrap();
            store
                .insert_round(&CompletedRound {
                    vantage: "desk".to_string(),
                    host: "1.1.1.1".to_string(),
                    protocol: ProbeProtocol::Icmp,
                    port: 0,
                    family: "auto".to_string(),
                    probed_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    completed_at: UNIX_EPOCH + Duration::from_millis(hour as u64 + 1_000),
                    duration: Duration::from_secs(1),
                    round: RoundData {
                        target_found: true,
                        reason: RoundReason::TargetFound,
                        hops: vec![HopSample {
                            ttl: 1,
                            addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                            rtt: Some(Duration::from_millis(7)),
                            destination: true,
                            reply: Some(crate::probe::ReplyKind::EchoReply),
                        }],
                    },
                    enrichment: vec![HopEnrichment::default()],
                })
                .unwrap();
            store
                .maintain(crate::live::now_ms(), Duration::from_secs(7 * 24 * 60 * 60))
                .unwrap();
        }
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/hopseries?target=desk%7C1.1.1.1%7Cicmp%7C0%7Cauto&hours=24")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["hours"], 24);
        assert_eq!(json["points"].as_array().unwrap().len(), 1);
        assert_eq!(json["points"][0]["addr"], "192.0.2.1");
    }

    #[tokio::test]
    async fn api_mtu_measures_the_loopback_path() {
        // Loopback carries everything, so the answer is the search ceiling
        // and no ICMP error ever comes back: a real end-to-end exercise of
        // the handler with no external network.
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mtu")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "host": "127.0.0.1" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["mtu"], 1500, "{json}");
        assert_eq!(json["verified"], false, "loopback gets no ICMP feedback");
    }

    #[tokio::test]
    async fn api_mtu_rejects_a_bad_host() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mtu")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::json!({ "host": "" }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_ui_listener_never_serves_ingest() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"vantage":"sat","rounds":[]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_ingest_listener_serves_nothing_but_ingest() {
        let (router, _rx) = receiving("secret");
        for (method, uri) in [
            ("GET", "/"),
            ("GET", "/api/targets"),
            ("GET", "/metrics"),
            ("POST", "/api/probe"),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn api_ingest_requires_the_token_and_queues_rounds() {
        let (router, rx) = receiving("secret");

        // wrong token: 401
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "vantage": "sat", "rounds": [] }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // right token: rounds queue to the writer
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest")
                    .header("content-type", "application/json")
                    .header("authorization", "Bearer secret")
                    .body(Body::from(
                        serde_json::json!({
                            "vantage": "sat",
                            "rounds": [{
                                "host": "1.1.1.1", "protocol": "icmp", "port": 0, "family": "auto",
                                "round": {
                                    "completed_at_ms": 1, "duration_ms": 30,
                                    "reason": "target_found", "target_found": true,
                                    "probed_addr": "1.1.1.1", "hops": []
                                }
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        match rx.recv() {
            Ok(crate::serve::WriterMsg::Ingest(items)) => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].vantage, "sat");
                assert_eq!(items[0].host, "1.1.1.1");
            }
            other => panic!("expected an ingest message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn api_ingest_rejects_an_invalid_vantage_or_family() {
        let (router, rx) = receiving("secret");
        let round = serde_json::json!({
            "host": "1.1.1.1", "protocol": "icmp", "port": 0, "family": "nope",
            "round": {
                "completed_at_ms": 1, "duration_ms": 30,
                "reason": "target_found", "target_found": true,
                "probed_addr": "1.1.1.1", "hops": []
            }
        });
        for body in [
            serde_json::json!({ "vantage": "bad|name", "rounds": [] }),
            serde_json::json!({ "vantage": "sat", "rounds": [round] }),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/ingest")
                        .header("content-type", "application/json")
                        .header("authorization", "Bearer secret")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert!(rx.try_recv().is_err(), "nothing reaches the writer");
    }

    #[test]
    fn bearer_tokens_match_without_timing_leaks() {
        let headers = |value: &str| {
            let mut map = axum::http::HeaderMap::new();
            if !value.is_empty() {
                map.insert(
                    "authorization",
                    axum::http::HeaderValue::from_str(value).unwrap(),
                );
            }
            map
        };
        assert!(bearer_matches(&headers("Bearer secret"), "secret"));
        assert!(!bearer_matches(&headers("Bearer wrong"), "secret"));
        assert!(!bearer_matches(&headers("secret"), "secret"));
        assert!(!bearer_matches(&headers(""), "secret"));
        assert!(!bearer_matches(&headers("Bearer secret"), "secre"));
    }

    #[tokio::test]
    async fn basemap_serves_range_slices_for_pmtiles_reads() {
        let request = |range: Option<&str>| {
            let mut builder = Request::builder().uri("/basemap/world.pmtiles");
            if let Some(range) = range {
                builder = builder.header("range", range);
            }
            builder.body(Body::empty()).unwrap()
        };

        // A full read answers 200 with the total length.
        let response = app().oneshot(request(None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let total = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .len();

        // A slice answers 206 with exactly the requested bytes.
        let response = app().oneshot(request(Some("bytes=0-99"))).await.unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|value| value.to_str().ok()),
            Some(&*format!("bytes 0-99/{total}"))
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 100);

        // An open-ended range clamps to the end of the file.
        let response = app()
            .oneshot(request(Some(&format!("bytes={}-", total - 10))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 10);

        // A start past the end is refused, suffix ranges are ignored
        // (the full body is a valid answer).
        let response = app()
            .oneshot(request(Some(&format!("bytes={}-", total + 1))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        let response = app().oneshot(request(Some("bytes=-50"))).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn byte_range_parsing_rejects_unsupported_forms() {
        assert_eq!(parse_byte_range("bytes=0-99"), Some((0, 99)));
        assert_eq!(parse_byte_range("bytes=512-"), Some((512, usize::MAX)));
        assert_eq!(parse_byte_range("bytes=100-50"), None);
        assert_eq!(parse_byte_range("bytes=-50"), None);
        assert_eq!(parse_byte_range("bytes=abc-def"), None);
        assert_eq!(parse_byte_range("items=0-99"), None);
        assert_eq!(parse_byte_range("bytes=0-99,200-300"), None);
    }

    #[test]
    fn content_types_cover_the_assets_vite_emits() {
        assert_eq!(
            content_type("assets/index-Bsd3.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("assets/index.css"), "text/css; charset=utf-8");
        assert_eq!(content_type("favicon.svg"), "image/svg+xml");
        assert_eq!(content_type("no-extension"), "application/octet-stream");
    }

    /// The capacity endpoint validates its host before starting a run that
    /// would saturate the line, and the history endpoint starts empty.
    #[tokio::test]
    async fn api_capacity_validates_the_host_and_serves_history() {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/capacity")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"host":"  "}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // no host and nothing configured to default to
        let response = app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/capacity")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/api/capacity")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], br#"{"runs":[]}"#);
    }

    /// A caller without the token is refused before its body is looked at.
    #[tokio::test]
    async fn api_ingest_checks_the_token_before_parsing_the_body() {
        let (router, _rx) = receiving("secret");
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest")
                    .body(Body::from("not json at all"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest")
                    .header("authorization", "Bearer secret")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "then the body");
    }

    /// The line is loaded by one test at a time; a second request is told
    /// to wait instead of doubling the load.
    #[tokio::test]
    async fn api_capacity_refuses_a_second_run_while_one_is_measuring() {
        let (state, router) = state();
        state
            .capacity_running
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let response = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/capacity")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"host":"1.1.1.1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// A queued trace waits for its satellite and is handed over once.
    #[tokio::test]
    async fn a_queued_trace_is_handed_to_its_satellite_once() {
        let queue = Arc::new(CommandQueue::default());
        let wait = std::time::Duration::from_millis(30);
        assert!(
            queue.take("server", wait).await.is_empty(),
            "nothing queued"
        );

        queue.enqueue("server", command("remote-1"));
        assert!(queue.is_awaited("remote-1"));
        let commands = queue.take("server", wait).await;
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].host, "192.0.2.1");
        assert!(
            queue.take("server", wait).await.is_empty(),
            "handed over once"
        );
        queue.answered("remote-1");
        assert!(!queue.is_awaited("remote-1"));
    }

    /// The ingest listener hands a satellite the traces queued for it behind
    /// the token, and publishes the trace it sends back under its name.
    #[tokio::test]
    async fn the_ingest_listener_carries_requested_traces_both_ways() {
        let (router, _rx, mut tap, commands) = receiving_with_bus("secret");
        commands.enqueue("server", command("remote-7"));

        // no token: refused without waiting
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/commands?vantage=server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/commands?vantage=server")
                    .header("authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(text_of(response).await.contains(r#""id":"remote-7""#));

        // the satellite's answer reaches the UI's bus with its name attached
        let results = serde_json::json!({
            "vantage": "server",
            "probe_id": "remote-7",
            "messages": [
                { "type": "probe_started", "probe_id": "remote-7", "host": "192.0.2.1",
                  "addr": "192.0.2.1", "protocol": "icmp", "port": 0, "rounds": 10 },
                { "type": "probe_done", "probe_id": "remote-7", "error": null }
            ]
        })
        .to_string();
        let response = router
            .clone()
            .oneshot(post("/api/results", results))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!commands.is_awaited("remote-7"), "the satellite answered");
        let first = tap.try_recv().expect("published on the UI bus");
        assert!(
            first.contains(r#""type":"probe_started""#) && first.contains(r#""vantage":"server""#),
            "{first}"
        );
        assert!(
            tap.try_recv()
                .expect("done follows")
                .contains(r#""type":"probe_done""#)
        );

        // anything but this trace's own probe messages is refused
        for message in [
            serde_json::json!({ "type": "event", "probe_id": "remote-7" }),
            serde_json::json!({ "type": "probe_round", "probe_id": "another-trace" }),
        ] {
            let body = serde_json::json!({
                "vantage": "server", "probe_id": "remote-7", "messages": [message]
            })
            .to_string();
            let response = router
                .clone()
                .oneshot(post("/api/results", body))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{message}");
        }
    }

    /// The probe endpoint delegates a trace to a satellite by queueing it;
    /// the probe id it hands back is the command id.
    #[tokio::test]
    async fn api_probe_queues_a_trace_for_a_satellite() {
        let (state, router) = state();
        let response = router
            .clone()
            .oneshot(post(
                "/api/probe",
                r#"{"host":"192.0.2.1","vantage":"server"}"#.to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let started: serde_json::Value = serde_json::from_str(&text_of(response).await).unwrap();
        let id = started["probe_id"].as_str().unwrap();
        assert!(id.starts_with("remote-"), "{id}");
        let commands = state
            .commands
            .take("server", std::time::Duration::from_secs(1))
            .await;
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].id, id);
        assert_eq!(commands[0].host, "192.0.2.1");

        // this instance's own vantage is not a satellite
        let response = router
            .oneshot(post(
                "/api/probe",
                r#"{"host":"192.0.2.1","vantage":"desk"}"#.to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// The events endpoint pages backwards through stored events.
    #[tokio::test]
    async fn api_events_pages_backwards() {
        let (state, router) = state();
        {
            let mut store = state.read.lock().unwrap();
            let event = crate::analyze::NewEvent {
                severity: crate::analyze::Severity::Info,
                kind: "test",
                message: "event".to_string(),
                detail: None,
            };
            for at in 1..=3 {
                store
                    .insert_event("desk", "1.1.1.1", "icmp", 0, "auto", &event, at)
                    .unwrap();
            }
        }
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/events?limit=2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_str(&text_of(response).await).unwrap();
        assert_eq!(body["events"].as_array().unwrap().len(), 2);
        let oldest = body["events"][1]["id"].as_i64().unwrap();

        let response = router
            .oneshot(
                Request::builder()
                    .uri(format!("/api/events?before={oldest}&limit=2"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_str(&text_of(response).await).unwrap();
        assert_eq!(body["events"].as_array().unwrap().len(), 1, "the rest");
    }
}
