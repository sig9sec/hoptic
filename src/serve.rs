//! Headless monitor: one probe thread per target, one writer thread for
//! SQLite, and a loopback web UI that follows every stored round live.
//!
//! A trippy tracer cannot be cancelled mid-round, so each probe runs one round
//! and then checks the stop flag. SIGHUP reloads the target list between
//! rounds. A removed or changed target finishes the round it is in, and the
//! replacement does not start until that thread has exited.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;
use tokio::sync::broadcast;

use crate::analyze::Analyzer;
use crate::config::{Config, TargetConfig, TargetKey};
use crate::enrich::{Enricher, HopEnrichment};
use crate::live::{EventInfo, LiveRound, LiveState, RING_ROUNDS, TargetInfo, WsOut};
use crate::notify::Notice;
use crate::probe::{self, ProbeConfig, ProbeProtocol};
use crate::resolve;
use crate::store::{CompletedRound, Store};

pub(crate) struct RoundReport {
    pub(crate) host: String,
    pub(crate) protocol: ProbeProtocol,
    pub(crate) port: u16,
    pub(crate) family: resolve::AddressFamily,
    pub(crate) probed_addr: std::net::IpAddr,
    pub(crate) completed_at: SystemTime,
    pub(crate) duration: Duration,
    pub(crate) round: crate::probe::RoundData,
}

/// Everything the writer thread is asked to do. The target list always
/// precedes any rounds for it in the channel, so a round for a target the
/// writer has never been told about is a removed target's last gasp.
pub(crate) enum WriterMsg {
    Round(RoundReport),
    Targets(Vec<TargetInfo>),
    /// Probing could not run: a resolve or send error, so no round exists.
    /// Reported at most once per round duration (see `probe_loop`).
    ProbeFailed(ProbeFailure),
    /// Rounds received from a satellite, on their way to the store and
    /// the live view. Analysis stays on the satellite.
    Ingest(Vec<crate::push::PushItem>),
    /// Pause analysis until this unix millisecond (`None` resumes it):
    /// a capacity test is loading the line.
    Load {
        until_ms: Option<i64>,
    },
    /// A finished capacity test, to store and publish.
    Capacity(Box<crate::capacity::CapacityResult>),
    /// A finding about the destination's BGP announcement, stored and
    /// published like an analysis event.
    Bgp {
        host: String,
        protocol: String,
        port: u16,
        family: String,
        event: crate::analyze::NewEvent,
    },
}

impl std::fmt::Debug for WriterMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Round(report) => f.debug_tuple("Round").field(&report.host).finish(),
            Self::Targets(infos) => f.debug_tuple("Targets").field(&infos.len()).finish(),
            Self::ProbeFailed(failure) => {
                f.debug_tuple("ProbeFailed").field(&failure.host).finish()
            }
            Self::Ingest(items) => f.debug_tuple("Ingest").field(&items.len()).finish(),
            Self::Load { until_ms } => f.debug_tuple("Load").field(until_ms).finish(),
            Self::Bgp { host, .. } => f.debug_tuple("Bgp").field(host).finish(),
            Self::Capacity(result) => f
                .debug_tuple("Capacity")
                .field(&result.download_bps)
                .finish(),
        }
    }
}

pub(crate) struct ProbeFailure {
    host: String,
    protocol: ProbeProtocol,
    port: u16,
    family: resolve::AddressFamily,
    reason: String,
}
struct Running {
    key: TargetKey,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

pub fn run(config_path: &Path) -> anyhow::Result<()> {
    let config = crate::config::load(config_path)?;
    probe::ensure_privileges().map_err(|err| anyhow::anyhow!("{err}"))?;
    std::fs::create_dir_all(&config.data_dir)
        .with_context(|| format!("could not create {}", config.data_dir.display()))?;
    refresh_geo(&config);
    let store = Store::open(&config.db_path())?;
    let rounds = store.round_count()?;
    tracing::info!(
        path = %config.db_path().display(),
        rounds,
        targets = config.targets.len(),
        "database opened"
    );
    log_geo_files(&config);

    let stop = Arc::new(AtomicBool::new(false));
    let reload = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&reload))?;

    let vantage = config.vantage.clone();
    let live = Arc::new(Mutex::new(LiveState::new(&vantage)));
    let push_tx = config
        .push
        .clone()
        .and_then(|push| crate::push::spawn(push, vantage.clone()));
    // A satellite that accepts them also runs traces on request.
    if let Some(push) = config.push.as_ref().filter(|push| push.remote.is_some()) {
        crate::push::spawn_remote(
            push.clone(),
            vantage.clone(),
            (config.city_db(), config.asn_db()),
        );
    }
    let (events, _) = broadcast::channel::<String>(256);
    let commands = Arc::new(crate::web::CommandQueue::default());
    let read_store = Store::open_readonly(&config.db_path())
        .context("open the database read-only for the web layer")?;
    let (writer_tx, writer_rx) = mpsc::sync_channel(64);
    crate::bgp::spawn(
        config.bgp,
        events.clone(),
        Arc::clone(&live),
        writer_tx.clone(),
    );
    let server = spawn_web(
        &config.web.listen,
        Arc::clone(&live),
        events.clone(),
        Arc::new(Mutex::new(read_store)),
        Arc::new((config.city_db(), config.asn_db())),
        writer_tx.clone(),
        Arc::clone(&commands),
        config.receive.clone().map(|receive| {
            (
                receive.listen,
                crate::web::IngestState {
                    writer: writer_tx.clone(),
                    token: receive.token,
                    commands: Arc::clone(&commands),
                    bus: events.clone(),
                },
            )
        }),
    )?;

    let tx = writer_tx;
    let rx = writer_rx;
    let writer_stop = Arc::clone(&stop);
    let city_path = config.city_db();
    let asn_path = config.asn_db();
    let data_dir = config.data_dir.clone();
    let retention = config.retention;
    let writer_live = Arc::clone(&live);
    let analyze_rounds = config.analyze.consecutive_rounds;
    let notify_tx = crate::notify::spawn(config.notify.clone());
    let config_notify_daily = config.notify.daily;
    let writer = thread::Builder::new()
        .name("hoptic-store".to_string())
        .spawn(move || {
            writer_loop(
                rx,
                store,
                city_path,
                asn_path,
                data_dir,
                retention,
                writer_stop,
                writer_live,
                events,
                analyze_rounds,
                notify_tx,
                config_notify_daily,
                vantage,
                push_tx,
            )
        })
        .context("spawn store thread")?;

    let mut supervisor = Supervisor {
        config_path: config_path.to_path_buf(),
        config,
        tx,
        global_stop: Arc::clone(&stop),
        running: Vec::new(),
    };
    supervisor.announce_targets();
    supervisor.reconcile();
    tracing::info!("probing; SIGHUP reloads the target list, SIGINT stops");

    while !stop.load(Ordering::Relaxed) {
        if writer.is_finished() {
            tracing::error!("store thread exited");
            stop.store(true, Ordering::Relaxed);
            break;
        }
        if reload.swap(false, Ordering::Relaxed) {
            supervisor.reload();
        }
        supervisor.reap();
        // A thread that exited on its own (a panic outside the probe call)
        // is started again. A thread that is still in a round is left alone.
        supervisor.reconcile();
        thread::sleep(Duration::from_millis(200));
    }
    tracing::info!("stopping; the round in progress will not be stored");
    supervisor.stop_all();
    drop(supervisor);
    let result = match writer.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err),
        Err(_) => anyhow::bail!("store thread panicked"),
    };
    server.abort();
    result
}

/// Start the web listeners on their own tokio runtime. The probe and writer
/// threads stay plain OS threads; only the web layer is async.
///
/// The UI and the ingest endpoint are separate listeners on purpose. The UI
/// has no authentication and never leaves loopback; the ingest listener is
/// the only part a satellite can reach, and answers nothing but
/// `/api/ingest` behind the token.
#[allow(clippy::too_many_arguments)]
fn spawn_web(
    ui: &std::net::SocketAddr,
    live: Arc<Mutex<LiveState>>,
    events: broadcast::Sender<String>,
    read: Arc<Mutex<Store>>,
    geo: Arc<(std::path::PathBuf, std::path::PathBuf)>,
    writer: SyncSender<WriterMsg>,
    commands: Arc<crate::web::CommandQueue>,
    ingest: Option<(std::net::SocketAddr, crate::web::IngestState)>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .context("start the web runtime")?;
    let bind = |addr: &std::net::SocketAddr, what: &str| {
        runtime
            .block_on(async { tokio::net::TcpListener::bind(addr).await })
            .with_context(|| format!("bind {addr} for {what}"))
    };
    let ui_listener = bind(ui, "the web UI")?;
    let ingest = match ingest {
        Some((addr, state)) => {
            let listener = bind(&addr, "satellite ingest")?;
            tracing::info!(addr = %addr, "ingest listening");
            Some((listener, crate::web::ingest_router(state)))
        }
        None => None,
    };
    let app = crate::web::router(crate::web::AppState {
        live,
        events,
        read,
        geo,
        ad_hoc: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        capacity_running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        commands,
        writer,
    });
    let server = runtime.spawn(async move {
        let ui = async {
            if let Err(err) = axum::serve(ui_listener, app).await {
                tracing::error!("web UI stopped: {err}");
            }
        };
        let ingest = async {
            if let Some((listener, app)) = ingest
                && let Err(err) = axum::serve(listener, app).await
            {
                tracing::error!("ingest listener stopped: {err}");
            }
        };
        tokio::join!(ui, ingest);
    });
    // The runtime has to outlive this function; it only stops with the
    // process. The server task is aborted explicitly at shutdown.
    std::mem::forget(runtime);
    tracing::info!(url = %format!("http://{ui}"), "web interface listening");
    Ok(server)
}

fn refresh_geo(config: &Config) {
    if config.geo.is_none() {
        tracing::warn!("no MaxMind credentials; ASN and geolocation will be empty");
    } else if let Err(err) = crate::geo::ensure_current(config) {
        tracing::warn!("geo database update failed: {err:#}");
    }
    // The PeeringDB dumps need no credentials and are small; failures
    // just leave IXP labels off until the next start.
    crate::pdb::ensure_current(&config.data_dir);
    crate::pdb::download_ixlan(&config.data_dir);
}

fn log_geo_files(config: &Config) {
    for (label, path) in [("city", config.city_db()), ("asn", config.asn_db())] {
        if path.exists() {
            tracing::info!(file = %path.display(), "{label} database");
        } else {
            tracing::warn!(file = %path.display(), "no {label} database");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn writer_loop(
    rx: Receiver<WriterMsg>,
    mut store: Store,
    city_path: std::path::PathBuf,
    asn_path: std::path::PathBuf,
    data_dir: std::path::PathBuf,
    retention: Duration,
    stop: Arc<AtomicBool>,
    live: Arc<Mutex<LiveState>>,
    events: broadcast::Sender<String>,
    analyze_rounds: usize,
    notify: Option<SyncSender<Notice>>,
    daily: crate::daily::DailyConfig,
    vantage: String,
    push: Option<SyncSender<crate::push::PushItem>>,
) -> anyhow::Result<()> {
    let mut enricher = Enricher::open_with_ixp(&city_path, &asn_path, &data_dir);
    let mut analyzer = Analyzer::new(analyze_rounds);
    let mut last_maintain = Instant::now();
    let mut summary = crate::daily::Daily::new(daily, crate::live::now_ms());
    if let Err(err) = store.maintain(crate::live::now_ms(), retention) {
        tracing::error!("retention failed: {err}");
    }
    loop {
        if stop.load(Ordering::Relaxed) {
            while let Ok(msg) = rx.try_recv() {
                apply_writer_msg(
                    &mut store,
                    &mut enricher,
                    &mut analyzer,
                    &live,
                    &events,
                    &notify,
                    &vantage,
                    &push,
                    msg,
                );
            }
            break;
        }
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(msg) => apply_writer_msg(
                &mut store,
                &mut enricher,
                &mut analyzer,
                &live,
                &events,
                &notify,
                &vantage,
                &push,
                msg,
            ),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if let Some(notice) = summary.due(crate::live::now_ms(), &store, &vantage)
            && let Some(tx) = &notify
        {
            tracing::info!("daily summary sent to the notification channels");
            let _ = tx.try_send(notice);
        }
        if last_maintain.elapsed() >= Duration::from_secs(10 * 60) {
            if let Err(err) = store.maintain(crate::live::now_ms(), retention) {
                tracing::error!("retention failed: {err}");
            }
            last_maintain = Instant::now();
        }
    }
    if let Err(err) = store.maintain(crate::live::now_ms(), retention) {
        tracing::error!("retention failed: {err}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_writer_msg(
    store: &mut Store,
    enricher: &mut Enricher,
    analyzer: &mut Analyzer,
    live: &Arc<Mutex<LiveState>>,
    events: &broadcast::Sender<String>,
    notify: &Option<SyncSender<Notice>>,
    vantage: &str,
    push: &Option<SyncSender<crate::push::PushItem>>,
    msg: WriterMsg,
) {
    match msg {
        WriterMsg::Round(report) => store_report(
            store, enricher, analyzer, live, events, notify, vantage, push, report,
        ),
        WriterMsg::Ingest(items) => {
            for item in items {
                ingest_round(store, live, events, item);
            }
        }
        WriterMsg::Load { until_ms } => analyzer.set_load_window(until_ms),
        WriterMsg::Capacity(result) => {
            if let Err(err) = store.insert_capacity(&result) {
                tracing::warn!("capacity result not stored: {err}");
            }
            let message = WsOut::Capacity {
                result: Some(*result),
                error: None,
            };
            if let Ok(json) = serde_json::to_string(&message) {
                publish(events, json);
            }
        }
        WriterMsg::Bgp {
            host,
            protocol,
            port,
            family,
            event,
        } => {
            dispatch_events(
                store,
                live,
                events,
                notify,
                vantage,
                &host,
                &protocol,
                port,
                &family,
                vec![event],
                crate::live::now_ms(),
            );
        }
        WriterMsg::ProbeFailed(failure) => {
            let target_id = crate::live::identity(
                vantage,
                &failure.host,
                failure.protocol.as_str(),
                failure.port,
                failure.family.as_str(),
            );
            let new_events = analyzer.on_probe_failure(
                &target_id,
                &failure.host,
                &failure.reason,
                analyzer.consecutive_rounds(),
            );
            dispatch_events(
                store,
                live,
                events,
                notify,
                vantage,
                &failure.host,
                failure.protocol.as_str(),
                failure.port,
                failure.family.as_str(),
                new_events,
                crate::live::now_ms(),
            );
        }
        WriterMsg::Targets(local_infos) => {
            // The announced list is this instance's config; the writer
            // merges the satellite targets the database already knows, so
            // a central restart shows remote rings again.
            let mut infos = local_infos.clone();
            match store.remote_targets(vantage) {
                Ok(remotes) => infos.extend(remotes.into_iter().map(
                    |(vantage, host, protocol, port, family)| {
                        TargetInfo::remote(&vantage, &host, &protocol, port, &family)
                    },
                )),
                Err(err) => tracing::warn!("could not load remote targets: {err}"),
            }
            let ids: Vec<String> = infos.iter().map(|info| info.id.clone()).collect();
            let added = lock_live(live).set_targets(infos.clone());
            for id in &added {
                let Some(info) = infos.iter().find(|info| &info.id == id) else {
                    continue;
                };
                match store.recent_rounds(
                    &info.vantage,
                    &info.host,
                    &info.protocol,
                    info.port,
                    &info.family,
                    RING_ROUNDS,
                ) {
                    Ok(rounds) => lock_live(live).attach_history(id, VecDeque::from(rounds)),
                    Err(err) => {
                        tracing::warn!(target = %info.host, "could not load history: {err}")
                    }
                }
            }
            // A restarted hoptic shows the recent event feed again.
            match store.recent_events(crate::analyze::EVENT_RING) {
                Ok(history) => lock_live(live).attach_events(history),
                Err(err) => tracing::warn!("could not load event history: {err}"),
            }
            // Local targets gone from the config leave the analyzer too;
            // remote targets are never analyzed here, only measured.
            analyzer.retain(&ids);
            // A restarted hoptic classifies route changes against the last
            // stored path instead of adopting whatever it sees first.
            for info in &local_infos {
                if analyzer.has_state(&info.id) {
                    continue;
                }
                if let Ok(rounds) = store.rounds_before(
                    &info.vantage,
                    &info.host,
                    &info.protocol,
                    info.port,
                    &info.family,
                    None,
                    1,
                ) && let Some(last) = rounds.last()
                {
                    let path = last
                        .hops
                        .iter()
                        .map(|hop| hop.addr.as_deref().and_then(|addr| addr.parse().ok()))
                        .collect();
                    let asn = last.hops.iter().map(|hop| hop.asn).collect();
                    analyzer.seed_route(&info.id, path, asn);
                }
            }
            publish(events, lock_live(live).snapshot_json());
            tracing::info!(targets = infos.len(), "target list updated");
        }
    }
}

fn lock_live(live: &Arc<Mutex<LiveState>>) -> MutexGuard<'_, LiveState> {
    live.lock().expect("live state poisoned")
}

/// Send one message to every connected browser. Failures just mean there
/// are no browsers attached.
fn publish(events: &broadcast::Sender<String>, json: String) {
    let _ = events.send(json);
}

#[allow(clippy::too_many_arguments)]
fn store_report(
    store: &mut Store,
    enricher: &mut Enricher,
    analyzer: &mut Analyzer,
    live: &Arc<Mutex<LiveState>>,
    bus: &broadcast::Sender<String>,
    notify: &Option<SyncSender<Notice>>,
    vantage: &str,
    push: &Option<SyncSender<crate::push::PushItem>>,
    report: RoundReport,
) {
    let enrichment: Vec<HopEnrichment> = report
        .round
        .hops
        .iter()
        .map(|hop| enricher.enrich(hop.addr))
        .collect();
    let hops = report.round.hops.len();
    let found = report.round.target_found;
    let target_id = crate::live::identity(
        vantage,
        &report.host,
        report.protocol.as_str(),
        report.port,
        report.family.as_str(),
    );
    let round = LiveRound::from_report(&report, &enrichment);
    let record = CompletedRound {
        vantage: vantage.to_string(),
        host: report.host.clone(),
        protocol: report.protocol,
        port: report.port,
        family: report.family.as_str().to_string(),
        probed_addr: report.probed_addr,
        completed_at: report.completed_at,
        duration: report.duration,
        round: report.round,
        enrichment,
    };
    match store.insert_round(&record) {
        Ok(_) => tracing::info!(
            target = %record.host,
            addr = %record.probed_addr,
            hops,
            destination = found,
            "round stored"
        ),
        Err(err) => tracing::error!(target = %record.host, "insert failed: {err}"),
    }
    lock_live(live).push_round(&target_id, round.clone());
    // A satellite forwards its own rounds after enrichment, so the
    // central instance snapshots this vantage's view of every hop.
    if let Some(push) = push {
        let _ = push.try_send(crate::push::PushItem {
            vantage: vantage.to_string(),
            host: record.host.clone(),
            protocol: record.protocol.as_str().to_string(),
            port: record.port,
            family: record.family.clone(),
            round: round.clone(),
        });
    }
    let message = WsOut::Round {
        target_id: target_id.clone(),
        round,
    };
    if let Ok(json) = serde_json::to_string(&message) {
        publish(bus, json);
    }

    let at_ms = crate::live::unix_ms(record.completed_at);
    let events = analyzer.on_round(
        &target_id,
        &record.host,
        &record.round,
        &record.enrichment,
        record.completed_at,
    );
    dispatch_events(
        store,
        live,
        bus,
        notify,
        vantage,
        &record.host,
        record.protocol.as_str(),
        record.port,
        &record.family,
        events,
        at_ms,
    );
}

/// Store and broadcast one round received from a satellite. Analysis stays
/// on the satellite: events fire once, where the target is configured.
fn ingest_round(
    store: &mut Store,
    live: &Arc<Mutex<LiveState>>,
    bus: &broadcast::Sender<String>,
    item: crate::push::PushItem,
) {
    let (round_data, enrichment) = item.round.clone().into_parts();
    let protocol = match item.protocol.as_str() {
        "tcp" => crate::probe::ProbeProtocol::Tcp,
        "udp" => crate::probe::ProbeProtocol::Udp,
        _ => crate::probe::ProbeProtocol::Icmp,
    };
    let record = CompletedRound {
        vantage: item.vantage.clone(),
        host: item.host.clone(),
        protocol,
        port: item.port,
        family: item.family.clone(),
        probed_addr: item
            .round
            .probed_addr
            .parse()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        completed_at: std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::from_millis(item.round.completed_at_ms.max(0) as u64),
        duration: std::time::Duration::from_millis(item.round.duration_ms.max(0) as u64),
        round: round_data,
        enrichment,
    };
    if let Err(err) = store.insert_round(&record) {
        tracing::warn!(target = %item.host, "ingest insert failed: {err}");
        return;
    }
    let target_id = crate::live::identity(
        &item.vantage,
        &item.host,
        &item.protocol,
        item.port,
        &item.family,
    );
    lock_live(live).push_round(&target_id, item.round.clone());
    let message = WsOut::Round {
        target_id,
        round: item.round,
    };
    if let Ok(json) = serde_json::to_string(&message) {
        publish(bus, json);
    }
}
/// Store, publish, broadcast, and notify analysis events for one target.
#[allow(clippy::too_many_arguments)]
fn dispatch_events(
    store: &mut Store,
    live: &Arc<Mutex<LiveState>>,
    bus: &broadcast::Sender<String>,
    notify: &Option<SyncSender<Notice>>,
    vantage: &str,
    host: &str,
    protocol: &str,
    port: u16,
    family: &str,
    events: Vec<crate::analyze::NewEvent>,
    at_ms: i64,
) {
    let target_id = crate::live::identity(vantage, host, protocol, port, family);
    for event in events {
        let severity = event.severity.as_str();
        match store.insert_event(vantage, host, protocol, port, family, &event, at_ms) {
            Ok(id) => {
                let info = EventInfo {
                    id,
                    at_ms,
                    severity: severity.to_string(),
                    kind: event.kind.to_string(),
                    message: event.message.clone(),
                    detail: event.detail.clone(),
                    target_id: Some(target_id.clone()),
                };
                tracing::info!(target = %host, kind = event.kind, severity, "event: {}", event.message);
                lock_live(live).push_event(info.clone());
                if let Ok(json) = serde_json::to_string(&WsOut::Event { event: info }) {
                    publish(bus, json);
                }
                // Notifications are best-effort: a full channel (slow
                // webhook) drops rather than blocking round storage.
                if let Some(tx) = notify {
                    let _ = tx.try_send(Notice {
                        severity: event.severity,
                        kind: event.kind,
                        host: host.to_string(),
                        message: event.message.clone(),
                        at_ms,
                        unfiltered: false,
                    });
                }
            }
            Err(err) => tracing::error!(target = %host, "event insert failed: {err}"),
        }
    }
}

struct Supervisor {
    config_path: std::path::PathBuf,
    config: Config,
    tx: SyncSender<WriterMsg>,
    global_stop: Arc<AtomicBool>,
    running: Vec<Running>,
}

impl Supervisor {
    /// Tell the writer (and through it the UI) which targets exist. The
    /// writer hydrates new targets from the database before any of their
    /// rounds can arrive.
    fn announce_targets(&self) {
        let vantage = self.config.vantage.clone();
        let infos = self
            .config
            .targets
            .iter()
            .map(|target| TargetInfo::from_config(&vantage, target))
            .collect();
        if let Err(err) = self.tx.send(WriterMsg::Targets(infos)) {
            tracing::error!("could not publish the target list: {err}");
        }
    }

    fn reload(&mut self) {
        tracing::info!("reloading config");
        match crate::config::load(&self.config_path) {
            Ok(config) => self.apply(config),
            Err(err) => tracing::error!("config reload failed: {err}"),
        }
    }

    fn apply(&mut self, config: Config) {
        if config.data_dir != self.config.data_dir
            || config.retention != self.config.retention
            || config.web != self.config.web
            || config.analyze != self.config.analyze
        {
            tracing::warn!(
                "data_dir, retention, web, or analyze change needs a restart; reloading targets only"
            );
        }
        self.config.targets = config.targets;
        self.announce_targets();
        self.reconcile();
    }

    fn reconcile(&mut self) {
        let wanted: Vec<TargetKey> = self.config.targets.iter().map(TargetConfig::key).collect();
        let running: Vec<TargetKey> = self.running.iter().map(|item| item.key.clone()).collect();
        let (stop, _) = partition_targets(&running, &wanted);
        for index in stop {
            self.running[index].stop.store(true, Ordering::Relaxed);
        }
        self.reap();
        let running: Vec<TargetKey> = self.running.iter().map(|item| item.key.clone()).collect();
        let (_, start) = partition_targets(&running, &wanted);
        let start_ids: Vec<_> = start.iter().map(|key| key.identity()).collect();
        let to_spawn: Vec<TargetConfig> = self
            .config
            .targets
            .iter()
            .filter(|target| start_ids.contains(&target.key().identity()))
            .cloned()
            .collect();
        for target in &to_spawn {
            self.spawn(target);
        }
    }

    fn spawn(&mut self, target: &TargetConfig) {
        let key = target.key();
        let local_stop = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&local_stop);
        let global = Arc::clone(&self.global_stop);
        let tx = self.tx.clone();
        let spec = target.clone();
        let host = spec.host.clone();
        match thread::Builder::new()
            .name(format!("probe-{host}"))
            .spawn(move || probe_loop(spec, global, stop, tx))
        {
            Ok(handle) => self.running.push(Running {
                key,
                stop: local_stop,
                handle,
            }),
            Err(err) => tracing::error!(target = %host, "could not spawn probe: {err}"),
        }
    }

    fn reap(&mut self) {
        let mut still = Vec::new();
        for running in self.running.drain(..) {
            if running.handle.is_finished() {
                if let Err(err) = running.handle.join() {
                    tracing::error!("probe thread panicked: {err:?}");
                }
            } else {
                still.push(running);
            }
        }
        self.running = still;
    }

    fn stop_all(&mut self) {
        for running in &self.running {
            running.stop.store(true, Ordering::Relaxed);
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn probe_loop(
    spec: TargetConfig,
    global_stop: Arc<AtomicBool>,
    local_stop: Arc<AtomicBool>,
    tx: SyncSender<WriterMsg>,
) {
    let mut last_addr = None;
    // Probe failures are reported to the analyzer at most once per round
    // duration, so k consecutive reports mean the same wall time as k
    // consecutive rounds for every round-based detector.
    // A failure that repeats every round is logged once, until its message
    // changes: a name with no IPv6 route must not fill the log.
    let mut logged_failure = None::<String>;
    let mut log_failure = |message: &str| {
        if logged_failure.as_deref() != Some(message) {
            logged_failure = Some(message.to_string());
            tracing::warn!(target = %spec.host, "{message}");
        }
    };
    let mut last_failure_report = Instant::now() - spec.round_duration;
    let mut report_failure = |reason: String| {
        if last_failure_report.elapsed() >= spec.round_duration {
            last_failure_report = Instant::now();
            let failure = ProbeFailure {
                host: spec.host.clone(),
                protocol: spec.protocol,
                port: spec.port,
                family: spec.family,
                reason,
            };
            if tx.send(WriterMsg::ProbeFailed(failure)).is_err() {
                tracing::error!(target = %spec.host, "store closed");
            }
        }
    };
    while !global_stop.load(Ordering::Relaxed) && !local_stop.load(Ordering::Relaxed) {
        let addr = match resolve::resolve(&spec.host, spec.family) {
            Ok(addr) => addr,
            Err(err) => {
                let reason = format!("resolve failed: {err}");
                log_failure(&reason);
                report_failure(reason);
                if !sleep_interruptible(&global_stop, &local_stop, Duration::from_secs(5)) {
                    break;
                }
                continue;
            }
        };
        if last_addr != Some(addr) {
            tracing::info!(
                target = %spec.host,
                addr = %addr,
                protocol = spec.protocol.as_str(),
                "resolved"
            );
            last_addr = Some(addr);
        }
        let cfg = ProbeConfig {
            target: addr,
            protocol: spec.protocol,
            target_port: spec.port,
            first_ttl: spec.first_ttl,
            max_ttl: spec.max_ttl,
            max_rounds: Some(1),
            round_duration: spec.round_duration,
            read_timeout: spec.read_timeout,
        };
        let failed = Arc::new(AtomicBool::new(false));
        let failed_flag = Arc::clone(&failed);
        let tx = tx.clone();
        let host = spec.host.clone();
        let protocol = spec.protocol;
        let port = spec.port;
        let family = spec.family;
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            probe::run(&cfg, |round| {
                let report = RoundReport {
                    host: host.clone(),
                    protocol,
                    port,
                    family,
                    probed_addr: addr,
                    completed_at: SystemTime::now(),
                    duration: started.elapsed(),
                    round: round.clone(),
                };
                if tx.send(WriterMsg::Round(report)).is_err() {
                    failed_flag.store(true, Ordering::Relaxed);
                }
            })
        }));
        if failed.load(Ordering::Relaxed) {
            tracing::error!(target = %spec.host, "store closed");
            break;
        }
        let result = match result {
            Ok(result) => result,
            Err(payload) => {
                tracing::error!(
                    target = %spec.host,
                    panic = %panic_message(&payload),
                    "probe panicked"
                );
                if !sleep_interruptible(&global_stop, &local_stop, Duration::from_secs(5)) {
                    break;
                }
                continue;
            }
        };
        if let Err(err) = result {
            if matches!(err, probe::ProbeError::MissingPrivilege) {
                tracing::error!("{err}");
                global_stop.store(true, Ordering::Relaxed);
                break;
            }
            let reason = err.to_string();
            log_failure(&format!("probe failed: {reason}"));
            report_failure(reason);
            if !sleep_interruptible(&global_stop, &local_stop, Duration::from_secs(5)) {
                break;
            }
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

fn sleep_interruptible(global: &AtomicBool, local: &AtomicBool, total: Duration) -> bool {
    let step = Duration::from_millis(200);
    let mut left = total;
    while !left.is_zero() {
        if global.load(Ordering::Relaxed) || local.load(Ordering::Relaxed) {
            return false;
        }
        let slice = step.min(left);
        thread::sleep(slice);
        left = left.saturating_sub(slice);
    }
    !global.load(Ordering::Relaxed) && !local.load(Ordering::Relaxed)
}

/// Which running targets must stop, and which wanted targets can start now.
///
/// A wanted target does not start while a running thread still has the same
/// host, protocol, and port, even if that thread is stopping. Otherwise a
/// config change would probe the same target twice.
fn partition_targets<'a>(
    running: &[TargetKey],
    wanted: &'a [TargetKey],
) -> (Vec<usize>, Vec<&'a TargetKey>) {
    let stop = running
        .iter()
        .enumerate()
        .filter(|(_, key)| !wanted.iter().any(|wanted| wanted == *key))
        .map(|(index, _)| index)
        .collect();
    let start = wanted
        .iter()
        .filter(|key| {
            !running
                .iter()
                .any(|running| running.identity() == key.identity())
        })
        .collect();
    (stop, start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TargetConfig;
    use crate::live::{LiveState, TargetInfo};

    const VANTAGE: &str = "desk";
    use crate::probe::{HopSample, ProbeProtocol, RoundData, RoundReason};
    use crate::resolve::AddressFamily;
    use crate::store::Store;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(host: &str, round_secs: u64) -> TargetKey {
        TargetKey {
            host: host.to_string(),
            protocol: ProbeProtocol::Icmp,
            port: 0,
            family: AddressFamily::Auto,
            first_ttl: 1,
            max_ttl: 30,
            round_duration: Duration::from_secs(round_secs),
            read_timeout: None,
        }
    }

    fn target(host: &str) -> TargetConfig {
        TargetConfig {
            host: host.to_string(),
            protocol: ProbeProtocol::Icmp,
            port: 0,
            family: AddressFamily::Auto,
            first_ttl: 1,
            max_ttl: 30,
            round_duration: Duration::from_secs(30),
            read_timeout: None,
        }
    }

    fn report(host: &str, addr: [u8; 4], rtt_ms: u64) -> RoundReport {
        RoundReport {
            host: host.to_string(),
            protocol: ProbeProtocol::Icmp,
            port: 0,
            family: AddressFamily::Auto,
            probed_addr: IpAddr::V4(Ipv4Addr::from(addr)),
            completed_at: SystemTime::now(),
            duration: Duration::from_secs(30),
            round: RoundData {
                target_found: true,
                reason: RoundReason::TargetFound,
                hops: vec![
                    HopSample {
                        ttl: 1,
                        addr: Some(IpAddr::V4(Ipv4Addr::from(addr))),
                        rtt: Some(Duration::from_millis(rtt_ms)),
                        destination: true,
                        reply: Some(crate::probe::ReplyKind::EchoReply),
                    },
                    HopSample {
                        ttl: 2,
                        addr: None,
                        rtt: None,
                        destination: false,
                        reply: None,
                    },
                ],
            },
        }
    }

    /// The whole writer pipeline without sockets: a target list message,
    /// then a round. The round must land in the store, in the live ring,
    /// and on the broadcast bus; a fresh live state must hydrate from the
    /// store via the same message.
    #[test]
    fn writer_stores_rounds_feeds_the_live_view_and_hydrates() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(16);

        let infos = vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))];
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos.clone()),
        );
        let snapshot = rx.try_recv().expect("target list is broadcast");
        assert!(snapshot.contains("\"type\":\"snapshot\""), "{snapshot}");

        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Round(report("1.1.1.1", [1, 1, 1, 1], 12)),
        );
        assert_eq!(store.round_count().unwrap(), 1);
        let pushed = rx.try_recv().expect("round is broadcast");
        assert!(pushed.contains("\"type\":\"round\""), "{pushed}");
        assert!(pushed.contains("1.1.1.1"));
        {
            let WsOut::Snapshot { targets, .. } = live.lock().unwrap().snapshot() else {
                panic!("expected snapshot");
            };
            assert_eq!(targets[0].rounds.len(), 1);
            assert_eq!(targets[0].rounds[0].hops.len(), 2);
            assert_eq!(targets[0].info.probed_addr.as_deref(), Some("1.1.1.1"));
        }

        // A restarted hoptic hydrates its live ring from the store through
        // the same target list message.
        let restarted = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let mut fresh_analyzer = Analyzer::new(3);
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut fresh_analyzer,
            &restarted,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos),
        );
        let WsOut::Snapshot { targets, .. } = restarted.lock().unwrap().snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets[0].rounds.len(), 1, "history is hydrated");
        assert_eq!(targets[0].rounds[0].hops[1].addr, None);
    }

    /// The analyzer runs inside the writer: k unreachable rounds become a
    /// stored event, a live-feed entry, a broadcast message, and hydrate
    /// back after a restart.
    #[test]
    fn writer_runs_the_analyzer_and_broadcasts_events() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(16);

        let infos = vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))];
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos),
        );
        rx.try_recv().expect("snapshot");

        for i in 0..3 {
            apply_writer_msg(
                &mut store,
                &mut enricher,
                &mut analyzer,
                &live,
                &events,
                &None,
                VANTAGE,
                &None,
                WriterMsg::Round(blackout("1.1.1.1", [1, 1, 1, 1], i)),
            );
            let round = rx.try_recv().expect("round is broadcast");
            assert!(round.contains("\"type\":\"round\""), "{round}");
        }
        let event = rx
            .try_recv()
            .expect("event is broadcast after the k-th round");
        assert!(event.contains("\"type\":\"event\""), "{event}");
        assert!(event.contains("\"kind\":\"unreachable\""), "{event}");
        assert!(event.contains("\"severity\":\"critical\""), "{event}");

        let stored = store.recent_events(10).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].kind, "unreachable");
        assert_eq!(
            stored[0].target_id.as_deref(),
            Some(crate::live::identity(VANTAGE, "1.1.1.1", "icmp", 0, "auto").as_str())
        );

        // restart: the feed rehydrates from the events table
        let restarted = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let mut fresh_analyzer = Analyzer::new(3);
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut fresh_analyzer,
            &restarted,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))]),
        );
        let snapshot = restarted.lock().unwrap().snapshot_json();
        assert!(snapshot.contains("unreachable"), "{snapshot}");
    }

    /// A round where the destination no longer answers but the first hop
    /// does: the unreachability precondition.
    fn blackout(host: &str, addr: [u8; 4], seq: i64) -> RoundReport {
        RoundReport {
            host: host.to_string(),
            protocol: ProbeProtocol::Icmp,
            port: 0,
            family: AddressFamily::Auto,
            probed_addr: IpAddr::V4(Ipv4Addr::from(addr)),
            completed_at: SystemTime::UNIX_EPOCH + Duration::from_millis((1000 + seq) as u64),
            duration: Duration::from_secs(30),
            round: RoundData {
                target_found: false,
                reason: RoundReason::TimeLimitExceeded,
                hops: vec![
                    HopSample {
                        ttl: 1,
                        addr: Some(IpAddr::V4(Ipv4Addr::from(addr))),
                        rtt: Some(Duration::from_millis(5)),
                        destination: false,
                        reply: Some(crate::probe::ReplyKind::TimeExceeded),
                    },
                    HopSample {
                        ttl: 2,
                        addr: None,
                        rtt: None,
                        destination: false,
                        reply: None,
                    },
                ],
            },
        }
    }

    /// Probe failures that produce no rounds still reach the analyzer
    /// through the writer and become broadcast events.
    #[test]
    fn writer_forwards_probe_failures_to_the_analyzer() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(16);

        let infos = vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))];
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos),
        );
        rx.try_recv().expect("snapshot");

        for _ in 0..3 {
            apply_writer_msg(
                &mut store,
                &mut enricher,
                &mut analyzer,
                &live,
                &events,
                &None,
                VANTAGE,
                &None,
                WriterMsg::ProbeFailed(ProbeFailure {
                    host: "1.1.1.1".to_string(),
                    protocol: ProbeProtocol::Icmp,
                    port: 0,
                    family: AddressFamily::Auto,
                    reason: "Network is unreachable".to_string(),
                }),
            );
        }
        let event = rx.try_recv().expect("probe failure event is broadcast");
        assert!(event.contains("\"kind\":\"probe_failed\""), "{event}");
        assert!(event.contains("Network is unreachable"), "{event}");

        // a round closes the episode
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Round(report("1.1.1.1", [1, 1, 1, 1], 12)),
        );
        let _round = rx.try_recv().expect("round is broadcast");
        let event = rx.try_recv().expect("recovery event is broadcast");
        assert!(event.contains("\"kind\":\"probe_recovered\""), "{event}");
    }

    /// A restarted writer seeds the analyzer from the last stored round,
    /// so route changes across the restart are still classified.
    #[test]
    fn writer_seeds_the_analyzer_from_stored_history() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(16);
        let infos = vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))];
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos.clone()),
        );
        rx.try_recv().expect("snapshot");
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Round(report("1.1.1.1", [1, 1, 1, 1], 12)),
        );
        rx.try_recv().expect("round");

        let mut restarted = Analyzer::new(3);
        let live2 = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut restarted,
            &live2,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos),
        );
        assert!(
            restarted.has_state(&crate::live::identity(
                VANTAGE, "1.1.1.1", "icmp", 0, "auto"
            )),
            "the analyzer adopts the stored path as its reference"
        );
    }

    /// Events reach the notification channel with their target attached.
    #[test]
    fn dispatched_events_reach_the_notify_channel() {
        use std::sync::mpsc::sync_channel;
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, _rx) = broadcast::channel::<String>(4);
        let (ntx, nrx) = sync_channel(4);
        let notify = Some(ntx);

        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &notify,
            VANTAGE,
            &None,
            WriterMsg::Targets(vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))]),
        );
        for i in 0..3 {
            apply_writer_msg(
                &mut store,
                &mut enricher,
                &mut analyzer,
                &live,
                &events,
                &notify,
                VANTAGE,
                &None,
                WriterMsg::Round(blackout("1.1.1.1", [1, 1, 1, 1], i)),
            );
        }
        let notice = nrx.try_recv().expect("the event reached the notifier");
        assert_eq!(notice.kind, "unreachable");
        assert_eq!(notice.severity, crate::analyze::Severity::Critical);
        assert_eq!(notice.host, "1.1.1.1");
        assert!(notice.message.contains("not answered"));
    }

    /// Ingested satellite rounds are stored, pushed to the live ring
    /// (creating the remote target), and broadcast - but never analyzed.
    #[test]
    fn writer_ingests_satellite_rounds_without_analyzing_them() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(16);
        let infos = vec![TargetInfo::from_config(VANTAGE, &target("1.1.1.1"))];
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Targets(infos),
        );
        rx.try_recv().expect("snapshot");

        let item = crate::push::PushItem {
            vantage: "sat".to_string(),
            host: "1.1.1.1".to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            family: "auto".to_string(),
            round: crate::live::LiveRound {
                completed_at_ms: 1_700_000_000_000,
                duration_ms: 30_000,
                reason: "target_found".to_string(),
                target_found: false,
                probed_addr: "1.1.1.1".to_string(),
                hops: vec![crate::live::LiveHop {
                    ttl: 1,
                    addr: Some("192.0.2.9".to_string()),
                    rtt_us: Some(5_000),
                    destination: false,
                    reply: Some("time_exceeded".to_string()),
                    hostname: None,
                    asn: None,
                    asn_org: None,
                    city: None,
                    country: None,
                    latitude: None,
                    longitude: None,
                    ix: None,
                }],
            },
        };
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Ingest(vec![item]),
        );
        let pushed = rx.try_recv().expect("ingested round is broadcast");
        assert!(pushed.contains("\"type\":\"round\""), "{pushed}");
        assert!(pushed.contains("sat|1.1.1.1|icmp|0|auto"), "{pushed}");

        // stored under the satellite identity, never analyzed (no
        // unreachable event fires despite target_found=false)
        assert_eq!(store.round_count().unwrap(), 1, "only the satellite round");
        assert_eq!(
            store
                .recent_rounds("sat", "1.1.1.1", "icmp", 0, "auto", 5)
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .recent_events(10)
                .unwrap()
                .iter()
                .all(|event| event.target_id.as_deref() != Some("sat|1.1.1.1|icmp|0|auto")),
            "ingested rounds produce no analysis"
        );
        let WsOut::Snapshot { targets, .. } = live.lock().unwrap().snapshot() else {
            panic!("expected snapshot");
        };
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[1].info.vantage, "sat");
    }

    #[test]
    fn a_changed_target_waits_until_the_old_thread_exits() {
        let old = key("1.1.1.1", 30);
        let new = key("1.1.1.1", 60);
        let running = [old.clone()];
        let wanted = [new.clone()];
        let (stop, start) = partition_targets(&running, &wanted);
        assert_eq!(stop, vec![0]);
        assert!(start.is_empty());

        let (stop, start) = partition_targets(&[], &wanted);
        assert!(stop.is_empty());
        assert_eq!(start.len(), 1);

        let other = key("8.8.8.8", 30);
        let wanted = [old.clone(), other.clone()];
        let (stop, start) = partition_targets(&running, &wanted);
        assert!(stop.is_empty());
        assert_eq!(start, vec![&other]);
    }

    /// A loopback port that is free right now.
    fn spare_port() -> std::net::SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }

    /// One plain HTTP request over a real socket; returns the status code.
    fn status(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> u16 {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let authorization =
            token.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
        let request = format!(
            "{method} {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
             content-type: application/json\r\n{authorization}content-length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("not an HTTP response: {response}"))
    }

    /// The two listeners are separate doors, checked over real sockets:
    /// the UI port never answers ingest, the ingest port answers nothing
    /// else, and only the token opens it.
    #[test]
    fn the_ui_and_ingest_listeners_serve_only_their_own_routes() {
        let ui = spare_port();
        let ingest = spare_port();
        let (tx, rx) = mpsc::sync_channel(4);
        let server = spawn_web(
            &ui,
            Arc::new(Mutex::new(LiveState::new(VANTAGE))),
            broadcast::channel(8).0,
            Arc::new(Mutex::new(Store::open_in_memory().unwrap())),
            Arc::new((std::path::PathBuf::new(), std::path::PathBuf::new())),
            mpsc::sync_channel(64).0,
            Arc::new(crate::web::CommandQueue::default()),
            Some((
                ingest,
                crate::web::IngestState {
                    writer: tx,
                    token: "secret".to_string(),
                    commands: Arc::new(crate::web::CommandQueue::default()),
                    bus: broadcast::channel(16).0,
                },
            )),
        )
        .unwrap();
        let body = r#"{"vantage":"sat","rounds":[]}"#;

        // the UI port: the UI answers, and ingest does not exist there
        assert_eq!(status(ui.port(), "GET", "/api/targets", None, ""), 200);
        assert_eq!(
            status(ui.port(), "POST", "/api/ingest", Some("secret"), body),
            404
        );

        // the ingest port: nothing but a token-checked ingest
        for (method, path) in [("GET", "/"), ("GET", "/metrics"), ("POST", "/api/probe")] {
            assert_eq!(
                status(ingest.port(), method, path, None, body),
                404,
                "{method} {path}"
            );
        }
        assert_eq!(
            status(ingest.port(), "POST", "/api/ingest", None, body),
            401
        );
        assert_eq!(
            status(ingest.port(), "POST", "/api/ingest", Some("secret"), body),
            200
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(WriterMsg::Ingest(items)) if items.is_empty()
        ));
        server.abort();
    }

    /// A finished capacity test is stored and published on the bus.
    #[test]
    fn writer_stores_and_publishes_a_capacity_result() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(4);
        let result = crate::capacity::CapacityResult {
            vantage: VANTAGE.to_string(),
            at_ms: 1_000,
            server: "speed.cloudflare.com".to_string(),
            download_bps: 1_000_000,
            upload_bps: 500_000,
            probe_host: Some("1.1.1.1".to_string()),
            idle_rtt_us: Some(1_000),
            download_rtt_us: Some(2_000),
            upload_rtt_us: Some(40_000),
        };
        for message in [
            WriterMsg::Load { until_ms: Some(5) },
            WriterMsg::Capacity(Box::new(result)),
            WriterMsg::Load { until_ms: None },
        ] {
            apply_writer_msg(
                &mut store,
                &mut enricher,
                &mut analyzer,
                &live,
                &events,
                &None,
                VANTAGE,
                &None,
                message,
            );
        }
        let pushed = rx.try_recv().expect("the result is published");
        assert!(pushed.contains(r#""type":"capacity""#), "{pushed}");
        assert!(pushed.contains(r#""download_bps":1000000"#), "{pushed}");
        assert_eq!(store.recent_capacity(VANTAGE, 5).unwrap().len(), 1);
    }

    /// A BGP finding is stored and published like any other event.
    #[test]
    fn writer_stores_and_publishes_a_bgp_finding() {
        let mut store = Store::open_in_memory().unwrap();
        let mut enricher = Enricher::empty();
        let mut analyzer = Analyzer::new(3);
        let live = Arc::new(Mutex::new(LiveState::new(VANTAGE)));
        let (events, mut rx) = broadcast::channel::<String>(4);
        apply_writer_msg(
            &mut store,
            &mut enricher,
            &mut analyzer,
            &live,
            &events,
            &None,
            VANTAGE,
            &None,
            WriterMsg::Bgp {
                host: "1.1.1.1".to_string(),
                protocol: "icmp".to_string(),
                port: 0,
                family: "auto".to_string(),
                event: crate::analyze::NewEvent {
                    severity: crate::analyze::Severity::Info,
                    kind: "bgp_context",
                    message: "BGP: RIS saw no update for 1.1.1.0/24".to_string(),
                    detail: None,
                },
            },
        );
        let pushed = rx.try_recv().expect("the finding is published");
        assert!(pushed.contains(r#""kind":"bgp_context""#), "{pushed}");
        let stored = store.recent_events(10).unwrap();
        assert_eq!(stored[0].kind, "bgp_context");
        assert_eq!(
            stored[0].target_id.as_deref(),
            Some(crate::live::identity(VANTAGE, "1.1.1.1", "icmp", 0, "auto").as_str())
        );
    }
}
