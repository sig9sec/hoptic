//! Headless monitor: one probe thread per target, one writer thread for SQLite.
//!
//! A trippy tracer cannot be cancelled mid-round, so each probe runs one round
//! and then checks the stop flag. SIGHUP reloads the target list between
//! rounds. A removed or changed target finishes the round it is in, and the
//! replacement does not start until that thread has exited.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Context;

use crate::config::{Config, TargetConfig, TargetKey};
use crate::enrich::Enricher;
use crate::probe::{self, ProbeConfig, ProbeProtocol};
use crate::resolve;
use crate::store::{CompletedRound, Store};

struct RoundReport {
    host: String,
    protocol: ProbeProtocol,
    port: u16,
    probed_addr: std::net::IpAddr,
    completed_at: SystemTime,
    duration: Duration,
    round: crate::probe::RoundData,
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

    let (tx, rx) = mpsc::sync_channel(64);
    let writer_stop = Arc::clone(&stop);
    let city_path = config.city_db();
    let asn_path = config.asn_db();
    let retention = config.retention;
    let writer = thread::Builder::new()
        .name("hoptic-store".to_string())
        .spawn(move || writer_loop(rx, store, city_path, asn_path, retention, writer_stop))
        .context("spawn store thread")?;

    let mut supervisor = Supervisor {
        config_path: config_path.to_path_buf(),
        config,
        tx,
        global_stop: Arc::clone(&stop),
        running: Vec::new(),
    };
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
    match writer.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err),
        Err(_) => anyhow::bail!("store thread panicked"),
    }
}

fn refresh_geo(config: &Config) {
    if config.geo.is_none() {
        tracing::warn!("no MaxMind credentials; ASN and geolocation will be empty");
        return;
    }
    if let Err(err) = crate::geo::ensure_current(config) {
        tracing::warn!("geo database update failed: {err:#}");
    }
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

fn writer_loop(
    rx: Receiver<RoundReport>,
    mut store: Store,
    city_path: std::path::PathBuf,
    asn_path: std::path::PathBuf,
    retention: Duration,
    stop: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let mut enricher = Enricher::open(&city_path, &asn_path);
    let mut last_maintain = Instant::now();
    if let Err(err) = store.maintain(now_ms(), retention) {
        tracing::error!("retention failed: {err}");
    }
    loop {
        if stop.load(Ordering::Relaxed) {
            while let Ok(report) = rx.try_recv() {
                store_report(&mut store, &mut enricher, report);
            }
            break;
        }
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(report) => store_report(&mut store, &mut enricher, report),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_maintain.elapsed() >= Duration::from_secs(10 * 60) {
            if let Err(err) = store.maintain(now_ms(), retention) {
                tracing::error!("retention failed: {err}");
            }
            last_maintain = Instant::now();
        }
    }
    if let Err(err) = store.maintain(now_ms(), retention) {
        tracing::error!("retention failed: {err}");
    }
    Ok(())
}

fn store_report(store: &mut Store, enricher: &mut Enricher, report: RoundReport) {
    let enrichment = report
        .round
        .hops
        .iter()
        .map(|hop| enricher.enrich(hop.addr))
        .collect();
    let hops = report.round.hops.len();
    let found = report.round.target_found;
    let record = CompletedRound {
        host: report.host.clone(),
        protocol: report.protocol,
        port: report.port,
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
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

struct Supervisor {
    config_path: std::path::PathBuf,
    config: Config,
    tx: SyncSender<RoundReport>,
    global_stop: Arc<AtomicBool>,
    running: Vec<Running>,
}

impl Supervisor {
    fn reload(&mut self) {
        tracing::info!("reloading config");
        match crate::config::load(&self.config_path) {
            Ok(config) => self.apply(config),
            Err(err) => tracing::error!("config reload failed: {err}"),
        }
    }

    fn apply(&mut self, config: Config) {
        if config.data_dir != self.config.data_dir || config.retention != self.config.retention {
            tracing::warn!("data_dir or retention change needs a restart; reloading targets only");
        }
        self.config.targets = config.targets;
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
    tx: SyncSender<RoundReport>,
) {
    let mut last_addr = None;
    while !global_stop.load(Ordering::Relaxed) && !local_stop.load(Ordering::Relaxed) {
        let addr = match resolve::resolve(&spec.host, spec.family) {
            Ok(addr) => addr,
            Err(err) => {
                tracing::warn!(target = %spec.host, "resolve failed: {err}");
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
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            probe::run(&cfg, |round| {
                let report = RoundReport {
                    host: host.clone(),
                    protocol,
                    port,
                    probed_addr: addr,
                    completed_at: SystemTime::now(),
                    duration: started.elapsed(),
                    round: round.clone(),
                };
                if tx.send(report).is_err() {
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
            tracing::warn!(target = %spec.host, "probe failed: {err}");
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
    use crate::probe::ProbeProtocol;
    use crate::resolve::AddressFamily;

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
}
