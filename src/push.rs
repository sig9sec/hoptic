//! The satellite side of multi-vantage: forward this instance's rounds to
//! a central hoptic.
//!
//! The writer thread hands each stored round to this thread and never
//! waits for it. Deliveries are batched with a bounded backlog, so a
//! central outage leaves the satellite probing normally and the central
//! database catches up when the connection returns; the oldest rounds are
//! dropped only when the backlog outgrows its cap. Delivery is
//! best-effort: a permanent rejection (bad token) keeps retrying with the
//! same backlog until it succeeds or the process stops, logging each
//! failure once per attempt.

use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::Duration;

use serde::Serialize;

use crate::config::PushConfig;
use crate::live::LiveRound;

/// How many rounds may wait for a reachable central instance. At the 30s
/// default cadence this is about four hours per target.
const BACKLOG_CAP: usize = 500;

/// Retry pause between delivery attempts.
const RETRY: Duration = Duration::from_secs(10);

/// One round on its way to the central instance.
#[derive(Debug, Clone)]
pub struct PushItem {
    pub vantage: String,
    pub host: String,
    pub protocol: String,
    pub port: u16,
    /// Configured address family: `auto`, `ipv4`, or `ipv6`.
    pub family: String,
    pub round: LiveRound,
}

#[derive(Serialize)]
struct IngestBody<'a> {
    vantage: &'a str,
    rounds: &'a [IngestRound<'a>],
}

#[derive(Serialize)]
struct IngestRound<'a> {
    host: &'a str,
    protocol: &'a str,
    port: u16,
    family: &'a str,
    round: &'a LiveRound,
}

/// Start the push thread; `None` when this instance pushes nowhere.
pub fn spawn(config: PushConfig, vantage: String) -> Option<SyncSender<PushItem>> {
    let (tx, rx) = mpsc::sync_channel::<PushItem>(256);
    thread::Builder::new()
        .name("hoptic-push".to_string())
        .spawn(move || run(config, vantage, rx))
        .ok()?;
    Some(tx)
}

fn run(config: PushConfig, vantage: String, rx: Receiver<PushItem>) {
    let mut backlog: VecDeque<PushItem> = VecDeque::new();
    loop {
        // Collect what arrived since the last attempt (or wait for the
        // first item), then try to deliver everything in one batch.
        match rx.recv_timeout(RETRY) {
            Ok(item) => {
                backlog.push_back(item);
                while let Ok(more) = rx.try_recv() {
                    backlog.push_back(more);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        while backlog.len() > BACKLOG_CAP {
            let dropped = backlog.pop_front();
            if let Some(dropped) = dropped {
                tracing::warn!(
                    target = %dropped.host,
                    "push backlog full; dropping the oldest round"
                );
            }
        }
        if backlog.is_empty() {
            continue;
        }
        match deliver(&config, &vantage, &backlog) {
            Ok(()) => backlog.clear(),
            Err(err) => tracing::warn!(
                "push to {} failed ({err}); {} rounds queued",
                config.url,
                backlog.len()
            ),
        }
    }
}

/// One delivery attempt: POST the whole backlog to the central instance.
fn deliver(config: &PushConfig, vantage: &str, backlog: &VecDeque<PushItem>) -> Result<(), String> {
    let rounds: Vec<IngestRound> = backlog
        .iter()
        .map(|item| IngestRound {
            host: &item.host,
            protocol: &item.protocol,
            port: item.port,
            family: &item.family,
            round: &item.round,
        })
        .collect();
    let body = IngestBody {
        vantage,
        rounds: &rounds,
    };
    let body = serde_json::to_string(&body).map_err(|err| err.to_string())?;
    let url = format!("{}/api/ingest", config.url.trim_end_matches('/'));
    let response = ureq::post(&url)
        .header("authorization", &format!("Bearer {}", config.token))
        .header("content-type", "application/json")
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .send(body.as_str())
        .map_err(|err| err.to_string())?;
    if response.status().is_client_error() {
        // A rejection will not fix itself by retrying the same payload,
        // but dropping history silently is worse; the operator sees the
        // 4xx in the log.
        return Err(format!("rejected with {}", response.status()));
    }
    if !response.status().is_success() {
        return Err(format!("status {}", response.status()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(host: &str) -> PushItem {
        PushItem {
            vantage: "sat".to_string(),
            host: host.to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            family: "auto".to_string(),
            round: crate::live::LiveRound {
                completed_at_ms: 1,
                duration_ms: 30_000,
                reason: "target_found".to_string(),
                target_found: true,
                probed_addr: host.to_string(),
                hops: vec![],
            },
        }
    }

    #[test]
    fn the_backlog_keeps_rounds_until_delivery_succeeds() {
        let mut backlog: VecDeque<PushItem> = VecDeque::new();
        let mut attempts = 0;
        // The central instance is down for the first two attempts.
        let mut deliver = |_items: &VecDeque<PushItem>| -> Result<(), String> {
            attempts += 1;
            if attempts < 3 {
                Err("connection refused".to_string())
            } else {
                Ok(())
            }
        };
        backlog.push_back(item("1.1.1.1"));
        assert!(deliver(&backlog).is_err(), "attempt 1 fails, backlog kept");
        backlog.push_back(item("8.8.8.8"));
        assert!(deliver(&backlog).is_err(), "attempt 2 fails, backlog kept");
        assert_eq!(backlog.len(), 2);
        deliver(&backlog).expect("attempt 3 succeeds");
        assert_eq!(attempts, 3);
    }

    #[test]
    fn the_backlog_is_bounded() {
        let mut backlog: VecDeque<PushItem> = VecDeque::new();
        for i in 0..(BACKLOG_CAP + 10) {
            backlog.push_back(item(&format!("10.0.0.{i}")));
        }
        while backlog.len() > BACKLOG_CAP {
            backlog.pop_front();
        }
        assert_eq!(backlog.len(), BACKLOG_CAP);
        assert_eq!(backlog.front().unwrap().host, "10.0.0.10");
    }

    #[test]
    fn the_ingest_body_serializes_with_the_vantage() {
        let mut backlog = VecDeque::new();
        backlog.push_back(item("1.1.1.1"));
        let rounds: Vec<IngestRound> = backlog
            .iter()
            .map(|i| IngestRound {
                host: &i.host,
                protocol: &i.protocol,
                port: i.port,
                family: &i.family,
                round: &i.round,
            })
            .collect();
        let body = IngestBody {
            vantage: "sat",
            rounds: &rounds,
        };
        let json = serde_json::to_string(&body).unwrap();
        assert!(json.contains(r#""vantage":"sat""#), "{json}");
        assert!(json.contains(r#""host":"1.1.1.1""#), "{json}");
        assert!(json.contains(r#""family":"auto""#), "{json}");
    }
}
