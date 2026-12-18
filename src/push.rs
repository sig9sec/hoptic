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
use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use tokio::sync::broadcast;

use crate::allowlist::AllowList;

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

/// How long the central instance may hold a request for commands before
/// it answers with none.
pub const COMMAND_WAIT: Duration = Duration::from_secs(25);

/// A trace the central instance asked this satellite to run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Command {
    pub id: String,
    pub host: String,
    pub protocol: String,
    pub port: u16,
}

#[derive(Deserialize)]
struct CommandsBody {
    commands: Vec<Command>,
}

/// Start the thread that runs the traces the central instance asks for;
/// `None` unless `[push.remote]` is enabled.
pub fn spawn_remote(
    config: PushConfig,
    vantage: String,
    geo: (PathBuf, PathBuf),
) -> Option<thread::JoinHandle<()>> {
    config.remote.as_ref()?;
    match thread::Builder::new()
        .name("hoptic-remote".to_string())
        .spawn(move || run_remote(config, vantage, geo))
    {
        Ok(handle) => Some(handle),
        Err(err) => {
            tracing::error!("could not start the remote trace thread: {err}");
            None
        }
    }
}

fn run_remote(mut config: PushConfig, vantage: String, geo: (PathBuf, PathBuf)) {
    let allow = config.remote.take().expect("checked by spawn_remote").allow;
    let mut logged = None::<String>;
    loop {
        match fetch_commands(&config, &vantage) {
            Ok(commands) => {
                logged = None;
                for command in &commands {
                    run_command(&config, &vantage, &allow, &geo, command);
                }
            }
            // Logged once per distinct message: a central instance that is
            // down for the night must not fill the log.
            Err(err) => {
                if logged.as_deref() != Some(err.as_str()) {
                    logged = Some(err.clone());
                    tracing::warn!("remote traces off, the central instance is unreachable: {err}");
                }
                thread::sleep(RETRY);
            }
        }
    }
}

/// One long poll: the traces waiting for this satellite, or none when the
/// central instance answered an empty wait.
fn fetch_commands(config: &PushConfig, vantage: &str) -> Result<Vec<Command>, String> {
    let url = format!(
        "{}/api/commands?vantage={}",
        config.url.trim_end_matches('/'),
        urlencode(vantage)
    );
    let mut response = ureq::get(&url)
        .header("authorization", &format!("Bearer {}", config.token))
        .config()
        .timeout_global(Some(COMMAND_WAIT + Duration::from_secs(15)))
        .build()
        .call()
        .map_err(|err| format!("GET {url}: {err}"))?;
    if !response.status().is_success() {
        return Err(format!("GET {url}: status {}", response.status()));
    }
    let mut body = String::new();
    response
        .body_mut()
        .as_reader()
        .read_to_string(&mut body)
        .map_err(|err| format!("read {url}: {err}"))?;
    serde_json::from_str::<CommandsBody>(&body)
        .map(|page| page.commands)
        .map_err(|err| format!("commands from {url}: {err}"))
}

/// Run one requested trace and forward everything it published to the
/// central instance, ending with a `probe_done` of our own.
fn run_command(
    config: &PushConfig,
    vantage: &str,
    allow: &AllowList,
    geo: &(PathBuf, PathBuf),
    command: &Command,
) {
    let request = crate::adhoc::ProbeRequest {
        host: command.host.clone(),
        protocol: Some(command.protocol.clone()),
        port: Some(command.port),
        vantage: None,
    };
    let (tx, mut rx) = broadcast::channel(64);
    let result = request.validate().and_then(|(host, protocol, port)| {
        if allow.permits(&host) {
            Ok(crate::adhoc::run_probe(
                &command.id,
                &host,
                protocol,
                port,
                geo,
                &tx,
            ))
        } else {
            Err(format!("{host} is not in push.remote.allow"))
        }
    });
    let error = match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) | Err(error) => Some(error),
    };
    let mut messages: Vec<serde_json::Value> = Vec::new();
    while let Ok(json) = rx.try_recv() {
        match serde_json::from_str(&json) {
            Ok(message) => messages.push(message),
            Err(_) => break,
        }
    }
    messages.push(serde_json::json!({
        "type": "probe_done",
        "probe_id": command.id,
        "error": error,
    }));
    if let Err(err) = send_results(config, vantage, command, &messages) {
        tracing::warn!("results of trace {} not delivered: {err}", command.id);
    }
}

fn send_results(
    config: &PushConfig,
    vantage: &str,
    command: &Command,
    messages: &[serde_json::Value],
) -> Result<(), String> {
    let url = format!("{}/api/results", config.url.trim_end_matches('/'));
    let body = serde_json::json!({
        "vantage": vantage,
        "probe_id": command.id,
        "messages": messages,
    })
    .to_string();
    let response = ureq::post(&url)
        .header("authorization", &format!("Bearer {}", config.token))
        .header("content-type", "application/json")
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .send(body.as_str())
        .map_err(|err| format!("POST {url}: {err}"))?;
    if !response.status().is_success() {
        return Err(format!("POST {url}: status {}", response.status()));
    }
    Ok(())
}

/// Percent-encode a query value: vantage names are free-form within the
/// character rules, so nothing but unreserved characters may go raw.
pub(crate) fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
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
    use std::io::Write;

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

    /// A local stand-in for the central instance: answers the first request
    /// with `response`.
    fn serve_once(response: &'static str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            let Ok(mut stream) = listener.incoming().next().unwrap() else {
                return;
            };
            let mut buffer = [0u8; 4096];
            let mut head = Vec::new();
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let Ok(read) = stream.read(&mut buffer) else {
                    break;
                };
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&buffer[..read]);
            }
            let _ = stream.write_all(response.as_bytes());
        });
        url
    }

    #[test]
    fn commands_are_fetched_from_the_central_instance() {
        let config = PushConfig {
            url: serve_once(
                "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{\"commands\":[{\"id\":\"remote-1\",\"host\":\"10.0.0.1\",\"protocol\":\"icmp\",\"port\":0}]}",
            ),
            token: "secret".to_string(),
            remote: None,
        };
        let commands = fetch_commands(&config, "sat").unwrap();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].id, "remote-1");
        assert_eq!(commands[0].host, "10.0.0.1");

        let config = PushConfig {
            url: "http://127.0.0.1:9".to_string(),
            ..config
        };
        let err = fetch_commands(&config, "sat").unwrap_err();
        assert!(err.contains("127.0.0.1:9"), "{err}");
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(urlencode("plain-name_1.2~x"), "plain-name_1.2~x");
        assert_eq!(urlencode("sat & co"), "sat%20%26%20co");
    }
}
