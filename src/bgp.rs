//! BGP context for a route change: did the destination's own announcement
//! move in the global routing table at the time, or did only the path
//! toward it change? The answer comes from RIPE RIS through RIPEstat
//! (https://stat.ripe.net/docs/data_api), on request, off the writer
//! thread, and joins the event feed as an event of its own.

use std::collections::{BTreeSet, HashMap};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::broadcast;

use crate::analyze::{NewEvent, Severity};
use crate::live::{LiveState, split_identity};

/// How far around a route change RIS updates are counted, each way.
const WINDOW_MS: i64 = 15 * 60 * 1000;

/// Minimum spacing between two lookups for one target, so a route that
/// flaps does not turn into a stream of queries.
const MIN_SPACING_MS: i64 = 60 * 1000;

const API: &str = "https://stat.ripe.net/data";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BgpConfig {
    pub enabled: bool,
}

/// Start the lookup thread; `None` unless `[bgp]` is enabled. It watches
/// the event bus for route changes and hands its findings back to the
/// writer, so they reach the feed like any other event.
pub fn spawn(
    config: BgpConfig,
    events: broadcast::Sender<String>,
    live: Arc<Mutex<LiveState>>,
    writer: SyncSender<crate::serve::WriterMsg>,
) {
    if !config.enabled {
        return;
    }
    let mut bus = events.subscribe();
    match thread::Builder::new()
        .name("hoptic-bgp".to_string())
        .spawn(move || run(&mut bus, &live, &writer))
    {
        Ok(_) => tracing::info!("BGP context for route changes is on (RIPE RIS)"),
        Err(err) => tracing::error!("could not start the BGP context thread: {err}"),
    }
}

fn run(
    bus: &mut broadcast::Receiver<String>,
    live: &Mutex<LiveState>,
    writer: &SyncSender<crate::serve::WriterMsg>,
) {
    let mut last_lookup: HashMap<String, i64> = HashMap::new();
    let mut logged = None::<String>;
    loop {
        let Ok(json) = bus.blocking_recv() else {
            return;
        };
        let Ok(message) = serde_json::from_str::<BusMessage>(&json) else {
            continue;
        };
        let Some(event) = message.event else {
            continue;
        };
        if !event.kind.starts_with("route_change") {
            continue;
        }
        let Some(target_id) = event.target_id else {
            continue;
        };
        if last_lookup
            .get(&target_id)
            .is_some_and(|last| event.at_ms - last < MIN_SPACING_MS)
        {
            continue;
        }
        last_lookup.insert(target_id.clone(), event.at_ms);
        let Some((_, host, protocol, port, family)) = split_identity(&target_id) else {
            continue;
        };
        // The address the probes actually used, from the latest round. A
        // name can have several, and resolving it again may pick another.
        let addr = match live
            .lock()
            .ok()
            .and_then(|live| live.probed_addr(&target_id))
        {
            Some(addr) => addr,
            None => continue,
        };
        match lookup(&addr, event.at_ms) {
            Ok(event) => {
                logged = None;
                let _ = writer.send(crate::serve::WriterMsg::Bgp {
                    host,
                    protocol,
                    port,
                    family,
                    event,
                });
            }
            // Logged once per distinct message: RIPEstat being down for a
            // night must not fill the log.
            Err(err) => {
                if logged.as_deref() != Some(err.as_str()) {
                    logged = Some(err.clone());
                    tracing::warn!("no BGP context for {host}: {err}");
                }
            }
        }
    }
}

/// Ask RIS about the destination's announcement around a route change.
fn lookup(addr: &str, at_ms: i64) -> Result<NewEvent, String> {
    let overview: Overview = get("prefix-overview", &[("resource", addr.to_string())])?;
    let prefix = overview
        .resource
        .clone()
        .unwrap_or_else(|| addr.to_string());
    let at_s = at_ms.div_euclid(1000);
    let updates: Updates = get(
        "bgp-updates",
        &[
            ("resource", prefix),
            ("starttime", (at_s - WINDOW_MS / 1000).to_string()),
            ("endtime", (at_s + WINDOW_MS / 1000).to_string()),
        ],
    )?;
    Ok(context(addr, &overview, &updates.updates))
}

/// One RIPEstat data call. Every answer wraps its payload in `data`.
fn get<T: serde::de::DeserializeOwned>(call: &str, params: &[(&str, String)]) -> Result<T, String> {
    let mut query = params
        .iter()
        .map(|(key, value)| format!("{key}={}", crate::push::urlencode(value)))
        .collect::<Vec<_>>();
    // RIPEstat asks clients to name themselves.
    query.push("sourceapp=hoptic".to_string());
    let url = format!("{API}/{call}/data.json?{}", query.join("&"));
    let mut response = ureq::get(&url)
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .call()
        .map_err(|err| format!("{call}: {err}"))?;
    if !response.status().is_success() {
        return Err(format!("{call}: status {}", response.status()));
    }
    serde_json::from_reader::<_, Data<T>>(response.body_mut().as_reader())
        .map(|answer| answer.data)
        .map_err(|err| format!("{call}: unexpected answer: {err}"))
}

/// What RIS says about the destination's own announcement around the
/// route change, as an event.
fn context(addr: &str, overview: &Overview, updates: &[Update]) -> NewEvent {
    if !overview.announced {
        return event(
            format!(
                "BGP: {addr} is not announced in the global table (RIS), so there is no BGP context for this route change"
            ),
            serde_json::json!({ "announced": false }),
        );
    }
    let prefix = overview.resource.as_deref().unwrap_or(addr);
    let origins = describe(
        overview
            .asns
            .iter()
            .map(|origin| (origin.asn, origin.holder.as_str())),
    );
    let announcements = updates.iter().filter(|update| update.kind == "A").count();
    let withdrawals = updates.iter().filter(|update| update.kind == "W").count();
    // The origin of an announcement is the last AS in its path.
    let announced: BTreeSet<i64> = updates
        .iter()
        .filter(|update| update.kind == "A")
        .filter_map(|update| update.attrs.path.last().copied())
        .collect();
    let detail = serde_json::json!({
        "prefix": prefix,
        "origins": overview.asns.iter().map(|origin| origin.asn).collect::<Vec<_>>(),
        "updates": updates.len(),
        "announcements": announcements,
        "withdrawals": withdrawals,
        "announced_origins": announced,
        "window_minutes": WINDOW_MS / 60_000,
    });
    let message = if updates.is_empty() {
        format!(
            "BGP: RIS saw no update for {prefix} ({origins}) within 15 minutes of the route change: \
             the destination's announcement held, so the change is on the path"
        )
    } else {
        let seen = describe(announced.iter().map(|asn| (*asn, "")));
        format!(
            "BGP: RIS saw {} updates for {prefix} within 15 minutes of the route change \
             ({announced_word}, {withdrawn_word}; announced origin {seen}): \
             the destination's own announcement moved, which can reroute every path to it",
            updates.len(),
            announced_word = plural(announcements, "announcement"),
            withdrawn_word = plural(withdrawals, "withdrawal"),
        )
    };
    event(message, detail)
}

fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// `AS13335, holder` entries joined for a sentence. A holder may be empty
/// (RIS updates carry no names), in which case only the number shows.
fn describe<'a>(origins: impl Iterator<Item = (i64, &'a str)>) -> String {
    let parts: Vec<String> = origins
        .map(|(asn, holder)| match holder.trim() {
            "" => format!("AS{asn}"),
            holder => format!("AS{asn}, {holder}"),
        })
        .collect();
    if parts.is_empty() {
        "no origin".to_string()
    } else {
        parts.join("; ")
    }
}

fn event(message: String, detail: serde_json::Value) -> NewEvent {
    NewEvent {
        severity: Severity::Info,
        kind: "bgp_context",
        message,
        detail: Some(detail.to_string()),
    }
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

#[derive(Debug, Default, Deserialize)]
struct Overview {
    #[serde(default)]
    announced: bool,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    asns: Vec<Origin>,
}

#[derive(Debug, Clone, Deserialize)]
struct Origin {
    asn: i64,
    #[serde(default)]
    holder: String,
}

#[derive(Debug, Default, Deserialize)]
struct Updates {
    #[serde(default)]
    updates: Vec<Update>,
}

#[derive(Debug, Deserialize)]
struct Update {
    /// `A` for an announcement, `W` for a withdrawal.
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    attrs: Attrs,
}

#[derive(Debug, Default, Deserialize)]
struct Attrs {
    #[serde(default)]
    path: Vec<i64>,
}

#[derive(Deserialize)]
struct BusMessage {
    event: Option<BusEvent>,
}

#[derive(Deserialize)]
struct BusEvent {
    kind: String,
    target_id: Option<String>,
    at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(kind: &str, path: &[i64]) -> Update {
        Update {
            kind: kind.to_string(),
            attrs: Attrs {
                path: path.to_vec(),
            },
        }
    }

    fn announced(prefix: &str, origins: &[(i64, &str)]) -> Overview {
        Overview {
            announced: true,
            resource: Some(prefix.to_string()),
            asns: origins
                .iter()
                .map(|(asn, holder)| Origin {
                    asn: *asn,
                    holder: holder.to_string(),
                })
                .collect(),
        }
    }

    /// A destination whose announcement held: the route change is on the
    /// path, and the event says so.
    #[test]
    fn a_steady_announcement_points_at_the_path() {
        let event = context(
            "1.1.1.1",
            &announced("1.1.1.0/24", &[(13335, "CLOUDFLARENET - Cloudflare, Inc.")]),
            &[],
        );
        assert_eq!(event.severity, Severity::Info);
        assert_eq!(event.kind, "bgp_context");
        assert_eq!(
            event.message,
            "BGP: RIS saw no update for 1.1.1.0/24 (AS13335, CLOUDFLARENET - Cloudflare, Inc.) \
             within 15 minutes of the route change: the destination's announcement held, \
             so the change is on the path"
        );
        let detail: serde_json::Value =
            serde_json::from_str(event.detail.as_deref().unwrap()).unwrap();
        assert_eq!(detail["prefix"], "1.1.1.0/24");
        assert_eq!(detail["window_minutes"], 15);
    }

    /// Updates for the destination's own prefix mean its announcement
    /// moved, which can reroute every path to it.
    #[test]
    fn updates_for_the_prefix_point_at_the_destination() {
        let updates = [
            update("A", &[202365, 13335]),
            update("A", &[64511]),
            update("W", &[]),
        ];
        let event = context(
            "1.1.1.1",
            &announced("1.1.1.0/24", &[(13335, "CLOUDFLARENET - Cloudflare, Inc.")]),
            &updates,
        );
        assert_eq!(
            event.message,
            "BGP: RIS saw 3 updates for 1.1.1.0/24 within 15 minutes of the route change \
             (2 announcements, 1 withdrawal; announced origin AS13335; AS64511): \
             the destination's own announcement moved, which can reroute every path to it"
        );
        let detail: serde_json::Value =
            serde_json::from_str(event.detail.as_deref().unwrap()).unwrap();
        assert_eq!(
            detail["announced_origins"],
            serde_json::json!([13335, 64511])
        );
    }

    #[test]
    fn an_unannounced_address_has_no_context() {
        let event = context("192.0.2.1", &Overview::default(), &[]);
        assert!(event.message.starts_with("BGP: 192.0.2.1 is not announced"));
    }

    /// The RIPEstat answers as served today.
    #[test]
    fn the_ripestat_answers_are_understood() {
        let overview: Data<Overview> = serde_json::from_str(
            r#"{"data":{"is_less_specific":true,"announced":true,
                "asns":[{"asn":13335,"holder":"CLOUDFLARENET - Cloudflare, Inc."}],
                "related_prefixes":[],"resource":"1.1.1.0/24","type":"prefix"}}"#,
        )
        .unwrap();
        assert!(overview.data.announced);
        assert_eq!(overview.data.resource.as_deref(), Some("1.1.1.0/24"));

        let updates: Data<Updates> = serde_json::from_str(
            r#"{"data":{"resource":"1.1.1.0/24","updates":[
                {"seq":1,"timestamp":"2026-12-11T16:27:22","type":"A",
                 "attrs":{"source_id":"00-194.50.19.4","target_prefix":"1.1.1.0/24",
                          "path":[202365,13335],"community":[]}}],"nr_updates":1}}"#,
        )
        .unwrap();
        assert_eq!(updates.data.updates.len(), 1);
        assert_eq!(updates.data.updates[0].attrs.path, [202365, 13335]);

        let event: BusMessage = serde_json::from_str(
            r#"{"event":{"id":7,"at_ms":5,"severity":"warning","kind":"route_change_ip",
                         "message":"m","target_id":"desk|1.1.1.1|icmp|0|auto"}}"#,
        )
        .unwrap();
        assert_eq!(event.event.unwrap().kind, "route_change_ip");
    }

    /// One real lookup, run by hand: `cargo test -- --ignored`.
    #[test]
    #[ignore = "talks to RIPEstat"]
    fn a_live_lookup_answers() {
        let event = lookup("1.1.1.1", crate::live::now_ms()).expect("RIPEstat answers");
        assert_eq!(event.kind, "bgp_context");
        assert!(event.message.contains("1.1.1."), "{}", event.message);
    }

    /// The thread end to end against the real RIPEstat: a route change on
    /// the bus comes back as a finding for the writer, and other traffic
    /// on the bus is ignored. Run by hand.
    #[test]
    #[ignore = "talks to RIPEstat"]
    fn the_thread_answers_a_route_change() {
        let (events, _) = broadcast::channel(16);
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let live = Arc::new(Mutex::new(LiveState::new("desk")));
        {
            let mut state = live.lock().unwrap();
            let mut info =
                crate::live::TargetInfo::remote("desk", "one.one.one.one", "icmp", 0, "auto");
            info.probed_addr = Some("1.1.1.1".to_string());
            state.set_targets(vec![info]);
        }
        spawn(BgpConfig { enabled: true }, events.clone(), live, tx);
        let change = serde_json::json!({
            "type": "event",
            "event": {
                "id": 1,
                "at_ms": crate::live::now_ms(),
                "severity": "warning",
                "kind": "route_change_ip",
                "message": "the path changed",
                "target_id": "desk|one.one.one.one|icmp|0|auto",
            }
        })
        .to_string();
        let _ = events.send(r#"{"type":"round"}"#.to_string());
        let _ = events.send(change);
        let found = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the finding reaches the writer");
        let crate::serve::WriterMsg::Bgp { host, event, .. } = found else {
            panic!("not a BGP finding: {found:?}");
        };
        assert_eq!(host, "one.one.one.one");
        assert_eq!(event.kind, "bgp_context");
        assert!(
            event.message.contains("1.1.1.0/24"),
            "the prefix of the address the probes used: {}",
            event.message
        );
    }
}
