//! TOML config. The file is the source of truth; the database only mirrors
//! target identity so rounds can reference it.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, anyhow};
use serde::Deserialize;

use crate::analyze::Severity;
use crate::duration;
use crate::probe::{self, ProbeProtocol};
use crate::resolve::AddressFamily;

const DEFAULT_ROUND: Duration = Duration::from_secs(30);
const DEFAULT_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MIN_RETENTION: Duration = Duration::from_secs(60 * 60);

/// The UI bind address. Loopback only: hoptic has no authentication.
pub const DEFAULT_WEB_LISTEN: &str = "127.0.0.1:7700";

/// Loaded config. The license key is redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub data_dir: PathBuf,
    pub retention: Duration,
    pub web: WebConfig,
    pub analyze: AnalyzeConfig,
    pub notify: crate::notify::NotifyConfig,
    /// This instance's name in multi-vantage data; defaults to the
    /// hostname.
    pub vantage: String,
    /// Push completed rounds to a central hoptic.
    pub push: Option<PushConfig>,
    /// Accept rounds from satellite hoptics.
    pub receive: Option<ReceiveConfig>,
    pub bgp: crate::bgp::BgpConfig,
    pub geo: Option<GeoCredentials>,
    pub targets: Vec<TargetConfig>,
}

/// Satellite side of multi-vantage: where to push rounds.
#[derive(Clone, PartialEq, Eq)]
pub struct PushConfig {
    pub url: String,
    pub token: String,
    /// Run traces the central instance asks for, within `allow`.
    pub remote: Option<RemoteConfig>,
}

/// What a satellite will trace when its central instance asks: the path
/// from the satellite toward a host, which is the reverse of what the
/// central can see from its own side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
    pub allow: crate::allowlist::AllowList,
}

/// Central side of multi-vantage: accepting rounds from satellites.
/// `listen` is a listener of its own, separate from the UI, that answers
/// nothing but `/api/ingest` behind `token`. That is what lets it bind
/// beyond loopback while the unauthenticated UI never does.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceiveConfig {
    pub listen: SocketAddr,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebConfig {
    pub listen: SocketAddr,
}

/// Analysis tuning. `consecutive_rounds` is the k in "alert after k
/// consecutive rounds"; 3 means one odd round is never an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzeConfig {
    pub consecutive_rounds: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub struct GeoCredentials {
    pub account_id: String,
    pub license_key: String,
}

impl std::fmt::Debug for GeoCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoCredentials")
            .field("account_id", &self.account_id)
            .field("license_key", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for PushConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushConfig")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for ReceiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveConfig")
            .field("token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("data_dir", &self.data_dir)
            .field("retention", &self.retention)
            .field("web", &self.web)
            .field("analyze", &self.analyze)
            .field("notify", &self.notify)
            .field("vantage", &self.vantage)
            .field("push", &self.push)
            .field("receive", &self.receive)
            .field("bgp", &self.bgp)
            .field("geo", &self.geo)
            .field("targets", &self.targets)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConfig {
    pub host: String,
    pub protocol: ProbeProtocol,
    pub port: u16,
    pub family: AddressFamily,
    pub first_ttl: u8,
    pub max_ttl: u8,
    pub round_duration: Duration,
    pub read_timeout: Option<Duration>,
}

impl Config {
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("hoptic.db")
    }

    pub fn city_db(&self) -> PathBuf {
        self.data_dir.join("GeoLite2-City.mmdb")
    }

    pub fn asn_db(&self) -> PathBuf {
        self.data_dir.join("GeoLite2-ASN.mmdb")
    }
}

impl TargetConfig {
    /// Identity of the tracer thread. A change to any field restarts it.
    pub fn key(&self) -> TargetKey {
        TargetKey {
            host: self.host.clone(),
            protocol: self.protocol,
            port: self.port,
            family: self.family,
            first_ttl: self.first_ttl,
            max_ttl: self.max_ttl,
            round_duration: self.round_duration,
            read_timeout: self.read_timeout,
        }
    }
}

/// What makes two targets the same probe, including settings that are not
/// part of the database identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetKey {
    pub host: String,
    pub protocol: ProbeProtocol,
    pub port: u16,
    pub family: AddressFamily,
    pub first_ttl: u8,
    pub max_ttl: u8,
    pub round_duration: Duration,
    pub read_timeout: Option<Duration>,
}

impl TargetKey {
    /// Database identity. Two keys with the same identity must not probe at
    /// once. The address family is part of it, so one name can be watched
    /// over IPv4 and IPv6 as two targets.
    pub fn identity(&self) -> (String, ProbeProtocol, u16, AddressFamily) {
        (
            self.host.to_ascii_lowercase(),
            self.protocol,
            self.port,
            self.family,
        )
    }
}

pub fn load(path: &Path) -> anyhow::Result<Config> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("could not read config {}", path.display()))?;
    parse(&text).with_context(|| format!("invalid config {}", path.display()))
}

pub fn parse(text: &str) -> anyhow::Result<Config> {
    let file: FileConfig = toml::from_str(text).context("could not parse TOML")?;
    let probe = file.probe.unwrap_or_default();
    let defaults = ProbeDefaults {
        protocol: parse_protocol(probe.protocol.as_deref(), "probe.protocol")?,
        family: parse_family(probe.family.as_deref(), "probe.family")?,
        first_ttl: probe.first_ttl.unwrap_or(1),
        max_ttl: probe.max_ttl.unwrap_or(30),
        round_duration: match probe.round_duration.as_deref() {
            Some(raw) => parse_duration(raw, "probe.round_duration")?,
            None => DEFAULT_ROUND,
        },
        read_timeout: match probe.read_timeout.as_deref() {
            Some(raw) => Some(parse_duration(raw, "probe.read_timeout")?),
            None => None,
        },
    };
    if file.targets.is_empty() {
        anyhow::bail!("config has no [[targets]] entries");
    }
    let mut targets = Vec::with_capacity(file.targets.len());
    for (index, target) in file.targets.into_iter().enumerate() {
        targets.extend(build_target(index, target, &defaults)?);
    }
    check_duplicates(&targets)?;
    let retention = match file.retention.as_deref() {
        Some(raw) => parse_duration(raw, "retention")?,
        None => DEFAULT_RETENTION,
    };
    if retention < MIN_RETENTION {
        anyhow::bail!(
            "retention must be at least 1h, got {}s",
            retention.as_secs()
        );
    }
    let listen = match file.web.as_ref().and_then(|web| web.listen.as_deref()) {
        Some(raw) => parse_listen(raw, "web.listen")?,
        None => parse_listen(DEFAULT_WEB_LISTEN, "web.listen")?,
    };
    let receive = match file.receive {
        Some(receive) if receive.enabled => {
            let listen = match receive.listen.as_deref() {
                Some(raw) => parse_listen(raw, "receive.listen")?,
                None => anyhow::bail!(
                    "receive.listen is required when receiving; it is the address \
                     satellites post their rounds to, like \"0.0.0.0:7701\""
                ),
            };
            let token = require_nonempty(receive.token.trim(), "receive.token")?;
            Some(ReceiveConfig { listen, token })
        }
        _ => None,
    };
    // The UI is unauthenticated, so it never leaves loopback. Satellites
    // reach the separate ingest listener instead, behind its token.
    if !listen.ip().is_loopback() {
        anyhow::bail!(
            "web.listen {listen} is not a loopback address and the UI has no authentication; \
             satellites belong on [receive] listen, which serves only /api/ingest"
        );
    }
    Ok(Config {
        data_dir: match file.data_dir.as_deref() {
            Some(raw) => expand_path(raw),
            None => default_data_dir(),
        },
        retention,
        web: WebConfig { listen },
        analyze: AnalyzeConfig {
            consecutive_rounds: match file.analyze.as_ref().and_then(|a| a.rounds) {
                Some(rounds) => {
                    if rounds == 0 || rounds > 100 {
                        anyhow::bail!("analyze.rounds must be between 1 and 100, got {rounds}");
                    }
                    rounds
                }
                None => 3,
            },
        },
        notify: build_notify(file.notify)?,
        vantage: match file.vantage.as_deref() {
            Some(raw) => validate_vantage(raw)?,
            None => default_vantage(),
        },
        push: match file.push {
            Some(push) => {
                let url = require_nonempty(push.url.trim(), "push.url")?;
                let token = require_nonempty(push.token.trim(), "push.token")?;
                let remote = match push.remote {
                    Some(remote) if remote.enabled => {
                        if remote.allow.is_empty() {
                            anyhow::bail!(
                                "push.remote.allow is required when remote traces are enabled"
                            );
                        }
                        Some(RemoteConfig {
                            allow: crate::allowlist::AllowList::parse(&remote.allow)?,
                        })
                    }
                    _ => None,
                };
                Some(PushConfig { url, token, remote })
            }
            None => None,
        },
        receive,
        bgp: match file.bgp {
            Some(bgp) => crate::bgp::BgpConfig {
                enabled: bgp.enabled.unwrap_or(false),
            },
            None => crate::bgp::BgpConfig::default(),
        },
        geo: match file.geo {
            Some(geo) => Some(build_geo(geo)?),
            None => None,
        },
        targets,
    })
}

fn parse_listen(raw: &str, field: &str) -> anyhow::Result<SocketAddr> {
    SocketAddr::from_str(raw.trim()).map_err(|_| {
        anyhow!("{field} {raw} is not an ip:port address like \"{DEFAULT_WEB_LISTEN}\"")
    })
}

/// The vantage name travels inside the wire identity string, so '|' is
/// off the table, like it is for hostnames.
fn validate_vantage(raw: &str) -> anyhow::Result<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 63 || name.contains('|') || name.contains(char::is_control) {
        anyhow::bail!("vantage must be 1-63 characters without '|' or control characters");
    }
    Ok(name.to_string())
}

fn default_vantage() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .and_then(|host| validate_vantage(&host).ok())
        .unwrap_or_else(|| "local".to_string())
}

fn build_geo(geo: FileGeo) -> anyhow::Result<GeoCredentials> {
    let account_id = require_nonempty(geo.account_id.trim(), "geo.account_id")?;
    let license_key = require_nonempty(geo.license_key.trim(), "geo.license_key")?;
    Ok(GeoCredentials {
        account_id,
        license_key,
    })
}

/// Notification channels. Local desktop popups are on by default and
/// degrade to nothing when no notification daemon is available; the
/// webhook and ntfy channels are opt-in. Changing any of it needs a
/// restart, like the rest of [notify].
fn build_notify(notify: Option<FileNotify>) -> anyhow::Result<crate::notify::NotifyConfig> {
    let mut config = crate::notify::NotifyConfig::default();
    let Some(notify) = notify else {
        return Ok(config);
    };
    if let Some(daily) = &notify.daily {
        config.daily.enabled = daily.enabled.unwrap_or(false);
        if let Some(raw) = daily.at.as_deref() {
            config.daily.at = parse_clock(raw, "notify.daily.at")?;
        }
    }
    if let Some(local) = notify.local {
        if let Some(enabled) = local.enabled {
            config.local.enabled = enabled;
        }
        if let Some(raw) = local.min_severity.as_deref() {
            config.local.min_severity = parse_severity(raw, "notify.local.min_severity")?;
        }
    }
    if let Some(webhook) = notify.webhook {
        config.webhook.enabled = webhook.enabled.unwrap_or_else(|| webhook.url.is_some());
        if let Some(url) = webhook.url.filter(|url| !url.trim().is_empty()) {
            config.webhook.url = url;
        } else if config.webhook.enabled {
            anyhow::bail!("notify.webhook is enabled but has no url");
        }
        config.webhook.bearer_token = webhook.bearer_token;
        if let Some(raw) = webhook.min_severity.as_deref() {
            config.webhook.min_severity = parse_severity(raw, "notify.webhook.min_severity")?;
        }
    }
    if let Some(ntfy) = notify.ntfy {
        config.ntfy.enabled = ntfy.enabled.unwrap_or_else(|| ntfy.topic.is_some());
        if let Some(url) = ntfy.url.filter(|url| !url.trim().is_empty()) {
            config.ntfy.url = url;
        }
        if let Some(topic) = ntfy.topic.filter(|topic| !topic.trim().is_empty()) {
            config.ntfy.topic = topic;
        } else if config.ntfy.enabled {
            anyhow::bail!("notify.ntfy is enabled but has no topic");
        }
        if let Some(raw) = ntfy.min_severity.as_deref() {
            config.ntfy.min_severity = parse_severity(raw, "notify.ntfy.min_severity")?;
        }
    }
    Ok(config)
}

/// `HH:MM`: the local time of day something happens.
fn parse_clock(raw: &str, field: &str) -> anyhow::Result<(u8, u8)> {
    let not_a_time = || anyhow::anyhow!("{field} {raw:?} is not a time of day like \"07:30\"");
    let Some((hour, minute)) = raw.trim().split_once(':') else {
        return Err(not_a_time());
    };
    let hour = hour.trim().parse::<u8>().map_err(|_| not_a_time())?;
    let minute = minute.trim().parse::<u8>().map_err(|_| not_a_time())?;
    if hour > 23 || minute > 59 {
        return Err(not_a_time());
    }
    Ok((hour, minute))
}

fn parse_severity(raw: &str, field: &str) -> anyhow::Result<Severity> {
    Severity::parse(raw)
        .ok_or_else(|| anyhow::anyhow!("{field}: expected info, warning, or critical, got {raw:?}"))
}

fn require_nonempty(value: &str, field: &str) -> anyhow::Result<String> {
    if value.is_empty() {
        anyhow::bail!("{field} is empty");
    }
    Ok(value.to_string())
}

fn build_target(
    index: usize,
    target: FileTarget,
    defaults: &ProbeDefaults,
) -> anyhow::Result<Vec<TargetConfig>> {
    let where_ = format!("targets[{index}]");
    // Hostnames are case-insensitive and the database identity uses the host
    // string verbatim, so the parsed form is normalized once, here.
    let host = target.host.trim().to_ascii_lowercase();
    if host.is_empty() {
        anyhow::bail!("{where_}.host is empty");
    }
    let protocol = match target.protocol.as_deref() {
        Some(raw) => parse_protocol(Some(raw), &format!("{where_}.protocol"))?,
        None => defaults.protocol,
    };
    let port = match (protocol, target.port) {
        (ProbeProtocol::Icmp, Some(_)) => {
            anyhow::bail!("{where_}: icmp has no destination port")
        }
        (_, Some(port)) => port,
        (ProbeProtocol::Icmp, None) => 0,
        (ProbeProtocol::Tcp, None) => probe::DEFAULT_TCP_PORT,
        (ProbeProtocol::Udp, None) => probe::DEFAULT_UDP_PORT,
    };
    let setting = match target.family.as_deref() {
        Some(raw) => parse_family(Some(raw), &format!("{where_}.family"))?,
        None => defaults.family,
    };
    let families = match setting {
        FamilySetting::One(family) => vec![family],
        FamilySetting::Both => vec![AddressFamily::V4, AddressFamily::V6],
    };
    let first_ttl = target.first_ttl.unwrap_or(defaults.first_ttl);
    let max_ttl = target.max_ttl.unwrap_or(defaults.max_ttl);
    if first_ttl < 1 {
        anyhow::bail!("{where_}: first_ttl must be at least 1");
    }
    if max_ttl < first_ttl {
        anyhow::bail!("{where_}: max_ttl {max_ttl} is below first_ttl {first_ttl}");
    }
    if let Ok(addr) = host.parse::<IpAddr>() {
        for family in &families {
            let matches = matches!(
                (*family, addr),
                (AddressFamily::Auto, _)
                    | (AddressFamily::V4, IpAddr::V4(_))
                    | (AddressFamily::V6, IpAddr::V6(_))
            );
            if !matches {
                anyhow::bail!("{where_}: host {host} does not match family {family}");
            }
        }
    }
    let round_duration = match target.round_duration.as_deref() {
        Some(raw) => parse_duration(raw, &format!("{where_}.round_duration"))?,
        None => defaults.round_duration,
    };
    let read_timeout = match target.read_timeout.as_deref() {
        Some(raw) => Some(parse_duration(raw, &format!("{where_}.read_timeout"))?),
        None => defaults.read_timeout,
    };
    Ok(families
        .into_iter()
        .map(|family| TargetConfig {
            host: host.clone(),
            protocol,
            port,
            family,
            first_ttl,
            max_ttl,
            round_duration,
            read_timeout,
        })
        .collect())
}

fn check_duplicates(targets: &[TargetConfig]) -> anyhow::Result<()> {
    for (index, target) in targets.iter().enumerate() {
        let identity = target.key().identity();
        if targets[..index]
            .iter()
            .any(|earlier| earlier.key().identity() == identity)
        {
            anyhow::bail!(
                "duplicate target {} {} port {} family {}",
                target.host,
                target.protocol.as_str(),
                target.port,
                target.family
            );
        }
    }
    Ok(())
}

fn parse_protocol(raw: Option<&str>, field: &str) -> anyhow::Result<ProbeProtocol> {
    match raw {
        None => Ok(ProbeProtocol::Icmp),
        Some(raw) => ProbeProtocol::from_str(raw).map_err(|err| anyhow!("{field}: {err}")),
    }
}

/// The `family` setting as written. `both` turns one entry into two
/// targets, so the name is watched over IPv4 and over IPv6.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FamilySetting {
    One(AddressFamily),
    Both,
}

fn parse_family(raw: Option<&str>, field: &str) -> anyhow::Result<FamilySetting> {
    let Some(raw) = raw else {
        return Ok(FamilySetting::One(AddressFamily::Auto));
    };
    if raw == "both" {
        return Ok(FamilySetting::Both);
    }
    AddressFamily::from_str(raw)
        .map(FamilySetting::One)
        .map_err(|_| {
            anyhow!("{field}: unknown address family {raw:?}; expected auto, ipv4, ipv6, or both")
        })
}

fn parse_duration(raw: &str, field: &str) -> anyhow::Result<Duration> {
    duration::parse(raw).map_err(|err| anyhow!("{field}: {err}"))
}

fn expand_path(raw: &str) -> PathBuf {
    if raw == "~" || raw.starts_with("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let rest = raw.trim_start_matches('~').trim_start_matches('/');
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn default_data_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("hoptic");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/hoptic")
}

struct ProbeDefaults {
    protocol: ProbeProtocol,
    family: FamilySetting,
    first_ttl: u8,
    max_ttl: u8,
    round_duration: Duration,
    read_timeout: Option<Duration>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    data_dir: Option<String>,
    retention: Option<String>,
    /// This instance's name in multi-vantage data (default: hostname).
    vantage: Option<String>,
    push: Option<FilePush>,
    receive: Option<FileReceive>,
    bgp: Option<FileBgp>,
    geo: Option<FileGeo>,
    probe: Option<FileProbe>,
    web: Option<FileWeb>,
    analyze: Option<FileAnalyze>,
    notify: Option<FileNotify>,
    #[serde(default)]
    targets: Vec<FileTarget>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePush {
    url: String,
    token: String,
    remote: Option<FileRemote>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRemote {
    enabled: bool,
    #[serde(default)]
    allow: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBgp {
    enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReceive {
    enabled: bool,
    listen: Option<String>,
    token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileGeo {
    account_id: String,
    license_key: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProbe {
    protocol: Option<String>,
    family: Option<String>,
    first_ttl: Option<u8>,
    max_ttl: Option<u8>,
    round_duration: Option<String>,
    read_timeout: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileWeb {
    listen: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAnalyze {
    rounds: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNotify {
    local: Option<FileNotifyLocal>,
    webhook: Option<FileNotifyWebhook>,
    ntfy: Option<FileNotifyNtfy>,
    daily: Option<FileNotifyDaily>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNotifyDaily {
    enabled: Option<bool>,
    /// Local time of day, `HH:MM`.
    at: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNotifyLocal {
    enabled: Option<bool>,
    min_severity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNotifyWebhook {
    enabled: Option<bool>,
    url: Option<String>,
    bearer_token: Option<String>,
    min_severity: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileNotifyNtfy {
    enabled: Option<bool>,
    url: Option<String>,
    topic: Option<String>,
    min_severity: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileTarget {
    host: String,
    protocol: Option<String>,
    port: Option<u16>,
    family: Option<String>,
    first_ttl: Option<u8>,
    max_ttl: Option<u8>,
    round_duration: Option<String>,
    read_timeout: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let config = parse(include_str!("../config.toml.example")).unwrap();
        assert_eq!(config.targets.len(), 3);
        assert!(config.geo.is_none());
        assert_eq!(config.targets[0].host, "1.1.1.1");
        assert_eq!(config.targets[0].protocol, ProbeProtocol::Icmp);
        assert_eq!(config.targets[0].round_duration, Duration::from_secs(30));
        assert_eq!(config.retention, DEFAULT_RETENTION);
        assert_eq!(
            config.web.listen,
            SocketAddr::from_str(DEFAULT_WEB_LISTEN).unwrap()
        );
    }

    #[test]
    fn web_listen_defaults_to_loopback_and_rejects_other_hosts() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(config.web.listen.ip().is_loopback());

        let config = parse(
            r#"
            [web]
            listen = "127.0.0.2:8123"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert_eq!(config.web.listen.port(), 8123);

        let err = parse(
            r#"
            [web]
            listen = "0.0.0.0:8123"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("loopback"), "{err}");

        let err = parse(
            r#"
            [web]
            listen = "not an address"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("ip:port"), "{err}");
    }

    #[test]
    fn hosts_are_normalized_to_lowercase() {
        let config = parse(
            r#"
            [[targets]]
            host = "  Eva.Fhack.Me "
            "#,
        )
        .unwrap();
        assert_eq!(config.targets[0].host, "eva.fhack.me");
    }

    #[test]
    fn analyze_rounds_default_to_three_and_stay_bounded() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert_eq!(config.analyze.consecutive_rounds, 3);

        let config = parse(
            r#"
            [analyze]
            rounds = 5
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert_eq!(config.analyze.consecutive_rounds, 5);

        for bad in ["0", "101"] {
            assert!(
                parse(&format!(
                    r#"
                    [analyze]
                    rounds = {bad}
                    [[targets]]
                    host = "1.1.1.1"
                    "#
                ))
                .is_err(),
                "rounds = {bad} must be rejected"
            );
        }
    }

    #[test]
    fn vantage_defaults_to_the_hostname_and_survives_debug() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(!config.vantage.is_empty());
        assert!(!config.vantage.contains('|'));

        let config = parse(
            r#"
            vantage = "desk"
            [push]
            url = "http://127.0.0.1:7700"
            token = "shared-secret"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert_eq!(config.vantage, "desk");
        assert_eq!(config.push.as_ref().unwrap().url, "http://127.0.0.1:7700");
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("shared-secret"), "{rendered}");

        assert!(
            parse(
                r#"
            vantage = "bad|name"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_err()
        );
        // a push section without both url and token is rejected
        assert!(
            parse(
                r#"
            [push]
            url = "http://127.0.0.1:7700"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_err()
        );
    }

    #[test]
    fn the_ui_never_leaves_loopback_and_receiving_needs_its_own_listener() {
        // loopback: fine as always
        assert!(
            parse(
                r#"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_ok()
        );

        // a wider UI binding is rejected whether or not this instance receives
        for extra in [
            "",
            "[receive]\nenabled = true\nlisten = \"0.0.0.0:7701\"\ntoken = \"secret\"\n",
        ] {
            let text = format!(
                "[web]\nlisten = \"0.0.0.0:7700\"\n{extra}[[targets]]\nhost = \"1.1.1.1\"\n"
            );
            let err = parse(&text).unwrap_err();
            assert!(err.to_string().contains("loopback"), "{err:#}");
        }

        // receiving on its own listener: the ingest address is kept
        let config = parse(
            r#"
            [receive]
            enabled = true
            listen = "0.0.0.0:7701"
            token = "satellite-secret"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        let receive = config.receive.as_ref().expect("receiving is configured");
        assert_eq!(receive.listen.to_string(), "0.0.0.0:7701");
        assert!(
            config.web.listen.ip().is_loopback(),
            "the UI stays on loopback"
        );
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("satellite-secret"), "{rendered}");

        // enabled without a listener or without a token: rejected
        for section in [
            "[receive]\nenabled = true\n",
            "[receive]\nenabled = true\ntoken = \"secret\"\n",
        ] {
            let text = format!("{section}[[targets]]\nhost = \"1.1.1.1\"\n");
            assert!(parse(&text).is_err(), "{section}");
        }
    }

    #[test]
    fn notify_defaults_to_local_only_and_parses_channels() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(config.notify.local.enabled);
        assert_eq!(config.notify.local.min_severity, Severity::Warning);
        assert!(!config.notify.webhook.enabled);
        assert!(!config.notify.ntfy.enabled);

        let config = parse(
            r#"
            [notify.local]
            min_severity = "info"
            [notify.webhook]
            url = "https://example.org/hook"
            bearer_token = "secret"
            min_severity = "critical"
            [notify.ntfy]
            topic = "hoptic-alerts"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert_eq!(config.notify.local.min_severity, Severity::Info);
        assert!(config.notify.webhook.enabled);
        assert_eq!(config.notify.webhook.url, "https://example.org/hook");
        assert_eq!(config.notify.webhook.min_severity, Severity::Critical);
        assert!(config.notify.ntfy.enabled);
        assert_eq!(config.notify.ntfy.topic, "hoptic-alerts");
        assert_eq!(config.notify.ntfy.url, "https://ntfy.sh");

        // enabled channels need their destination
        for (broken, channel) in [
            ("[notify.webhook]\nenabled = true", "webhook"),
            ("[notify.ntfy]\nenabled = true", "ntfy"),
        ] {
            assert!(
                parse(&format!(
                    r#"
                    {broken}
                    [[targets]]
                    host = "1.1.1.1"
                    "#
                ))
                .is_err(),
                "{channel} without destination must be rejected"
            );
        }
        assert!(
            parse(
                r#"
            [notify.local]
            min_severity = "loud"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_err()
        );
    }

    #[test]
    fn target_overrides_and_tcp_port_default() {
        let config = parse(
            r#"
            [[targets]]
            host = "example.com"
            protocol = "tcp"
            round_duration = "60s"
            "#,
        )
        .unwrap();
        assert_eq!(config.targets[0].protocol, ProbeProtocol::Tcp);
        assert_eq!(config.targets[0].port, 443);
        assert_eq!(config.targets[0].round_duration, Duration::from_secs(60));
    }

    #[test]
    fn rejects_empty_targets_duplicates_and_short_retention() {
        assert!(parse("").is_err());
        assert!(
            parse(
                r#"
            retention = "30m"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_err()
        );
        assert!(
            parse(
                r#"
            [[targets]]
            host = "1.1.1.1"
            [[targets]]
            host = "1.1.1.1"
            "#
            )
            .is_err()
        );
        assert!(
            parse(
                r#"
            [[targets]]
            host = "1.1.1.1"
            port = 80
            "#
            )
            .is_err()
        );
    }

    #[test]
    fn geo_requires_both_credentials_and_debug_redacts_the_key() {
        let err = parse(
            r#"
            [geo]
            account_id = "123"
            license_key = ""
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("license_key"), "{err}");

        let config = parse(
            r#"
            [geo]
            account_id = "123"
            license_key = "secret-key"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("secret-key"), "{rendered}");
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn expands_a_home_relative_data_dir() {
        let config = parse(
            r#"
            data_dir = "~/hoptic-data"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        let home = std::env::var("HOME").unwrap();
        assert_eq!(config.data_dir, PathBuf::from(home).join("hoptic-data"));
    }

    #[test]
    fn a_name_can_be_watched_over_both_address_families() {
        let config = parse(
            r#"
            [probe]
            family = "both"
            [[targets]]
            host = "example.com"
            "#,
        )
        .unwrap();
        assert_eq!(config.targets.len(), 2);
        assert_eq!(config.targets[0].family, AddressFamily::V4);
        assert_eq!(config.targets[1].family, AddressFamily::V6);
        assert_ne!(
            config.targets[0].key().identity(),
            config.targets[1].key().identity(),
            "the two families are distinct targets"
        );

        // explicit families work the same way, one entry each
        let config = parse(
            r#"
            [[targets]]
            host = "example.com"
            family = "ipv4"
            [[targets]]
            host = "example.com"
            family = "ipv6"
            "#,
        )
        .unwrap();
        assert_eq!(config.targets.len(), 2);

        // the same family for the same name twice is still a duplicate
        let err = parse(
            r#"
            [[targets]]
            host = "example.com"
            family = "ipv6"
            [[targets]]
            host = "example.com"
            family = "both"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("duplicate target example.com icmp port 0 family ipv6"),
            "{err}"
        );

        let err = parse(
            r#"
            [[targets]]
            host = "example.com"
            family = "dual"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("ipv4, ipv6, or both"), "{err}");
    }

    /// Remote traces are opt-in and bounded by an allow list of networks.
    #[test]
    fn remote_traces_need_an_allow_list_of_networks() {
        let config = parse(
            r#"
            [push]
            url = "http://central:7701"
            token = "secret"
            [push.remote]
            enabled = true
            allow = ["203.0.113.5", "10.0.0.0/8"]
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        let remote = config.push.unwrap().remote.expect("remote is enabled");
        assert!(remote.allow.permits("10.1.2.3"));
        assert!(!remote.allow.permits("192.0.2.1"));

        // disabled or absent: no remote traces
        for extra in [
            "",
            "[push.remote]
enabled = false
allow = [\"10.0.0.0/8\"]
",
        ] {
            let config = parse(&format!(
                "[push]\nurl = \"http://central:7701\"\ntoken = \"secret\"\n{extra}[[targets]]\nhost = \"1.1.1.1\"\n"
            ))
            .unwrap();
            assert!(config.push.unwrap().remote.is_none());
        }

        // enabled without an allow list, or with a name instead of a network
        for allow in ["", "allow = [\"central\"]\n"] {
            let text = format!(
                "[push]\nurl = \"http://central:7701\"\ntoken = \"secret\"\n[push.remote]\nenabled = true\n{allow}[[targets]]\nhost = \"1.1.1.1\"\n"
            );
            assert!(parse(&text).is_err(), "{text}");
        }
    }

    /// The daily summary is opt-in, at a local time of day.
    #[test]
    fn the_daily_summary_is_opt_in_at_a_local_time() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(!config.notify.daily.enabled);
        assert_eq!(config.notify.daily.at, (7, 0));

        let config = parse(
            r#"
            [notify.daily]
            enabled = true
            at = "08:30"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(config.notify.daily.enabled);
        assert_eq!(config.notify.daily.at, (8, 30));

        for at in ["25:00", "08:60", "8", "0830"] {
            let text = format!("[notify.daily]\nat = \"{at}\"\n[[targets]]\nhost = \"1.1.1.1\"\n");
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.contains("notify.daily.at"), "{at}: {err}");
        }
    }

    /// BGP context is opt-in, since it sends target addresses to RIPE.
    #[test]
    fn bgp_context_is_off_unless_enabled() {
        let config = parse(
            r#"
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(!config.bgp.enabled);

        let config = parse(
            r#"
            [bgp]
            enabled = true
            [[targets]]
            host = "1.1.1.1"
            "#,
        )
        .unwrap();
        assert!(config.bgp.enabled);
    }
}
