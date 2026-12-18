//! Event notifications: local desktop popups (notify-send), a generic
//! JSON webhook, and ntfy topics.
//!
//! All channels share one dispatch thread fed by the writer, so a slow
//! webhook endpoint can never stall round storage. Each channel filters
//! by a minimum severity, because the informational rate-limit events
//! are useful in the feed but would be unbearable as desktop popups.
//! The channel list is fixed at startup: changing it needs a restart.

use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::Duration;

use serde::Serialize;

use crate::analyze::Severity;

/// How many notifications may wait when a channel is slower than the
/// events. Extra notices are dropped; notifications are best-effort.
const CHANNEL_CAPACITY: usize = 64;

/// One event as the notifier receives it.
#[derive(Debug, Clone)]
pub struct Notice {
    pub severity: Severity,
    pub kind: &'static str,
    pub host: String,
    pub message: String,
    pub at_ms: i64,
    /// Sent by every enabled channel, whatever its minimum severity.
    pub unfiltered: bool,
}

/// The configured notification channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyConfig {
    pub local: LocalConfig,
    pub webhook: WebhookConfig,
    pub ntfy: NtfyConfig,
    pub daily: crate::daily::DailyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalConfig {
    /// Local notifications are on by default; without a notification
    /// daemon they degrade to nothing (one warning at startup).
    pub enabled: bool,
    pub min_severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    pub bearer_token: Option<String>,
    pub min_severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfyConfig {
    pub enabled: bool,
    /// Base URL, so self-hosted servers work too.
    pub url: String,
    pub topic: String,
    pub min_severity: Severity,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            local: LocalConfig {
                enabled: true,
                min_severity: Severity::Warning,
            },
            webhook: WebhookConfig {
                enabled: false,
                url: String::new(),
                bearer_token: None,
                min_severity: Severity::Warning,
            },
            ntfy: NtfyConfig {
                enabled: false,
                url: "https://ntfy.sh".to_string(),
                topic: String::new(),
                min_severity: Severity::Warning,
            },
            daily: crate::daily::DailyConfig::default(),
        }
    }
}

impl NotifyConfig {
    /// Whether any channel is configured; used to skip the thread.
    pub fn any_enabled(&self) -> bool {
        self.local.enabled || self.webhook.enabled || self.ntfy.enabled
    }
}

#[derive(Debug, Serialize)]
struct WebhookBody<'a> {
    severity: &'a str,
    kind: &'a str,
    target: &'a str,
    message: &'a str,
    at: i64,
}

/// Start the dispatch thread and return its feed. `None` when every
/// channel is disabled.
pub fn spawn(config: NotifyConfig) -> Option<SyncSender<Notice>> {
    if !config.any_enabled() {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel::<Notice>(CHANNEL_CAPACITY);
    let local_available = config.local.enabled && notify_send_available();
    thread::Builder::new()
        .name("hoptic-notify".to_string())
        .spawn(move || {
            for notice in rx {
                // An unfiltered notice (the daily summary) was asked for by
                // name, so no minimum severity applies to it.
                let wanted = |minimum| notice.unfiltered || notice.severity >= minimum;
                if local_available && wanted(config.local.min_severity) {
                    notify_local(&notice);
                }
                if config.webhook.enabled && wanted(config.webhook.min_severity) {
                    notify_webhook(&config.webhook, &notice);
                }
                if config.ntfy.enabled && wanted(config.ntfy.min_severity) {
                    notify_ntfy(&config.ntfy, &notice);
                }
            }
        })
        .ok()?;
    Some(tx)
}

fn notify_send_available() -> bool {
    match std::process::Command::new("notify-send")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(_) => true,
        Err(err) => {
            tracing::warn!(
                "local notifications are enabled but notify-send is not usable ({err}); \
                 a desktop notification daemon is required"
            );
            false
        }
    }
}

fn notify_local(notice: &Notice) {
    let urgency = match notice.severity {
        Severity::Critical => "critical",
        Severity::Warning => "normal",
        Severity::Info => "low",
    };
    let result = std::process::Command::new("notify-send")
        .arg("--app-name")
        .arg("hoptic")
        .arg("--urgency")
        .arg(urgency)
        .arg(format!("hoptic: {}", notice.host))
        .arg(&notice.message)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if let Err(err) = result {
        tracing::warn!("local notification failed: {err}");
    }
}

fn notify_webhook(config: &WebhookConfig, notice: &Notice) {
    let body = WebhookBody {
        severity: notice.severity.as_str(),
        kind: notice.kind,
        target: &notice.host,
        message: &notice.message,
        at: notice.at_ms,
    };
    let Ok(body) = serde_json::to_string(&body) else {
        return;
    };
    let mut request = ureq::post(&config.url).header("content-type", "application/json");
    if let Some(token) = &config.bearer_token {
        request = request.header("authorization", &format!("Bearer {token}"));
    }
    let result = request
        .config()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .send(body.as_str());
    if let Err(err) = result {
        tracing::warn!("webhook notification failed: {err}");
    }
}

fn notify_ntfy(config: &NtfyConfig, notice: &Notice) {
    let priority = match notice.severity {
        Severity::Critical => "urgent",
        Severity::Warning => "high",
        Severity::Info => "low",
    };
    let url = format!("{}/{}", config.url.trim_end_matches('/'), config.topic);
    let result = ureq::post(&url)
        .header("X-Title", &format!("hoptic: {}", notice.host))
        .header("X-Priority", priority)
        .header("Tags", "globe_with_meridians")
        .config()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .send(notice.message.as_str());
    if let Err(err) = result {
        tracing::warn!("ntfy notification failed: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_enables_only_local_notifications() {
        let config = NotifyConfig::default();
        assert!(config.any_enabled());
        assert!(config.local.enabled);
        assert!(!config.webhook.enabled);
        assert!(!config.ntfy.enabled);
        assert_eq!(config.local.min_severity, Severity::Warning);
        let disabled = NotifyConfig {
            local: LocalConfig {
                enabled: false,
                ..config.local
            },
            ..NotifyConfig::default()
        };
        assert!(!disabled.any_enabled());
    }

    #[test]
    fn severity_ordering_and_parsing() {
        assert!(Severity::Critical > Severity::Warning);
        assert!(Severity::Warning > Severity::Info);
        assert_eq!(Severity::parse("warning"), Some(Severity::Warning));
        assert_eq!(Severity::parse("INFO"), Some(Severity::Info));
        assert_eq!(Severity::parse("loud"), None);
    }
}
