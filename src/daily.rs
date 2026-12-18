//! One summary a day through the notification channels: what every target
//! did over the last 24 hours, a line each. It is opt-in, and it goes to
//! every enabled channel whatever its minimum severity, because it is
//! asked for by name rather than being an alarm.

use crate::notify::Notice;
use crate::store::{Store, TargetDay};

/// How many milliseconds a day has, for stepping to the next day.
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyConfig {
    pub enabled: bool,
    /// Local time of day it is sent: hour and minute.
    pub at: (u8, u8),
}

impl Default for DailyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            at: (7, 0),
        }
    }
}

/// When the next summary is due. A restart after today's time waits for
/// tomorrow: nothing is persisted, and no summary is ever sent twice.
#[derive(Debug)]
pub struct Daily {
    config: DailyConfig,
    next_due_ms: i64,
}

impl Daily {
    pub fn new(config: DailyConfig, now_ms: i64) -> Self {
        let next_due_ms = next_due(now_ms, |reference| local_time_on(reference, config.at));
        Self {
            config,
            next_due_ms,
        }
    }

    /// The summary when its time has come; `None` the rest of the day.
    pub fn due(&mut self, now_ms: i64, store: &Store, vantage: &str) -> Option<Notice> {
        if !self.config.enabled || now_ms < self.next_due_ms {
            return None;
        }
        self.next_due_ms = next_due(now_ms, |reference| local_time_on(reference, self.config.at));
        let since_ms = now_ms - DAY_MS;
        match store.day_summary(vantage, since_ms) {
            Ok(days) => Some(summary_notice(days, vantage, now_ms)),
            Err(err) => {
                tracing::warn!("daily summary skipped, the database did not answer: {err}");
                None
            }
        }
    }
}

/// The first moment after `now_ms` at which the daily time comes.
/// `occurrence` gives that time on the day containing its argument.
fn next_due(now_ms: i64, mut occurrence: impl FnMut(i64) -> i64) -> i64 {
    let today = occurrence(now_ms);
    if today > now_ms {
        today
    } else {
        occurrence(now_ms + DAY_MS)
    }
}

/// The epoch millisecond of `at` (local time) on the day that contains
/// `reference_ms`.
fn local_time_on(reference_ms: i64, at: (u8, u8)) -> i64 {
    let seconds = reference_ms.div_euclid(1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r only writes into the tm it is given.
    let broken = unsafe { libc::localtime_r(&seconds, &mut tm) };
    if broken.is_null() {
        return reference_ms;
    }
    tm.tm_hour = i32::from(at.0);
    tm.tm_min = i32::from(at.1);
    tm.tm_sec = 0;
    // Let mktime decide whether daylight saving applied on that date.
    tm.tm_isdst = -1;
    // SAFETY: mktime only reads and normalizes the tm it is given.
    let local = unsafe { libc::mktime(&mut tm) };
    if local == -1 {
        reference_ms
    } else {
        local * 1000
    }
}

/// The notice for one day: the worst severity of the day, so a channel's
/// priority follows what happened, and one line per target.
pub fn summary_notice(days: Vec<TargetDay>, vantage: &str, at_ms: i64) -> Notice {
    let mut worst = crate::analyze::Severity::Info;
    for day in &days {
        if let Some(severity) = day.worst
            && severity > worst
        {
            worst = severity;
        }
    }
    let message = if days.is_empty() {
        "no target stored a round in the last 24 h".to_string()
    } else {
        days.iter().map(line).collect::<Vec<_>>().join("\n")
    };
    Notice {
        severity: worst,
        kind: "daily_summary",
        host: format!("{vantage}, last 24 h"),
        message,
        at_ms,
        unfiltered: true,
    }
}

/// One target's day in one line, counting only what happened.
fn line(day: &TargetDay) -> String {
    let mut name = day.host.clone();
    if day.port > 0 {
        name.push_str(&format!(":{}", day.port));
    }
    if day.family != "auto" {
        name.push_str(&format!(" {}", day.family));
    }
    let mut parts = vec![format!("{name} ({})", day.protocol)];
    if day.rounds == 0 {
        parts.push("no rounds".to_string());
    } else {
        let percent = day.reached as f64 * 100.0 / day.rounds as f64;
        parts.push(format!("reached {:.1}% of {} rounds", percent, day.rounds));
    }
    if let Some(p95_us) = day.p95_us {
        parts.push(format!("p95 {:.1} ms", p95_us as f64 / 1000.0));
    }
    let mut happened = Vec::new();
    for (count, label) in [
        (day.route_changes, "route change"),
        (day.latency_anomalies, "latency anomaly"),
        (day.outages, "outage"),
        (day.probe_failures, "probe failure"),
    ] {
        if count > 0 {
            happened.push(format!(
                "{count} {label}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    if happened.is_empty() {
        parts.push("no events".to_string());
    } else {
        parts.extend(happened);
    }
    format!("{}: {}", parts[0], parts[1..].join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::Severity;

    #[test]
    fn the_next_summary_is_the_first_daily_time_after_now() {
        // 07:00 on the day containing the reference
        let at = |reference: i64| reference - reference.rem_euclid(DAY_MS) + 7 * 3_600_000;
        let hour = |h: i64| h * 3_600_000;
        assert_eq!(next_due(hour(6), at), hour(7), "later today");
        assert_eq!(
            next_due(hour(7), at),
            DAY_MS + hour(7),
            "at the time itself: tomorrow"
        );
        assert_eq!(next_due(hour(23), at), DAY_MS + hour(7));
    }

    #[test]
    fn local_times_land_within_a_day_of_now_whatever_the_zone() {
        let now = 1_760_000_000_000;
        for at in [(0, 0), (7, 0), (23, 59)] {
            let due = next_due(now, |reference| local_time_on(reference, at));
            assert!(due > now && due <= now + 25 * 3_600_000, "{at:?}: {due}");
        }
    }

    #[test]
    fn a_summary_is_due_once_a_day_and_only_when_enabled() {
        let store = Store::open_in_memory().unwrap();
        let now = 1_760_000_000_000;
        let mut off = Daily::new(
            DailyConfig {
                enabled: false,
                at: (7, 0),
            },
            now,
        );
        off.next_due_ms = 0;
        assert!(off.due(now, &store, "desk").is_none(), "disabled");

        let mut on = Daily::new(
            DailyConfig {
                enabled: true,
                at: (7, 0),
            },
            now,
        );
        assert!(
            on.due(now, &store, "desk").is_none(),
            "a fresh start waits for the next daily time"
        );
        on.next_due_ms = 0;
        let notice = on.due(now, &store, "desk").expect("due");
        assert_eq!(notice.kind, "daily_summary");
        assert!(notice.unfiltered, "it is not filtered by severity");
        assert_eq!(notice.message, "no target stored a round in the last 24 h");
        assert!(on.next_due_ms > now, "moved on to the next day");
        assert!(on.due(now, &store, "desk").is_none(), "never twice");
    }

    fn day() -> TargetDay {
        TargetDay {
            host: "one.one.one.one".to_string(),
            protocol: "icmp".to_string(),
            port: 0,
            family: "auto".to_string(),
            rounds: 0,
            reached: 0,
            p95_us: None,
            route_changes: 0,
            latency_anomalies: 0,
            outages: 0,
            probe_failures: 0,
            worst: None,
        }
    }

    /// One line per target, naming the target, its reach, its latency and
    /// only the events that happened.
    #[test]
    fn a_line_says_what_a_target_did() {
        let mut quiet = day();
        quiet.rounds = 2_880;
        quiet.reached = 2_877;
        quiet.p95_us = Some(14_200);
        assert_eq!(
            line(&quiet),
            "one.one.one.one (icmp): reached 99.9% of 2880 rounds, p95 14.2 ms, no events"
        );

        let mut loud = day();
        loud.host = "example.com".to_string();
        loud.protocol = "tcp".to_string();
        loud.port = 443;
        loud.family = "ipv6".to_string();
        loud.rounds = 100;
        loud.reached = 0;
        loud.outages = 1;
        loud.probe_failures = 2;
        assert_eq!(
            line(&loud),
            "example.com:443 ipv6 (tcp): reached 0.0% of 100 rounds, 1 outage, 2 probe failures"
        );

        let mut silent = day();
        silent.rounds = 0;
        assert_eq!(
            line(&silent),
            "one.one.one.one (icmp): no rounds, no events"
        );
    }

    /// The notice carries the worst severity of the day, and goes out
    /// unfiltered: it was asked for, whatever the channels' thresholds.
    #[test]
    fn the_notice_takes_the_worst_severity_of_the_day() {
        let mut warning = day();
        warning.worst = Some(Severity::Warning);
        let mut critical = day();
        critical.worst = Some(Severity::Critical);
        let notice = summary_notice(vec![day(), warning, critical], "desk", 5);
        assert_eq!(notice.severity, Severity::Critical);
        assert!(notice.unfiltered);
        assert_eq!(notice.host, "desk, last 24 h");
        assert_eq!(notice.message.lines().count(), 3);
        assert_eq!(
            summary_notice(Vec::new(), "desk", 5).severity,
            Severity::Info
        );
    }
}
