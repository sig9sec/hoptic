//! SQLite history.
//!
//! `hops` is one sample per round and ttl, never a running total. `agg_hourly`
//! is the only cumulative table, keyed by hop IP. A timeout is attributed to
//! an IP only when every reply at that ttl in the same hour came from that
//! IP. Loss for a row is `timeouts / (samples + timeouts)`.
//!
//! An hour is rolled up exactly once (`rolled_hours` marks it done, in the
//! same transaction). Retention deletes raw rounds with a millisecond cutoff
//! that can fall inside an hour, so recomputing a rolled hour from whatever
//! rounds remain would silently drop the rest from the aggregates.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};

use crate::enrich::HopEnrichment;
use crate::probe::{HopSample, ProbeProtocol, RoundData, RoundReason};

const HOUR_MS: i64 = 3_600_000;

pub struct Store {
    conn: Connection,
}

/// One completed round, already enriched, ready to store.
pub struct CompletedRound {
    /// Vantage this round was measured from: local probes use the local
    /// name, ingested rounds carry the satellite's.
    pub vantage: String,
    pub host: String,
    pub protocol: ProbeProtocol,
    pub port: u16,
    pub probed_addr: IpAddr,
    pub completed_at: SystemTime,
    pub duration: Duration,
    pub round: RoundData,
    pub enrichment: Vec<HopEnrichment>,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg(test)]
struct StoredHop {
    pub ttl: u8,
    pub addr: Option<String>,
    pub reply: Option<String>,
    pub destination: bool,
    pub rtt_us: Option<i64>,
    pub hostname: Option<String>,
    pub asn: Option<i64>,
    pub country: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HourlyAgg {
    pub addr: String,
    pub samples: i64,
    pub timeouts: i64,
    pub p50_us: Option<i64>,
    pub p95_us: Option<i64>,
    pub p99_us: Option<i64>,
    pub jitter_us: Option<i64>,
}

/// One run of an unchanged route, for the history strip.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RouteRun {
    pub hash: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub rounds: u32,
    pub hop_count: u8,
}

/// One hourly aggregate of one hop address, for the long-term charts.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HopSeriesPoint {
    pub addr: String,
    pub hour_ms: i64,
    pub samples: i64,
    pub timeouts: i64,
    pub p50_us: Option<i64>,
    pub p95_us: Option<i64>,
    pub p99_us: Option<i64>,
    pub jitter_us: Option<i64>,
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("could not create {}", parent.display()))?;
        }
        let conn =
            Connection::open(path).with_context(|| format!("could not open {}", path.display()))?;
        let store = Self { conn };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    /// A read-only connection for the web layer. WAL mode allows readers
    /// alongside the writer thread; queries see committed rounds only.
    /// Migrations are the writer's job, so this fails on a missing schema
    /// but not on an empty one: a fresh install has tables and no rounds.
    pub fn open_readonly(path: &Path) -> anyhow::Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("could not open {} read-only", path.display()))?;
        let store = Self { conn };
        store
            .conn
            .prepare("SELECT id FROM rounds")
            .context("database has no hoptic schema")?;
        Ok(store)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure()?;
        store.migrate()?;
        Ok(store)
    }

    pub fn round_count(&self) -> anyhow::Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM rounds", [], |row| row.get(0))
            .context("count rounds")
    }

    /// Resolve a (vantage, host, protocol, port) identity to its database
    /// row, if any rounds exist for it.
    fn target_id(
        &self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
    ) -> anyhow::Result<Option<i64>> {
        self.conn
            .query_row(
                "SELECT id FROM targets
                 WHERE vantage = ?1 AND host = ?2 AND protocol = ?3 AND port = ?4",
                params![vantage, host, protocol, port],
                |row| row.get(0),
            )
            .optional()
            .context("find target")
    }

    /// Claim the pre-multi-vantage rows for this instance's vantage name
    /// (the v3 migration stores them under an empty name).
    pub fn set_local_vantage(&mut self, name: &str) -> anyhow::Result<()> {
        let count = self.conn.execute(
            "UPDATE targets SET vantage = ?1 WHERE vantage = ''",
            params![name],
        )?;
        if count > 0 {
            tracing::info!(count, vantage = %name, "claimed pre-multi-vantage targets");
        }
        Ok(())
    }

    /// Identities this database knows about that were not measured by the
    /// local vantage: the satellite targets a central instance shows.
    pub fn remote_targets(
        &self,
        local: &str,
    ) -> anyhow::Result<Vec<(String, String, String, u16)>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT vantage, host, protocol, port FROM targets
             WHERE vantage != ?1 ORDER BY vantage, host",
        )?;
        let rows = stmt
            .query_map(params![local], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()
            .context("load remote targets")?;
        Ok(rows)
    }

    /// The most recent rounds for a target identity, oldest first, with the
    /// enrichment that was snapshotted onto each hop. Hydrates the live
    /// view after a restart. An identity with no stored rounds is empty.
    pub fn recent_rounds(
        &self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
        limit: usize,
    ) -> anyhow::Result<Vec<crate::live::LiveRound>> {
        self.rounds_before(vantage, host, protocol, port, None, limit)
    }

    /// Rounds completed at or before `before_ms` (None means now), for the
    /// replay view.
    pub fn rounds_before(
        &self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
        before_ms: Option<i64>,
        limit: usize,
    ) -> anyhow::Result<Vec<crate::live::LiveRound>> {
        let target_id = self.target_id(vantage, host, protocol, port)?;
        let Some(target_id) = target_id else {
            return Ok(Vec::new());
        };
        let mut ids_stmt = self.conn.prepare(
            "SELECT id FROM rounds
             WHERE target_id = ?1 AND completed_at <= COALESCE(?2, 9223372036854775807)
             ORDER BY id DESC LIMIT ?3",
        )?;
        let ids: Vec<i64> = ids_stmt
            .query_map(
                params![
                    target_id,
                    before_ms,
                    i64::try_from(limit).unwrap_or(i64::MAX)
                ],
                |row| row.get(0),
            )?
            .collect::<Result<Vec<_>, _>>()
            .context("load recent rounds")?;
        drop(ids_stmt);

        let mut rounds = self.conn.prepare(
            "SELECT probed_addr, completed_at, duration_ms, reason
             FROM rounds WHERE id = ?1",
        )?;
        let mut hops = self.conn.prepare(
            "SELECT ttl, addr, reply_kind, destination, rtt_us,
                    hostname, asn, asn_org, latitude, longitude, city, country
             FROM hops WHERE round_id = ?1 ORDER BY ttl",
        )?;
        let mut result = Vec::with_capacity(ids.len());
        for id in ids.iter().rev() {
            let (probed_addr, completed_at, duration_ms, reason): (String, i64, i64, String) =
                rounds
                    .query_row(params![id], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })
                    .context("load round header")?;
            let hop_rows = hops
                .query_map(params![id], |row| {
                    let asn: Option<i64> = row.get(6)?;
                    Ok(crate::live::LiveHop {
                        ttl: row.get::<_, i64>(0)? as u8,
                        addr: row.get(1)?,
                        reply: row.get(2)?,
                        destination: row.get::<_, i64>(3)? != 0,
                        rtt_us: row.get(4)?,
                        hostname: row.get(5)?,
                        asn: asn.and_then(|asn| u32::try_from(asn).ok()),
                        asn_org: row.get(7)?,
                        latitude: row.get(8)?,
                        longitude: row.get(9)?,
                        city: row.get(10)?,
                        country: row.get(11)?,
                    })
                })
                .context("prepare hop read")?
                .collect::<Result<Vec<_>, _>>()
                .context("load hops")?;
            result.push(crate::live::LiveRound {
                completed_at_ms: completed_at,
                duration_ms,
                target_found: reason == "target_found",
                reason,
                probed_addr,
                hops: hop_rows,
            });
        }
        Ok(result)
    }

    #[cfg(test)]
    fn hop_count(&self) -> anyhow::Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM hops", [], |row| row.get(0))
            .context("count hops")
    }

    /// Store an analysis event. The target identity is resolved to its
    /// database row, like rounds are.
    pub fn insert_event(
        &mut self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
        event: &crate::analyze::NewEvent,
        at_ms: i64,
    ) -> anyhow::Result<i64> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO targets (vantage, host, protocol, port) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (vantage, host, protocol, port) DO NOTHING",
            params![vantage, host, protocol, port],
        )?;
        let target_id: i64 = tx.query_row(
            "SELECT id FROM targets
             WHERE vantage = ?1 AND host = ?2 AND protocol = ?3 AND port = ?4",
            params![vantage, host, protocol, port],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO events (target_id, at, severity, kind, message, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                target_id,
                at_ms,
                event.severity.as_str(),
                event.kind,
                event.message,
                event.detail,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Recent events, newest first, with the target identity attached so
    /// the feed can label rows after a restart.
    pub fn recent_events(&self, limit: usize) -> anyhow::Result<Vec<crate::live::EventInfo>> {
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.at, e.severity, e.kind, e.message, e.detail,
                    t.vantage, t.host, t.protocol, t.port
             FROM events e LEFT JOIN targets t ON t.id = e.target_id
             ORDER BY e.id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![i64::try_from(limit).unwrap_or(i64::MAX)], |row| {
            let row_vantage: Option<String> = row.get(6)?;
            let host: Option<String> = row.get(7)?;
            let protocol: Option<String> = row.get(8)?;
            let port: Option<u16> = row.get(9)?;
            Ok(crate::live::EventInfo {
                id: row.get(0)?,
                at_ms: row.get(1)?,
                severity: row.get(2)?,
                kind: row.get(3)?,
                message: row.get(4)?,
                detail: row.get(5)?,
                target_id: match (row_vantage, host, protocol, port) {
                    (Some(row_vantage), Some(host), Some(protocol), Some(port)) => {
                        Some(crate::live::identity(&row_vantage, &host, &protocol, port))
                    }
                    _ => None,
                },
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().context("load events")
    }

    /// Consecutive runs of the same route, newest last: the material for
    /// the route history strip. A recurring path appears as separate runs.
    pub fn route_runs(
        &self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
        limit_rounds: usize,
    ) -> anyhow::Result<Vec<RouteRun>> {
        let target_id = self.target_id(vantage, host, protocol, port)?;
        let Some(target_id) = target_id else {
            return Ok(Vec::new());
        };
        let mut stmt = self.conn.prepare(
            "SELECT completed_at, route_hash, hop_count FROM rounds
             WHERE target_id = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let mut rows: Vec<(i64, String, i64)> = stmt
            .query_map(
                params![target_id, i64::try_from(limit_rounds).unwrap_or(i64::MAX)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?
            .collect::<Result<Vec<_>, _>>()
            .context("load routes")?;
        rows.reverse();
        let mut runs: Vec<RouteRun> = Vec::new();
        for (at, hash, hop_count) in rows {
            match runs.last_mut() {
                Some(run) if run.hash == hash => {
                    run.end_ms = at;
                    run.rounds += 1;
                }
                _ => runs.push(RouteRun {
                    hash,
                    start_ms: at,
                    end_ms: at,
                    rounds: 1,
                    hop_count: hop_count.min(u8::MAX as i64) as u8,
                }),
            }
        }
        Ok(runs)
    }

    /// Hourly per-hop aggregates for the long-term charts, oldest first.
    pub fn hop_series(
        &self,
        vantage: &str,
        host: &str,
        protocol: &str,
        port: u16,
        since_ms: i64,
    ) -> anyhow::Result<Vec<HopSeriesPoint>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.addr, a.hour, a.samples, a.timeouts, a.p50_us, a.p95_us, a.p99_us, a.jitter_us
             FROM agg_hourly a
             JOIN targets t ON t.id = a.target_id
             WHERE t.vantage = ?1 AND t.host = ?2 AND t.protocol = ?3 AND t.port = ?4 AND a.hour >= ?5
             ORDER BY a.addr, a.hour",
        )?;
        let rows = stmt
            .query_map(params![vantage, host, protocol, port, since_ms], |row| {
                Ok(HopSeriesPoint {
                    addr: row.get(0)?,
                    hour_ms: row.get(1)?,
                    samples: row.get(2)?,
                    timeouts: row.get(3)?,
                    p50_us: row.get(4)?,
                    p95_us: row.get(5)?,
                    p99_us: row.get(6)?,
                    jitter_us: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()
            .context("load hop series")?;
        Ok(rows)
    }

    pub fn insert_round(&mut self, round: &CompletedRound) -> anyhow::Result<i64> {
        let tx = self.conn.transaction()?;
        let id = insert_round(&tx, round)?;
        tx.commit()?;
        Ok(id)
    }

    #[cfg(test)]
    fn hops_for_round(&self, round_id: i64) -> anyhow::Result<Vec<StoredHop>> {
        let mut stmt = self.conn.prepare(
            "SELECT ttl, addr, reply_kind, destination, rtt_us, hostname, asn, country
             FROM hops WHERE round_id = ?1 ORDER BY ttl",
        )?;
        let rows = stmt.query_map(params![round_id], |row| {
            Ok(StoredHop {
                ttl: row.get::<_, i64>(0)? as u8,
                addr: row.get(1)?,
                reply: row.get(2)?,
                destination: row.get::<_, i64>(3)? != 0,
                rtt_us: row.get(4)?,
                hostname: row.get(5)?,
                asn: row.get(6)?,
                country: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().context("read hops")
    }

    #[cfg(test)]
    fn route_hash_of(&self, round_id: i64) -> anyhow::Result<String> {
        self.conn
            .query_row(
                "SELECT route_hash FROM rounds WHERE id = ?1",
                params![round_id],
                |row| row.get(0),
            )
            .context("read route hash")
    }

    #[cfg(test)]
    fn asn_hash_of(&self, round_id: i64) -> anyhow::Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT asn_hash FROM rounds WHERE id = ?1",
                params![round_id],
                |row| row.get(0),
            )
            .context("read asn hash")
    }

    #[cfg(test)]
    fn hourly(&self, addr: &str) -> anyhow::Result<Vec<HourlyAgg>> {
        let mut stmt = self.conn.prepare(
            "SELECT addr, samples, timeouts, p50_us, p95_us, p99_us, jitter_us
             FROM agg_hourly WHERE addr = ?1 ORDER BY hour",
        )?;
        let rows = stmt.query_map(params![addr], |row| {
            Ok(HourlyAgg {
                addr: row.get(0)?,
                samples: row.get(1)?,
                timeouts: row.get(2)?,
                p50_us: row.get(3)?,
                p95_us: row.get(4)?,
                p99_us: row.get(5)?,
                jitter_us: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .context("read hourly aggregates")
    }

    /// Roll completed hours into `agg_hourly`, then delete raw rounds and
    /// events older than `retention`. Aggregates are not deleted.
    pub fn maintain(&mut self, now_ms: i64, retention: Duration) -> anyhow::Result<()> {
        let tx = self.conn.transaction()?;
        rollup_completed(&tx, now_ms)?;
        let retention_ms = i64::try_from(retention.as_millis()).unwrap_or(i64::MAX);
        let cutoff = now_ms.saturating_sub(retention_ms);
        tx.execute(
            "DELETE FROM rounds WHERE completed_at < ?1",
            params![cutoff],
        )?;
        tx.execute("DELETE FROM events WHERE at < ?1", params![cutoff])?;
        tx.commit()?;
        Ok(())
    }

    fn configure(&self) -> anyhow::Result<()> {
        self.conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;",
        )?;
        Ok(())
    }

    fn migrate(&self) -> anyhow::Result<()> {
        let exists: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !exists {
            self.conn.execute_batch(SCHEMA).context("create schema")?;
            return Ok(());
        }
        let mut version: i64 =
            self.conn
                .query_row("SELECT version FROM schema_migrations", [], |row| {
                    row.get(0)
                })?;
        for (from, to, migration) in MIGRATIONS {
            if version == *from {
                self.conn
                    .execute_batch(migration)
                    .with_context(|| format!("migrate database from version {from} to {to}"))?;
                tracing::info!("database migrated to schema version {to}");
                version = *to;
            }
        }
        let version: i64 =
            self.conn
                .query_row("SELECT version FROM schema_migrations", [], |row| {
                    row.get(0)
                })?;
        if version != SCHEMA_VERSION {
            anyhow::bail!("unsupported database schema version {version}");
        }
        Ok(())
    }
}

fn insert_round(tx: &Transaction<'_>, round: &CompletedRound) -> anyhow::Result<i64> {
    if round.enrichment.len() != round.round.hops.len() {
        anyhow::bail!(
            "enrichment has {} rows for {} hops",
            round.enrichment.len(),
            round.round.hops.len()
        );
    }
    tx.execute(
        "INSERT INTO targets (vantage, host, protocol, port) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (vantage, host, protocol, port) DO NOTHING",
        params![
            round.vantage,
            round.host,
            round.protocol.as_str(),
            round.port
        ],
    )?;
    let target_id: i64 = tx.query_row(
        "SELECT id FROM targets
         WHERE vantage = ?1 AND host = ?2 AND protocol = ?3 AND port = ?4",
        params![
            round.vantage,
            round.host,
            round.protocol.as_str(),
            round.port
        ],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO rounds (
            target_id, probed_addr, completed_at, duration_ms, reason, hop_count, route_hash, asn_hash
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            target_id,
            round.probed_addr.to_string(),
            unix_ms(round.completed_at),
            i64::try_from(round.duration.as_millis()).unwrap_or(i64::MAX),
            round.round.reason.as_str(),
            round.round.hops.len() as i64,
            route_hash(&round.round.hops),
            asn_hash(&round.enrichment),
        ],
    )?;
    let round_id = tx.last_insert_rowid();
    for (hop, enrichment) in round.round.hops.iter().zip(&round.enrichment) {
        tx.execute(
            "INSERT INTO hops (
                round_id, ttl, addr, reply_kind, destination, rtt_us,
                hostname, asn, asn_org, latitude, longitude, city, country
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                round_id,
                hop.ttl,
                hop.addr.map(|addr| addr.to_string()),
                hop.reply.map(|kind| kind.as_str()),
                i64::from(hop.destination),
                hop.rtt.map(duration_us),
                enrichment.hostname,
                enrichment.asn.map(i64::from),
                enrichment.asn_org,
                enrichment.latitude,
                enrichment.longitude,
                enrichment.city,
                enrichment.country,
            ],
        )?;
    }
    Ok(round_id)
}

/// An hour is rolled up exactly once. Retention deletes raw rounds with a
/// millisecond cutoff, so the cutoff can fall inside an hour and leave only
/// part of it behind; recomputing such an hour would silently drop the
/// deleted rounds from aggregates that are supposed to live forever. The
/// `rolled_hours` marker is written in the same transaction as the
/// aggregates, so an hour is either fully counted or not yet touched.
fn rollup_completed(tx: &Transaction<'_>, now_ms: i64) -> anyhow::Result<()> {
    let current_hour = hour_start(now_ms);
    let mut stmt = tx.prepare(
        "SELECT DISTINCT r.target_id, (r.completed_at / ?1) * ?1
         FROM rounds r
         WHERE r.completed_at < ?2
           AND NOT EXISTS (
               SELECT 1 FROM rolled_hours m
               WHERE m.target_id = r.target_id
                 AND m.hour = (r.completed_at / ?1) * ?1
           )",
    )?;
    let hours: Vec<(i64, i64)> = stmt
        .query_map(params![HOUR_MS, current_hour], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    for (target_id, hour) in hours {
        let observations = load_observations(tx, target_id, hour)?;
        let rows = rollup_hour(&observations);
        tx.execute(
            "DELETE FROM agg_hourly WHERE target_id = ?1 AND hour = ?2",
            params![target_id, hour],
        )?;
        for row in rows {
            tx.execute(
                "INSERT INTO agg_hourly (
                    target_id, addr, hour, samples, timeouts, p50_us, p95_us, p99_us, jitter_us
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    target_id,
                    row.addr,
                    hour,
                    row.samples,
                    row.timeouts,
                    row.p50_us,
                    row.p95_us,
                    row.p99_us,
                    row.jitter_us,
                ],
            )?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO rolled_hours (target_id, hour) VALUES (?1, ?2)",
            params![target_id, hour],
        )?;
    }
    Ok(())
}

fn load_observations(
    tx: &Transaction<'_>,
    target_id: i64,
    hour: i64,
) -> anyhow::Result<Vec<Observation>> {
    let mut stmt = tx.prepare(
        "SELECT r.id, r.completed_at, h.ttl, h.addr, h.rtt_us
         FROM rounds r
         JOIN hops h ON h.round_id = r.id
         WHERE r.target_id = ?1 AND r.completed_at >= ?2 AND r.completed_at < ?3
         ORDER BY r.completed_at, r.id, h.ttl",
    )?;
    let rows = stmt.query_map(params![target_id, hour, hour + HOUR_MS], |row| {
        Ok(Observation {
            round_id: row.get(0)?,
            completed_at: row.get(1)?,
            ttl: row.get::<_, i64>(2)? as u8,
            addr: row.get(3)?,
            rtt_us: row.get(4)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().context("load hour")
}

struct Observation {
    round_id: i64,
    completed_at: i64,
    ttl: u8,
    addr: Option<String>,
    rtt_us: Option<i64>,
}

/// Group an hour's samples by hop IP.
///
/// A timeout counts against an IP only when every reply at that ttl agrees on
/// the address. A ttl that answered from two addresses, or never answered,
/// leaves its timeouts unattributed.
fn rollup_hour(observations: &[Observation]) -> Vec<HourlyAgg> {
    let mut by_ttl: HashMap<u8, Vec<&Observation>> = HashMap::new();
    for observation in observations {
        by_ttl.entry(observation.ttl).or_default().push(observation);
    }
    let mut timeouts: HashMap<String, i64> = HashMap::new();
    for group in by_ttl.values() {
        let mut replies = group.iter().filter_map(|item| item.addr.as_deref());
        let Some(first) = replies.next() else {
            continue;
        };
        if replies.any(|addr| addr != first) {
            continue;
        }
        let lost = group.iter().filter(|item| item.addr.is_none()).count() as i64;
        if lost > 0 {
            *timeouts.entry(first.to_string()).or_default() += lost;
        }
    }

    let mut samples: HashMap<String, Vec<&Observation>> = HashMap::new();
    for observation in observations {
        if let Some(addr) = &observation.addr {
            samples.entry(addr.clone()).or_default().push(observation);
        }
    }
    let mut addrs: Vec<String> = samples.keys().cloned().collect();
    addrs.extend(timeouts.keys().cloned());
    addrs.sort();
    addrs.dedup();

    addrs
        .into_iter()
        .map(|addr| {
            let empty = Vec::new();
            let replies = samples.get(&addr).unwrap_or(&empty);
            let mut rtts: Vec<i64> = replies.iter().filter_map(|item| item.rtt_us).collect();
            rtts.sort_unstable();
            let mut ordered = replies.clone();
            ordered.sort_by_key(|item| (item.completed_at, item.round_id, item.ttl));
            let timed: Vec<i64> = ordered.iter().filter_map(|item| item.rtt_us).collect();
            HourlyAgg {
                timeouts: timeouts.get(&addr).copied().unwrap_or(0),
                addr,
                samples: replies.len() as i64,
                p50_us: percentile(&rtts, 0.50),
                p95_us: percentile(&rtts, 0.95),
                p99_us: percentile(&rtts, 0.99),
                jitter_us: mean_abs_diff(&timed),
            }
        })
        .collect()
}

/// Nearest-rank percentile. `p` is in `0.0..=1.0`.
pub fn percentile(sorted: &[i64], p: f64) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    let index = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[index])
}

fn mean_abs_diff(values: &[i64]) -> Option<i64> {
    if values.len() < 2 {
        return None;
    }
    let sum: i64 = values
        .windows(2)
        .map(|pair| (pair[1] - pair[0]).abs())
        .sum();
    Some(sum / (values.len() - 1) as i64)
}

pub fn hour_start(ms: i64) -> i64 {
    ms.div_euclid(HOUR_MS) * HOUR_MS
}

pub fn route_key(hops: &[HopSample]) -> String {
    hops.iter()
        .map(|hop| match hop.addr {
            Some(addr) => addr.to_string(),
            None => "*".to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub fn route_hash(hops: &[HopSample]) -> String {
    sha256_hex(route_key(hops).as_bytes())
}

pub fn asn_hash(enrichment: &[HopEnrichment]) -> Option<String> {
    if enrichment.iter().all(|item| item.asn.is_none()) {
        return None;
    }
    let key = enrichment
        .iter()
        .map(|item| match item.asn {
            Some(asn) => asn.to_string(),
            None => "*".to_string(),
        })
        .collect::<Vec<_>>()
        .join(",");
    Some(sha256_hex(key.as_bytes()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unix_ms(time: SystemTime) -> i64 {
    i64::try_from(
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

fn duration_us(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

impl RoundReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetFound => "target_found",
            Self::TimeLimitExceeded => "time_limit",
        }
    }
}

const SCHEMA: &str = "
CREATE TABLE schema_migrations (
    version INTEGER NOT NULL
);
INSERT INTO schema_migrations (version) VALUES (3);

CREATE TABLE targets (
    id INTEGER PRIMARY KEY,
    vantage TEXT NOT NULL,
    host TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    UNIQUE (vantage, host, protocol, port)
);

CREATE TABLE rounds (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id),
    probed_addr TEXT NOT NULL,
    completed_at INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    reason TEXT NOT NULL,
    hop_count INTEGER NOT NULL,
    route_hash TEXT NOT NULL,
    asn_hash TEXT
);
CREATE INDEX idx_rounds_target_time ON rounds (target_id, completed_at);

CREATE TABLE hops (
    id INTEGER PRIMARY KEY,
    round_id INTEGER NOT NULL REFERENCES rounds(id) ON DELETE CASCADE,
    ttl INTEGER NOT NULL,
    addr TEXT,
    reply_kind TEXT,
    destination INTEGER NOT NULL,
    rtt_us INTEGER,
    hostname TEXT,
    asn INTEGER,
    asn_org TEXT,
    latitude REAL,
    longitude REAL,
    city TEXT,
    country TEXT,
    UNIQUE (round_id, ttl)
);
CREATE INDEX idx_hops_addr ON hops (addr);

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    target_id INTEGER REFERENCES targets(id),
    at INTEGER NOT NULL,
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX idx_events_at ON events (at);

CREATE TABLE agg_hourly (
    target_id INTEGER NOT NULL REFERENCES targets(id),
    addr TEXT NOT NULL,
    hour INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    timeouts INTEGER NOT NULL,
    p50_us INTEGER,
    p95_us INTEGER,
    p99_us INTEGER,
    jitter_us INTEGER,
    PRIMARY KEY (target_id, addr, hour)
);

CREATE TABLE rolled_hours (
    target_id INTEGER NOT NULL REFERENCES targets(id),
    hour INTEGER NOT NULL,
    PRIMARY KEY (target_id, hour)
);
";

/// Current schema version.
const SCHEMA_VERSION: i64 = 3;

/// Ordered migrations: (from, to, sql).
const MIGRATIONS: &[(i64, i64, &str)] = &[
    (
        1,
        2,
        "
     CREATE TABLE rolled_hours (
         target_id INTEGER NOT NULL REFERENCES targets(id),
         hour INTEGER NOT NULL,
         PRIMARY KEY (target_id, hour)
     );
     INSERT INTO rolled_hours (target_id, hour)
       SELECT DISTINCT target_id, hour FROM agg_hourly;
     UPDATE schema_migrations SET version = 2;
     ",
    ),
    (
        2,
        3,
        // Targets gain a vantage so central instances can hold satellite
        // series next to their own. Rounds, aggregates, and events keep
        // referencing target ids, so only this table is rebuilt. Rows from
        // before multi-vantage land under the empty name; the local
        // instance claims them at startup (set_local_vantage).
        "
     PRAGMA foreign_keys=OFF;
     CREATE TABLE targets_v3 (
         id INTEGER PRIMARY KEY,
         vantage TEXT NOT NULL,
         host TEXT NOT NULL,
         protocol TEXT NOT NULL,
         port INTEGER NOT NULL,
         UNIQUE (vantage, host, protocol, port)
     );
     INSERT INTO targets_v3 (id, vantage, host, protocol, port)
       SELECT id, '', host, protocol, port FROM targets;
     DROP TABLE targets;
     ALTER TABLE targets_v3 RENAME TO targets;
     PRAGMA foreign_keys=ON;
     UPDATE schema_migrations SET version = 3;
     ",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ReplyKind;

    const VANTAGE: &str = "desk";
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn addr(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(octets))
    }

    fn hop(ttl: u8, address: Option<IpAddr>, rtt_ms: Option<u64>) -> HopSample {
        HopSample {
            ttl,
            addr: address,
            rtt: rtt_ms.map(Duration::from_millis),
            destination: false,
            reply: address.map(|_| ReplyKind::TimeExceeded),
        }
    }

    fn enrichment(asn: Option<u32>) -> HopEnrichment {
        HopEnrichment {
            asn,
            ..HopEnrichment::default()
        }
    }

    fn completed(
        at_ms: i64,
        hops: Vec<HopSample>,
        enrichment: Vec<HopEnrichment>,
    ) -> CompletedRound {
        let completed_at = UNIX_EPOCH + Duration::from_millis(at_ms as u64);
        CompletedRound {
            vantage: VANTAGE.to_string(),
            host: "1.1.1.1".to_string(),
            protocol: ProbeProtocol::Icmp,
            port: 0,
            probed_addr: addr([1, 1, 1, 1]),
            completed_at,
            duration: Duration::from_secs(30),
            round: RoundData {
                target_found: hops.iter().any(|hop| hop.destination),
                reason: RoundReason::TargetFound,
                hops,
            },
            enrichment,
        }
    }

    #[test]
    fn route_hash_keeps_an_unknown_distinct_from_a_filled_hop() {
        let silent = hop(2, None, None);
        let filled = hop(2, Some(addr([10, 0, 0, 1])), Some(4));
        let left = [
            hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
            silent,
            hop(3, Some(addr([1, 1, 1, 1])), Some(12)),
        ];
        let right = [
            hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
            filled,
            hop(3, Some(addr([1, 1, 1, 1])), Some(12)),
        ];
        assert_ne!(route_key(&left), route_key(&right));
        assert_ne!(route_hash(&left), route_hash(&right));
        assert!(asn_hash(&[enrichment(None), enrichment(None)]).is_none());
        assert!(asn_hash(&[enrichment(Some(13335)), enrichment(None)]).is_some());
    }

    #[test]
    fn stores_one_sample_per_ttl_including_a_timeout() {
        let mut store = Store::open_in_memory().unwrap();
        let samples = vec![
            hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
            hop(2, None, None),
        ];
        let id = store
            .insert_round(&completed(
                1_700_000_000_000,
                samples.clone(),
                vec![enrichment(None), enrichment(None)],
            ))
            .unwrap();
        let hops = store.hops_for_round(id).unwrap();
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[1].addr, None);
        assert_eq!(hops[1].reply, None);
        assert_eq!(hops[0].reply, Some("time_exceeded".to_string()));
        assert_eq!(store.route_hash_of(id).unwrap(), route_hash(&samples));
        assert!(store.asn_hash_of(id).unwrap().is_none());
        assert_eq!(store.round_count().unwrap(), 1);
    }

    #[test]
    fn rollup_attributes_a_stable_ttl_and_purge_keeps_aggregates() {
        let hour = 3_600_000_000;
        let gateway = addr([192, 168, 0, 1]);
        let target = addr([1, 1, 1, 1]);
        let mut store = Store::open_in_memory().unwrap();
        store
            .insert_round(&completed(
                hour + 1_000,
                vec![
                    hop(1, Some(gateway), Some(1)),
                    hop(2, Some(target), Some(10)),
                ],
                vec![enrichment(None), enrichment(Some(13335))],
            ))
            .unwrap();
        store
            .insert_round(&completed(
                hour + 2_000,
                vec![hop(1, Some(gateway), Some(2)), hop(2, None, None)],
                vec![enrichment(None), enrichment(None)],
            ))
            .unwrap();

        // The hour is still open, so nothing is rolled up.
        store
            .maintain(hour + 10_000, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        assert!(store.hourly("1.1.1.1").unwrap().is_empty());

        store
            .maintain(hour + HOUR_MS + 1, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        let rows = store.hourly("1.1.1.1").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].samples, 1);
        assert_eq!(rows[0].timeouts, 1);
        assert_eq!(rows[0].p50_us, Some(10_000));

        // One hour after the samples, so the raw rows are past retention.
        store
            .maintain(hour + (2 * HOUR_MS), Duration::from_secs(60 * 60))
            .unwrap();
        assert_eq!(store.round_count().unwrap(), 0);
        assert_eq!(store.hop_count().unwrap(), 0);
        assert_eq!(store.hourly("1.1.1.1").unwrap().len(), 1);
    }

    #[test]
    fn rollup_does_not_attribute_a_split_ttl() {
        let observations = vec![
            Observation {
                round_id: 1,
                completed_at: 1,
                ttl: 2,
                addr: Some("1.1.1.1".to_string()),
                rtt_us: Some(10),
            },
            Observation {
                round_id: 2,
                completed_at: 2,
                ttl: 2,
                addr: Some("8.8.8.8".to_string()),
                rtt_us: Some(12),
            },
            Observation {
                round_id: 3,
                completed_at: 3,
                ttl: 2,
                addr: None,
                rtt_us: None,
            },
        ];
        let rows = rollup_hour(&observations);
        assert!(rows.iter().all(|row| row.timeouts == 0));
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn a_rolled_hour_is_not_recomputed_from_partial_rounds() {
        // Retention deletes rounds with a millisecond cutoff, which can fall
        // inside an hour. The surviving half must not replace the aggregate
        // that was already computed from the full hour.
        let hour = 3_600_000_000;
        let mut store = Store::open_in_memory().unwrap();
        for i in 0..4 {
            store
                .insert_round(&completed(
                    hour + i * 1_000,
                    vec![
                        hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
                        hop(2, Some(addr([1, 1, 1, 1])), Some(10)),
                    ],
                    vec![enrichment(None), enrichment(Some(13335))],
                ))
                .unwrap();
        }
        store
            .maintain(hour + HOUR_MS + 1, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        assert_eq!(store.hourly("1.1.1.1").unwrap()[0].samples, 4);

        // Half the hour's rounds fall past the retention cutoff and are
        // deleted; the next maintain must leave the aggregate alone.
        store
            .conn
            .execute(
                "DELETE FROM rounds WHERE completed_at < ?1",
                params![hour + 2_000],
            )
            .unwrap();
        store
            .maintain(hour + HOUR_MS + 2, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        assert_eq!(
            store.hourly("1.1.1.1").unwrap()[0].samples,
            4,
            "a rolled hour keeps its full-hour aggregate"
        );
    }

    #[test]
    fn migrates_a_version_one_database_and_backfills_markers() {
        let path = std::env::temp_dir().join(format!("hoptic-migration-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER NOT NULL);
                 INSERT INTO schema_migrations (version) VALUES (1);
                 CREATE TABLE targets (
                     id INTEGER PRIMARY KEY,
                     host TEXT NOT NULL,
                     protocol TEXT NOT NULL,
                     port INTEGER NOT NULL,
                     UNIQUE (host, protocol, port)
                 );
                 CREATE TABLE agg_hourly (
                     target_id INTEGER NOT NULL REFERENCES targets(id),
                     addr TEXT NOT NULL,
                     hour INTEGER NOT NULL,
                     samples INTEGER NOT NULL,
                     timeouts INTEGER NOT NULL,
                     p50_us INTEGER, p95_us INTEGER, p99_us INTEGER, jitter_us INTEGER,
                     PRIMARY KEY (target_id, addr, hour)
                 );
                 INSERT INTO targets (id, host, protocol, port) VALUES (1, '1.1.1.1', 'icmp', 0);
                 INSERT INTO agg_hourly (target_id, addr, hour, samples, timeouts)
                     VALUES (1, '1.1.1.1', 3600000000, 3, 1);
                 PRAGMA foreign_keys=ON;",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        let version: i64 = store
            .conn
            .query_row("SELECT version FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let marked: i64 = store
            .conn
            .query_row(
                "SELECT hour FROM rolled_hours WHERE target_id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            marked, 3_600_000_000,
            "existing aggregates are marked as rolled"
        );
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn open_readonly_works_on_a_fresh_empty_database() {
        // A brand-new installation has the schema but no rounds yet; the
        // web layer must still be able to open it read-only.
        let path = std::env::temp_dir().join(format!("hoptic-readonly-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.round_count().unwrap(), 0);
        }
        let store = Store::open_readonly(&path).unwrap();
        assert!(
            store
                .recent_rounds(VANTAGE, "1.1.1.1", "icmp", 0, 5)
                .unwrap()
                .is_empty()
        );
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn maintain_prunes_events_older_than_retention() {
        let mut store = Store::open_in_memory().unwrap();
        let event = crate::analyze::NewEvent {
            severity: crate::analyze::Severity::Info,
            kind: "test",
            message: "event".to_string(),
            detail: None,
        };
        let now = 2_000_000_000_000;
        store
            .insert_event(VANTAGE, "1.1.1.1", "icmp", 0, &event, 1_000)
            .unwrap();
        store
            .insert_event(VANTAGE, "1.1.1.1", "icmp", 0, &event, now)
            .unwrap();
        store
            .maintain(now, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        let left = store.recent_events(10).unwrap();
        assert_eq!(left.len(), 1, "the old event is pruned with the rounds");
        assert_eq!(left[0].at_ms, now);
    }

    #[test]
    fn recent_rounds_hydrates_oldest_first_with_snapshotted_enrichment() {
        let mut store = Store::open_in_memory().unwrap();
        for i in 0..3 {
            store
                .insert_round(&completed(
                    1_700_000_000_000 + i * 30_000,
                    vec![
                        hop(1, Some(addr([192, 168, 0, 1])), Some(1 + i as u64)),
                        hop(2, Some(addr([1, 1, 1, 1])), Some(10)),
                        hop(3, None, None),
                    ],
                    vec![
                        HopEnrichment {
                            hostname: Some("gw".to_string()),
                            ..HopEnrichment::default()
                        },
                        enrichment(Some(13335)),
                        enrichment(None),
                    ],
                ))
                .unwrap();
        }
        let rounds = store
            .recent_rounds(VANTAGE, "1.1.1.1", "icmp", 0, 2)
            .unwrap();
        assert_eq!(rounds.len(), 2, "limit applies");
        assert_eq!(
            rounds[0].hops[0].rtt_us,
            Some(2_000),
            "oldest of the two first"
        );
        assert_eq!(rounds[1].hops[0].rtt_us, Some(3_000));
        assert_eq!(rounds[0].probed_addr, "1.1.1.1");
        assert_eq!(rounds[0].reason, "target_found");
        assert!(rounds[0].target_found);
        assert_eq!(rounds[0].hops[0].hostname.as_deref(), Some("gw"));
        assert_eq!(rounds[0].hops[1].asn, Some(13335));
        assert_eq!(
            rounds[0].hops[2].addr, None,
            "timeout survives the round trip"
        );
        assert!(
            store
                .recent_rounds(VANTAGE, "9.9.9.9", "icmp", 0, 5)
                .unwrap()
                .is_empty(),
            "unknown identity hydrates empty"
        );
    }

    #[test]
    fn route_runs_collapse_consecutive_rounds_of_the_same_path() {
        let mut store = Store::open_in_memory().unwrap();
        let path_a = vec![hop(1, Some(addr([192, 168, 0, 1])), Some(1))];
        let path_b = vec![
            hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
            hop(2, Some(addr([1, 1, 1, 1])), Some(9)),
        ];
        for i in 0..2 {
            store
                .insert_round(&completed(
                    1_700_000_000_000 + i * 30_000,
                    path_a.clone(),
                    vec![enrichment(None)],
                ))
                .unwrap();
        }
        store
            .insert_round(&completed(
                1_700_000_000_000 + 2 * 30_000,
                path_b.clone(),
                vec![enrichment(None), enrichment(None)],
            ))
            .unwrap();
        for i in 3..5 {
            store
                .insert_round(&completed(
                    1_700_000_000_000 + i * 30_000,
                    path_b.clone(),
                    vec![enrichment(None), enrichment(None)],
                ))
                .unwrap();
        }
        let runs = store
            .route_runs(VANTAGE, "1.1.1.1", "icmp", 0, 100)
            .unwrap();
        assert_eq!(runs.len(), 2, "a recurring path is a separate run");
        assert_eq!(runs[0].rounds, 2);
        assert_eq!(runs[0].hop_count, 1);
        assert_eq!(runs[1].rounds, 3);
        assert_eq!(runs[1].hop_count, 2);
        assert!(runs[0].end_ms < runs[1].start_ms);
        assert_eq!(
            store
                .route_runs(VANTAGE, "9.9.9.9", "icmp", 0, 10)
                .unwrap()
                .len(),
            0,
            "unknown identity is empty"
        );
    }

    #[test]
    fn hop_series_reads_the_hourly_aggregates() {
        let hour = 3_600_000_000;
        let mut store = Store::open_in_memory().unwrap();
        store
            .insert_round(&completed(
                hour + 1_000,
                vec![
                    hop(1, Some(addr([192, 168, 0, 1])), Some(1)),
                    hop(2, Some(addr([1, 1, 1, 1])), Some(10)),
                ],
                vec![enrichment(None), enrichment(Some(13335))],
            ))
            .unwrap();
        store
            .maintain(hour + HOUR_MS + 1, Duration::from_secs(7 * 24 * 60 * 60))
            .unwrap();
        let points = store
            .hop_series(VANTAGE, "1.1.1.1", "icmp", 0, hour - 1)
            .unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].addr, "1.1.1.1");
        assert_eq!(points[0].p50_us, Some(10_000));
        // a window that starts after the data is empty
        assert!(
            store
                .hop_series(VANTAGE, "1.1.1.1", "icmp", 0, hour + 2 * HOUR_MS)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn percentile_uses_nearest_rank() {
        let values = [10, 20, 30, 40];
        assert_eq!(percentile(&values, 0.50), Some(20));
        assert_eq!(percentile(&values, 0.95), Some(40));
        assert_eq!(percentile(&[], 0.50), None);
        assert_eq!(mean_abs_diff(&[10, 30, 20]), Some(15));
    }

    #[test]
    fn a_version_two_database_migrates_to_vantage_identities() {
        let path = std::env::temp_dir().join(format!("hoptic-v3-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER NOT NULL);
                 INSERT INTO schema_migrations (version) VALUES (2);
                 CREATE TABLE targets (
                     id INTEGER PRIMARY KEY,
                     host TEXT NOT NULL,
                     protocol TEXT NOT NULL,
                     port INTEGER NOT NULL,
                     UNIQUE (host, protocol, port)
                 );
                 INSERT INTO targets (id, host, protocol, port) VALUES (1, '1.1.1.1', 'icmp', 0);
                 CREATE TABLE rounds (
                     id INTEGER PRIMARY KEY,
                     target_id INTEGER NOT NULL REFERENCES targets(id),
                     probed_addr TEXT NOT NULL,
                     completed_at INTEGER NOT NULL,
                     duration_ms INTEGER NOT NULL,
                     reason TEXT NOT NULL,
                     hop_count INTEGER NOT NULL,
                     route_hash TEXT NOT NULL,
                     asn_hash TEXT
                 );
                 INSERT INTO rounds (id, target_id, probed_addr, completed_at, duration_ms,
                                     reason, hop_count, route_hash)
                     VALUES (1, 1, '1.1.1.1', 1000, 30, 'target_found', 1, 'x');
                 CREATE TABLE hops (
                     id INTEGER PRIMARY KEY,
                     round_id INTEGER NOT NULL REFERENCES rounds(id) ON DELETE CASCADE,
                     ttl INTEGER NOT NULL,
                     addr TEXT,
                     reply_kind TEXT,
                     destination INTEGER NOT NULL,
                     rtt_us INTEGER,
                     hostname TEXT,
                     asn INTEGER,
                     asn_org TEXT,
                     latitude REAL,
                     longitude REAL,
                     city TEXT,
                     country TEXT,
                     UNIQUE (round_id, ttl)
                 );
                 INSERT INTO hops (round_id, ttl, addr, reply_kind, destination, rtt_us)
                     VALUES (1, 1, '1.1.1.1', 'echo', 1, 1000);
                 PRAGMA foreign_keys=ON;",
            )
            .unwrap();
        }
        let mut store = Store::open(&path).unwrap();
        let version: i64 = store
            .conn
            .query_row("SELECT version FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        // pre-multi-vantage rows sit under the empty name until claimed
        assert!(
            store
                .recent_rounds("desk", "1.1.1.1", "icmp", 0, 5)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .recent_rounds("", "1.1.1.1", "icmp", 0, 5)
                .unwrap()
                .len(),
            1
        );
        // claiming moves history to the local vantage
        store.set_local_vantage("desk").unwrap();
        assert_eq!(
            store
                .recent_rounds("desk", "1.1.1.1", "icmp", 0, 5)
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .recent_rounds("", "1.1.1.1", "icmp", 0, 5)
                .unwrap()
                .is_empty()
        );
        // satellite identities are visible to a central instance
        store
            .insert_round(&completed(
                2_000,
                vec![hop(1, Some(addr([192, 168, 0, 1])), Some(1))],
                vec![enrichment(None)],
            ))
            .unwrap();
        let remote = CompletedRound {
            vantage: "sat".to_string(),
            host: "1.1.1.1".to_string(),
            ..completed(
                3_000,
                vec![hop(1, Some(addr([192, 168, 0, 2])), Some(2))],
                vec![enrichment(None)],
            )
        };
        store.insert_round(&remote).unwrap();
        let remotes = store.remote_targets(VANTAGE).unwrap();
        assert_eq!(
            remotes,
            vec![(
                "sat".to_string(),
                "1.1.1.1".to_string(),
                "icmp".to_string(),
                0
            )]
        );
        // local and satellite series stay separate
        assert_eq!(
            store
                .recent_rounds("desk", "1.1.1.1", "icmp", 0, 10)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .recent_rounds("sat", "1.1.1.1", "icmp", 0, 10)
                .unwrap()
                .len(),
            1
        );
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
