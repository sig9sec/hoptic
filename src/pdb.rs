//! PeeringDB IXP enrichment: which internet exchange a hop belongs to.
//!
//! The data is two small public API dumps - the exchange LAN prefixes
//! (`/api/ixpfx`) and the exchange names (`/api/ix` joined through
//! `ixlan`), a few MB in total - cached in the data dir and refreshed
//! weekly. No API key; PeeringDB asks for reasonable request rates, which
//! a weekly refresh is far below.
//!
//! Membership is a property of the address, like ASN: a hop inside an
//! exchange LAN prefix is a peering port. The longest matching prefix
//! wins, so a more specific IXP range shadows a wider one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;

/// Refresh the cached dumps when they are older than this.
const REFRESH_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// ureq refuses a body above 10MB unless the caller raises the limit.
const MAX_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;

const PFX_URL: &str = "https://www.peeringdb.com/api/ixpfx?depth=0&limit=0";
const IX_URL: &str = "https://www.peeringdb.com/api/ix?depth=0&limit=0";

/// Ensure the cached dumps exist and are fresh; failures are not fatal
/// (the enricher simply runs without IXP labels until the next start).
pub fn ensure_current(data_dir: &Path) {
    let pfx = data_dir.join("peeringdb-ixpfx.json");
    let ix = data_dir.join("peeringdb-ix.json");
    let stale = |path: &PathBuf| -> bool {
        match std::fs::metadata(path).and_then(|meta| meta.modified()) {
            Ok(modified) => modified
                .elapsed()
                .map(|age| age >= REFRESH_AFTER)
                .unwrap_or(true),
            Err(_) => true,
        }
    };
    if !stale(&pfx) && !stale(&ix) {
        return;
    }
    tracing::info!("refreshing the PeeringDB exchange data");
    if let Err(err) = download(&pfx, PFX_URL).and_then(|()| download(&ix, IX_URL)) {
        // A partial refresh (one file) is fine: the other keeps serving.
        tracing::warn!("peeringdb refresh failed: {err:#}");
    }
}

fn download(path: &Path, url: &str) -> anyhow::Result<()> {
    let mut response = ureq::get(url)
        .config()
        .https_only(true)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .call()
        .with_context(|| format!("request PeeringDB {url}"))?;
    if !response.status().is_success() {
        anyhow::bail!("PeeringDB {url} answered {}", response.status());
    }
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD_BYTES)
        .read_to_vec()
        .with_context(|| format!("read PeeringDB {url}"))?;
    // only replace the cache once a plausible body arrived
    serde_json::from_slice::<ApiDump<serde_json::Value>>(&body)
        .with_context(|| format!("PeeringDB {url} is not our JSON shape"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &body).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("install {}", path.display()))?;
    Ok(())
}

/// The API envelope both endpoints share.
#[derive(Debug, serde::Deserialize)]
struct ApiDump<T> {
    data: Vec<T>,
}

#[derive(Debug, serde::Deserialize)]
struct Ixpfx {
    ixlan_id: i64,
    prefix: String,
}

#[derive(Debug, serde::Deserialize)]
struct Ix {
    id: i64,
    name: String,
}

#[derive(Debug, serde::Deserialize)]
struct Ixlan {
    id: i64,
    ix_id: i64,
}

/// Longest-prefix-match table over the exchange LAN prefixes.
pub struct IxpTable {
    entries: Vec<Entry>,
}

struct Entry {
    network: IpAddr,
    bits: u32,
    name: String,
}

impl IxpTable {
    /// Build from the cached dumps. `None` when the data is absent (the
    /// refresh happens at startup, so this is a first-run without
    /// network).
    pub fn load(data_dir: &Path) -> Option<Self> {
        let pfx: ApiDump<Ixpfx> = read_dump(&data_dir.join("peeringdb-ixpfx.json"))?;
        let ix: ApiDump<Ix> = read_dump(&data_dir.join("peeringdb-ix.json"))?;
        let lan: ApiDump<Ixlan> = read_dump(&data_dir.join("peeringdb-ixlan.json"))?;
        let lan_to_ix: HashMap<i64, i64> = lan.data.into_iter().map(|l| (l.id, l.ix_id)).collect();
        let ix_names: HashMap<i64, String> = ix.data.into_iter().map(|i| (i.id, i.name)).collect();
        let mut entries = Vec::with_capacity(pfx.data.len());
        for pfx in pfx.data {
            // the API writes "206.223.115.0/24"; split before parsing,
            // because IpAddr rejects CIDR notation wholesale
            let Some((address, _)) = pfx.prefix.split_once('/') else {
                continue;
            };
            let Some(network) = address.parse::<IpAddr>().ok() else {
                continue;
            };
            let ix_id = lan_to_ix.get(&pfx.ixlan_id).copied();
            let name = ix_id
                .and_then(|ix_id| ix_names.get(&ix_id).cloned())
                .unwrap_or_else(|| "unknown exchange".to_string());
            let bits = match prefix_bits(&pfx.prefix, network) {
                Some(bits) => bits,
                None => continue,
            };
            entries.push(Entry {
                network,
                bits,
                name,
            });
        }
        tracing::info!(prefixes = entries.len(), "peeringdb exchange table loaded");
        Some(Self { entries })
    }

    /// The exchange whose LAN contains `addr`, most specific first.
    pub fn lookup(&self, addr: &IpAddr) -> Option<&str> {
        let mut best: Option<(u32, &str)> = None;
        for entry in &self.entries {
            if same_family(entry.network, *addr)
                && within(entry.network, entry.bits, *addr)
                && best.is_none_or(|(bits, _)| entry.bits > bits)
            {
                best = Some((entry.bits, entry.name.as_str()));
            }
        }
        best.map(|(_, name)| name)
    }
}

fn read_dump<T: serde::de::DeserializeOwned>(path: &Path) -> Option<ApiDump<T>> {
    let body = std::fs::read(path).ok()?;
    match serde_json::from_slice(&body) {
        Ok(dump) => Some(dump),
        Err(err) => {
            tracing::warn!("could not parse {}: {err}", path.display());
            None
        }
    }
}

fn same_family(a: IpAddr, b: IpAddr) -> bool {
    matches!(
        (a, b),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

/// Is `addr` inside `network/bits`?
fn within(network: IpAddr, bits: u32, addr: IpAddr) -> bool {
    match (network, addr) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits.min(32))
            };
            u32::from(net) & mask == u32::from(addr) & mask
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits.min(128))
            };
            u128::from(net) & mask == u128::from(addr) & mask
        }
        _ => false,
    }
}

/// The prefix length of a CIDR string whose address part we already
/// parsed separately (the API writes "206.223.115.0/24").
fn prefix_bits(prefix: &str, network: IpAddr) -> Option<u32> {
    let (_, bits) = prefix.split_once('/')?;
    let bits: u32 = bits.parse().ok()?;
    let max = match network {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (bits <= max).then_some(bits)
}

/// The exchange LAN dump is needed to join prefixes to exchange names.
pub fn download_ixlan(data_dir: &Path) {
    let path = data_dir.join("peeringdb-ixlan.json");
    let fresh = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age < REFRESH_AFTER);
    if fresh {
        return;
    }
    if let Err(err) = download(&path, "https://www.peeringdb.com/api/ixlan?depth=0&limit=0") {
        tracing::warn!("peeringdb ixlan refresh failed: {err:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build(entries: &[(&str, &str)]) -> IxpTable {
        IxpTable {
            entries: entries
                .iter()
                .map(|(prefix, name)| {
                    let address = prefix.split_once('/').unwrap().0;
                    let network = address.parse().unwrap();
                    Entry {
                        network,
                        bits: prefix_bits(prefix, network).unwrap(),
                        name: name.to_string(),
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn the_longest_matching_prefix_wins() {
        let table = build(&[
            ("206.223.115.0/24", "Equinix Ashburn"),
            ("206.223.116.0/23", "Wide"),
        ]);
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(206, 223, 115, 42))),
            Some("Equinix Ashburn")
        );
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(206, 223, 116, 1))),
            Some("Wide")
        );
        assert_eq!(table.lookup(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), None);
    }

    #[test]
    fn a_more_specific_exchange_shadows_a_wider_one() {
        let table = build(&[
            ("195.69.144.0/22", "AMS-IX"),
            ("195.69.147.0/24", "AMS-IX extension"),
        ]);
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(195, 69, 147, 9))),
            Some("AMS-IX extension")
        );
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(195, 69, 144, 9))),
            Some("AMS-IX")
        );
    }

    #[test]
    fn families_never_match_each_other_and_edges_hold() {
        let table = build(&[
            ("2001:504::/32", "SixXS exchange"),
            ("10.0.0.0/8", "private"),
            ("0.0.0.0/0", "default"),
        ]);
        assert_eq!(
            table.lookup(&IpAddr::V6("2001:504:1::1".parse().unwrap())),
            Some("SixXS exchange")
        );
        // a v6 address outside the prefix, and any v4 address, skip it
        assert_eq!(table.lookup(&IpAddr::V6(Ipv6Addr::LOCALHOST)), None);
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            Some("private")
        );
        // v4 lookup skips the v6 entry and vice versa
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))),
            Some("default")
        );
        // /0 matches everything of its family
        let v6_table = build(&[("::/0", "v6 default")]);
        assert_eq!(
            v6_table.lookup(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Some("v6 default")
        );
    }

    #[test]
    fn a_real_dump_loads_and_matches_a_known_exchange_port() {
        // A regression test for the loader: prefixes arrive as
        // "206.223.115.0/24" and IpAddr rejects CIDR notation, so the
        // address must be split out before parsing.
        let dir = std::env::temp_dir().join(format!("hoptic-pdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("peeringdb-ixpfx.json"),
            r#"{"data":[{"ixlan_id":7,"prefix":"195.69.144.0/22"}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("peeringdb-ixlan.json"),
            r#"{"data":[{"id":7,"ix_id":42}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("peeringdb-ix.json"),
            r#"{"data":[{"id":42,"name":"AMS-IX"}]}"#,
        )
        .unwrap();
        let table = IxpTable::load(&dir).expect("table loads");
        assert_eq!(table.entries.len(), 1);
        assert_eq!(
            table.lookup(&IpAddr::V4(Ipv4Addr::new(195, 69, 147, 53))),
            Some("AMS-IX")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_bits_rejects_lengths_past_the_family() {
        assert_eq!(
            prefix_bits("1.2.3.0/24", "1.2.3.0".parse().unwrap()),
            Some(24)
        );
        assert_eq!(prefix_bits("1.2.3.0/33", "1.2.3.0".parse().unwrap()), None);
        assert_eq!(
            prefix_bits("2001:db8::/120", "2001:db8::".parse().unwrap()),
            Some(120)
        );
        assert_eq!(
            prefix_bits("2001:db8::/129", "2001:db8::".parse().unwrap()),
            None
        );
        assert_eq!(prefix_bits("1.2.3.4", "1.2.3.4".parse().unwrap()), None);
    }
}
