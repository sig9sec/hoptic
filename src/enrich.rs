//! Reverse DNS and MaxMind lookups, snapshotted onto each hop.
//!
//! Reverse DNS uses the system resolver. That is the machine's own view of
//! names, and it does not need a second DNS stack. Results are cached for a
//! day, including negative answers. A lookup that times out is not cached, so
//! the next round tries again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use maxminddb::{Reader, geoip2};

/// How long a cached answer is reused.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Reverse DNS wait. Longer than this is a miss for this round only.
const RDNS_TIMEOUT: Duration = Duration::from_secs(2);

const CACHE_CAP: usize = 4096;
const RDNS_CAP: usize = 8;

/// Enrichment copied into a stored hop. Owned, so it outlives the database
/// readers and the cache.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HopEnrichment {
    pub hostname: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub city: Option<String>,
    pub country: Option<String>,
    /// The internet exchange this address belongs to, when it is an IXP
    /// peering port (a member of an exchange LAN prefix).
    pub ix: Option<String>,
}

pub struct Enricher {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    ixp: Option<crate::pdb::IxpTable>,
    cache: Cache,
    rdns_in_flight: Arc<AtomicUsize>,
}

impl Enricher {
    pub fn open(city_path: &Path, asn_path: &Path) -> Self {
        Self::with_ixp(city_path, asn_path, None)
    }

    /// An enricher that also labels exchange ports using the cached
    /// PeeringDB dumps in `data_dir`.
    pub fn open_with_ixp(city_path: &Path, asn_path: &Path, data_dir: &Path) -> Self {
        Self::with_ixp(city_path, asn_path, crate::pdb::IxpTable::load(data_dir))
    }

    fn with_ixp(city_path: &Path, asn_path: &Path, ixp: Option<crate::pdb::IxpTable>) -> Self {
        Self {
            city: open_reader(city_path),
            asn: open_reader(asn_path),
            ixp,
            cache: Cache::new(CACHE_CAP),
            rdns_in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// An enricher with no databases and no reverse DNS, for tests.
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self::with_ixp(Path::new("/nonexistent"), Path::new("/nonexistent"), None)
    }

    pub fn enrich(&mut self, addr: Option<IpAddr>) -> HopEnrichment {
        let Some(addr) = addr else {
            return HopEnrichment::default();
        };
        let now = Instant::now();
        if let Some(cached) = self.cache.get(addr, now) {
            return cached;
        }
        let mut enrichment = self.lookup_geo(addr);
        match lookup_hostname(addr, &self.rdns_in_flight) {
            Rdns::Answer(name) => {
                enrichment.hostname = name;
                self.cache.insert(addr, enrichment.clone(), now + CACHE_TTL);
            }
            Rdns::Skipped | Rdns::TimedOut => {}
        }
        enrichment
    }

    fn lookup_geo(&self, addr: IpAddr) -> HopEnrichment {
        let mut enrichment = HopEnrichment {
            ix: self
                .ixp
                .as_ref()
                .and_then(|ixp| ixp.lookup(&addr).map(str::to_string)),
            ..HopEnrichment::default()
        };
        if let Some(reader) = &self.city {
            match reader.lookup(addr) {
                Ok(result) => match result.decode::<geoip2::City>() {
                    Ok(Some(city)) => {
                        enrichment.city = city.city.names.english.map(str::to_string);
                        enrichment.country = city.country.iso_code.map(str::to_string);
                        enrichment.latitude = city.location.latitude;
                        enrichment.longitude = city.location.longitude;
                    }
                    Ok(None) => {}
                    Err(err) => tracing::warn!("city record for {addr} could not be read: {err}"),
                },
                Err(err) => tracing::warn!("city lookup for {addr} failed: {err}"),
            }
        }
        if let Some(reader) = &self.asn {
            match reader.lookup(addr) {
                Ok(result) => match result.decode::<geoip2::Asn>() {
                    Ok(Some(asn)) => {
                        enrichment.asn = asn.autonomous_system_number;
                        enrichment.asn_org = asn.autonomous_system_organization.map(str::to_string);
                    }
                    Ok(None) => {}
                    Err(err) => tracing::warn!("asn record for {addr} could not be read: {err}"),
                },
                Err(err) => tracing::warn!("asn lookup for {addr} failed: {err}"),
            }
        }
        enrichment
    }
}

fn open_reader(path: &Path) -> Option<Reader<Vec<u8>>> {
    if !path.exists() {
        return None;
    }
    match Reader::open_readfile(path) {
        Ok(reader) => Some(reader),
        Err(err) => {
            tracing::warn!("could not open {}: {err}", path.display());
            None
        }
    }
}

enum Rdns {
    Answer(Option<String>),
    TimedOut,
    Skipped,
}

fn lookup_hostname(addr: IpAddr, in_flight: &Arc<AtomicUsize>) -> Rdns {
    if !try_acquire(in_flight, RDNS_CAP) {
        return Rdns::Skipped;
    }
    let (tx, rx) = mpsc::channel();
    let counter = Arc::clone(in_flight);
    thread::spawn(move || {
        let name = dns_lookup::lookup_addr(&addr)
            .ok()
            .map(|name| name.trim_end_matches('.').to_string())
            .filter(|name| !name.is_empty());
        let _ = tx.send(name);
        counter.fetch_sub(1, Ordering::Relaxed);
    });
    match rx.recv_timeout(RDNS_TIMEOUT) {
        Ok(name) => Rdns::Answer(name),
        Err(_) => Rdns::TimedOut,
    }
}

fn try_acquire(counter: &AtomicUsize, cap: usize) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= cap {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

struct Cache {
    slots: HashMap<IpAddr, Slot>,
    cap: usize,
}

struct Slot {
    value: HopEnrichment,
    expires: Instant,
}

impl Cache {
    fn new(cap: usize) -> Self {
        Self {
            slots: HashMap::new(),
            cap,
        }
    }

    fn get(&mut self, addr: IpAddr, now: Instant) -> Option<HopEnrichment> {
        let expired = self
            .slots
            .get(&addr)
            .is_some_and(|slot| slot.expires <= now);
        if expired {
            self.slots.remove(&addr);
            return None;
        }
        self.slots.get(&addr).map(|slot| slot.value.clone())
    }

    fn insert(&mut self, addr: IpAddr, value: HopEnrichment, expires: Instant) {
        self.slots.insert(addr, Slot { value, expires });
        self.evict(Instant::now());
    }

    fn evict(&mut self, now: Instant) {
        self.slots.retain(|_, slot| slot.expires > now);
        if self.slots.len() > self.cap {
            // A path monitor does not see this many addresses. Clearing is
            // simpler than an LRU and still bounds memory.
            self.slots.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn cache_expires_and_stays_bounded() {
        let mut cache = Cache::new(1);
        let addr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let other = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let now = Instant::now();
        cache.insert(
            addr,
            HopEnrichment {
                hostname: Some("one.example".to_string()),
                ..HopEnrichment::default()
            },
            now + Duration::from_secs(10),
        );
        assert_eq!(
            cache.get(addr, now).and_then(|item| item.hostname),
            Some("one.example".to_string())
        );
        assert!(cache.get(addr, now + Duration::from_secs(11)).is_none());

        cache.insert(
            addr,
            HopEnrichment::default(),
            now + Duration::from_secs(10),
        );
        cache.insert(
            other,
            HopEnrichment::default(),
            now + Duration::from_secs(10),
        );
        assert!(cache.slots.is_empty(), "over cap clears the cache");
    }

    #[test]
    fn missing_address_is_not_enriched() {
        let mut enricher = Enricher::empty();
        assert_eq!(enricher.enrich(None), HopEnrichment::default());
    }
}
