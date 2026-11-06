//! Hostname resolution for probes.
//!
//! A name with both address families resolves to IPv4. The first address from
//! the resolver is often IPv6, and a broken v6 path should not win by accident.

use std::net::{IpAddr, ToSocketAddrs};
use std::str::FromStr;

use anyhow::anyhow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Auto,
    V4,
    V6,
}

impl AddressFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

impl FromStr for AddressFamily {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "ipv4" => Ok(Self::V4),
            "ipv6" => Ok(Self::V6),
            _ => Err(format!(
                "unknown address family {value}; expected auto, ipv4, or ipv6"
            )),
        }
    }
}

pub fn resolve(host: &str, family: AddressFamily) -> anyhow::Result<IpAddr> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        anyhow::bail!("host is empty");
    }
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|err| anyhow!("could not resolve host {host}: {err}"))?;
    let addrs: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
    pick(&addrs, family)
        .ok_or_else(|| anyhow!("could not resolve host {host}: no {family} address"))
}

/// Pick an address from an already-resolved list.
pub fn pick(addrs: &[IpAddr], family: AddressFamily) -> Option<IpAddr> {
    match family {
        AddressFamily::V4 => addrs.iter().copied().find(IpAddr::is_ipv4),
        AddressFamily::V6 => addrs.iter().copied().find(IpAddr::is_ipv6),
        AddressFamily::Auto => addrs
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| addrs.first().copied()),
    }
}

impl std::fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn auto_prefers_ipv4_when_both_families_are_present() {
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(pick(&[v6, v4], AddressFamily::Auto), Some(v4));
        assert_eq!(pick(&[v6], AddressFamily::Auto), Some(v6));
        assert_eq!(pick(&[], AddressFamily::Auto), None);
        assert_eq!(pick(&[v6, v4], AddressFamily::V6), Some(v6));
        assert_eq!(pick(&[v6], AddressFamily::V4), None);
    }

    #[test]
    fn literal_addresses_do_not_need_dns() {
        assert_eq!(
            resolve("1.1.1.1", AddressFamily::Auto).unwrap(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
        );
        assert_eq!(
            resolve("[::1]", AddressFamily::V6).unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert!(resolve("1.1.1.1", AddressFamily::V6).is_err());
        assert!(resolve("  ", AddressFamily::Auto).is_err());
    }
}
