//! Which hosts a satellite may trace when its central instance asks for
//! it. The list holds networks, not names: a host is allowed only when
//! every address its name resolves to lies inside one of them, so a name
//! cannot be pointed somewhere else between the check and the trace.

use std::net::{IpAddr, ToSocketAddrs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    address: u128,
    mask: u128,
    v6: bool,
}

/// The networks a remote trace may target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowList(Vec<Network>);

impl AllowList {
    /// Parse `address` and `address/bits` entries of either family.
    pub fn parse(entries: &[String]) -> anyhow::Result<Self> {
        let mut networks = Vec::with_capacity(entries.len());
        for entry in entries {
            let network = parse_network(entry.trim()).ok_or_else(|| {
                anyhow::anyhow!("push.remote.allow: {entry:?} is not an ip address or network")
            })?;
            networks.push(network);
        }
        Ok(Self(networks))
    }

    pub fn contains(&self, addr: &IpAddr) -> bool {
        let (value, _, v6) = flatten(addr);
        self.0
            .iter()
            .any(|network| network.v6 == v6 && value & network.mask == network.address)
    }

    /// Whether `host` may be traced. Every address it resolves to has to
    /// be inside the list; a name that does not resolve is not allowed.
    pub fn permits(&self, host: &str) -> bool {
        let host = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(addr) = host.parse::<IpAddr>() {
            return self.contains(&addr);
        }
        let Ok(addrs) = (host, 0).to_socket_addrs() else {
            return false;
        };
        let addrs: Vec<IpAddr> = addrs.map(|socket| socket.ip()).collect();
        !addrs.is_empty() && addrs.iter().all(|addr| self.contains(addr))
    }
}

fn parse_network(raw: &str) -> Option<Network> {
    let (address, bits) = match raw.split_once('/') {
        Some((address, bits)) => (
            address.parse::<IpAddr>().ok()?,
            Some(bits.parse::<u8>().ok()?),
        ),
        None => (raw.parse::<IpAddr>().ok()?, None),
    };
    let (value, width, v6) = flatten(&address);
    let bits = bits.unwrap_or(match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    });
    if bits > width {
        return None;
    }
    // A mask of `bits` ones inside the family's own width: an IPv4
    // address sits in the low 32 bits of the 128-bit value.
    let full = if width == 128 {
        u128::MAX
    } else {
        u128::MAX >> (128 - width)
    };
    let mask = full ^ (full >> bits);
    Some(Network {
        address: value & mask,
        mask,
        v6,
    })
}

/// An address as a 128-bit value, plus its family's width: one mask
/// comparison then serves both families.
fn flatten(addr: &IpAddr) -> (u128, u8, bool) {
    match addr {
        IpAddr::V4(addr) => (u32::from(*addr) as u128, 32, false),
        IpAddr::V6(addr) => (u128::from(*addr), 128, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> AllowList {
        AllowList::parse(
            &entries
                .iter()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn entries_are_addresses_or_networks_of_either_family() {
        let all = list(&["192.0.2.1", "10.0.0.0/8", "2001:db8::/32", "::/0"]);
        assert!(all.contains(&v4(192, 0, 2, 1)));
        assert!(all.contains(&v4(10, 1, 2, 3)));
        assert!(!all.contains(&v4(11, 0, 0, 1)), "outside every network");
        assert!(all.contains(&"2001:db8::1".parse().unwrap()));
        assert!(
            all.contains(&"2606:4700::1".parse().unwrap()),
            "::/0 is all of IPv6"
        );
        // a v4 network never matches a v6 address, and the other way round
        let v4only = list(&["0.0.0.0/0"]);
        assert!(!v4only.contains(&"::1".parse().unwrap()));

        for bad in [
            "10.0.0.0/33",
            "2001:db8::/129",
            "example.com",
            "",
            "10.0.0.1/24/1",
        ] {
            assert!(AllowList::parse(&[bad.to_string()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_host_is_allowed_only_when_all_its_addresses_are() {
        let allow = list(&["10.0.0.0/8", "2001:db8::/32"]);
        assert!(allow.permits("10.1.2.3"));
        assert!(allow.permits(" 2001:db8::5 "));
        assert!(!allow.permits("192.0.2.1"));
        assert!(
            !allow.permits("does-not-exist.invalid"),
            "no address, no trace"
        );
    }
}
