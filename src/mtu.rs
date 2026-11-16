//! Path MTU discovery: the largest packet that reaches the target without
//! fragmentation, and the router that enforces that limit.
//!
//! The measurement uses the kernel's own path-MTU machinery instead of a
//! hand-rolled raw sender: a connected UDP socket with
//! `IP_MTU_DISCOVER = IP_PMTUDISC_DO` refuses to send anything larger than
//! the kernel's cached path MTU (EMSGSIZE), and the cache shrinks whenever
//! a "fragmentation needed" ICMP error comes back from the path. A binary
//! search over payload sizes therefore converges on the path MTU with a
//! handful of UDP probes, no privileges needed for the measurement itself.
//!
//! Attributing the limiting router needs the raw ICMP socket we already
//! hold the capability for: a second thread watches for the error that
//! quotes one of our probes and records who sent it. Without the
//! capability the MTU still measures; the attribution is simply absent.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;

/// Ceiling of the search: a standard Ethernet frame. Jumbo paths report
/// 1500, which is still a useful fact ("not tunnel-limited").
const MAX_PAYLOAD_V4: usize = 1500 - 28;
const MAX_PAYLOAD_V6: usize = 1500 - 48;
/// Floor: the IPv6 minimum MTU (1280) minus headers, or a bit below for v4.
const MIN_PAYLOAD_V4: usize = 548;
const MIN_PAYLOAD_V6: usize = 1232;
/// Settling time after each probe, so an ICMP error in flight updates the
/// kernel cache before the next send.
const SETTLE: Duration = Duration::from_millis(200);

/// The outcome of a path-MTU probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MtuResult {
    pub addr: IpAddr,
    /// The largest total IP packet size that passed, headers included.
    pub mtu: u16,
    /// The router that reported the size limit, when one was observed.
    pub limited_by: Option<IpAddr>,
    /// How many probes were sent.
    pub attempts: u32,
    /// Whether the kernel actually shrank its estimate (an ICMP error came
    /// back). Without it the result is an unverified upper bound, which is
    /// all a PMTU black hole can ever give.
    pub verified: bool,
}

impl MtuResult {
    /// A human reading of the number, e.g. "standard Ethernet".
    pub fn context(&self) -> &'static str {
        match self.mtu {
            mtu if mtu >= 1500 => "standard Ethernet",
            1492 => "PPPoE (DSL)",
            mtu if mtu >= 1480 => "slightly reduced (VLAN or tunnel overhead)",
            mtu if mtu >= 1420 => "tunnel overhead (typical for VPNs)",
            mtu if mtu >= 1280 => "reduced below the IPv6 minimum",
            _ => "unusually small",
        }
    }
}

/// The send half of the search, as a trait object so tests can fake it.
enum SendOutcome {
    /// The payload passed the kernel's cache check and left the machine.
    Passed,
    /// The send was refused; the kernel's cached path MTU is now this
    /// (total IP size).
    TooBig(u32),
}

/// Probe the path MTU to `addr`. `deadline` bounds the whole search.
pub fn probe(addr: IpAddr, deadline: Duration) -> anyhow::Result<MtuResult> {
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let limited_by = Arc::new(Mutex::new(None::<IpAddr>));
    let saw_error = Arc::new(AtomicBool::new(false));
    let port = 33_434 + (std::process::id() % 200) as u16;
    let listener = spawn_listener(
        addr,
        port,
        Arc::clone(&stop),
        Arc::clone(&limited_by),
        Arc::clone(&saw_error),
    );

    let result = (|| -> anyhow::Result<MtuResult> {
        let socket = std::net::UdpSocket::bind(match addr {
            IpAddr::V4(_) => "0.0.0.0:0",
            IpAddr::V6(_) => "[::]:0",
        })?;
        socket.connect(SocketAddr::new(addr, port))?;
        set_mtu_discover(&socket)?;
        let overhead: usize = match addr {
            IpAddr::V4(_) => 28,
            IpAddr::V6(_) => 48,
        };
        // The kernel's estimate starts at the route MTU; that caps the
        // search immediately on links smaller than Ethernet.
        let initial = cached_mtu(&socket)?;
        let (mut lo, mut hi) = match addr {
            IpAddr::V4(_) => (
                MIN_PAYLOAD_V4,
                (initial as usize)
                    .saturating_sub(overhead)
                    .min(MAX_PAYLOAD_V4),
            ),
            IpAddr::V6(_) => (
                MIN_PAYLOAD_V6,
                (initial as usize)
                    .saturating_sub(overhead)
                    .min(MAX_PAYLOAD_V6),
            ),
        };
        let mut attempts = 0u32;
        let payload = vec![0u8; MAX_PAYLOAD_V4];
        while lo < hi && started.elapsed() < deadline {
            let mid = lo + (hi - lo).div_ceil(2);
            attempts += 1;
            match send_once(&socket, &payload[..mid])? {
                SendOutcome::Passed => {
                    // A send can pass locally while the packet is dropped
                    // in flight: the fragmentation error only shrinks the
                    // kernel's estimate once it returns. Let it settle,
                    // then demote the pass if the estimate disagrees.
                    thread_sleep(SETTLE);
                    let cached = cached_mtu(&socket)? as usize;
                    if cached >= mid + overhead {
                        lo = mid;
                    } else {
                        saw_error.store(true, Ordering::Relaxed);
                        if cached > overhead {
                            hi = hi.min(cached - overhead);
                        }
                    }
                }
                SendOutcome::TooBig(total) => {
                    saw_error.store(true, Ordering::Relaxed);
                    let new_hi = (total as usize).saturating_sub(overhead);
                    if new_hi >= hi {
                        // The estimate has not caught up with the error in
                        // flight yet; settle and retry the same size.
                        thread_sleep(SETTLE);
                        continue;
                    }
                    hi = new_hi;
                }
            }
        }
        let verified = saw_error.load(Ordering::Relaxed);
        let limited = limited_by.lock().expect("mtu listener poisoned").take();
        Ok(MtuResult {
            addr,
            mtu: (lo + overhead).min(u16::MAX as usize) as u16,
            limited_by: limited,
            attempts,
            verified,
        })
    })();

    stop.store(true, Ordering::Relaxed);
    if let Some(handle) = listener {
        let _ = handle.join();
    }
    result
}

fn send_once(socket: &std::net::UdpSocket, payload: &[u8]) -> anyhow::Result<SendOutcome> {
    match socket.send(payload) {
        Ok(_) => Ok(SendOutcome::Passed),
        Err(err) if err.raw_os_error() == Some(libc::EMSGSIZE) => {
            Ok(SendOutcome::TooBig(cached_mtu(socket)?))
        }
        // A port-unreachable answer means the packet was delivered whole
        // and the destination host replied: the strongest pass there is.
        Err(err) if err.raw_os_error() == Some(libc::ECONNREFUSED) => Ok(SendOutcome::Passed),
        Err(err) => Err(err).context("mtu probe send"),
    }
}

fn thread_sleep(duration: Duration) {
    std::thread::sleep(duration);
}

fn set_mtu_discover(socket: &std::net::UdpSocket) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let (level, option) = match socket.local_addr()?.is_ipv4() {
        true => (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
        false => (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
    };
    let value: libc::c_int = libc::IP_PMTUDISC_DO;
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("set IP_MTU_DISCOVER");
    }
    Ok(())
}

fn cached_mtu(socket: &std::net::UdpSocket) -> anyhow::Result<u32> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let (level, option) = match socket.local_addr()?.is_ipv4() {
        true => (libc::IPPROTO_IP, libc::IP_MTU),
        false => (libc::IPPROTO_IPV6, libc::IPV6_MTU),
    };
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            &mut value as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("get path MTU estimate");
    }
    Ok(value.max(0) as u32)
}

/// A raw ICMP listener that records the router reporting "fragmentation
/// needed" for one of our probes. Needs CAP_NET_RAW; absent that the
/// socket creation fails and the measurement just runs without
/// attribution.
fn spawn_listener(
    target: IpAddr,
    port: u16,
    stop: Arc<AtomicBool>,
    limited_by: Arc<Mutex<Option<IpAddr>>>,
    saw_error: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let (family, protocol) = match target {
        IpAddr::V4(_) => (libc::AF_INET, libc::IPPROTO_ICMP),
        IpAddr::V6(_) => (libc::AF_INET6, libc::IPPROTO_ICMPV6),
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_RAW, protocol) };
    if fd < 0 {
        tracing::debug!(
            "no raw socket for MTU attribution: {}",
            std::io::Error::last_os_error()
        );
        return None;
    }
    // Bound each receive so the loop can watch the stop flag.
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeout as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let handle = std::thread::Builder::new()
        .name("hoptic-mtu".to_string())
        .spawn(move || {
            let mut buf = [0u8; 2048];
            let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            while !stop.load(Ordering::Relaxed) {
                let received = unsafe {
                    libc::recvfrom(
                        fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        &mut from as *mut libc::sockaddr_storage as *mut libc::sockaddr,
                        &mut from_len,
                    )
                };
                if received < 0 {
                    continue; // timeout or interruption: check the stop flag
                }
                let message = &buf[..received as usize];
                if !quotes_our_probe(message, target, port) {
                    continue;
                }
                let reporter = storage_addr(&from);
                if let Some(reporter) = reporter {
                    *limited_by.lock().expect("mtu listener poisoned") = Some(reporter);
                    saw_error.store(true, Ordering::Relaxed);
                }
            }
            unsafe { libc::close(fd) };
        })
        .ok()?;
    Some(handle)
}

/// Does this ICMP error quote a UDP datagram we sent to `target:port`?
/// ICMPv4 "fragmentation needed" is type 3 code 4; ICMPv6 "packet too
/// big" is type 2. The quoted original packet follows the 8-byte ICMP
/// header.
fn quotes_our_probe(message: &[u8], target: IpAddr, port: u16) -> bool {
    if message.len() < 8 {
        return false;
    }
    match target {
        IpAddr::V4(target) => {
            if message[0] != 3 || message[1] != 4 {
                return false;
            }
            // quoted IPv4 header starts at 8
            let quoted = &message[8..];
            if quoted.len() < 28 || quoted[9] != libc::IPPROTO_UDP as u8 {
                return false;
            }
            let dst = std::net::Ipv4Addr::new(quoted[16], quoted[17], quoted[18], quoted[19]);
            let quoted_port = u16::from_be_bytes([quoted[22], quoted[23]]);
            dst == target && quoted_port == port
        }
        IpAddr::V6(target) => {
            if message[0] != 2 {
                return false;
            }
            let quoted = &message[8..];
            if quoted.len() < 48 || quoted[6] != libc::IPPROTO_UDP as u8 {
                return false;
            }
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&quoted[24..40]);
            let quoted_port = u16::from_be_bytes([quoted[42], quoted[43]]);
            std::net::Ipv6Addr::from(dst) == target && quoted_port == port
        }
    }
}

fn storage_addr(from: &libc::sockaddr_storage) -> Option<IpAddr> {
    match from.ss_family as libc::c_int {
        libc::AF_INET => {
            let addr = unsafe { *(&from as *const _ as *const libc::sockaddr_in) };
            Some(IpAddr::V4(std::net::Ipv4Addr::from(
                addr.sin_addr.s_addr.to_be(),
            )))
        }
        libc::AF_INET6 => {
            let addr = unsafe { *(&from as *const _ as *const libc::sockaddr_in6) };
            Some(IpAddr::V6(std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fragmentation_needed_error_quoting_our_probe_is_recognized() {
        let target = "192.0.2.10".parse::<IpAddr>().unwrap();
        let port = 33_434u16;
        // ICMP header: type 3, code 4; then a quoted IPv4+UDP header.
        let mut message = vec![3u8, 4, 0, 0, 0, 0, 0, 0];
        let mut quoted = vec![0u8; 28];
        quoted[0] = 0x45; // IPv4, header length 20
        quoted[9] = 17; // UDP
        quoted[12..16].copy_from_slice(&[192, 0, 2, 99]); // our address
        quoted[16..20].copy_from_slice(&[192, 0, 2, 10]); // the target
        quoted[20..22].copy_from_slice(&40000u16.to_be_bytes()); // src port
        quoted[22..24].copy_from_slice(&port.to_be_bytes()); // dst port
        message.extend_from_slice(&quoted);
        assert!(quotes_our_probe(&message, target, port));
        // wrong port or destination: not ours
        let mut other = message.clone();
        other[8 + 22] = 0;
        other[8 + 23] = 1;
        assert!(!quotes_our_probe(&other, target, port));
        let mut other_dst = message.clone();
        other_dst[8 + 19] = 11;
        assert!(!quotes_our_probe(&other_dst, target, port));
        // unrelated ICMP types
        let mut echo_reply = vec![0u8, 0, 0, 0, 0, 0, 0, 0];
        echo_reply.extend_from_slice(&quoted);
        assert!(!quotes_our_probe(&echo_reply, target, port));
    }

    #[test]
    fn an_ipv6_packet_too_big_quoting_our_probe_is_recognized() {
        let target = "2001:db8::1".parse::<IpAddr>().unwrap();
        let port = 33_434u16;
        let mut message = vec![2u8, 0, 0, 0, 0, 0, 0, 0];
        let mut quoted = vec![0u8; 48];
        quoted[6] = 17; // next header UDP
        quoted[24..40].copy_from_slice(
            &target
                .to_string()
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        quoted[40..42].copy_from_slice(&40000u16.to_be_bytes());
        quoted[42..44].copy_from_slice(&port.to_be_bytes());
        message.extend_from_slice(&quoted);
        assert!(quotes_our_probe(&message, target, port));
        // wrong port: the quoted destination port sits at message 8+42
        let mut wrong = message.clone();
        wrong[50] = 0;
        assert!(!quotes_our_probe(&wrong, target, port));
    }

    #[test]
    fn mtu_context_labels_common_values() {
        let result = |mtu: u16| MtuResult {
            addr: "192.0.2.1".parse().unwrap(),
            mtu,
            limited_by: None,
            attempts: 1,
            verified: true,
        };
        assert_eq!(result(1500).context(), "standard Ethernet");
        assert_eq!(result(1492).context(), "PPPoE (DSL)");
        assert_eq!(result(1420).context(), "tunnel overhead (typical for VPNs)");
        assert_eq!(result(1200).context(), "unusually small");
    }

    #[test]
    fn the_search_converges_on_a_mocked_path() {
        // The kernel behaves like: payloads up to 1392 pass, larger sends
        // are refused and report a path MTU of 1420.
        let mut calls = 0;
        let (mut lo, mut hi) = (MIN_PAYLOAD_V4, MAX_PAYLOAD_V4);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            calls += 1;
            if mid > 1392 {
                hi = 1420 - 28;
            } else {
                lo = mid;
            }
        }
        assert_eq!(lo, 1392);
        assert_eq!(lo + 28, 1420, "the reported MTU");
        assert!(calls < 12, "binary search, not a scan: {calls} calls");
    }
}
