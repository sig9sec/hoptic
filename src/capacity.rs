//! Line capacity and latency under load, measured on demand.
//!
//! A run saturates the line for a few seconds in each direction against an
//! HTTP test server and reports the throughput. While the line is loaded, a
//! one-second traceroute measures how far the latency to a destination
//! rises. That rise is the bufferbloat number, and the reason this belongs
//! in a path monitor rather than in a speed test.
//!
//! The measurement moves a lot of traffic and disturbs the line while it
//! runs, so it only ever runs on request, one at a time.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::live::WsOut;
use crate::probe::{self, ProbeConfig, ProbeProtocol};
use crate::resolve;

/// Latency samples: when each round finished, and the destination RTT.
type Samples = Arc<Mutex<Vec<(Instant, Option<i64>)>>>;
/// One transfer stream's outcome: the bytes it moved, and when the first
/// of them arrived.
type Stream = thread::JoinHandle<Result<(u64, Option<Instant>), String>>;

/// Cloudflare's public speed endpoints. The download size is a request
/// size, not a transfer size: a run re-requests until its time is up, and
/// cuts the last response short.
pub const DEFAULT_DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=25000000";
pub const DEFAULT_UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";

/// Parallel streams per direction. One TCP stream under-measures a fast or
/// a long-latency line.
const STREAMS: usize = 4;
/// How long each direction saturates the line.
const PHASE: Duration = Duration::from_secs(10);
/// Rounds measured before any load, to know the idle latency.
const IDLE: Duration = Duration::from_secs(4);
/// Round duration of the latency probe.
const ROUND: Duration = Duration::from_secs(1);

/// The whole run takes this long, plus the round in progress at the end.
pub const TOTAL: Duration =
    Duration::from_secs(IDLE.as_secs() + 2 * PHASE.as_secs() + ROUND.as_secs());

/// One finished run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CapacityResult {
    pub vantage: String,
    pub at_ms: i64,
    /// Host of the test server the line was measured against.
    pub server: String,
    pub download_bps: i64,
    pub upload_bps: i64,
    /// The destination the latency probe traced.
    pub probe_host: Option<String>,
    /// Destination round-trip time with the line idle, then while the
    /// download and the upload saturated it. `None` when the destination
    /// never answered.
    pub idle_rtt_us: Option<i64>,
    pub download_rtt_us: Option<i64>,
    pub upload_rtt_us: Option<i64>,
}

/// Run the whole measurement: idle rounds, then download, then upload,
/// with the latency probe tracing throughout.
pub fn run(host: &str) -> Result<CapacityResult, String> {
    let started = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let samples = Arc::new(Mutex::new(Vec::new()));
    let prober = {
        let (stop, samples) = (Arc::clone(&stop), Arc::clone(&samples));
        match resolve::resolve(host, resolve::AddressFamily::Auto) {
            Ok(addr) => Some(
                thread::Builder::new()
                    .name("hoptic-load-probe".to_string())
                    .spawn(move || trace_until(addr, stop, samples)),
            ),
            Err(err) => {
                tracing::warn!("latency probe disabled, {host} does not resolve: {err}");
                None
            }
        }
    };
    thread::sleep(IDLE);
    let download_started = Instant::now();
    let download_bps = download(DEFAULT_DOWNLOAD_URL, PHASE, STREAMS)?;
    let upload_started = Instant::now();
    let upload_bps = upload(DEFAULT_UPLOAD_URL, PHASE, STREAMS)?;
    stop.store(true, Ordering::Relaxed);
    // A tracer cannot be cancelled mid-round; this waits for the one in progress.
    if let Some(Ok(prober)) = prober {
        let _ = prober.join();
    }
    let samples = samples.lock().expect("latency samples poisoned");
    Ok(CapacityResult {
        vantage: String::new(),
        at_ms: crate::live::unix_ms(std::time::SystemTime::now()),
        server: "speed.cloudflare.com".to_string(),
        download_bps,
        upload_bps,
        probe_host: Some(host.to_string()),
        idle_rtt_us: phase_rtt(&samples, started, Some(download_started)),
        download_rtt_us: phase_rtt(&samples, download_started, Some(upload_started)),
        upload_rtt_us: phase_rtt(&samples, upload_started, None),
    })
}

/// The median destination round-trip time of the rounds that finished in a
/// phase. Rounds without an answer are left out; none at all is `None`.
fn phase_rtt(
    samples: &[(Instant, Option<i64>)],
    from: Instant,
    to: Option<Instant>,
) -> Option<i64> {
    let mut values: Vec<i64> = samples
        .iter()
        .filter(|(at, _)| *at >= from && to.is_none_or(|to| *at < to))
        .filter_map(|(_, rtt_us)| *rtt_us)
        .collect();
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    Some(values[values.len() / 2])
}

/// Run the measurement on its own thread. The writer is told to hold its
/// analysis while the line is loaded, then stores the result, which is
/// published from there like every stored round. A run that could not
/// measure is published as an error. `running` is the one-at-a-time flag
/// of the caller; it is cleared when the run ends.
pub fn spawn(
    host: &str,
    vantage: &str,
    writer: std::sync::mpsc::SyncSender<crate::serve::WriterMsg>,
    bus: tokio::sync::broadcast::Sender<String>,
    running: Arc<AtomicBool>,
) -> Result<(), String> {
    let (host, vantage) = (host.to_string(), vantage.to_string());
    thread::Builder::new()
        .name("hoptic-capacity".to_string())
        .spawn(move || {
            let until_ms = crate::live::now_ms()
                + i64::try_from(TOTAL.as_millis()).unwrap_or(i64::MAX)
                + 5_000;
            let _ = writer.send(crate::serve::WriterMsg::Load {
                until_ms: Some(until_ms),
            });
            let outcome = run(&host);
            let _ = writer.send(crate::serve::WriterMsg::Load { until_ms: None });
            let failure = match outcome {
                Ok(result) => {
                    let result = CapacityResult { vantage, ..result };
                    let _ = writer.send(crate::serve::WriterMsg::Capacity(Box::new(result)));
                    None
                }
                Err(error) => Some(error),
            };
            if let Some(error) = failure
                && let Ok(json) = serde_json::to_string(&WsOut::Capacity {
                    result: None,
                    error: Some(error),
                })
            {
                let _ = bus.send(json);
            }
            running.store(false, Ordering::Relaxed);
        })
        .map_err(|err| err.to_string())?;
    Ok(())
}

/// Keep tracerouting `addr` in one-second rounds until `stop` is set,
/// recording when each round finished and the destination round-trip time.
fn trace_until(addr: std::net::IpAddr, stop: Arc<AtomicBool>, samples: Samples) {
    let config = ProbeConfig {
        target: addr,
        protocol: ProbeProtocol::Icmp,
        target_port: 0,
        first_ttl: 1,
        max_ttl: 30,
        max_rounds: Some(1),
        round_duration: ROUND,
        read_timeout: None,
    };
    while !stop.load(Ordering::Relaxed) {
        let result = probe::run(&config, |round| {
            let rtt = round
                .hops
                .iter()
                .rev()
                .find(|hop| hop.destination)
                .and_then(|hop| hop.rtt)
                .map(|rtt| rtt.as_micros().min(i64::MAX as u128) as i64);
            samples
                .lock()
                .expect("latency samples poisoned")
                .push((Instant::now(), rtt));
        });
        if !matches!(result, Ok(()) | Err(probe::ProbeError::MissingPrivilege)) {
            // Transient send errors (a down interface, ENOBUFS under load)
            // end the round early; the next round simply starts sooner.
            thread::sleep(ROUND);
        }
    }
}

/// Bits per second the download direction carried.
fn download(url: &str, duration: Duration, streams: usize) -> Result<i64, String> {
    let deadline = Instant::now() + duration;
    let handles: Vec<_> = (0..streams)
        .map(|_| {
            let url = url.to_string();
            thread::spawn(move || {
                let mut bytes = 0u64;
                let mut first_byte = None;
                let mut buffer = vec![0u8; 64 * 1024];
                while Instant::now() < deadline {
                    let left =
                        deadline.saturating_duration_since(Instant::now()) + Duration::from_secs(5);
                    let mut response = ureq::get(url.as_str())
                        .config()
                        .timeout_global(Some(left))
                        .build()
                        .call()
                        .map_err(|err| format!("GET {url}: {err}"))?;
                    let mut body = response.body_mut().as_reader();
                    // A body cut short by the deadline, or dropped by the
                    // server, is not an error once bytes have been counted.
                    while let Ok(read) = body.read(&mut buffer) {
                        if read == 0 || Instant::now() >= deadline {
                            break;
                        }
                        bytes += read as u64;
                        first_byte.get_or_insert_with(Instant::now);
                    }
                }
                Ok::<_, String>((bytes, first_byte))
            })
        })
        .collect();
    rate(handles, deadline, url)
}

/// A body that streams zeros until a deadline, counting what it handed out.
struct Zeros {
    deadline: Instant,
    bytes: Arc<AtomicU64>,
    first_byte: Arc<OnceLock<Instant>>,
}

impl Read for Zeros {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Ok(0);
        }
        let length = buffer.len().min(64 * 1024);
        buffer[..length].fill(0);
        self.bytes.fetch_add(length as u64, Ordering::Relaxed);
        let _ = self.first_byte.set(Instant::now());
        Ok(length)
    }
}

/// Bits per second the upload direction carried. One request per stream,
/// ended by the deadline rather than by a size.
fn upload(url: &str, duration: Duration, streams: usize) -> Result<i64, String> {
    let deadline = Instant::now() + duration;
    let handles: Vec<_> = (0..streams)
        .map(|_| {
            let url = url.to_string();
            thread::spawn(move || {
                let bytes = Arc::new(AtomicU64::new(0));
                let first_byte = Arc::new(OnceLock::new());
                let mut body = Zeros {
                    deadline,
                    bytes: Arc::clone(&bytes),
                    first_byte: Arc::clone(&first_byte),
                };
                let response = ureq::post(url.as_str())
                    .config()
                    .timeout_global(Some(
                        deadline.saturating_duration_since(Instant::now())
                            + Duration::from_secs(10),
                    ))
                    .build()
                    .send(ureq::SendBody::from_reader(&mut body))
                    .map_err(|err| format!("POST {url}: {err}"))?;
                if !response.status().is_success() {
                    return Err(format!("POST {url}: status {}", response.status()));
                }
                Ok::<_, String>((bytes.load(Ordering::Relaxed), first_byte.get().copied()))
            })
        })
        .collect();
    rate(handles, deadline, url)
}

/// Join the streams and turn their byte counts into a rate. The clock runs
/// from the first byte, so connection setup does not count against the line.
fn rate(handles: Vec<Stream>, deadline: Instant, url: &str) -> Result<i64, String> {
    let mut bytes = 0u64;
    let mut first_byte: Option<Instant> = None;
    let mut errors = Vec::new();
    for handle in handles {
        match handle.join() {
            Ok(Ok((counted, first))) => {
                bytes += counted;
                if let Some(first) = first {
                    first_byte = Some(first_byte.map_or(first, |earlier| earlier.min(first)));
                }
            }
            Ok(Err(err)) => errors.push(err),
            Err(_) => errors.push("a stream panicked".to_string()),
        }
    }
    let Some(first_byte) = first_byte else {
        return Err(format!("no data from {url}: {}", errors.join("; ")));
    };
    let active = deadline.max(Instant::now()) - first_byte;
    Ok((bytes as f64 * 8.0 / active.as_secs_f64().max(0.001)) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A throwaway HTTP server: every path answers GET with `body`,
    /// swallows POST bodies (sized or chunked), and counts what it received.
    fn server(body: Vec<u8>) -> (String, Arc<AtomicU64>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let received = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&received);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let (mut head_end, mut chunked, mut content_length) = (None, false, 0usize);
                while let Ok(read) = stream.read(&mut chunk) {
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if head_end.is_none()
                        && let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let head = String::from_utf8_lossy(&buffer[..at]).to_ascii_lowercase();
                        chunked = head.contains("transfer-encoding: chunked");
                        content_length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|value| value.trim().parse().ok())
                            .unwrap_or(0);
                        head_end = Some(at + 4);
                    }
                    if let Some(start) = head_end {
                        let done = if chunked {
                            buffer.ends_with(b"0\r\n\r\n")
                        } else {
                            buffer.len() >= start + content_length
                        };
                        if done {
                            break;
                        }
                    }
                }
                if let Some(start) = head_end {
                    counter.fetch_add((buffer.len() - start) as u64, Ordering::Relaxed);
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        (base, received)
    }

    #[test]
    fn download_repeats_the_request_and_reports_a_rate() {
        let (base, _) = server(vec![0u8; 256 * 1024]);
        let rate = download(&format!("{base}/down"), Duration::from_millis(400), 2).unwrap();
        assert!(rate > 0, "a loopback transfer carries data");

        let err = download("http://127.0.0.1:9/down", Duration::from_millis(200), 1).unwrap_err();
        assert!(
            err.contains("127.0.0.1:9"),
            "the error names the server: {err}"
        );
    }

    #[test]
    fn upload_streams_until_the_deadline() {
        let (base, received) = server(Vec::new());
        let rate = upload(&format!("{base}/up"), Duration::from_millis(300), 1).unwrap();
        assert!(rate > 0);
        assert!(
            received.load(Ordering::Relaxed) > 0,
            "the server got a body"
        );
    }

    /// Each phase reports its own rounds; a phase without answers is `None`.
    #[test]
    fn phase_rtt_uses_the_rounds_that_finished_inside_the_phase() {
        let t0 = Instant::now();
        let at = |seconds: u64| t0 + Duration::from_secs(seconds);
        let samples = [
            (at(1), Some(10_000)),
            (at(2), Some(30_000)), // one outlier does not move the median
            (at(3), Some(12_000)),
            (at(5), None), // the destination missed under load
            (at(6), Some(40_000)),
        ];
        assert_eq!(phase_rtt(&samples, at(0), Some(at(4))), Some(12_000));
        assert_eq!(phase_rtt(&samples, at(4), Some(at(8))), Some(40_000));
        assert_eq!(
            phase_rtt(&samples, at(7), None),
            None,
            "no rounds, no value"
        );
        assert_eq!(
            phase_rtt(&[(at(5), None)], at(4), None),
            None,
            "only misses"
        );
    }
}
