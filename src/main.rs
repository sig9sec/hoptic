mod adhoc;
mod allowlist;
mod analyze;
mod bgp;
mod capacity;
mod config;
mod daily;
mod duration;
mod enrich;
mod geo;
mod live;
mod mtu;
mod notify;
mod pdb;
mod probe;
mod push;
mod resolve;
mod serve;
mod store;
mod trace;
mod web;

use std::path::PathBuf;
use std::str::FromStr;

use anyhow::Context;
use clap::{Parser, Subcommand};

use probe::ProbeProtocol;
use trace::TraceArgs;

/// Network path monitor and visualizer.
#[derive(Parser)]
#[command(name = "hoptic", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Continuously trace a host and print a live results table
    Trace {
        /// Host to trace, as an IP address or a hostname
        target: String,
        /// Probe protocol
        #[arg(
            short = 'P',
            long,
            default_value = "icmp",
            value_parser = ["icmp", "tcp", "udp"]
        )]
        protocol: String,
        /// Destination port (tcp and udp only)
        #[arg(short, long)]
        port: Option<u16>,
        /// Stop after this many rounds (default: run until interrupted)
        #[arg(short, long)]
        rounds: Option<usize>,
        /// First ttl to probe
        #[arg(long, default_value_t = 1)]
        first_ttl: u8,
        /// Maximum ttl to probe
        #[arg(long, default_value_t = 30)]
        max_ttl: u8,
        /// How long each round waits for replies
        #[arg(long, value_parser = duration::parse, default_value = "1s")]
        round_duration: std::time::Duration,
    },
    /// Probe configured targets and store rounds
    Serve {
        /// Path to the TOML config
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Download or refresh the MaxMind GeoLite2 databases
    UpdateGeo {
        /// Path to the TOML config
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
    },
    /// Discover the path MTU to a host (largest unfragmented packet)
    Mtu {
        /// Host to measure, as an IP address or a hostname
        target: String,
        /// Give up after this long
        #[arg(long, value_parser = duration::parse, default_value = "4s")]
        timeout: std::time::Duration,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Trace {
            target,
            protocol,
            port,
            rounds,
            first_ttl,
            max_ttl,
            round_duration,
        } => {
            let protocol = ProbeProtocol::from_str(&protocol)
                .map_err(|err| anyhow::anyhow!(err))
                .context("probe protocol")?;
            trace::run(TraceArgs {
                target,
                protocol,
                port,
                rounds,
                first_ttl,
                max_ttl,
                round_duration,
            })
        }
        Command::Serve { config } => {
            init_tracing();
            serve::run(&config)
        }
        Command::UpdateGeo { config } => {
            init_tracing();
            let loaded = crate::config::load(&config)?;
            crate::geo::ensure_current(&loaded)
        }
        Command::Mtu { target, timeout } => {
            let addr = resolve::resolve(&target, resolve::AddressFamily::Auto)
                .with_context(|| format!("resolve {target}"))?;
            eprintln!("probing path MTU to {addr} ...");
            let result = mtu::probe(addr, timeout)?;
            let attribution = match result.limited_by {
                Some(router) => format!(", limited at {router}"),
                None => String::new(),
            };
            println!(
                "{} bytes to {} ({}, {} probes{}{})",
                result.mtu,
                addr,
                result.context(),
                result.attempts,
                attribution,
                if result.verified {
                    ""
                } else {
                    ", unverified (no ICMP feedback observed)"
                }
            );
            Ok(())
        }
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("hoptic=info")),
        )
        .init();
}
