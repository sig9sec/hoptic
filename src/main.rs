mod probe;
mod trace;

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
        #[arg(short = 'P', long, value_enum, default_value_t = ProbeProtocol::Icmp)]
        protocol: ProbeProtocol,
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
        #[arg(long, value_parser = trace::parse_round_duration, default_value = "1s")]
        round_duration: std::time::Duration,
    },
    /// Run the daemon with the web UI (not implemented yet)
    Serve,
    /// Download or update the MaxMind databases (not implemented yet)
    UpdateGeo,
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
        } => trace::run(TraceArgs {
            target,
            protocol,
            port,
            rounds,
            first_ttl,
            max_ttl,
            round_duration,
        }),
        Command::Serve => anyhow::bail!("`serve` is not implemented yet (planned for M1)"),
        Command::UpdateGeo => anyhow::bail!("`update-geo` is not implemented yet (planned for M1)"),
    }
}
