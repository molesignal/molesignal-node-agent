//! molesignal-node-agent: CLI, assembly and lifecycle.
//!
//! `bin/node-agent` is the composition root only — no collector
//! implementations live here. Command routing is in [`Command`]; command
//! implementations live in [`commands`].

pub mod commands;
pub mod config;
pub mod config_options;
pub mod doctor;
pub mod health;
pub mod managed;
pub mod shutdown;
pub mod telemetry;
pub mod tool_cmd;

use clap::{Parser, Subcommand};

/// MoleSignal Linux node observability agent.
#[derive(Debug, Parser)]
#[command(
    name = "molesignal-node-agent",
    about = "Host/container metrics, kernel events, AutoTracing and profiling collector for MoleSignal",
    version = node_platform::AGENT_VERSION,
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the collection main loop.
    Run,
    /// Validate the config file and exit.
    ValidateConfig,
    /// Diagnose the runtime environment (kernel/BTF/mount/cgroup/auth/disk/clock).
    Doctor,
    /// Probe the local health endpoint (exit 0 on HTTP 200); for container
    /// liveness/readiness probes. Reads only `MS_HEALTH_ADDR`.
    HealthCheck {
        /// `readyz` (default) or `healthz`.
        #[arg(long, default_value = "readyz", value_parser = ["readyz", "healthz"])]
        endpoint: String,
    },
    /// Run an on-demand tool (dropwatch, tcpshark) in the foreground; the
    /// same library the managed `tool` tasks use.
    Tool {
        #[command(subcommand)]
        tool: tool_cmd::ToolCommand,
    },
    /// Run the enabled collectors locally for a few ticks and print their
    /// metric records as NDJSON (local inspection; nothing is exported).
    Snapshot {
        /// Collection ticks; the first only primes delta collectors.
        #[arg(long, default_value_t = 2)]
        ticks: u32,
        /// Seconds between ticks.
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
        /// Also print host events (`{"tick", "event"}`).
        #[arg(long)]
        events: bool,
    },
    /// Print the capability manifest.
    Capabilities,
    /// Print version information.
    Version,
}

/// Command dispatch entry point.
pub fn run(cli: Cli) -> Result<(), anyhow::Error> {
    match cli.command {
        Command::Run => commands::run(),
        Command::ValidateConfig => commands::validate_config(),
        Command::Doctor => commands::doctor_cmd(),
        Command::HealthCheck { endpoint } => commands::health_check(&endpoint),
        Command::Tool { tool } => tool_cmd::run(&tool),
        Command::Snapshot {
            ticks,
            interval_secs,
            events,
        } => commands::snapshot(ticks, std::time::Duration::from_secs(interval_secs), events),
        Command::Capabilities => commands::capabilities(),
        Command::Version => commands::version(),
    }
}
