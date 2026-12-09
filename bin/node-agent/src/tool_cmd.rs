//! `tool` subcommand: a thin adapter from CLI flags to the shared tool
//! library (`node_observe::tools`). Flag validation, the run loop, the
//! output schema and the formatting all live in the library, which the
//! managed `tool` tasks use too.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::anyhow;
use clap::{Args, Subcommand};
use node_observe::tools::output::{JsonSink, TextSink};
use node_observe::tools::{
    DeviceSelect, RunOptions, StopSignal, ToolError, ToolName, ToolSink, ToolSpec,
};

/// On-demand tools.
#[derive(Debug, Subcommand)]
pub enum ToolCommand {
    /// Trace kernel packet drops: reason, location, device, decoded headers
    /// and kernel stack.
    Dropwatch {
        #[command(flatten)]
        common: CommonArgs,
        /// Only these interfaces (comma-separated); drops without a
        /// net_device are skipped.
        #[arg(long, conflicts_with = "device_excluded")]
        device: Option<String>,
        /// All interfaces except these (comma-separated); drops without a
        /// net_device are kept.
        #[arg(long)]
        device_excluded: Option<String>,
    },
    /// Trace TCP retransmissions: phase, reason and connection state.
    Tcpshark {
        /// Capture mode.
        #[arg(long, default_value = "retransmit", value_parser = ["retransmit"])]
        mode: String,
        /// Include Tail Loss Probe events.
        #[arg(long, visible_alias = "tlp")]
        enable_tlp: bool,
        #[command(flatten)]
        common: CommonArgs,
    },
    /// Attribute IO to processes and files over a window (page cache and
    /// block layer, with q2c/d2c latency) plus io_schedule stalls.
    Iotracing {
        /// Only these devices, `major:minor` comma-separated (e.g. 8:0,253:0).
        #[arg(long)]
        device: Option<String>,
        /// Trace window in seconds.
        #[arg(long, default_value_t = 8)]
        duration: u64,
        /// Keep the N most recent io_schedule stall stacks.
        #[arg(long, default_value_t = 10)]
        max_stack: usize,
        /// Top N processes.
        #[arg(long, default_value_t = 10)]
        max_process: usize,
        /// Top N files per process.
        #[arg(long, default_value_t = 5)]
        max_files_per_process: usize,
        /// io_schedule stall threshold in milliseconds.
        #[arg(long, default_value_t = 100)]
        schedule_threshold: u64,
        /// Output format.
        #[arg(long, default_value = "text", value_parser = ["text", "json"])]
        output: String,
    },
    /// Sample on-CPU stacks (99 Hz) of the host, a process or a container
    /// and print the flame graph.
    Perf {
        /// Only this process.
        #[arg(long, conflicts_with = "container_id")]
        pid: Option<u32>,
        /// Only this container (id or id prefix).
        #[arg(long)]
        container_id: Option<String>,
        /// Sampling window in seconds.
        #[arg(long, default_value_t = 5)]
        duration: u64,
        /// `oncpu` (99 Hz stack sampling), `offcpu` (time spent switched
        /// out: blocked or waiting on the runqueue), or memory:
        /// `virtual_alloc` (anonymous mmap bytes), `physical_alloc` (new
        /// anonymous pages), `physical_usage` (pages still mapped at the end).
        /// With `--language java`: `oncpu`, `alloc` (object allocation) or
        /// `live` (object usage); `--language python`: `oncpu`.
        #[arg(long, default_value = "oncpu", value_parser = [
            "oncpu", "offcpu", "virtual_alloc", "physical_alloc", "physical_usage",
            "alloc", "live",
        ])]
        mode: String,
        /// `native` (eBPF), `java` (async-profiler) or `python` (py-spy);
        /// language runtimes need `--pid` or `--container-id`.
        #[arg(long, default_value = "native", value_parser = ["native", "java", "python"])]
        language: String,
        /// Directory of the external profilers
        /// (`async-profiler/bin/asprof`, `async-profiler/lib/libasyncProfiler.so`,
        /// `py-spy`).
        #[arg(long, default_value = node_observe::runtime_profile::RuntimeTools::DEFAULT_DIR)]
        tool_dir: std::path::PathBuf,
        /// Off-CPU: `all`, `blocked` or `runqueue`.
        #[arg(long, value_parser = ["all", "blocked", "runqueue"])]
        phase: Option<String>,
        /// Off-CPU: ignore intervals shorter than this (default 1000 µs).
        #[arg(long)]
        min_duration_us: Option<u64>,
        /// Physical memory modes: percent of new pages sampled (1-100).
        #[arg(long)]
        probability: Option<u32>,
        /// Samples per second per CPU.
        #[arg(long, default_value_t = 99)]
        frequency: u64,
        /// Also write the complete profile as pprof (uncompressed protobuf)
        /// to this file, e.g. for `go tool pprof`.
        #[arg(long)]
        pprof_out: Option<std::path::PathBuf>,
        /// Output format.
        #[arg(long, default_value = "text", value_parser = ["text", "json"])]
        output: String,
    },
}

#[derive(Debug, Args)]
pub struct CommonArgs {
    /// Packet filter (tcpdump subset, e.g. "tcp and port 80"); empty = all.
    #[arg(long, default_value = "")]
    filter: String,
    /// Stop after N seconds (0 = until SIGINT/SIGTERM).
    #[arg(long, default_value_t = 0)]
    duration: u64,
    /// Output format.
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    output: String,
    /// Rate limit in events per second (0 = unlimited).
    #[arg(long, default_value_t = 0)]
    max_events_per_second: u64,
}

impl ToolCommand {
    fn output(&self) -> &str {
        match self {
            Self::Dropwatch { common, .. } | Self::Tcpshark { common, .. } => &common.output,
            Self::Iotracing { output, .. } | Self::Perf { output, .. } => output,
        }
    }

    /// The library spec these flags describe.
    pub fn spec(&self) -> Result<ToolSpec, String> {
        let streaming = |mut spec: ToolSpec, common: &CommonArgs| {
            spec.filter = common.filter.clone();
            spec.duration = Duration::from_secs(common.duration);
            spec.max_events_per_second = common.max_events_per_second;
            spec
        };
        Ok(match self {
            Self::Dropwatch {
                common,
                device,
                device_excluded,
            } => {
                let list = |v: &Option<String>| v.iter().cloned().collect::<Vec<_>>();
                let spec = ToolSpec {
                    devices: DeviceSelect::from_lists(&list(device), &list(device_excluded))?,
                    ..ToolSpec::new(ToolName::Dropwatch)
                };
                streaming(spec, common)
            }
            Self::Tcpshark {
                enable_tlp, common, ..
            } => streaming(
                ToolSpec {
                    enable_tlp: *enable_tlp,
                    ..ToolSpec::new(ToolName::Tcpshark)
                },
                common,
            ),
            Self::Iotracing {
                device,
                duration,
                max_stack,
                max_process,
                max_files_per_process,
                schedule_threshold,
                ..
            } => {
                let mut spec = ToolSpec::new(ToolName::Iotracing);
                spec.duration = Duration::from_secs(*duration);
                spec.io.devices =
                    node_observe::iotracing::parse_devices(device.as_deref().unwrap_or(""))?;
                spec.io.max_stack = *max_stack;
                spec.io.max_process = *max_process;
                spec.io.max_files_per_process = *max_files_per_process;
                spec.io.schedule_threshold = Duration::from_millis(*schedule_threshold);
                spec
            }
            Self::Perf {
                pid,
                container_id,
                duration,
                frequency,
                pprof_out,
                mode,
                phase,
                min_duration_us,
                probability,
                language,
                tool_dir,
                ..
            } => {
                let mut spec = ToolSpec::new(ToolName::Perf);
                spec.duration = Duration::from_secs(*duration);
                spec.cpu.tgid = pid.unwrap_or(0);
                spec.cpu.container_id = container_id.clone();
                spec.cpu.frequency_hz = *frequency;
                spec.pprof_out = pprof_out.clone();
                spec.runtime_tools =
                    node_observe::runtime_profile::RuntimeTools::new(tool_dir.clone());
                if let Some(language) =
                    node_observe::runtime_profile::RuntimeLanguage::parse(language)
                {
                    let mode = node_observe::runtime_profile::RuntimeMode::parse(language, mode)?;
                    spec.runtime = Some(node_observe::tools::RuntimeSpec { language, mode });
                    return Ok(spec);
                }
                spec.cpu.mode =
                    node_observe::cpu_profile::ProfileMode::parse(mode).ok_or("invalid mode")?;
                if let Some(phase) = phase {
                    spec.cpu.offcpu_phase =
                        node_observe::cpu_profile::offcpu::OffcpuPhase::parse(phase)
                            .ok_or("invalid phase")?;
                }
                if let Some(us) = min_duration_us {
                    spec.cpu.offcpu_min_duration = Duration::from_micros(*us);
                }
                if let Some(p) = probability {
                    spec.cpu.probability = *p;
                }
                spec
            }
        })
    }
}

pub fn run(cmd: &ToolCommand) -> Result<(), anyhow::Error> {
    // Perf ring buffers need RLIMIT_MEMLOCK headroom.
    #[cfg(target_os = "linux")]
    if let Err(e) = node_ebpf::linux::raise_memlock_rlimit() {
        eprintln!("warning: cannot raise RLIMIT_MEMLOCK ({e}); perf buffers may fail");
    }
    let spec = cmd.spec().map_err(|e| anyhow!(e))?;
    let filter = spec.validate(false).map_err(|e| anyhow!(e))?;
    let mut engine = node_observe::tools::open_engine(&spec, filter)?;

    let cancel = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, cancel.clone())?;
    }
    let stop = StopSignal::new(spec.duration, cancel);

    let stdout = std::io::stdout().lock();
    let mut sink: Box<dyn ToolSink> = match cmd.output() {
        "json" => Box::new(JsonSink::new(stdout)),
        _ => Box::new(TextSink::new(stdout)),
    };
    let outcome = node_observe::tools::run(
        engine.as_mut(),
        sink.as_mut(),
        spec.max_events_per_second,
        &|| stop.stopped(),
        RunOptions::default(),
    );
    match outcome {
        Ok(summary) => {
            let _ = writeln!(std::io::stderr(), "{}", summary.to_json());
            Ok(())
        }
        // The reader went away (`| head`): a normal end for a CLI stream.
        Err(ToolError::Sink(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{Cli, Command};

    fn spec(args: &[&str]) -> Result<ToolSpec, String> {
        let cli = Cli::try_parse_from([&["molesignal-node-agent", "tool"], args].concat())
            .map_err(|e| e.to_string())?;
        let Command::Tool { tool } = cli.command else {
            panic!("not a tool command");
        };
        tool.spec()
    }

    #[test]
    fn flags_map_onto_the_shared_spec() {
        let s = spec(&[
            "dropwatch",
            "--filter",
            "tcp and port 80",
            "--device",
            "eth0,eth1",
            "--duration",
            "5",
        ])
        .unwrap();
        assert_eq!(
            s.devices,
            DeviceSelect::Only(vec!["eth0".into(), "eth1".into()])
        );
        assert_eq!(s.duration, Duration::from_secs(5));
        assert_eq!(s.filter, "tcp and port 80");
        let s = spec(&["tcpshark", "--tlp", "--max-events-per-second", "10"]).unwrap();
        assert!(s.enable_tlp);
        assert_eq!(s.max_events_per_second, 10);
        // The same spec a managed task would carry.
        assert_eq!(ToolSpec::from_json(&s.to_json()).unwrap(), s);
    }

    #[test]
    fn iotracing_flags_map_onto_the_shared_spec() {
        let s = spec(&[
            "iotracing",
            "--device",
            "259:3,8:0",
            "--duration",
            "10",
            "--max-process",
            "3",
        ])
        .unwrap();
        assert_eq!(s.io.devices, vec![(259, 3), (8, 0)]);
        assert_eq!(s.io_options().duration, Duration::from_secs(10));
        assert_eq!(s.io.max_process, 3);
        assert_eq!(ToolSpec::from_json(&s.to_json()).unwrap(), s);
        assert_eq!(
            spec(&["iotracing"]).unwrap().duration,
            Duration::from_secs(8)
        );
        assert!(spec(&["iotracing", "--device", "sda"]).is_err());
        assert!(
            spec(&["iotracing", "--duration", "0"])
                .unwrap()
                .validate(false)
                .is_err()
        );
    }

    #[test]
    fn perf_flags_map_onto_the_shared_spec() {
        let s = spec(&["perf", "--container-id", "abc123", "--duration", "3"]).unwrap();
        assert_eq!(s.cpu_options().container_id.as_deref(), Some("abc123"));
        assert_eq!(s.cpu_options().duration, Duration::from_secs(3));
        assert_eq!(ToolSpec::from_json(&s.to_json()).unwrap(), s);
        assert_eq!(spec(&["perf"]).unwrap().duration, Duration::from_secs(5));
        assert!(
            spec(&["perf", "--pid", "1", "--container-id", "x"]).is_err(),
            "pid or container"
        );
        let off = spec(&[
            "perf",
            "--mode",
            "offcpu",
            "--phase",
            "runqueue",
            "--min-duration-us",
            "200",
        ])
        .unwrap();
        assert_eq!(off.cpu.mode, node_observe::cpu_profile::ProfileMode::OffCpu);
        assert_eq!(
            off.cpu.offcpu_phase,
            node_observe::cpu_profile::offcpu::OffcpuPhase::Runqueue
        );
        assert!(off.validate(false).is_ok());
        assert!(
            spec(&["perf", "--phase", "blocked"])
                .unwrap()
                .validate(false)
                .is_err(),
            "phase needs offcpu"
        );
        let mem = spec(&["perf", "--mode", "physical_alloc", "--probability", "20"]).unwrap();
        assert_eq!(
            mem.cpu.mode,
            node_observe::cpu_profile::ProfileMode::Memory(
                node_observe::cpu_profile::memory::MemoryMode::PhysicalAlloc
            )
        );
        assert_eq!(mem.cpu.probability, 20);
        assert!(mem.validate(false).is_ok());
        assert!(
            spec(&["perf", "--probability", "20"])
                .unwrap()
                .validate(false)
                .is_err(),
            "probability needs a physical mode"
        );
    }

    #[test]
    fn invalid_flags_are_rejected() {
        assert!(spec(&["dropwatch", "--device", "a", "--device-excluded", "b"]).is_err());
        assert!(spec(&["tcpshark", "--mode", "connect"]).is_err());
        assert!(spec(&["dropwatch", "--output", "yaml"]).is_err());
        assert!(spec(&["dropwatch", "--device", "eth0", "--enable-tlp"]).is_err());
        let s = spec(&["dropwatch", "--filter", "tcp and ("]).unwrap();
        assert!(s.validate(false).is_err());
    }
}
