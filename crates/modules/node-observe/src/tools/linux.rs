//! Attach the real probes behind the tool engines.

use node_ebpf::linux::{DropwatchAdmission, DropwatchProbe, TcpRetransmitProbe};

use super::dropwatch::DropwatchTool;
use super::tcpshark::TcpsharkTool;
use super::{ToolEngine, ToolError, ToolName, ToolSpec};
use crate::dropwatch::DropReasonNames;
use crate::packet::filter::PacketFilter;

pub fn open_engine(
    spec: &ToolSpec,
    filter: PacketFilter,
) -> Result<Box<dyn ToolEngine>, ToolError> {
    let attach_err = |e: node_ebpf::BpfError| {
        ToolError::Unavailable(format!("attach {}: {e}", spec.tool.as_str()))
    };
    Ok(match spec.tool {
        ToolName::Dropwatch => {
            // BPF admission: the filter's protocol as a prefilter and the
            // rate limit before the perf buffer (the userspace limiter
            // still applies).
            let probe = DropwatchProbe::attach_with(DropwatchAdmission {
                l4_proto: filter.required_ip_protocol().unwrap_or(0),
                max_events_per_second: spec.max_events_per_second,
            })
            .map_err(attach_err)?;
            Box::new(DropwatchTool::new(
                Box::new(probe),
                DropReasonNames::load().unwrap_or_default(),
                Box::new(crate::softirq_tracing::KsymSymbolizer),
                filter,
                spec.devices.clone(),
            ))
        }
        ToolName::Tcpshark => {
            let probe = TcpRetransmitProbe::attach().map_err(attach_err)?;
            Box::new(TcpsharkTool::new(Box::new(probe), filter, spec.enable_tlp))
        }
        ToolName::Perf if spec.runtime.is_some() => {
            let runtime = spec.runtime.expect("checked");
            let options = spec.cpu_options();
            let target = match &options.container_id {
                Some(id) => crate::runtime_profile::RuntimeTarget::Container(id.clone()),
                None => crate::runtime_profile::RuntimeTarget::Process(options.tgid),
            };
            let tool = crate::runtime_profile::tool::RuntimeProfileTool::start(
                spec.runtime_tools.clone(),
                runtime.language,
                runtime.mode,
                target,
                options.frequency_hz,
                spec.duration,
            )
            .map_err(ToolError::Unavailable)?;
            Box::new(match &spec.pprof_out {
                Some(path) => tool.with_pprof_out(path.clone()),
                None => tool,
            })
        }
        ToolName::Perf => {
            let options = spec.cpu_options();
            let platform = node_platform::LinuxProcfsPlatform::new();
            let kernel = std::sync::Arc::new(crate::softirq_tracing::KsymSymbolizer);
            let user = std::sync::Arc::new(node_platform::usym::UserSymbolizer::new("/"));
            let tool = match options.mode {
                crate::cpu_profile::ProfileMode::OnCpu => {
                    let source = crate::cpu_profile::attach_sampler(&options, &platform)
                        .map_err(ToolError::Unavailable)?;
                    super::perf::PerfTool::new(source, options, kernel, user)
                }
                crate::cpu_profile::ProfileMode::OffCpu => {
                    let source = crate::cpu_profile::offcpu::attach_offcpu(&options, &platform)
                        .map_err(ToolError::Unavailable)?;
                    super::perf::PerfTool::offcpu(source, options, kernel, user)
                }
                crate::cpu_profile::ProfileMode::Memory(mode) => {
                    let source =
                        crate::cpu_profile::memory::attach_memory(mode, &options, &platform)
                            .map_err(ToolError::Unavailable)?;
                    super::perf::PerfTool::memory(source, mode, options, kernel, user)
                }
            };
            Box::new(match &spec.pprof_out {
                Some(path) => tool.with_pprof_out(path.clone()),
                None => tool,
            })
        }
        ToolName::Iotracing => {
            let options = spec.io_options();
            let source =
                crate::iotracing::attach_probe(&options).map_err(ToolError::Unavailable)?;
            let platform: std::sync::Arc<dyn node_platform::Platform> =
                std::sync::Arc::new(node_platform::LinuxProcfsPlatform::new());
            Box::new(super::iotracing::IotracingTool::new(
                source,
                options,
                std::sync::Arc::new(crate::iotracing::PlatformResolver(platform)),
                std::sync::Arc::new(crate::softirq_tracing::KsymSymbolizer),
            ))
        }
    })
}
