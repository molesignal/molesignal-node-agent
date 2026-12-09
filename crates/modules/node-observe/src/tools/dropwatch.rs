//! `dropwatch` tool engine: the dropwatch probe, packet decoding, device
//! selection and filter, emitting the shared `dropwatch` event body.

use node_ebpf::abi::DropwatchPacketEvent;

use super::{DeviceSelect, EngineCounters, SOURCE_TOOLS, ToolEngine, ToolName, ToolRecord};
use crate::container_attribution::EventCgroupNetns;
use crate::dropwatch::{
    DropReasonNames, DropwatchSource, StackSymbolizer, event_body, event_device,
};
use crate::packet::filter::PacketFilter;

pub struct DropwatchTool {
    source: Box<dyn DropwatchSource>,
    reason_names: DropReasonNames,
    symbolizer: Box<dyn StackSymbolizer>,
    filter: PacketFilter,
    devices: DeviceSelect,
    filtered: u64,
}

impl DropwatchTool {
    pub fn new(
        source: Box<dyn DropwatchSource>,
        reason_names: DropReasonNames,
        symbolizer: Box<dyn StackSymbolizer>,
        filter: PacketFilter,
        devices: DeviceSelect,
    ) -> Self {
        Self {
            source,
            reason_names,
            symbolizer,
            filter,
            devices,
            filtered: 0,
        }
    }

    fn record(&mut self, event: &DropwatchPacketEvent, observed: i64) -> Option<ToolRecord> {
        let packet = crate::packet::parse(&event.pkt_hdr);
        if !self.devices.admits(&event_device(event)) || !self.filter.matches(packet.as_ref()) {
            self.filtered += 1;
            return None;
        }
        Some(ToolRecord {
            event_name: ToolName::Dropwatch.event_name(),
            domain: host_observe::event::EventDomain::HostKernel,
            kind: host_observe::event::EventKind::Anomaly,
            severity: host_observe::event::Severity::Warn,
            observed_unix_nano: observed,
            body: event_body(
                event,
                &self.reason_names,
                self.symbolizer.as_ref(),
                packet.as_ref(),
                SOURCE_TOOLS,
            ),
            ids: EventCgroupNetns {
                memory_css: event.meta.memcg_css_addr,
                netns_cookie: event.meta.netns_cookie,
                netns_inum: event.meta.netns_inum,
                ktime_ns: event.meta.ktime_ns,
            },
            profile: None,
        })
    }
}

impl ToolEngine for DropwatchTool {
    fn tool(&self) -> ToolName {
        ToolName::Dropwatch
    }

    fn poll(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        self.source.poll().map_err(|e| e.to_string())?;
        let events = self.source.take_events();
        Ok(events
            .iter()
            .filter_map(|e| self.record(e, observed_unix_nano))
            .collect())
    }

    fn counters(&self) -> EngineCounters {
        let stats = self.source.stats();
        EngineCounters {
            filtered: self.filtered,
            lost_samples: stats.lost_samples,
            bpf_rate_limited: stats.bpf_rate_limited,
        }
    }
}
