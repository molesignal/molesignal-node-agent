//! `iotracing` tool engine: one [`IotracingSession`] over the run window,
//! emitting the snapshot as a single `iotracing` record at the end
//! (the same body as the AutoTracing rule, without `reason_snapshot`).

use std::sync::Arc;

use super::{EngineCounters, SOURCE_TOOLS, ToolEngine, ToolName, ToolRecord};
use crate::container_attribution::EventCgroupNetns;
use crate::iotracing::{IoResolver, IotracingOptions, IotracingSession, IotracingSource};
use crate::softirq_tracing::StackSymbolizer;

pub struct IotracingTool {
    session: Option<IotracingSession>,
    resolver: Arc<dyn IoResolver>,
    symbolizer: Arc<dyn StackSymbolizer>,
    lost_samples: u64,
}

impl IotracingTool {
    pub fn new(
        source: Box<dyn IotracingSource>,
        options: IotracingOptions,
        resolver: Arc<dyn IoResolver>,
        symbolizer: Arc<dyn StackSymbolizer>,
    ) -> Self {
        Self {
            session: Some(IotracingSession::new(source, options)),
            resolver,
            symbolizer,
            lost_samples: 0,
        }
    }
}

impl ToolEngine for IotracingTool {
    fn tool(&self) -> ToolName {
        ToolName::Iotracing
    }

    fn poll(&mut self, _observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        if let Some(session) = &mut self.session {
            session.poll(self.resolver.as_ref(), self.symbolizer.as_ref())?;
        }
        Ok(Vec::new())
    }

    fn finish(&mut self, observed_unix_nano: i64) -> Result<Vec<ToolRecord>, String> {
        let Some(session) = self.session.take() else {
            return Ok(Vec::new());
        };
        let (mut body, lost) = session.finish(self.resolver.as_ref(), self.symbolizer.as_ref())?;
        self.lost_samples = lost;
        body["source"] = SOURCE_TOOLS.into();
        Ok(vec![ToolRecord {
            event_name: ToolName::Iotracing.event_name(),
            domain: host_observe::event::EventDomain::HostAutotracing,
            kind: host_observe::event::EventKind::Anomaly,
            severity: host_observe::event::Severity::Warn,
            observed_unix_nano,
            body,
            ids: EventCgroupNetns::default(),
            profile: None,
        }])
    }

    fn counters(&self) -> EngineCounters {
        EngineCounters {
            filtered: 0,
            lost_samples: self.lost_samples,
            bpf_rate_limited: 0,
        }
    }
}
