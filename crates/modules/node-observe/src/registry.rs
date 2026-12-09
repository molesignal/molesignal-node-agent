//! Collector registry: registration, lookup, status state machine and
//! independent failure isolation.
//!
//! A collector registers `Enabled`; a failed optional attach (or a config
//! override) moves it to `Degraded`/`Disabled`/`Unsupported` with a reason,
//! while required runtime failures are surfaced to the caller (which gates
//! readiness) rather than silently swallowed.

use std::collections::BTreeMap;

use host_observe::capability::{CapabilityKind, CapabilityState, CapabilityStatus};
use thiserror::Error;

use crate::collector::{Collector, CollectorId, CollectorKind};

/// Registration error.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("collector `{0}` is already registered")]
    DuplicateCollector(String),
    #[error("collector `{0}` is not registered")]
    UnknownCollector(String),
}

/// One registered collector plus its live state.
#[derive(Debug)]
struct CollectorEntry {
    collector: Box<dyn Collector>,
    state: CapabilityState,
    reason: Option<String>,
}

/// Runtime registry with a per-collector state machine.
#[derive(Debug, Default)]
pub struct CollectorRegistry {
    collectors: BTreeMap<String, CollectorEntry>,
}

impl CollectorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a collector; a duplicate name is rejected (keeps the
    /// manifest and the registry consistent). Registered state is
    /// `Enabled`.
    pub fn register(&mut self, collector: Box<dyn Collector>) -> Result<(), RegistryError> {
        let id = collector.id().clone();
        if self.collectors.contains_key(id.as_str()) {
            return Err(RegistryError::DuplicateCollector(id.to_string()));
        }
        self.collectors.insert(
            id.to_string(),
            CollectorEntry {
                collector,
                state: CapabilityState::Enabled,
                reason: None,
            },
        );
        Ok(())
    }

    pub fn get(&self, id: &CollectorId) -> Result<&(dyn Collector + '_), RegistryError> {
        match self.collectors.get(id.as_str()) {
            Some(entry) => Ok(entry.collector.as_ref()),
            None => Err(RegistryError::UnknownCollector(id.to_string())),
        }
    }

    /// Mutable access (scheduling ticks need `&mut`).
    pub fn get_mut(
        &mut self,
        id: &CollectorId,
    ) -> Result<&mut (dyn Collector + '_), RegistryError> {
        match self.collectors.get_mut(id.as_str()) {
            Some(entry) => Ok(entry.collector.as_mut()),
            None => Err(RegistryError::UnknownCollector(id.to_string())),
        }
    }

    /// Move a collector into a new state with an optional reason (a failed
    /// optional attach -> `Degraded`, a config deny -> `Disabled`, an
    /// unsupported platform -> `Unsupported`).
    pub fn set_state(
        &mut self,
        id: &CollectorId,
        state: CapabilityState,
        reason: Option<String>,
    ) -> Result<(), RegistryError> {
        match self.collectors.get_mut(id.as_str()) {
            Some(entry) => {
                entry.state = state;
                entry.reason = reason;
                Ok(())
            }
            None => Err(RegistryError::UnknownCollector(id.to_string())),
        }
    }

    pub fn state(&self, id: &CollectorId) -> Result<CapabilityState, RegistryError> {
        match self.collectors.get(id.as_str()) {
            Some(entry) => Ok(entry.state),
            None => Err(RegistryError::UnknownCollector(id.to_string())),
        }
    }

    pub fn len(&self) -> usize {
        self.collectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.collectors.is_empty()
    }

    /// Status snapshot of every registered collector (stable name order for
    /// easy diffing), reflecting the live state machine rather than a
    /// fixed `Enabled`.
    pub fn statuses(&self) -> Vec<CapabilityStatus> {
        self.collectors
            .values()
            .map(|entry| {
                let kind = match entry.collector.kind() {
                    CollectorKind::Metric => CapabilityKind::MetricCollector,
                    CollectorKind::Event => CapabilityKind::EventTracer,
                    CollectorKind::AutotracingRule => CapabilityKind::AutotracingRule,
                    CollectorKind::Tool => CapabilityKind::Tool,
                    CollectorKind::Profile => CapabilityKind::ProfileMode,
                };
                CapabilityStatus::new(
                    entry.collector.id().to_string(),
                    kind,
                    entry.state,
                    entry.reason.clone(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{CollectorKind, NoopCollector};

    #[test]
    fn register_get_and_statuses() {
        let mut registry = CollectorRegistry::new();
        registry
            .register(Box::new(NoopCollector::new(
                "loadavg",
                CollectorKind::Metric,
            )))
            .expect("register loadavg");
        registry
            .register(Box::new(NoopCollector::new("oom", CollectorKind::Event)))
            .expect("register oom");

        assert_eq!(registry.len(), 2);
        assert!(
            registry
                .get(&CollectorId::new("loadavg"))
                .is_ok_and(|c| c.kind() == CollectorKind::Metric)
        );

        let statuses = registry.statuses();
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].name, "loadavg");
        assert_eq!(statuses[1].name, "oom");
        assert_eq!(statuses[0].state, CapabilityState::Enabled);
    }

    #[test]
    fn duplicate_register_rejected() {
        let mut registry = CollectorRegistry::new();
        registry
            .register(Box::new(NoopCollector::new(
                "loadavg",
                CollectorKind::Metric,
            )))
            .expect("register once");
        let err = registry
            .register(Box::new(NoopCollector::new(
                "loadavg",
                CollectorKind::Metric,
            )))
            .expect_err("duplicate rejected");
        assert_eq!(err, RegistryError::DuplicateCollector("loadavg".into()));
    }

    /// A failed optional attach moves the collector to Degraded with
    /// a reason, and the status snapshot reflects it — it never silently
    /// reports Enabled.
    #[test]
    fn degraded_state_with_reason_is_reported() {
        let mut registry = CollectorRegistry::new();
        registry
            .register(Box::new(NoopCollector::new("oom", CollectorKind::Event)))
            .expect("register");

        registry
            .set_state(
                &CollectorId::new("oom"),
                CapabilityState::Degraded,
                Some("kprobe oom_kill_process not found".into()),
            )
            .expect("set degraded");

        assert_eq!(
            registry.state(&CollectorId::new("oom")),
            Ok(CapabilityState::Degraded)
        );
        let statuses = registry.statuses();
        assert_eq!(statuses[0].state, CapabilityState::Degraded);
        assert_eq!(
            statuses[0].reason.as_deref(),
            Some("kprobe oom_kill_process not found")
        );
    }

    #[test]
    fn unknown_collector_state_is_an_error() {
        let mut registry = CollectorRegistry::new();
        assert_eq!(
            registry.set_state(&CollectorId::new("ghost"), CapabilityState::Disabled, None),
            Err(RegistryError::UnknownCollector("ghost".into()))
        );
    }
}
