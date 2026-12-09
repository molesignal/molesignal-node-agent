//! Typed rule runtime for AutoTracing: the building blocks every
//! AutoTracing rule needs, as composable pieces.
//!
//! - [`threshold`]: absolute + delta thresholds and trigger scores;
//! - [`rate`]: clock-safe percentages from cumulative counters;
//! - [`window`]: sliding window + burst rule;
//! - [`cooldown`]: per-key cooldown on a monotonic clock, persisted across
//!   restarts clock-safely;
//! - [`filter`]: container include/exclude and known-issue filters;
//! - [`select`]: trace target selection (score, tie-break, cooldown).
//!
//! Time is always passed in explicitly (`Duration` since a monotonic
//! origin, `SystemTime` only for persistence), so every rule is
//! deterministic under test.

pub mod cooldown;
pub mod filter;
pub mod rate;
pub mod select;
pub mod threshold;
pub mod window;

pub use cooldown::Cooldown;
pub use filter::{ContainerField, ContainerFilter, KnownIssues};
pub use rate::{CounterRates, Rates};
pub use select::select_target;
pub use threshold::{Threshold, max_score};
pub use window::{BurstRule, SlidingWindow};
