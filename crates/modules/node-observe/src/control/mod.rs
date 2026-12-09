//! Agent side of the managed control protocol (docs/control-protocol.md):
//! deterministic state machines with time passed in, independent of the
//! gRPC binding.

pub mod config;
pub mod lease;
pub mod session;
