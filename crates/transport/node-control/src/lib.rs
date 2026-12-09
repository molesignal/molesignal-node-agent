//! Managed-mode transport (docs/control-protocol.md): the NodeControl gRPC
//! client, the node identity (private key, CSR, certificates on disk) and
//! verification of signed config updates. The protocol logic itself lives
//! in `node-observe::control` (pure state machines); the agent binary drives
//! them over this transport.

pub mod client;
pub mod identity;
pub mod verify;

pub mod proto {
    tonic::include_proto!("molesignal.node.control.v1");
}

/// Transport, identity and verification failures.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: std::io::Error,
    },
    #[error("identity: {0}")]
    Identity(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("rpc {}: {}", .0.code(), .0.message())]
    Rpc(Box<tonic::Status>),
}

impl From<tonic::Status> for ControlError {
    fn from(status: tonic::Status) -> Self {
        Self::Rpc(Box::new(status))
    }
}

impl ControlError {
    pub(crate) fn io(what: &str, source: std::io::Error) -> Self {
        Self::Io {
            what: what.to_string(),
            source,
        }
    }

    /// The server speaks another major version (`FAILED_PRECONDITION`
    /// "UNSUPPORTED_PROTOCOL ...").
    pub fn is_unsupported_protocol(&self) -> bool {
        matches!(self, Self::Rpc(s)
            if s.code() == tonic::Code::FailedPrecondition
                && s.message().starts_with("UNSUPPORTED_PROTOCOL"))
    }
}
