//! NodeControl gRPC channels (docs/control-protocol.md §2): one TLS port;
//! `Enroll` runs without a client certificate (the server is verified
//! against the configured bootstrap CA, or the public web PKI roots), every
//! other call presents the enrolled certificate and trusts only the
//! enrollment's `ca_bundle_pem`.

use std::time::Duration;

use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

use crate::ControlError;
use crate::identity::Identity;
use crate::proto::node_control_client::NodeControlClient;
use crate::proto::{
    AgentMessage, ControlMessage, EnrollRequest, EnrollResponse, RotateCertificateRequest,
    RotateCertificateResponse,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the control plane listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    /// `https://host:5086`.
    pub url: String,
    /// TLS server name when it differs from the URL host.
    pub server_name: Option<String>,
}

async fn channel(
    endpoint: &ControlEndpoint,
    ca_pem: Option<&str>,
    identity: Option<&Identity>,
) -> Result<Channel, ControlError> {
    let mut tls = ClientTlsConfig::new();
    tls = match ca_pem {
        Some(pem) => tls.ca_certificate(Certificate::from_pem(pem)),
        None => tls.with_webpki_roots(),
    };
    if let Some(name) = &endpoint.server_name {
        tls = tls.domain_name(name.clone());
    }
    if let Some(identity) = identity {
        tls = tls.identity(tonic::transport::Identity::from_pem(
            &identity.cert_pem,
            &identity.key_pem,
        ));
    }
    Endpoint::from_shared(endpoint.url.clone())
        .map_err(|e| ControlError::Transport(format!("endpoint {}: {e}", endpoint.url)))?
        .tls_config(tls)
        .map_err(|e| ControlError::Transport(format!("TLS config: {e}")))?
        .connect_timeout(CONNECT_TIMEOUT)
        .connect()
        .await
        .map_err(|e| ControlError::Transport(format!("connect {}: {e}", endpoint.url)))
}

/// Exchange an enrollment token and a CSR for a node identity.
pub async fn enroll(
    endpoint: &ControlEndpoint,
    bootstrap_ca_pem: Option<&str>,
    request: EnrollRequest,
) -> Result<EnrollResponse, ControlError> {
    let mut client = NodeControlClient::new(channel(endpoint, bootstrap_ca_pem, None).await?);
    let mut request = tonic::Request::new(request);
    request.set_timeout(CALL_TIMEOUT);
    Ok(client.enroll(request).await?.into_inner())
}

/// Sign a new CSR for the identity's node (mTLS).
pub async fn rotate_certificate(
    endpoint: &ControlEndpoint,
    identity: &Identity,
    csr_pem: String,
) -> Result<RotateCertificateResponse, ControlError> {
    let mut client =
        NodeControlClient::new(channel(endpoint, Some(&identity.ca_pem), Some(identity)).await?);
    let mut request = tonic::Request::new(RotateCertificateRequest { csr_pem });
    request.set_timeout(CALL_TIMEOUT);
    Ok(client.rotate_certificate(request).await?.into_inner())
}

/// Open the bidirectional session (mTLS): messages sent on `outbound`
/// reach the server, the returned stream yields its messages.
pub async fn open_session(
    endpoint: &ControlEndpoint,
    identity: &Identity,
    outbound: tokio::sync::mpsc::Receiver<AgentMessage>,
) -> Result<tonic::Streaming<ControlMessage>, ControlError> {
    let mut client =
        NodeControlClient::new(channel(endpoint, Some(&identity.ca_pem), Some(identity)).await?);
    let stream = ReceiverStream(outbound);
    Ok(client.session(stream).await?.into_inner())
}

/// `mpsc::Receiver` as a `Stream` (avoids a tokio-stream dependency).
struct ReceiverStream(tokio::sync::mpsc::Receiver<AgentMessage>);

impl tokio_stream_shim::Stream for ReceiverStream {
    type Item = AgentMessage;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<AgentMessage>> {
        self.0.poll_recv(cx)
    }
}

mod tokio_stream_shim {
    pub use futures_core::Stream;
}
