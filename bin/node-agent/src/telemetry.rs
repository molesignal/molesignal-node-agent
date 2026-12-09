//! Structured logging initialization.
//!
//! Text or JSON output, selected by config; `RUST_LOG` still overrides the
//! level when set. Logs must never print bearer tokens, private keys,
//! command environment or full sensitive paths — config types enforce
//! redaction at the source.

use tracing_subscriber::EnvFilter;

/// Initialize the tracing subscriber (idempotent; only the first call has
/// effect). `format` is `text` or `json`; `level` is the default level used
/// when `RUST_LOG` is not set.
pub fn init(format: &str, level: &str) -> Result<(), anyhow::Error> {
    use std::sync::Once;

    static INIT: Once = Once::new();
    let mut result = Ok(());
    INIT.call_once(|| {
        result = build(format, level);
    });
    result
}

fn build(format: &str, level: &str) -> Result<(), anyhow::Error> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    match format {
        "json" => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .with_current_span(true)
            .init(),
        _ => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
    Ok(())
}

/// Root span for a command run; JSON logs carry `service.name` and
/// `service.version` through this span.
pub fn root_span() -> tracing::Span {
    tracing::info_span!(
        "agent",
        service.name = "molesignal-node-agent",
        service.version = node_platform::AGENT_VERSION
    )
}
