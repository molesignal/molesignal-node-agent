//! The versioned capability manifest data file.
//!
//! `data/capability-manifest-v1.toml` lists every metric collector, event
//! tracer, AutoTracing rule, on-demand tool, profile mode, platform and
//! external SDK the agent knows about. Tests fail when it does not validate
//! (unknown schema version, duplicate names, a deferred / removed entry
//! without a reason) or when a metric collector is left `planned`.

use crate::capability::{CapabilityManifest, check_metric_collectors_complete};

/// Built-in manifest data file.
pub const BUILTIN_MANIFEST: &str = include_str!("../data/capability-manifest-v1.toml");

impl CapabilityManifest {
    /// Parse and validate the built-in manifest data file.
    pub fn load_builtin() -> Result<Self, ManifestLoadError> {
        let manifest: CapabilityManifest =
            toml::from_str(BUILTIN_MANIFEST).map_err(|e| ManifestLoadError::Parse {
                file: "capability-manifest-v1.toml",
                source: e,
            })?;
        manifest.validate().map_err(ManifestLoadError::Invalid)?;
        Ok(manifest)
    }
}

/// Load errors for the built-in data files.
#[derive(Debug, thiserror::Error)]
pub enum ManifestLoadError {
    #[error("failed to parse {file}: {source}")]
    Parse {
        file: &'static str,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid manifest: {0}")]
    Invalid(#[from] crate::capability::ManifestError),
}

/// Verify the built-in manifest: it parses, validates, and leaves no metric
/// collector `planned`.
pub fn verify_builtin() -> Result<(), ManifestLoadError> {
    let manifest = CapabilityManifest::load_builtin()?;
    check_metric_collectors_complete(&manifest).map_err(ManifestLoadError::Invalid)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_manifest_is_valid_and_complete() {
        verify_builtin().expect("builtin manifest must validate");
    }

    #[test]
    fn builtin_manifest_round_trips() {
        let manifest = CapabilityManifest::load_builtin().expect("builtin manifest");
        let toml_str = toml::to_string(&manifest).expect("serialize");
        let decoded: CapabilityManifest = toml::from_str(&toml_str).expect("deserialize");
        assert_eq!(manifest, decoded);
    }
}
