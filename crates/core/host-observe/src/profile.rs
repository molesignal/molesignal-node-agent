//! Profile and artifact contract.
//!
//! Profiles are encoded as canonical pprof,
//! uploaded through the MoleSignal Profiles intake. `service.name` identifies
//! the profiled workload; collector identity is separate, written as
//! `profiler.agent.name=molesignal-node-agent`.
//!
//! Large profiles, pcaps, flame graphs or raw tool output must not be encoded
//! into LogRecords; events carry a summary plus an artifact reference, and
//! large objects go through the authenticated, quota-limited, checksummed
//! artifact intake.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::resource::HostResource;

/// Current profile schema version.
pub const PROFILE_SCHEMA_VERSION: u32 = 1;

/// Profiled workload language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileLanguage {
    /// native C/C++/Go.
    Native,
    Java,
    Python,
    Nodejs,
}

impl ProfileLanguage {
    /// Stable string identical to the serde serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            ProfileLanguage::Native => "native",
            ProfileLanguage::Java => "java",
            ProfileLanguage::Python => "python",
            ProfileLanguage::Nodejs => "nodejs",
        }
    }
}

impl std::fmt::Display for ProfileLanguage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sampled profile type (profile type + CPU/memory mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileType {
    /// native on-CPU.
    CpuOn,
    /// native off-CPU.
    CpuOff,
    /// virtual allocation.
    VirtualAllocation,
    /// physical allocation.
    PhysicalAllocation,
    /// physical usage.
    PhysicalUsage,
    /// Java CPU.
    JavaCpu,
    /// Java object allocation.
    JavaObjectAllocation,
    /// Java object usage.
    JavaObjectUsage,
    /// Python CPU.
    PythonCpu,
    /// Node.js CPU.
    NodejsCpu,
}

impl ProfileType {
    /// Stable string identical to the serde serialization.
    pub fn as_str(self) -> &'static str {
        match self {
            ProfileType::CpuOn => "cpu_on",
            ProfileType::CpuOff => "cpu_off",
            ProfileType::VirtualAllocation => "virtual_allocation",
            ProfileType::PhysicalAllocation => "physical_allocation",
            ProfileType::PhysicalUsage => "physical_usage",
            ProfileType::JavaCpu => "java_cpu",
            ProfileType::JavaObjectAllocation => "java_object_allocation",
            ProfileType::JavaObjectUsage => "java_object_usage",
            ProfileType::PythonCpu => "python_cpu",
            ProfileType::NodejsCpu => "nodejs_cpu",
        }
    }

    /// The one language this profile type belongs to.
    pub fn language(self) -> ProfileLanguage {
        match self {
            ProfileType::CpuOn
            | ProfileType::CpuOff
            | ProfileType::VirtualAllocation
            | ProfileType::PhysicalAllocation
            | ProfileType::PhysicalUsage => ProfileLanguage::Native,
            ProfileType::JavaCpu
            | ProfileType::JavaObjectAllocation
            | ProfileType::JavaObjectUsage => ProfileLanguage::Java,
            ProfileType::PythonCpu => ProfileLanguage::Python,
            ProfileType::NodejsCpu => ProfileLanguage::Nodejs,
        }
    }

    /// Whether this profile type is valid for `language`.
    pub fn valid_for(self, language: ProfileLanguage) -> bool {
        matches!(
            (language, self),
            (ProfileLanguage::Native, ProfileType::CpuOn)
                | (ProfileLanguage::Native, ProfileType::CpuOff)
                | (ProfileLanguage::Native, ProfileType::VirtualAllocation)
                | (ProfileLanguage::Native, ProfileType::PhysicalAllocation)
                | (ProfileLanguage::Native, ProfileType::PhysicalUsage)
                | (ProfileLanguage::Java, ProfileType::JavaCpu)
                | (ProfileLanguage::Java, ProfileType::JavaObjectAllocation)
                | (ProfileLanguage::Java, ProfileType::JavaObjectUsage)
                | (ProfileLanguage::Python, ProfileType::PythonCpu)
                | (ProfileLanguage::Nodejs, ProfileType::NodejsCpu)
        )
    }
}

impl std::fmt::Display for ProfileType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Profile content format (canonical pprof for now; OTLP Profiles may be
/// added after golden-test alignment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    Pprof,
}

/// Large-object reference: checksum plus storage location. Skeleton stage has
/// no object intake yet; `object_key` is `None` until the artifact intake
/// contract lands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReference {
    pub format: ArtifactFormat,
    /// SHA-256 checksum for dedup and integrity.
    pub checksum_sha256: String,
    pub size_bytes: u64,
    /// Reference inside the authenticated object intake; `None` until it
    /// exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_key: Option<String>,
}

/// v1 profile artifact record (metadata; payload goes through artifact
/// intake).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileArtifact {
    pub schema_version: u32,
    /// `molesignal.task.id` (AutoTracing / on-demand profiling task).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<Uuid>,
    pub language: ProfileLanguage,
    pub profile_type: ProfileType,
    /// Sampling frequency (Hz).
    pub sample_frequency_hz: u32,
    pub start_time_unix_nano: i64,
    pub duration_nanos: i64,
    /// `service.name`: the profiled workload, not the agent itself.
    pub service_name: String,
    /// host/container/process identity.
    pub resource: HostResource,
    pub artifact: ArtifactReference,
}

impl ProfileArtifact {
    /// Validate schema version, language/type combination and time range.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.schema_version != PROFILE_SCHEMA_VERSION {
            return Err(ProfileError::UnknownSchemaVersion(self.schema_version));
        }
        if !self.profile_type.valid_for(self.language) {
            return Err(ProfileError::TypeLanguageMismatch {
                profile_type: self.profile_type,
                language: self.language,
            });
        }
        if self.duration_nanos < 0 || self.start_time_unix_nano <= 0 {
            return Err(ProfileError::InvalidTimeRange);
        }
        Ok(())
    }
}

/// Profile record validation errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("unknown profile schema version {0}; supported: {PROFILE_SCHEMA_VERSION}")]
    UnknownSchemaVersion(u32),
    #[error("profile type `{profile_type}` is not valid for language `{language}`")]
    TypeLanguageMismatch {
        profile_type: ProfileType,
        language: ProfileLanguage,
    },
    #[error("profile time range is invalid")]
    InvalidTimeRange,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::HostResource;

    fn artifact() -> ProfileArtifact {
        ProfileArtifact {
            schema_version: PROFILE_SCHEMA_VERSION,
            task_id: Some(Uuid::now_v7()),
            language: ProfileLanguage::Native,
            profile_type: ProfileType::CpuOn,
            sample_frequency_hz: 99,
            start_time_unix_nano: 1_000,
            duration_nanos: 60_000_000_000,
            service_name: "backend".into(),
            resource: HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
            artifact: ArtifactReference {
                format: ArtifactFormat::Pprof,
                checksum_sha256: "abc".into(),
                size_bytes: 1_024,
                object_key: None,
            },
        }
    }

    #[test]
    fn profile_round_trip_and_validate() {
        let profile = artifact();
        profile.validate().expect("valid profile");

        let json = serde_json::to_string(&profile).expect("serialize");
        let decoded: ProfileArtifact = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, profile);
    }

    #[test]
    fn type_language_mismatch_rejected() {
        let mut profile = artifact();
        profile.profile_type = ProfileType::JavaObjectAllocation;
        assert_eq!(
            profile.validate(),
            Err(ProfileError::TypeLanguageMismatch {
                profile_type: ProfileType::JavaObjectAllocation,
                language: ProfileLanguage::Native,
            })
        );
    }

    #[test]
    fn nodejs_profile_is_valid() {
        let mut profile = artifact();
        profile.language = ProfileLanguage::Nodejs;
        profile.profile_type = ProfileType::NodejsCpu;
        profile.validate().expect("nodejs cpu profile valid");

        let json = serde_json::to_string(&profile).expect("serialize");
        assert!(json.contains("\"nodejs\""));
        assert!(json.contains("\"nodejs_cpu\""));
    }
}
