//! Rule filters: container include/exclude and known-issue
//! classification.
//!
//! Container rules name a field (`container_host_namespace`,
//! `container_hostname`, `container_qos` — the config names) and a
//! regex searched (unanchored) in it. Include rules must all match; a
//! container is excluded when all exclude rules match; no rules = all
//! containers. Known issues are ordered `(name, regex)` pairs; the first
//! regex found in the text classifies it.

use regex::Regex;

use node_platform::Container;

/// Container field a rule inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerField {
    /// Kubernetes namespace.
    HostNamespace,
    /// Pod name, else container name, else short id (`container_hostname`).
    Hostname,
    /// QoS class.
    Qos,
}

impl ContainerField {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "container_host_namespace" => Ok(Self::HostNamespace),
            "container_hostname" => Ok(Self::Hostname),
            "container_qos" => Ok(Self::Qos),
            other => Err(format!("unknown container field {other:?}")),
        }
    }

    fn extract(self, c: &Container) -> String {
        match self {
            Self::HostNamespace => c.namespace.clone().unwrap_or_default(),
            Self::Hostname => c
                .pod_name
                .clone()
                .or_else(|| c.name.clone())
                .unwrap_or_else(|| c.id.clone()),
            Self::Qos => c.qos_class.clone().unwrap_or_default(),
        }
    }
}

/// Compiled container filter.
#[derive(Debug, Clone, Default)]
pub struct ContainerFilter {
    include: Vec<(ContainerField, Regex)>,
    exclude: Vec<(ContainerField, Regex)>,
}

fn compile(rules: &[(String, String)]) -> Result<Vec<(ContainerField, Regex)>, String> {
    rules
        .iter()
        .filter(|(field, pattern)| !field.is_empty() && !pattern.is_empty())
        .map(|(field, pattern)| {
            let field = ContainerField::parse(field)?;
            let re = Regex::new(pattern)
                .map_err(|e| format!("invalid pattern {pattern:?} for {field:?}: {e}"))?;
            Ok((field, re))
        })
        .collect()
}

impl ContainerFilter {
    /// From `(field, pattern)` rule lists; empty entries are skipped.
    pub fn new(include: &[(String, String)], exclude: &[(String, String)]) -> Result<Self, String> {
        Ok(Self {
            include: compile(include)?,
            exclude: compile(exclude)?,
        })
    }

    pub fn matches(&self, c: &Container) -> bool {
        let all = |rules: &[(ContainerField, Regex)]| {
            rules
                .iter()
                .all(|(field, re)| re.is_match(&field.extract(c)))
        };
        (self.include.is_empty() || all(&self.include))
            && (self.exclude.is_empty() || !all(&self.exclude))
    }
}

/// Known-issue classifier.
#[derive(Debug, Clone, Default)]
pub struct KnownIssues {
    issues: Vec<(String, Regex)>,
}

impl KnownIssues {
    /// From `(name, regex)` pairs; an empty name or bad regex is an error
    /// naming the rule.
    pub fn new(issues: &[(String, String)]) -> Result<Self, String> {
        issues
            .iter()
            .enumerate()
            .map(|(i, (name, pattern))| {
                if name.is_empty() {
                    return Err(format!("rule {i} has an empty name"));
                }
                Regex::new(pattern)
                    .map(|re| (name.clone(), re))
                    .map_err(|e| format!("rule {i} {name:?} has invalid regular expression: {e}"))
            })
            .collect::<Result<_, _>>()
            .map(|issues| Self { issues })
    }

    /// Name of the first known issue found in `text`.
    pub fn classify(&self, text: &str) -> Option<&str> {
        self.issues
            .iter()
            .find(|(_, re)| re.is_match(text))
            .map(|(name, _)| name.as_str())
    }
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;
