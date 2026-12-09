use super::*;
use node_platform::{CgroupVersion, ContainerRuntime};

fn container(namespace: &str, pod: &str, qos: &str) -> Container {
    Container {
        id: "0123456789ab".into(),
        runtime: ContainerRuntime::Containerd,
        cgroup_path: "kubepods.slice/x".into(),
        version: CgroupVersion::V2,
        pod_uid: Some("uid".into()),
        qos_class: Some(qos.into()),
        name: Some("app".into()),
        pod_name: Some(pod.into()),
        namespace: Some(namespace.into()),
    }
}

fn rules(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(f, p)| (f.to_string(), p.to_string()))
        .collect()
}

/// No rules = every container.
#[test]
fn no_rules_match_everything() {
    let f = ContainerFilter::new(&[], &[]).unwrap();
    assert!(f.matches(&container("prod", "web-0", "burstable")));
}

/// Include rules must all match.
#[test]
fn include_rules_are_and_ed() {
    let f = ContainerFilter::new(
        &rules(&[
            ("container_host_namespace", "^prod$"),
            ("container_qos", "guaranteed"),
        ]),
        &[],
    )
    .unwrap();
    assert!(f.matches(&container("prod", "web-0", "guaranteed")));
    assert!(
        !f.matches(&container("prod", "web-0", "burstable")),
        "one include fails"
    );
    assert!(!f.matches(&container("dev", "web-0", "guaranteed")));
}

/// A container is excluded when all exclude rules match, also alongside
/// include rules.
#[test]
fn exclude_wins_when_all_its_rules_match() {
    let f = ContainerFilter::new(
        &rules(&[("container_host_namespace", "prod")]),
        &rules(&[("container_hostname", "^canary-")]),
    )
    .unwrap();
    assert!(f.matches(&container("prod", "web-0", "burstable")));
    assert!(!f.matches(&container("prod", "canary-1", "burstable")));
    // Unanchored search.
    assert!(f.matches(&container("preprod", "web-0", "burstable")));
}

/// Rules with an empty field or pattern are skipped; invalid patterns are
/// rejected.
#[test]
fn empty_rules_are_skipped_and_bad_ones_rejected() {
    let f = ContainerFilter::new(&rules(&[("", "x"), ("container_qos", "")]), &[]).unwrap();
    assert!(f.matches(&container("a", "b", "c")));
    assert!(ContainerFilter::new(&rules(&[("container_qos", "(")]), &[]).is_err());
    assert!(ContainerFilter::new(&rules(&[("container_ip", "x")]), &[]).is_err());
}

#[test]
fn hostname_falls_back_to_name_then_id() {
    let mut c = container("ns", "pod", "q");
    c.pod_name = None;
    let f = ContainerFilter::new(&rules(&[("container_hostname", "^app$")]), &[]).unwrap();
    assert!(f.matches(&c));
    c.name = None;
    let f = ContainerFilter::new(&rules(&[("container_hostname", "^0123456789ab$")]), &[]).unwrap();
    assert!(f.matches(&c));
}

/// Known issues classify in order; invalid entries are rejected.
#[test]
fn known_issues_classify_in_order() {
    let issues = KnownIssues::new(&rules(&[
        ("bnxt_tx", "bnxt_tx_int"),
        ("neigh", "neigh_invalidate"),
        ("any_bnxt", "bnxt"),
    ]))
    .unwrap();
    assert_eq!(
        issues.classify("stack:\nbnxt_tx_int/+0x10"),
        Some("bnxt_tx"),
        "first match wins"
    );
    assert_eq!(
        issues.classify("neigh_invalidate/+0x4 [kernel]"),
        Some("neigh")
    );
    assert_eq!(issues.classify("tcp_v4_rcv"), None);
    assert!(
        KnownIssues::new(&rules(&[("", "x")]))
            .unwrap_err()
            .contains("empty name")
    );
    assert!(
        KnownIssues::new(&rules(&[("bad", "(")]))
            .unwrap_err()
            .contains("\"bad\"")
    );
}
