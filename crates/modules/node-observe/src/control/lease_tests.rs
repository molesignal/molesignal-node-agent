use super::*;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn table() -> LeaseTable {
    LeaseTable::new([TaskKind::AutotracingRun, TaskKind::Tool], 2)
}

fn offer(task: &str, attempt: u32, kind: &str, expires: u64) -> LeaseOffer {
    LeaseOffer {
        key: LeaseKey::new(task, attempt),
        kind: kind.into(),
        expires: s(expires),
    }
}

fn done(task: &str, attempt: u32, status: TaskStatus) -> TaskResult {
    TaskResult {
        key: LeaseKey::new(task, attempt),
        status,
        summary: "ok".into(),
        artifact_refs: vec![],
    }
}

fn reject(task: &str, attempt: u32, reason: RejectReason) -> Vec<LeaseAction> {
    vec![LeaseAction::Reject {
        key: LeaseKey::new(task, attempt),
        reason,
    }]
}

#[test]
fn kinds_are_a_closed_set() {
    for kind in [TaskKind::AutotracingRun, TaskKind::Profile, TaskKind::Tool] {
        assert_eq!(TaskKind::parse(kind.as_str()), Some(kind));
    }
    assert_eq!(TaskKind::parse("exec"), None);
    assert_eq!(TaskKind::parse("shell"), None);
}

#[test]
fn accept_starts_once_and_results_wait_for_ack() {
    let mut leases = table();
    let key = LeaseKey::new("t1", 1);
    assert_eq!(
        leases.on_offer(offer("t1", 1, "tool", 60), s(0), true),
        vec![
            LeaseAction::Accept(key.clone()),
            LeaseAction::Start {
                key: key.clone(),
                kind: TaskKind::Tool
            }
        ]
    );
    assert_eq!(leases.reconciliation().active_leases, vec![key.clone()]);
    let result = done("t1", 1, TaskStatus::Succeeded);
    assert_eq!(
        leases.on_finished(result.clone()),
        vec![LeaseAction::SendResult(result.clone())]
    );
    assert_eq!(result.result_id(), "t1/1");
    assert_eq!(
        leases.reconciliation().pending_results,
        vec!["t1/1".to_string()]
    );
    assert_eq!(leases.pending_results(), vec![result]);
    leases.on_result_ack("t1/1");
    assert_eq!(leases.reconciliation(), Reconciliation::default());
}

#[test]
fn duplicate_offers_are_idempotent() {
    let mut leases = table();
    leases.on_offer(offer("t1", 1, "tool", 60), s(0), true);
    assert_eq!(
        leases.on_offer(offer("t1", 1, "tool", 60), s(1), true),
        vec![LeaseAction::Accept(LeaseKey::new("t1", 1))],
        "running: accept again, no second start"
    );
    let result = done("t1", 1, TaskStatus::Failed);
    leases.on_finished(result.clone());
    assert_eq!(
        leases.on_offer(offer("t1", 1, "tool", 60), s(2), true),
        vec![LeaseAction::SendResult(result)],
        "finished: resend the stored result, never rerun"
    );
    leases.on_result_ack("t1/1");
    assert!(
        leases
            .on_offer(offer("t1", 1, "tool", 60), s(3), true)
            .is_empty(),
        "acknowledged: ignored"
    );
    assert!(
        matches!(
            leases.on_offer(offer("t1", 2, "tool", 60), s(4), true)[1],
            LeaseAction::Start { .. }
        ),
        "a new attempt is a retry"
    );
}

#[test]
fn rejections() {
    let mut leases = table();
    assert_eq!(
        leases.on_offer(offer("a", 1, "exec", 60), s(0), true),
        reject("a", 1, RejectReason::UnsupportedKind)
    );
    assert_eq!(
        leases.on_offer(offer("b", 1, "profile", 60), s(0), true),
        reject("b", 1, RejectReason::UnsupportedKind),
        "known kind but not declared"
    );
    assert_eq!(
        leases.on_offer(offer("c", 1, "tool", 60), s(0), false),
        reject("c", 1, RejectReason::Draining)
    );
    assert_eq!(
        leases.on_offer(offer("d", 1, "tool", 10), s(10), true),
        reject("d", 1, RejectReason::Expired)
    );
    leases.on_offer(offer("e", 1, "tool", 60), s(0), true);
    leases.on_offer(offer("f", 1, "autotracing_run", 60), s(0), true);
    assert_eq!(
        leases.on_offer(offer("g", 1, "tool", 60), s(0), true),
        reject("g", 1, RejectReason::Quota)
    );
    leases.on_finished(done("e", 1, TaskStatus::Succeeded));
    assert!(
        matches!(
            leases.on_offer(offer("g", 1, "tool", 60), s(1), true)[0],
            LeaseAction::Accept(_)
        ),
        "slot freed"
    );
}

#[test]
fn lease_expires_locally_unless_renewed() {
    let mut leases = table();
    let key = LeaseKey::new("t1", 1);
    leases.on_offer(offer("t1", 1, "tool", 30), s(0), true);
    leases.on_renewal(&key, s(60));
    leases.on_renewal(&key, s(45));
    assert!(
        leases.poll(s(50)).is_empty(),
        "renewed to 60 (renewals never shorten)"
    );
    let actions = leases.poll(s(60));
    assert_eq!(actions[0], LeaseAction::Stop(key.clone()));
    assert!(
        matches!(&actions[1], LeaseAction::SendResult(r) if r.status == TaskStatus::LeaseExpired)
    );
    assert!(leases.poll(s(61)).is_empty(), "expired once");
    assert!(
        leases
            .on_finished(done("t1", 1, TaskStatus::Cancelled))
            .is_empty(),
        "late finish ignored"
    );
    assert!(leases.idle());
}

#[test]
fn local_expiry_uses_the_server_relative_ttl() {
    assert_eq!(local_expiry(s(100), 1_700_000_000, 1_700_000_030), s(130));
    assert_eq!(
        local_expiry(s(100), 1_700_000_030, 1_700_000_000),
        s(100),
        "already expired"
    );
}

#[test]
fn cancel_drain_and_revoke() {
    let mut leases = table();
    let key = LeaseKey::new("t1", 1);
    leases.on_offer(offer("t1", 1, "tool", 60), s(0), true);
    leases.on_offer(offer("t2", 1, "tool", 60), s(0), true);
    assert_eq!(leases.on_cancel(&key), vec![LeaseAction::Stop(key.clone())]);
    assert!(leases.on_cancel(&LeaseKey::new("nope", 1)).is_empty());
    leases.on_finished(done("t1", 1, TaskStatus::Cancelled));
    assert_eq!(
        leases.stop_running(),
        vec![LeaseAction::Stop(LeaseKey::new("t2", 1))],
        "drain deadline"
    );
    assert!(!leases.idle());
    assert_eq!(
        leases.revoke(),
        vec![LeaseAction::Stop(LeaseKey::new("t2", 1))]
    );
    assert_eq!(
        leases.reconciliation(),
        Reconciliation::default(),
        "pending results discarded on revoke"
    );
}
