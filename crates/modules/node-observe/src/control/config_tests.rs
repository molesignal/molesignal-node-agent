use super::*;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

const GRACE: Duration = Duration::from_secs(60);

fn report(revision: u64, state: ConfigState) -> ConfigAction {
    ConfigAction::Report(ConfigStatus {
        revision,
        state,
        reason: None,
    })
}

#[test]
fn healthy_revision_becomes_last_known_good_after_grace() {
    let mut cfg = ConfigTracker::new(None);
    assert_eq!(
        cfg.on_update(3, Ok(()), s(0), GRACE),
        vec![ConfigAction::Apply { revision: 3 }]
    );
    assert_eq!(cfg.applied_revision(), Some(3));
    assert!(cfg.poll(s(30), true).is_empty(), "still in grace");
    assert_eq!(
        cfg.poll(s(60), true),
        vec![
            ConfigAction::PersistLastKnownGood { revision: 3 },
            report(3, ConfigState::Applied)
        ]
    );
    assert_eq!(cfg.last_known_good(), Some(3));
    assert!(cfg.poll(s(90), true).is_empty());
}

#[test]
fn invalid_revision_is_rejected_and_nothing_changes() {
    let mut cfg = ConfigTracker::new(Some(2));
    let actions = cfg.on_update(3, Err("unknown collector".into()), s(0), GRACE);
    assert_eq!(
        actions,
        vec![ConfigAction::Report(ConfigStatus {
            revision: 3,
            state: ConfigState::Rejected,
            reason: Some("unknown collector".into()),
        })]
    );
    assert_eq!(cfg.applied_revision(), Some(2));
    // Redelivery of the rejected revision is answered, not re-validated.
    assert!(matches!(
        cfg.on_update(3, Ok(()), s(1), GRACE).as_slice(),
        [ConfigAction::Report(ConfigStatus {
            revision: 3,
            state: ConfigState::Rejected,
            ..
        })]
    ));
}

#[test]
fn degraded_health_rolls_back_to_last_known_good() {
    let mut cfg = ConfigTracker::new(Some(5));
    cfg.on_update(6, Ok(()), s(0), GRACE);
    let actions = cfg.poll(s(20), false);
    assert_eq!(actions[0], ConfigAction::Revert { to: Some(5) });
    assert!(matches!(
        actions[1],
        ConfigAction::Report(ConfigStatus {
            revision: 6,
            state: ConfigState::RolledBack,
            ..
        })
    ));
    assert_eq!(cfg.applied_revision(), Some(5));
    assert_eq!(cfg.last_known_good(), Some(5));

    let mut fresh = ConfigTracker::new(None);
    fresh.on_update(1, Ok(()), s(0), GRACE);
    assert_eq!(
        fresh.poll(s(1), false)[0],
        ConfigAction::Revert { to: None },
        "back to the local config"
    );
}

#[test]
fn duplicate_and_stale_revisions_are_not_reapplied() {
    let mut cfg = ConfigTracker::new(Some(7));
    assert_eq!(
        cfg.on_update(7, Ok(()), s(0), GRACE),
        vec![report(7, ConfigState::Applied)]
    );
    assert_eq!(
        cfg.on_update(4, Ok(()), s(0), GRACE),
        vec![report(7, ConfigState::Applied)]
    );
    cfg.on_update(8, Ok(()), s(0), GRACE);
    assert!(
        cfg.on_update(8, Ok(()), s(5), GRACE).is_empty(),
        "in grace: status comes when it ends"
    );
    assert_eq!(
        cfg.on_update(7, Ok(()), s(6), GRACE),
        vec![report(7, ConfigState::Applied)],
        "known outcome"
    );
}

#[test]
fn newer_revision_supersedes_one_in_grace() {
    let mut cfg = ConfigTracker::new(Some(1));
    cfg.on_update(2, Ok(()), s(0), GRACE);
    assert_eq!(
        cfg.on_update(3, Ok(()), s(30), GRACE),
        vec![ConfigAction::Apply { revision: 3 }]
    );
    assert!(
        cfg.poll(s(60), true).is_empty(),
        "grace restarts for revision 3"
    );
    assert_eq!(
        cfg.poll(s(90), true)[0],
        ConfigAction::PersistLastKnownGood { revision: 3 }
    );
    // An invalid revision during grace leaves the pending one alone.
    cfg.on_update(4, Ok(()), s(100), GRACE);
    cfg.on_update(5, Err("bad".into()), s(101), GRACE);
    assert_eq!(cfg.applied_revision(), Some(4));
    assert_eq!(
        cfg.poll(s(160), true)[0],
        ConfigAction::PersistLastKnownGood { revision: 4 }
    );
    assert!(
        matches!(
            cfg.on_update(5, Ok(()), s(170), GRACE).as_slice(),
            [ConfigAction::Report(ConfigStatus {
                revision: 5,
                state: ConfigState::Rejected,
                ..
            })]
        ),
        "a rejected revision stays rejected after the grace of an older one"
    );
}

#[test]
fn rolled_back_revision_is_not_retried_on_redelivery() {
    let mut cfg = ConfigTracker::new(Some(1));
    cfg.on_update(2, Ok(()), s(0), GRACE);
    cfg.poll(s(1), false);
    assert!(matches!(
        cfg.on_update(2, Ok(()), s(2), GRACE).as_slice(),
        [ConfigAction::Report(ConfigStatus {
            revision: 2,
            state: ConfigState::RolledBack,
            ..
        })]
    ));
    assert_eq!(
        cfg.on_update(3, Ok(()), s(3), GRACE),
        vec![ConfigAction::Apply { revision: 3 }]
    );
}
