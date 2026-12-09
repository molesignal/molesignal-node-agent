use super::*;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn wall(secs: u64) -> SystemTime {
    UNIX_EPOCH + s(secs)
}

/// Cooldown boundary rows (300 s interval).
#[test]
fn boundary_is_inclusive() {
    let mut c = Cooldown::new(s(300));
    assert!(c.ready("host", s(1000)), "never triggered");
    c.trigger("host", s(1000));
    assert!(!c.ready("host", s(1299)), "299 s: still cooling");
    assert!(c.ready("host", s(1300)), "300 s: elapsed");
    assert_eq!(c.remaining("host", s(1100)), s(200));
    assert!(c.ready("other", s(1001)), "keys are independent");
}

#[test]
fn restart_keeps_the_remaining_cooldown() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cooldown.json");
    let mut c = Cooldown::new(s(1800));
    c.trigger("container-a", s(50));
    // Saved 600 s after the trigger, at wall time 10_600.
    c.save(&path, s(650), wall(10_600)).unwrap();

    // The agent restarts 100 s later: a new monotonic origin.
    let restored = Cooldown::load(&path, s(1800), s(5), wall(10_700)).unwrap();
    assert_eq!(restored.remaining("container-a", s(5)), s(1100));
    assert!(!restored.ready("container-a", s(5 + 1099)));
    assert!(restored.ready("container-a", s(5 + 1100)));
}

#[test]
fn expired_entries_are_dropped_on_restore() {
    let mut c = Cooldown::new(s(60));
    c.trigger("k", s(0));
    let snapshot = c.snapshot(s(10), wall(1_000));
    let restored = Cooldown::restore(s(60), &snapshot, s(0), wall(1_051));
    assert!(
        restored.ready("k", s(0)),
        "cooldown ended while the agent was down"
    );
}

#[test]
fn wall_clock_moving_back_clamps_to_one_interval() {
    let mut c = Cooldown::new(s(60));
    c.trigger("k", s(0));
    let snapshot = c.snapshot(s(0), wall(1_000_000));
    // The wall clock jumps back a day before the restart.
    let restored = Cooldown::restore(s(60), &snapshot, s(0), wall(1_000_000 - 86_400));
    assert_eq!(
        restored.remaining("k", s(0)),
        s(60),
        "never longer than one interval"
    );
}

#[test]
fn a_shorter_interval_after_restart_is_honoured() {
    let mut c = Cooldown::new(s(1800));
    c.trigger("k", s(0));
    let snapshot = c.snapshot(s(0), wall(1_000));
    let restored = Cooldown::restore(s(300), &snapshot, s(0), wall(1_000));
    assert_eq!(restored.remaining("k", s(0)), s(300));
}

#[test]
fn snapshot_skips_inactive_keys_and_retain_prunes() {
    let mut c = Cooldown::new(s(10));
    c.trigger("old", s(0));
    c.trigger("live", s(95));
    assert_eq!(
        c.snapshot(s(100), wall(500)).keys().collect::<Vec<_>>(),
        vec!["live"]
    );
    c.retain(|k| k != "live");
    assert!(c.ready("live", s(100)));
}

#[test]
fn missing_state_is_empty_and_corrupt_state_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = Cooldown::load(&dir.path().join("none.json"), s(10), s(0), wall(0)).unwrap();
    assert!(missing.ready("k", s(0)));
    let corrupt = dir.path().join("bad.json");
    std::fs::write(&corrupt, b"{not json").unwrap();
    assert!(Cooldown::load(&corrupt, s(10), s(0), wall(0)).is_err());
}
