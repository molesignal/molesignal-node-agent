use super::*;

fn s(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

const DAY: u64 = 86_400;

fn connected(now: u64) -> Session {
    let mut session = Session::new(Some(("node-1".into(), 0, 90 * DAY)));
    session.on_welcome(PROTOCOL_VERSION, s(30), s(now));
    session
}

#[test]
fn version_parsing_and_compatibility() {
    assert_eq!(
        ProtocolVersion::parse("1.7").unwrap(),
        ProtocolVersion { major: 1, minor: 7 }
    );
    assert!(ProtocolVersion::parse("1").is_err());
    assert!(ProtocolVersion::parse("x.1").is_err());
    assert!(
        PROTOCOL_VERSION.compatible_with(ProtocolVersion { major: 1, minor: 9 }),
        "minor additive"
    );
    assert!(!PROTOCOL_VERSION.compatible_with(ProtocolVersion { major: 2, minor: 0 }));
}

#[test]
fn enrollment_then_welcome_connects() {
    let mut session = Session::new(None);
    assert_eq!(session.state(), &SessionState::Unenrolled);
    assert!(
        session.poll(s(0), 0, true, 0.0).is_empty(),
        "nothing to do unenrolled"
    );
    session.on_enrolled("node-9".into(), 0, 90 * DAY);
    assert_eq!(session.state(), &SessionState::Enrolled);
    assert_eq!(session.node_id(), Some("node-9"));
    session.on_welcome(ProtocolVersion { major: 1, minor: 3 }, s(30), s(5));
    assert_eq!(session.state(), &SessionState::Connected);
    assert!(session.accepts_leases());
}

#[test]
fn major_mismatch_is_incompatible() {
    let mut session = Session::new(Some(("n".into(), 0, 90 * DAY)));
    session.on_welcome(ProtocolVersion { major: 2, minor: 0 }, s(30), s(0));
    assert!(matches!(session.state(), SessionState::Incompatible { .. }));
    assert!(!session.accepts_leases());
}

#[test]
fn heartbeats_are_spaced_by_the_server_interval() {
    let mut session = connected(100);
    assert_eq!(
        session.poll(s(100), DAY, true, 0.0),
        vec![SessionAction::SendHeartbeat { seq: 1 }]
    );
    assert!(session.poll(s(120), DAY, true, 0.0).is_empty());
    session.on_heartbeat_ack(s(125));
    assert_eq!(
        session.poll(s(130), DAY, true, 0.0),
        vec![SessionAction::SendHeartbeat { seq: 2 }]
    );
}

#[test]
fn three_missed_acks_disconnect_with_backoff() {
    let mut session = connected(0);
    session.poll(s(0), DAY, true, 0.0);
    session.poll(s(30), DAY, true, 0.0);
    session.poll(s(60), DAY, true, 0.0);
    let actions = session.poll(s(90), DAY, true, 0.0);
    assert_eq!(actions, vec![SessionAction::Reconnect { after: s(1) }]);
    assert_eq!(session.state(), &SessionState::Enrolled);
    // Repeated failures back off exponentially up to the cap.
    assert_eq!(
        session.on_disconnect(0.0),
        Some(SessionAction::Reconnect { after: s(2) })
    );
    assert_eq!(
        session.on_disconnect(0.0),
        Some(SessionAction::Reconnect { after: s(4) })
    );
    // A successful welcome resets the backoff.
    session.on_welcome(PROTOCOL_VERSION, s(30), s(200));
    assert_eq!(
        session.on_disconnect(0.0),
        Some(SessionAction::Reconnect { after: s(1) })
    );
}

#[test]
fn backoff_caps_and_jitters() {
    assert_eq!(reconnect_delay(0, 0.0), s(1));
    assert_eq!(reconnect_delay(20, 0.0), s(300), "capped at 5 min");
    assert_eq!(
        reconnect_delay(3, 1.0),
        Duration::from_millis(9_600),
        "+20 %"
    );
    assert_eq!(
        reconnect_delay(3, -1.0),
        Duration::from_millis(6_400),
        "-20 %"
    );
}

#[test]
fn rotation_at_two_thirds_of_the_lifetime_and_expiry() {
    let mut session = connected(0);
    assert!(
        !session
            .poll(s(0), 59 * DAY, true, 0.0)
            .contains(&SessionAction::RotateCertificate)
    );
    let actions = session.poll(s(1), 61 * DAY, true, 0.0);
    assert!(
        actions.contains(&SessionAction::RotateCertificate),
        "less than 1/3 left"
    );
    assert!(
        !session
            .poll(s(2), 62 * DAY, true, 0.0)
            .contains(&SessionAction::RotateCertificate),
        "requested once"
    );
    // Rotation never succeeds: the certificate expires.
    session.poll(s(3), 90 * DAY, true, 0.0);
    assert_eq!(session.state(), &SessionState::Expired);
    // A late successful rotation recovers.
    session.on_rotated(90 * DAY, 180 * DAY);
    assert_eq!(session.state(), &SessionState::Enrolled);
}

#[test]
fn drain_waits_for_idle_or_deadline_and_stops_leases() {
    let mut session = connected(0);
    session.on_drain(s(60));
    assert!(!session.accepts_leases());
    let actions = session.poll(s(10), DAY, false, 0.0);
    assert!(
        !actions.contains(&SessionAction::SendDrained),
        "tasks still running"
    );
    session.on_heartbeat_ack(s(10));
    assert!(
        session
            .poll(s(20), DAY, true, 0.0)
            .contains(&SessionAction::SendDrained)
    );
    session.on_heartbeat_ack(s(20));
    assert!(
        !session
            .poll(s(25), DAY, true, 0.0)
            .contains(&SessionAction::SendDrained),
        "once"
    );

    let mut forced = connected(0);
    forced.on_drain(s(60));
    forced.on_heartbeat_ack(s(59));
    assert!(
        forced
            .poll(s(60), DAY, false, 0.0)
            .contains(&SessionAction::SendDrained),
        "deadline"
    );
}

#[test]
fn revoke_is_terminal_until_re_enrollment() {
    let mut session = connected(0);
    assert_eq!(session.on_revoke(), SessionAction::WipeIdentity);
    assert_eq!(session.state(), &SessionState::Revoked);
    assert_eq!(session.node_id(), None);
    assert!(session.poll(s(100), DAY, true, 0.0).is_empty());
    assert_eq!(
        session.on_disconnect(0.0),
        None,
        "no reconnect when revoked"
    );
    session.on_welcome(PROTOCOL_VERSION, s(30), s(101));
    assert_eq!(session.state(), &SessionState::Revoked, "welcome ignored");
    session.on_enrolled("node-2".into(), 0, 90 * DAY);
    assert_eq!(
        session.state(),
        &SessionState::Enrolled,
        "re-enrollment works"
    );
}

#[test]
fn clock_skew_threshold() {
    assert!(!clock_skew_exceeded(1_000, 1_060));
    assert!(clock_skew_exceeded(1_000, 1_061));
    assert!(clock_skew_exceeded(1_061, 1_000));
}
