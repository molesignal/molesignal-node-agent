//! Managed mode end to end against an in-process control plane over mTLS:
//! enrollment, session, signed config revisions, task leases, results and
//! revoke.

use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use node_control::proto::agent_message;
use node_control::proto::node_control_server::{NodeControl, NodeControlServer};
use node_control::proto::{
    AgentMessage, ControlMessage, EnrollRequest, EnrollResponse, RotateCertificateRequest,
    RotateCertificateResponse,
};
use tonic::{Request, Response, Status, Streaming};

use super::*;

struct Ca {
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
}

fn ca() -> Ca {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test control CA");
    let cert = params.self_signed(&key).unwrap();
    Ca { key, cert }
}

fn sign(ca: &Ca, revision: u64, config: &[u8]) -> Vec<u8> {
    let rng = ring::rand::SystemRandom::new();
    let signer = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &ca.key.serialize_der(),
        &rng,
    )
    .unwrap();
    let mut message = revision.to_be_bytes().to_vec();
    message.extend_from_slice(config);
    signer.sign(&rng, &message).unwrap().as_ref().to_vec()
}

/// `mpsc::UnboundedReceiver` as the server's outbound stream.
struct Outbound(tokio::sync::mpsc::UnboundedReceiver<Result<ControlMessage, Status>>);

impl futures_core::Stream for Outbound {
    type Item = Result<ControlMessage, Status>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Server -> agent sender of the current session.
type AgentSender = tokio::sync::mpsc::UnboundedSender<Result<ControlMessage, Status>>;

struct TestPlane {
    ca_key_pem: String,
    ca_cert_pem: String,
    /// Agent messages, in order.
    seen: tokio::sync::mpsc::UnboundedSender<AgentMessage>,
    /// Server -> agent messages of the current session.
    to_agent: Arc<Mutex<Option<AgentSender>>>,
}

#[tonic::async_trait]
impl NodeControl for TestPlane {
    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        let request = request.into_inner();
        if request.enrollment_token != "tok-1" {
            return Err(Status::permission_denied("bad token"));
        }
        assert_eq!(request.host_id, "host-1");
        assert_eq!(request.agent_version, node_platform::AGENT_VERSION);
        assert_eq!(
            request.capabilities.unwrap().task_kinds,
            vec![
                "tool".to_string(),
                "profile".to_string(),
                "autotracing_run".to_string()
            ]
        );
        let ca_key = rcgen::KeyPair::from_pem(&self.ca_key_pem).unwrap();
        let ca_params = rcgen::CertificateParams::from_ca_cert_pem(&self.ca_cert_pem).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let csr = rcgen::CertificateSigningRequestParams::from_pem(&request.csr_pem).unwrap();
        let cert = csr.signed_by(&ca_cert, &ca_key).unwrap();
        Ok(Response::new(EnrollResponse {
            node_id: "node-test".into(),
            certificate_pem: cert.pem(),
            ca_bundle_pem: self.ca_cert_pem.clone(),
            not_after: 0,
            protocol_version: "1.0".into(),
        }))
    }

    async fn rotate_certificate(
        &self,
        _request: Request<RotateCertificateRequest>,
    ) -> Result<Response<RotateCertificateResponse>, Status> {
        Err(Status::unimplemented("not in this test"))
    }

    type SessionStream = Outbound;

    async fn session(
        &self,
        request: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        assert!(
            request.peer_certs().is_some_and(|c| !c.is_empty()),
            "the session presents the enrolled client certificate"
        );
        let mut inbound = request.into_inner();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let ack = tx.clone();
        *self.to_agent.lock().unwrap() = Some(tx);
        let seen = self.seen.clone();
        tokio::spawn(async move {
            while let Ok(Some(message)) = inbound.message().await {
                // A real control plane acknowledges every heartbeat.
                if let Some(agent_message::Payload::Heartbeat(hb)) = &message.payload {
                    let _ = ack.send(Ok(ControlMessage {
                        payload: Some(Down::HeartbeatAck(proto::HeartbeatAck {
                            seq: hb.seq,
                            desired_config_revision: 0,
                            lease_renewals: Vec::new(),
                            server_time: wall_secs(),
                        })),
                    }));
                }
                let _ = seen.send(message);
            }
        });
        Ok(Response::new(Outbound(rx)))
    }
}

/// A valid local config (export endpoint and a `0600` token file).
fn base_config(dir: &std::path::Path) -> AgentConfig {
    use std::os::unix::fs::PermissionsExt;
    let token = dir.join("export-token");
    std::fs::write(&token, "t").unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut config = AgentConfig::default();
    config.export.endpoint = "https://intake.molesignal.example:4317".into();
    config.export.token_path = crate::config::SensitivePath::new(token);
    config.validate().expect("base config is valid");
    config
}

/// A procfs root with just what memburst and the host identity read.
fn fake_root(dir: &std::path::Path) -> std::path::PathBuf {
    let root = dir.join("root");
    for (path, body) in [
        ("etc/machine-id", "host-1\n"),
        ("etc/hostname", "h\n"),
        ("etc/os-release", "PRETTY_NAME=\"Test Linux\"\n"),
        ("proc/sys/kernel/osrelease", "6.1.0\n"),
        ("proc/sys/kernel/random/boot_id", "b\n"),
        (
            "proc/meminfo",
            "MemTotal:       8388608 kB\nActive(anon):   3145728 kB\nInactive(anon): 1048576 kB\n",
        ),
        ("proc/42/statm", "1000 512 0 0 0 0 0\n"),
        ("proc/42/status", "Name:\tjava\n"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    root
}

/// An autotracing kit over `root` (memburst needs no BPF).
fn kit(root: std::path::PathBuf) -> Arc<node_observe::autotracing_run::AutotracingKit> {
    Arc::new(crate::commands::autotracing_kit(Arc::new(
        node_platform::LinuxProcfsPlatform::with_root(root),
    )))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn next(
    seen: &mut tokio::sync::mpsc::UnboundedReceiver<AgentMessage>,
    want: impl Fn(&Up) -> bool,
) -> Up {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let message = tokio::time::timeout_at(deadline, seen.recv())
            .await
            .expect("expected agent message in time")
            .expect("session open");
        let payload = message.payload.expect("payload");
        if want(&payload) {
            return payload;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enroll_session_config_tasks_and_revoke_over_mtls() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let ca = ca();
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &ca.cert, &ca.key)
        .unwrap();
    let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let to_agent = Arc::new(Mutex::new(None));
    let plane = TestPlane {
        ca_key_pem: ca.key.serialize_pem(),
        ca_cert_pem: ca.cert.pem(),
        seen: seen_tx,
        to_agent: to_agent.clone(),
    };
    let port = free_port();
    let tls = tonic::transport::ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(
            server_cert.pem(),
            server_key.serialize_pem(),
        ))
        .client_ca_root(tonic::transport::Certificate::from_pem(ca.cert.pem()))
        .client_auth_optional(true);
    tokio::spawn(
        tonic::transport::Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(NodeControlServer::new(plane))
            .serve(([127, 0, 0, 1], port).into()),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("token"), "tok-1\n").unwrap();
    std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
    let section = ManagedSection {
        endpoint: Some(format!("https://localhost:{port}")),
        server_name: None,
        enrollment_token_path: Some(dir.path().join("token")),
        bootstrap_ca_path: Some(dir.path().join("ca.pem")),
        max_running_tasks: 2,
    };
    let state_dir = dir.path().join("state");
    let managed = Managed::start(
        &section,
        state_dir.clone(),
        HostIdentity {
            host_id: "host-1".into(),
            host_name: "h".into(),
            boot_id: "b".into(),
        },
        Arc::new(|| Err("no resource in this test".to_string())),
        kit(fake_root(dir.path())),
        base_config(dir.path()),
    )
    .expect("managed mode starts");

    // Enrollment persisted the identity; the session opens with Hello.
    let Up::Hello(hello) = next(&mut seen, |p| matches!(p, Up::Hello(_))).await else {
        unreachable!()
    };
    assert_eq!(hello.node_id, "node-test");
    assert_eq!(hello.protocol_version, "1.0");
    assert!(state_dir.join("control/identity.json").exists());
    let send = |payload: Down| {
        to_agent
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .send(Ok(ControlMessage {
                payload: Some(payload),
            }))
            .unwrap();
    };
    send(Down::Welcome(proto::Welcome {
        protocol_version: "1.0".into(),
        heartbeat_interval_seconds: 1,
        desired_config_revision: 1,
        server_time: wall_secs(),
    }));

    // Signed revisions: a schema-v1 config enters its grace window (the
    // collect loop is told to switch); an unknown key and a bad signature
    // are rejected.
    let deny = br#"{"collectors":{"deny":["dropwatch"]}}"#;
    send(Down::ConfigUpdate(proto::ConfigUpdate {
        revision: 1,
        config: deny.to_vec(),
        signature: sign(&ca, 1, deny),
    }));
    let unknown = br#"{"collectors":{"deny":[]},"bogus":1}"#;
    send(Down::ConfigUpdate(proto::ConfigUpdate {
        revision: 2,
        config: unknown.to_vec(),
        signature: sign(&ca, 2, unknown),
    }));
    send(Down::ConfigUpdate(proto::ConfigUpdate {
        revision: 3,
        config: b"{}".to_vec(),
        signature: sign(&ca, 99, b"{}"),
    }));

    // A tool task with a bad spec fails (and is reported), an autotracing
    // run fires memburst right away, an undeclared kind is rejected.
    let task_id = "0195f0c4-7d3e-7a1b-9c2d-0123456789ab";
    let now = wall_secs();
    send(Down::LeaseOffer(proto::LeaseOffer {
        task_id: task_id.into(),
        attempt: 1,
        kind: "tool".into(),
        spec: br#"{"tool":"nope","duration_secs":5}"#.to_vec(),
        lease_expires_at: now + 30,
        deadline: now + 60,
        server_time: now,
    }));
    send(Down::LeaseOffer(proto::LeaseOffer {
        task_id: "0195f0c4-7d3e-7a1b-9c2d-0123456789ac".into(),
        attempt: 1,
        kind: "autotracing_run".into(),
        spec: br#"{"rule":"memburst"}"#.to_vec(),
        lease_expires_at: now + 30,
        deadline: now + 60,
        server_time: now,
    }));
    send(Down::LeaseOffer(proto::LeaseOffer {
        task_id: "0195f0c4-7d3e-7a1b-9c2d-0123456789ad".into(),
        attempt: 1,
        kind: "shell".into(),
        spec: b"{}".to_vec(),
        lease_expires_at: now + 30,
        deadline: now + 60,
        server_time: now,
    }));

    let rejected2 = next(
        &mut seen,
        |p| matches!(p, Up::ConfigStatus(s) if s.revision == 2),
    )
    .await;
    let Up::ConfigStatus(rejected2) = rejected2 else {
        unreachable!()
    };
    assert_eq!(rejected2.state, proto::ConfigState::Rejected as i32);
    assert!(rejected2.reason.contains("bogus"), "{}", rejected2.reason);
    let rejected3 = next(
        &mut seen,
        |p| matches!(p, Up::ConfigStatus(s) if s.revision == 3),
    )
    .await;
    let Up::ConfigStatus(rejected3) = rejected3 else {
        unreachable!()
    };
    assert_eq!(rejected3.state, proto::ConfigState::Rejected as i32);
    assert!(
        rejected3.reason.contains("signature"),
        "{}",
        rejected3.reason
    );

    // Accepts, the reject and both results, in whatever order they come.
    let (mut accepts, mut rejects, mut results) = (Vec::new(), Vec::new(), Vec::new());
    while accepts.len() < 2 || rejects.is_empty() || results.len() < 2 {
        match next(&mut seen, |p| {
            matches!(
                p,
                Up::LeaseAccept(_) | Up::LeaseReject(_) | Up::TaskResult(_)
            )
        })
        .await
        {
            Up::LeaseAccept(a) => accepts.push(a.task_id),
            Up::LeaseReject(r) => rejects.push(r),
            Up::TaskResult(r) => results.push(r),
            _ => unreachable!(),
        }
    }
    accepts.sort();
    assert_eq!(
        accepts,
        vec![
            task_id.to_string(),
            "0195f0c4-7d3e-7a1b-9c2d-0123456789ac".into()
        ]
    );
    assert_eq!(rejects[0].task_id, "0195f0c4-7d3e-7a1b-9c2d-0123456789ad");
    assert_eq!(
        rejects[0].reason,
        proto::RejectReason::UnsupportedKind as i32
    );
    results.sort_by(|a, b| a.result_id.cmp(&b.result_id));
    let (result, run) = (&results[0], &results[1]);
    assert_eq!(result.result_id, format!("{task_id}/1"));
    assert_eq!(result.status, proto::TaskStatus::Failed as i32);
    assert!(result.summary.contains("tool spec"), "{}", result.summary);
    assert_eq!(run.result_id, "0195f0c4-7d3e-7a1b-9c2d-0123456789ac/1");
    assert_eq!(
        run.status,
        proto::TaskStatus::Succeeded as i32,
        "{}",
        run.summary
    );
    // RSS is 512 pages: its MiB depend on the page size.
    assert!(
        run.summary
            .starts_with("memburst: anon 4096 MiB of 8192 MiB, top java (pid 42) "),
        "{}",
        run.summary
    );
    for r in &results {
        send(Down::ResultAck(proto::ResultAck {
            result_id: r.result_id.clone(),
        }));
    }
    // The run's event reaches the data plane with the task id.
    let (events, _) = managed.drain();
    let event = events
        .iter()
        .find(|e| e.name == "memburst")
        .expect("memburst event drained");
    assert_eq!(
        event.task_id.map(|id| id.to_string()).as_deref(),
        Some("0195f0c4-7d3e-7a1b-9c2d-0123456789ac")
    );
    assert_eq!(event.body["trigger"], "manual");
    assert_eq!(event.resource.host_id, "host-1");

    // Revision 1 survives its grace window (2 heartbeats) and is persisted.
    let applied = next(
        &mut seen,
        |p| matches!(p, Up::ConfigStatus(s) if s.revision == 1),
    )
    .await;
    let Up::ConfigStatus(applied) = applied else {
        unreachable!()
    };
    assert_eq!(applied.state, proto::ConfigState::Applied as i32);
    let heartbeat = next(&mut seen, |p| matches!(p, Up::Heartbeat(_))).await;
    let Up::Heartbeat(heartbeat) = heartbeat else {
        unreachable!()
    };
    assert_eq!(heartbeat.applied_config_revision, 1);
    let lkg = IdentityStore::new(&state_dir)
        .load_last_known_good()
        .unwrap()
        .unwrap();
    assert_eq!(lkg.revision, 1);
    assert_eq!(
        lkg.config,
        serde_json::json!({"collectors": {"deny": ["dropwatch"]}})
    );
    let change = managed
        .take_config_change()
        .expect("the collect loop switches to revision 1");
    assert_eq!(change.revision, Some(1));
    assert_eq!(change.config["collectors"]["deny"][0], "dropwatch");

    // Revision 4 is valid, but the collect loop fails to apply it: the grace
    // window rolls it back to the last-known-good revision 1.
    let allow = br#"{"dropwatch_filter":"udp"}"#;
    send(Down::ConfigUpdate(proto::ConfigUpdate {
        revision: 4,
        config: allow.to_vec(),
        signature: sign(&ca, 4, allow),
    }));
    let deadline = Instant::now() + Duration::from_secs(10);
    let change = loop {
        if let Some(change) = managed.take_config_change() {
            break change;
        }
        assert!(
            Instant::now() < deadline,
            "revision 4 handed to the collect loop"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(change.revision, Some(4));
    managed.report_apply_failure(Some(4));
    let rolled = next(
        &mut seen,
        |p| matches!(p, Up::ConfigStatus(s) if s.revision == 4),
    )
    .await;
    let Up::ConfigStatus(rolled) = rolled else {
        unreachable!()
    };
    assert_eq!(rolled.state, proto::ConfigState::RolledBack as i32);
    let back = managed.take_config_change().expect("switch back");
    assert_eq!(back.revision, Some(1));
    assert_eq!(back.config["collectors"]["deny"][0], "dropwatch");

    // Revoke: identity and key deleted, the control thread ends.
    send(Down::Revoke(proto::Revoke {
        reason: "decommissioned".into(),
    }));
    let deadline = Instant::now() + Duration::from_secs(10);
    while state_dir.join("control/identity.json").exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!state_dir.join("control/identity.json").exists());
    assert!(!state_dir.join("control/node.key").exists());
    tokio::task::spawn_blocking(move || managed.shutdown())
        .await
        .unwrap();
}

#[test]
fn managed_settings_are_optional_and_validated() {
    let mut section = ManagedSection::default();
    let mut errors = Vec::new();
    section.validate(&mut errors);
    assert!(errors.is_empty() && !section.enabled());
    section.apply_env(
        &|name| match name {
            "CONTROL_ENDPOINT" => Some("http://plain:5086".into()),
            "MANAGED_MAX_TASKS" => Some("0".into()),
            _ => None,
        },
        &mut errors,
    );
    section.validate(&mut errors);
    assert!(errors.iter().any(|e| e.field == "managed.endpoint"));
    assert!(
        errors
            .iter()
            .any(|e| e.field == "managed.max_running_tasks")
    );
}

/// Manual interop run against a real MoleSignal control plane:
///
///   MS_INTEROP_ENDPOINT=https://localhost:5186 MS_INTEROP_TOKEN_FILE=... \
///   MS_INTEROP_CA_FILE=... MS_INTEROP_STATE_DIR=... MS_INTEROP_SECONDS=300 \
///   cargo test -p node-agent interop_with_a_real_control_plane -- --ignored --nocapture
///
/// Keeps the managed session up for MS_INTEROP_SECONDS while tasks, configs,
/// drain and revoke are driven through the control plane's HTTP API; task
/// output is printed as it arrives.
#[test]
#[ignore]
fn interop_with_a_real_control_plane() {
    let _ = tracing_subscriber::fmt().try_init();
    let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let section = ManagedSection {
        endpoint: Some(env("MS_INTEROP_ENDPOINT")),
        server_name: std::env::var("MS_INTEROP_SERVER_NAME").ok(),
        enrollment_token_path: Some(env("MS_INTEROP_TOKEN_FILE").into()),
        bootstrap_ca_path: Some(env("MS_INTEROP_CA_FILE").into()),
        max_running_tasks: 2,
    };
    let seconds: u64 = env("MS_INTEROP_SECONDS").parse().unwrap();
    let managed = Managed::start(
        &section,
        env("MS_INTEROP_STATE_DIR").into(),
        HostIdentity {
            host_id: "interop-host-0001".into(),
            host_name: "interop".into(),
            boot_id: "interop-boot".into(),
        },
        Arc::new(|| {
            Ok(host_observe::resource::HostResource::host_only(
                "interop-host-0001",
                "interop",
                "x86_64",
                "linux",
                "6.12",
                node_platform::AGENT_VERSION,
            ))
        }),
        Arc::new(crate::commands::autotracing_kit(Arc::new(
            node_platform::LinuxProcfsPlatform::new(),
        ))),
        {
            let dir = std::path::PathBuf::from(env("MS_INTEROP_STATE_DIR"));
            std::fs::create_dir_all(&dir).unwrap();
            base_config(&dir)
        },
    )
    .expect("managed mode starts");
    // A config revision whose apply the "collect loop" fails (rollback).
    let fail_revision: Option<u64> = std::env::var("MS_INTEROP_FAIL_REVISION")
        .ok()
        .and_then(|v| v.parse().ok());
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_secs(2));
        if let Some(change) = managed.take_config_change() {
            println!(
                "config change: revision={:?} config={}",
                change.revision, change.config
            );
            if change.revision.is_some() && change.revision == fail_revision {
                managed.report_apply_failure(change.revision);
            }
        }
        let (events, profiles) = managed.drain();
        for event in events {
            println!("task event: {} task={:?}", event.name, event.task_id);
        }
        for profile in profiles {
            println!("task profile: {}", profile.artifact.service_name);
        }
    }
    managed.shutdown();
}

#[test]
fn managed_config_overrides_the_local_one_and_is_validated() {
    let dir = tempfile::tempdir().unwrap();
    let base = base_config(dir.path());
    let effective = effective_config(
        &base,
        &serde_json::json!({
            "collectors": {"deny": ["dropwatch", "oom"]},
            "dropwatch_filter": "udp",
            "memory_reclaim_blocked_threshold_ns": 100000,
            "profiling": {"oncpu": true, "interval_secs": 30, "frequency_hz": 49}
        }),
    )
    .unwrap();
    assert_eq!(effective.collectors.deny, vec!["dropwatch", "oom"]);
    assert_eq!(
        effective.collectors.allow, base.collectors.allow,
        "unset keys keep local values"
    );
    assert_eq!(effective.collector_options.dropwatch_filter, "udp");
    assert_eq!(
        effective
            .collector_options
            .memory_reclaim_blocked_threshold_ns,
        100_000
    );
    assert!(effective.collector_options.profiling_cpu.oncpu);
    assert_eq!(effective.collector_options.profiling_cpu.frequency_hz, 49);
    assert_eq!(
        effective_config(&base, &serde_json::json!({})).unwrap(),
        base
    );
    for bad in [
        serde_json::json!({"nope": true}),
        serde_json::json!({"collectors": {"maybe": []}}),
        serde_json::json!({"dropwatch_filter": "tcp[13] & 2"}),
        serde_json::json!({"memory_reclaim_blocked_threshold_ns": 0}),
        serde_json::json!([]),
    ] {
        assert!(effective_config(&base, &bad).is_err(), "{bad}");
    }
}
