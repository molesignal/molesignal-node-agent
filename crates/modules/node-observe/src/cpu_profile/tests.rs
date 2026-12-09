use std::sync::Mutex;

use super::*;

pub(crate) struct FakeKernel;

impl StackSymbolizer for FakeKernel {
    fn resolve(&self, stack: &[u64], max_depth: usize) -> Vec<String> {
        stack
            .iter()
            .take(max_depth)
            .map(|a| format!("k{:x}", a & 0xf))
            .collect()
    }
}

pub(crate) struct FakeUser;

impl UserStackResolver for FakeUser {
    fn resolve(&self, _pid: u32, addrs: &[u64]) -> Vec<String> {
        addrs.iter().map(|a| format!("u{:x}", a & 0xf)).collect()
    }
}

/// A key: user / kernel frames innermost first.
pub(crate) fn key(pid: u32, comm: &str, user: &[u64], kernel: &[u64]) -> PerfStackKey {
    let mut k = PerfStackKey::zeroed();
    k.pid = pid;
    k.comm[..comm.len()].copy_from_slice(comm.as_bytes());
    k.ustack[..user.len()].copy_from_slice(user);
    k.kstack[..kernel.len()].copy_from_slice(kernel);
    k.ustack_size = (user.len() * 8) as i64;
    k.kstack_size = (kernel.len() * 8) as i64;
    k
}

pub(crate) fn fixture_samples() -> Vec<(PerfStackKey, u64)> {
    vec![
        // nginx: main -> handle (user, innermost first: handle=0x2, main=0x1), syscall in kernel.
        (key(10, "nginx", &[0x2, 0x1], &[0xb, 0xa]), 30),
        (key(10, "nginx", &[0x3, 0x1], &[]), 10),
        // Same path from another pid merges.
        (key(11, "nginx", &[0x3, 0x1], &[]), 5),
        (key(20, "java", &[], &[0xc]), 15),
    ]
}

pub(crate) struct FakeSampler {
    pub samples: Vec<(PerfStackKey, u64)>,
    pub finished: Arc<Mutex<bool>>,
}

impl CpuSamplerSource for FakeSampler {
    fn finish(&mut self) -> Result<Vec<(PerfStackKey, u64)>, String> {
        *self.finished.lock().unwrap() = true;
        Ok(std::mem::take(&mut self.samples))
    }

    fn sample_event(&self) -> &'static str {
        "cpu_cycles"
    }
}

#[test]
fn folding_orders_frames_root_first() {
    let folded = fold(&fixture_samples(), &FakeKernel, &FakeUser);
    let paths: Vec<(Vec<&str>, u64)> = folded
        .iter()
        .map(|(p, n)| (p.iter().map(String::as_str).collect(), *n))
        .collect();
    assert_eq!(
        paths,
        vec![
            (vec!["java", "kc_[k]"], 15),
            (vec!["nginx", "u1", "u2", "ka_[k]", "kb_[k]"], 30),
            (vec!["nginx", "u1", "u3"], 15),
        ]
    );
}

#[test]
fn flame_rows_are_a_preorder_nested_set() {
    let rows = flame_data(&fold(&fixture_samples(), &FakeKernel, &FakeUser));
    let compact: Vec<(u64, u64, u64, &str)> = rows
        .iter()
        .map(|r| {
            (
                r["level"].as_u64().unwrap(),
                r["value"].as_u64().unwrap(),
                r["self"].as_u64().unwrap(),
                r["label"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        compact,
        vec![
            (0, 60, 0, "total"),
            (1, 15, 0, "java"),
            (2, 15, 15, "kc_[k]"),
            (1, 45, 0, "nginx"),
            (2, 45, 0, "u1"),
            (3, 30, 0, "u2"),
            (4, 30, 0, "ka_[k]"),
            (5, 30, 30, "kb_[k]"),
            (3, 15, 15, "u3"),
        ]
    );
    assert!(
        flame_data(&BTreeMap::new()).is_empty(),
        "no samples: no rows"
    );
}

#[test]
fn session_dumps_once_and_counts_samples() {
    let finished = Arc::new(Mutex::new(false));
    let session = CpuProfileSession::new(
        Box::new(FakeSampler {
            samples: fixture_samples(),
            finished: finished.clone(),
        }),
        Arc::new(FakeKernel),
        Arc::new(FakeUser),
    );
    let profile = session.finish().unwrap();
    assert!(*finished.lock().unwrap());
    assert_eq!(profile.samples, 60);
    assert_eq!(profile.graph.rows[0]["value"], 60);
    assert_eq!(profile.graph.min_value, 0, "small graphs are not pruned");
    let upload = profile.upload(
        "web".into(),
        host_observe::resource::HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        None,
        99,
        1_700_000_000_000_000_000,
        Duration::from_secs(10),
    );
    upload.artifact.validate().unwrap();
    assert_eq!(
        upload.artifact.artifact.size_bytes,
        upload.payload.len() as u64
    );
    use prost::Message;
    let decoded = crate::pprof::Profile::decode(upload.payload.as_slice()).unwrap();
    let total: i64 = decoded.sample.iter().map(|s| s.value[0]).sum();
    assert_eq!(total, 60, "pprof carries every sample (no pruning)");
    assert_eq!(
        upload.reference_json()["checksum_sha256"],
        upload.artifact.artifact.checksum_sha256
    );
}

#[test]
fn options_validate() {
    assert!(CpuProfileOptions::default().validate().is_ok());
    assert!(
        CpuProfileOptions {
            duration: Duration::ZERO,
            ..CpuProfileOptions::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        CpuProfileOptions {
            frequency_hz: 0,
            ..CpuProfileOptions::default()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn large_graphs_are_pruned_to_the_budget() {
    // 600 distinct leaves of 1 sample under one hot path of 500 samples.
    let mut folded = BTreeMap::new();
    folded.insert(vec!["app".to_string(), "hot".to_string()], 500);
    for i in 0..600 {
        folded.insert(
            vec!["app".to_string(), format!("cold_function_number_{i:04}")],
            1,
        );
    }
    let full = flame_data(&folded);
    assert_eq!(full.len(), 603);
    let graph = flame_graph(&folded, 4096);
    assert_eq!(graph.min_value, 500, "the 1-sample leaves are pruned");
    let labels: Vec<&str> = graph
        .rows
        .iter()
        .map(|r| r["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, vec!["total", "app", "hot"]);
    assert_eq!(
        graph.rows[1]["value"], 1100,
        "pruned samples stay in the parent"
    );
    let mut body = json!({});
    graph.write_into(&mut body);
    assert_eq!(body["flamedata_min_value"], 500);
    assert!(serde_json::to_vec(&body).unwrap().len() < 4096);

    let long = "x".repeat(1000);
    let mut one = BTreeMap::new();
    one.insert(vec![long], 1);
    assert!(
        flame_data(&one)[1]["label"].as_str().unwrap().len() <= 256,
        "labels are clipped"
    );
}
