use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use super::*;

#[test]
fn collapsed_lines_and_process_roots() {
    assert_eq!(parse_collapsed_line("a;b;c 12"), Some(("a;b;c", 12)));
    assert_eq!(parse_collapsed_line("a;b 0"), None);
    assert_eq!(parse_collapsed_line("a;b x"), None);
    assert_eq!(parse_collapsed_line(" 4"), None);
    assert_eq!(parse_collapsed_line(""), None);

    let mut folded = BTreeMap::new();
    let added = add_collapsed(
        &mut folded,
        7,
        "Main.main;Main.work 3\nprocess 9:\"python\";f 2\nbad line\n",
    );
    assert_eq!(added, 5);
    let v = |frames: &[&str]| frames.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(folded[&v(&["process 7", "Main.main", "Main.work"])], 3);
    assert_eq!(
        folded[&v(&["process 9:\"python\"", "f"])],
        2,
        "tool-rooted stacks kept"
    );
}

#[test]
fn modes_parse_per_language() {
    use RuntimeLanguage::*;
    assert_eq!(RuntimeMode::parse(Java, ""), Ok(RuntimeMode::Cpu));
    assert_eq!(
        RuntimeMode::parse(Java, "alloc"),
        Ok(RuntimeMode::JavaAllocation)
    );
    assert_eq!(RuntimeMode::parse(Java, "live"), Ok(RuntimeMode::JavaUsage));
    assert_eq!(RuntimeMode::parse(Python, "oncpu"), Ok(RuntimeMode::Cpu));
    assert!(RuntimeMode::parse(Python, "alloc").is_err());
    assert_eq!(
        RuntimeMode::JavaUsage.profile_type(Java),
        ProfileType::JavaObjectUsage
    );
    assert_eq!(
        RuntimeMode::Cpu.profile_type(Python),
        ProfileType::PythonCpu
    );
    assert_eq!(
        ProfileType::JavaObjectAllocation.language(),
        host_observe::profile::ProfileLanguage::Java
    );
}

const CONTAINER: &str = "c0ffee0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

/// A fixture: `proc/` tree + `tools/` with fake asprof / py-spy.
struct Fx {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Fx {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        Fx { _dir: dir, root }
    }

    fn proc(&self) -> PathBuf {
        self.root.join("proc")
    }

    fn tools(&self) -> RuntimeTools {
        RuntimeTools::new(self.root.join("tools"))
    }

    /// A process with `exe`, parent and cgroup.
    fn process(&self, pid: u32, exe: &str, ppid: u32, cgroup: &str) {
        let dir = self.proc().join(pid.to_string());
        std::fs::create_dir_all(dir.join("root/tmp")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(exe, dir.join("exe")).unwrap();
        std::fs::write(dir.join("status"), format!("Name:\tx\nPPid:\t{ppid}\n")).unwrap();
        std::fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
        std::fs::write(dir.join("maps"), "").unwrap();
    }

    fn script(&self, rel: &str, body: &str) {
        let path = self.root.join("tools").join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    /// Fake async-profiler: `start` writes window 1, `stop` the final
    /// file, into `proc/<pid>/root<path>`; pid 66 is busy. Every call is
    /// logged to `asprof.log`.
    fn asprof(&self) {
        std::fs::create_dir_all(self.root.join("tools/async-profiler/lib")).unwrap();
        std::fs::write(
            self.root
                .join("tools/async-profiler/lib/libasyncProfiler.so"),
            "LIB",
        )
        .unwrap();
        self.script(
            "async-profiler/bin/asprof",
            r#"fx=$(cd "$(dirname "$0")/../../.." && pwd)
echo "$@" >> "$fx/asprof.log"
cmd=$1; f=; last=
while [ $# -gt 0 ]; do
  case $1 in -f) f=$2; shift;; esac
  last=$1; shift
done
case $cmd in
  --version) echo "Async-profiler 4.1 built test"; exit 0;;
esac
if [ "$last" = 66 ]; then echo "[ERROR] Profiler already started" >&2; exit 1; fi
case $cmd in
  start) out=$(echo "$f" | sed 's/%n{[0-9]*}/1/')
         printf 'java.lang.Thread.run;Main.work 7\nMain.idle 3\n' > "$fx/proc/$last/root$out";;
  stop) printf 'java.lang.Thread.run;Main.work 5\n' > "$fx/proc/$last/root$f";;
esac
"#,
        );
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.root.join("asprof.log")).unwrap_or_default()
    }
}

fn stack(frames: &[&str]) -> Vec<String> {
    frames.iter().map(|s| s.to_string()).collect()
}

#[test]
fn container_discovery_roots_children_and_filters() {
    let fx = Fx::new();
    let cg = format!("/system.slice/docker-{CONTAINER}.scope");
    fx.process(10, "/usr/lib/jvm/bin/java", 1, &cg);
    fx.process(11, "/usr/lib/jvm/bin/java", 10, &cg); // child of a match
    fx.process(12, "/usr/bin/bash", 1, &cg);
    fx.process(13, "/usr/bin/java", 1, "/system.slice/other.scope");
    fx.process(14, "/opt/java17/bin/java", 12, &cg); // parent not matched
    let target = RuntimeTarget::Container(CONTAINER[..12].into());
    assert_eq!(
        discover(&fx.proc(), RuntimeLanguage::Java, &target),
        Ok(vec![10, 14])
    );
    assert!(
        discover(&fx.proc(), RuntimeLanguage::Python, &target)
            .unwrap_err()
            .contains("no python process")
    );
    assert!(
        discover(
            &fx.proc(),
            RuntimeLanguage::Java,
            &RuntimeTarget::Container("abc".into())
        )
        .unwrap_err()
        .contains("12 hex")
    );
    assert_eq!(
        discover(
            &fx.proc(),
            RuntimeLanguage::Java,
            &RuntimeTarget::Process(13)
        ),
        Ok(vec![13])
    );
    assert!(
        discover(
            &fx.proc(),
            RuntimeLanguage::Java,
            &RuntimeTarget::Process(12)
        )
        .unwrap_err()
        .contains("not a java process")
    );
}

#[test]
fn missing_tools_are_named() {
    let fx = Fx::new();
    let err = fx.tools().check(RuntimeLanguage::Java).unwrap_err();
    assert!(err.contains("async-profiler/bin/asprof"), "{err}");
    let err = fx.tools().check(RuntimeLanguage::Python).unwrap_err();
    assert!(err.contains("py-spy"), "{err}");
}

#[cfg(unix)]
#[test]
fn java_cpu_windows_are_consumed_once_stable_and_finished_with_a_dump() {
    let fx = Fx::new();
    fx.asprof();
    fx.process(20, "/usr/bin/java", 1, "/user.slice");
    fx.process(21, "/usr/bin/java", 1, "/user.slice");
    let mut session = java::JavaSession::start(
        fx.tools(),
        fx.proc(),
        &[20, 21],
        RuntimeMode::Cpu,
        99,
        Duration::from_secs(30),
    )
    .expect("start");
    let lib = fx.proc().join("20/root/tmp/molesignal-libasyncProfiler.so");
    assert_eq!(
        std::fs::read_to_string(&lib).unwrap(),
        "LIB",
        "library staged"
    );
    let log = fx.log();
    assert!(
        log.contains("start --libpath /tmp/molesignal-libasyncProfiler.so -i 10ms -j 256 -o collapsed --loop 10s -f /tmp/molesignal-asprof-"),
        "{log}"
    );
    assert!(
        log.contains("-%n{5}.collapsed 20"),
        "3 windows + 2 headroom: {log}"
    );

    // A window file is consumed only after two identical observations.
    session.poll();
    let pending = |pid: u32| {
        std::fs::read_dir(fx.proc().join(format!("{pid}/root/tmp")))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".collapsed")
            })
            .count()
    };
    assert_eq!(pending(20), 1);
    session.poll();
    assert_eq!(pending(20), 0, "stable file consumed and removed");

    let profile = session.finish();
    assert!(fx.log().contains(
        "stop --libpath /tmp/molesignal-libasyncProfiler.so -o collapsed -f /tmp/molesignal-asprof-"
    ));
    assert_eq!(profile.pids, vec![20, 21]);
    assert!(profile.errors.is_empty(), "{:?}", profile.errors);
    assert_eq!(profile.total, 2 * (7 + 3 + 5));
    assert_eq!(
        profile.folded[&stack(&["process 20", "java.lang.Thread.run", "Main.work"])],
        12
    );
    assert_eq!(profile.folded[&stack(&["process 21", "Main.idle"])], 3);
    assert!(!lib.exists(), "an unmapped library is removed");
}

#[cfg(unix)]
#[test]
fn java_memory_modes_count_bytes_and_keep_a_loaded_library() {
    let fx = Fx::new();
    fx.asprof();
    fx.process(30, "/usr/bin/java", 1, "/user.slice");
    std::fs::write(
        fx.proc().join("30/maps"),
        "7f00-7f10 r-xp 0 08:01 9 /tmp/molesignal-libasyncProfiler.so\n",
    )
    .unwrap();
    // An older library the JVM already loaded is not replaced.
    std::fs::write(
        fx.proc().join("30/root/tmp/molesignal-libasyncProfiler.so"),
        "OLD-LIB",
    )
    .unwrap();
    let session = java::JavaSession::start(
        fx.tools(),
        fx.proc(),
        &[30],
        RuntimeMode::JavaUsage,
        0,
        Duration::from_secs(5),
    )
    .expect("start");
    let profile = session.finish();
    let log = fx.log();
    assert!(
        log.contains("-e alloc --alloc 512k -j 256 --live -o collapsed --total --loop 5s"),
        "{log}"
    );
    assert!(
        log.contains("stop --libpath /tmp/molesignal-libasyncProfiler.so -o collapsed --total -f")
    );
    assert_eq!(profile.total, 15, "start window + final dump");
    let lib = fx.proc().join("30/root/tmp/molesignal-libasyncProfiler.so");
    assert_eq!(
        std::fs::read_to_string(lib).unwrap(),
        "OLD-LIB",
        "loaded library kept"
    );
}

#[cfg(unix)]
#[test]
fn java_busy_process_is_an_error_beside_a_started_one() {
    let fx = Fx::new();
    fx.asprof();
    fx.process(40, "/usr/bin/java", 1, "/user.slice");
    fx.process(66, "/usr/bin/java", 1, "/user.slice");
    let session = java::JavaSession::start(
        fx.tools(),
        fx.proc(),
        &[40, 66],
        RuntimeMode::Cpu,
        100,
        Duration::from_secs(10),
    )
    .expect("one process started");
    let profile = session.finish();
    assert_eq!(profile.errors.len(), 1);
    assert!(
        profile.errors[0].contains("pid 66: another async-profiler session"),
        "{:?}",
        profile.errors
    );
    assert!(
        !fx.proc()
            .join("66/root/tmp/molesignal-libasyncProfiler.so")
            .exists()
    );
    assert_eq!(profile.total, 15);

    let err = match java::JavaSession::start(
        fx.tools(),
        fx.proc(),
        &[66],
        RuntimeMode::Cpu,
        100,
        Duration::from_secs(10),
    ) {
        Ok(_) => panic!("busy-only run must fail"),
        Err(e) => e,
    };
    assert!(err.contains("did not start"), "{err}");
    assert!(
        java::JavaSession::start(
            fx.tools(),
            fx.proc(),
            &[40],
            RuntimeMode::Cpu,
            0,
            Duration::from_secs(1)
        )
        .is_err(),
        "frequency 0 rejected"
    );
}

#[cfg(unix)]
fn py_spy(fx: &Fx) {
    fx.script(
        "py-spy",
        r#"for a; do last=$a; done
case $1 in --version) echo "py-spy 0.4.1"; exit 0;; esac
echo "$@" > "$(dirname "$0")/../pyspy-$last.args"
if [ "$last" = 51 ]; then echo "Error: Failed to find python version" >&2; exit 1; fi
printf 'process %s:"python app.py";<module> (app.py:3);work (app.py:9) 4\n' "$last"
printf 'idle (app.py:12) 2\n'
"#,
    );
}

#[cfg(unix)]
#[test]
fn python_records_every_process_and_reports_failures() {
    let fx = Fx::new();
    py_spy(&fx);
    let cg = format!("/kubepods/pod1/{CONTAINER}");
    fx.process(50, "/usr/bin/python3.11", 1, &cg);
    fx.process(51, "/usr/local/bin/python3", 1, &cg);
    let mut tool = tool::RuntimeProfileTool::start_in(
        fx.proc(),
        fx.tools(),
        RuntimeLanguage::Python,
        RuntimeMode::Cpu,
        RuntimeTarget::Container(CONTAINER.into()),
        100,
        Duration::from_secs(1),
    )
    .expect("start");
    use crate::tools::ToolEngine;
    let records = tool.finish(1).expect("finish");
    assert_eq!(records.len(), 1);
    let body = &records[0].body;
    assert_eq!(body["language"], "python");
    assert_eq!(body["mode"], "cpu");
    assert_eq!(body["pids"], serde_json::json!([50, 51]));
    assert_eq!(body["samples"], 6);
    assert_eq!(body["frequency_hz"], 100);
    assert_eq!(body["tool_version"], "py-spy 0.4.1");
    assert_eq!(body["container_id"], CONTAINER);
    assert!(
        body["errors"][0]
            .as_str()
            .unwrap()
            .contains("pid 51: py-spy exited")
    );
    assert!(
        body["flamedata"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
    let args = std::fs::read_to_string(fx.root.join("pyspy-50.args")).unwrap();
    assert_eq!(
        args.trim(),
        "record -d 1 -f raw -r 100 --subprocesses -o /dev/stdout -p 50"
    );
    let profile = records[0].profile.as_ref().expect("profile");
    assert_eq!(profile.profile_type, ProfileType::PythonCpu);
    assert_eq!(
        profile.target,
        crate::tools::ProfileTarget::Container(CONTAINER.into())
    );
    let upload = profile.upload(
        host_observe::resource::HostResource::host_only("h", "n", "x86_64", "os", "k", "0.1.0"),
        None,
    );
    assert_eq!(
        upload.artifact.language,
        host_observe::profile::ProfileLanguage::Python
    );
    upload.artifact.validate().expect("valid artifact");
}

#[cfg(unix)]
#[test]
fn python_all_failing_is_an_error() {
    let fx = Fx::new();
    py_spy(&fx);
    fx.process(51, "/usr/bin/python3", 1, "/user.slice");
    let session = python::PythonSession::start(&fx.tools(), &[51], 100, Duration::from_secs(1))
        .expect("spawned");
    let err = session.finish().unwrap_err();
    assert!(err.contains("Failed to find python version"), "{err}");
}

#[test]
fn memory_pprof_has_one_byte_valued_sample_type() {
    use prost::Message;
    let mut folded = BTreeMap::new();
    folded.insert(stack(&["process 1", "A.alloc"]), 4096u64);
    let bytes = pprof(
        &folded,
        RuntimeMode::JavaAllocation,
        0,
        1_000,
        Duration::from_secs(5),
    );
    let p = crate::pprof::Profile::decode(bytes.as_slice()).expect("decode");
    let names: Vec<&str> = p
        .sample_type
        .iter()
        .map(|t| p.string_table[t.r#type as usize].as_str())
        .collect();
    assert_eq!(names, ["alloc_space"]);
    assert_eq!(p.sample[0].value, vec![4096]);
}
