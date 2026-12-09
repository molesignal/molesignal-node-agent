//! Canonical pprof encoding of sampled stacks and the profile upload
//! record the run loop hands to the exporter.
//!
//! The messages mirror `perftools.profiles.Profile` (pprof `profile.proto`)
//! field by field; only what a CPU sample profile needs is populated: one
//! function + location per distinct frame name, samples with leaf-first
//! location ids and two values — `samples/count` and `cpu/nanoseconds`
//! (count × sampling period) — with `cpu` as the default sample type, so
//! `go tool pprof` and the MoleSignal profile intake read it as a CPU
//! profile.

use std::collections::{BTreeMap, HashMap};

use host_observe::profile::{ArtifactFormat, ArtifactReference, ProfileArtifact};
use prost::Message;

/// `perftools.profiles.Profile`.
#[derive(Clone, PartialEq, Message)]
pub struct Profile {
    #[prost(message, repeated, tag = "1")]
    pub sample_type: Vec<ValueType>,
    #[prost(message, repeated, tag = "2")]
    pub sample: Vec<Sample>,
    #[prost(message, repeated, tag = "3")]
    pub mapping: Vec<Mapping>,
    #[prost(message, repeated, tag = "4")]
    pub location: Vec<Location>,
    #[prost(message, repeated, tag = "5")]
    pub function: Vec<Function>,
    #[prost(string, repeated, tag = "6")]
    pub string_table: Vec<String>,
    #[prost(int64, tag = "7")]
    pub drop_frames: i64,
    #[prost(int64, tag = "8")]
    pub keep_frames: i64,
    #[prost(int64, tag = "9")]
    pub time_nanos: i64,
    #[prost(int64, tag = "10")]
    pub duration_nanos: i64,
    #[prost(message, optional, tag = "11")]
    pub period_type: Option<ValueType>,
    #[prost(int64, tag = "12")]
    pub period: i64,
    #[prost(int64, repeated, tag = "13")]
    pub comment: Vec<i64>,
    #[prost(int64, tag = "14")]
    pub default_sample_type: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ValueType {
    #[prost(int64, tag = "1")]
    pub r#type: i64,
    #[prost(int64, tag = "2")]
    pub unit: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Sample {
    #[prost(uint64, repeated, tag = "1")]
    pub location_id: Vec<u64>,
    #[prost(int64, repeated, tag = "2")]
    pub value: Vec<i64>,
    #[prost(message, repeated, tag = "3")]
    pub label: Vec<Label>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Label {
    #[prost(int64, tag = "1")]
    pub key: i64,
    #[prost(int64, tag = "2")]
    pub str: i64,
    #[prost(int64, tag = "3")]
    pub num: i64,
    #[prost(int64, tag = "4")]
    pub num_unit: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Mapping {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub memory_start: u64,
    #[prost(uint64, tag = "3")]
    pub memory_limit: u64,
    #[prost(uint64, tag = "4")]
    pub file_offset: u64,
    #[prost(int64, tag = "5")]
    pub filename: i64,
    #[prost(int64, tag = "6")]
    pub build_id: i64,
    #[prost(bool, tag = "7")]
    pub has_functions: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Location {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub mapping_id: u64,
    #[prost(uint64, tag = "3")]
    pub address: u64,
    #[prost(message, repeated, tag = "4")]
    pub line: Vec<Line>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Line {
    #[prost(uint64, tag = "1")]
    pub function_id: u64,
    #[prost(int64, tag = "2")]
    pub line: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Function {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(int64, tag = "2")]
    pub name: i64,
    #[prost(int64, tag = "3")]
    pub system_name: i64,
    #[prost(int64, tag = "4")]
    pub filename: i64,
    #[prost(int64, tag = "5")]
    pub start_line: i64,
}

/// String table with index 0 = "" (pprof requirement).
#[derive(Default)]
struct Strings {
    table: Vec<String>,
    index: HashMap<String, i64>,
}

impl Strings {
    fn new() -> Self {
        let mut s = Self::default();
        s.intern("");
        s
    }

    fn intern(&mut self, value: &str) -> i64 {
        if let Some(&i) = self.index.get(value) {
            return i;
        }
        let i = self.table.len() as i64;
        self.table.push(value.to_string());
        self.index.insert(value.to_string(), i);
        i
    }
}

/// A profile from root-first frame paths, each with one value per sample
/// type (`sample_types` as `(type, unit)`; `default_type` names the
/// primary one).
pub fn profile<'a>(
    paths: impl IntoIterator<Item = (&'a Vec<String>, Vec<i64>)>,
    sample_types: &[(&str, &str)],
    default_type: &str,
    period: Option<((&str, &str), i64)>,
    time_nanos: i64,
    duration_nanos: i64,
) -> Profile {
    let mut strings = Strings::new();
    let sample_type = sample_types
        .iter()
        .map(|(t, u)| ValueType {
            r#type: strings.intern(t),
            unit: strings.intern(u),
        })
        .collect();
    let period_type = period.map(|((t, u), _)| ValueType {
        r#type: strings.intern(t),
        unit: strings.intern(u),
    });
    let default_sample_type = strings.intern(default_type);

    let mut ids: HashMap<&str, u64> = HashMap::new();
    let (mut function, mut location) = (Vec::new(), Vec::new());
    let mut sample = Vec::new();
    for (path, value) in paths {
        let mut location_id = Vec::with_capacity(path.len());
        for frame in path.iter().rev() {
            let next = ids.len() as u64 + 1;
            let id = *ids.entry(frame.as_str()).or_insert_with(|| {
                let name = strings.intern(frame);
                function.push(Function {
                    id: next,
                    name,
                    system_name: name,
                    filename: 0,
                    start_line: 0,
                });
                location.push(Location {
                    id: next,
                    mapping_id: 0,
                    address: 0,
                    line: vec![Line {
                        function_id: next,
                        line: 0,
                    }],
                });
                next
            });
            location_id.push(id);
        }
        sample.push(Sample {
            location_id,
            value,
            label: Vec::new(),
        });
    }
    Profile {
        sample_type,
        sample,
        mapping: Vec::new(),
        location,
        function,
        string_table: strings.table,
        drop_frames: 0,
        keep_frames: 0,
        time_nanos,
        duration_nanos,
        period_type,
        period: period.map_or(0, |(_, p)| p),
        comment: Vec::new(),
        default_sample_type,
    }
}

/// A CPU sample profile from root-first folded stacks: `samples/count`
/// and `cpu/nanoseconds` (count × period), default `cpu`.
pub fn cpu_profile(
    folded: &BTreeMap<Vec<String>, u64>,
    frequency_hz: u64,
    time_nanos: i64,
    duration_nanos: i64,
) -> Profile {
    let period = 1_000_000_000 / frequency_hz.max(1) as i64;
    profile(
        folded.iter().map(|(path, &count)| {
            (
                path,
                vec![count as i64, (count as i64).saturating_mul(period)],
            )
        }),
        &[("samples", "count"), ("cpu", "nanoseconds")],
        "cpu",
        Some((("cpu", "nanoseconds"), period)),
        time_nanos,
        duration_nanos,
    )
}

/// An off-CPU profile: `samples/count` (intervals) and `off_cpu/nanoseconds`
/// (time), default `off_cpu`.
pub fn offcpu_profile(
    folded: &BTreeMap<Vec<String>, (u64, u64)>,
    time_nanos: i64,
    duration_nanos: i64,
) -> Profile {
    profile(
        folded
            .iter()
            .map(|(path, &(count, ns))| (path, vec![count as i64, ns as i64])),
        &[("samples", "count"), ("off_cpu", "nanoseconds")],
        "off_cpu",
        None,
        time_nanos,
        duration_nanos,
    )
}

/// A memory profile: `alloc_objects/count` + `alloc_space/bytes` (default
/// `alloc_space`), or `inuse_space/bytes` for retained memory.
pub fn memory_profile(
    folded: &BTreeMap<Vec<String>, (u64, u64)>,
    in_use: bool,
    time_nanos: i64,
    duration_nanos: i64,
) -> Profile {
    if in_use {
        return profile(
            folded
                .iter()
                .map(|(path, &(_, bytes))| (path, vec![bytes as i64])),
            &[("inuse_space", "bytes")],
            "inuse_space",
            None,
            time_nanos,
            duration_nanos,
        );
    }
    profile(
        folded
            .iter()
            .map(|(path, &(events, bytes))| (path, vec![events as i64, bytes as i64])),
        &[("alloc_objects", "count"), ("alloc_space", "bytes")],
        "alloc_space",
        None,
        time_nanos,
        duration_nanos,
    )
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The artifact reference of an encoded profile.
pub fn artifact_reference(payload: &[u8]) -> ArtifactReference {
    ArtifactReference {
        format: ArtifactFormat::Pprof,
        checksum_sha256: sha256_hex(payload),
        size_bytes: payload.len() as u64,
        object_key: None,
    }
}

/// A profile ready for the exporter: metadata plus the pprof payload.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileUpload {
    pub artifact: ProfileArtifact,
    pub payload: Vec<u8>,
}

impl ProfileUpload {
    /// The reference events carry to point at this profile.
    pub fn reference_json(&self) -> serde_json::Value {
        serde_json::json!({
            "format": "pprof",
            "service": self.artifact.service_name,
            "profile_type": self.artifact.profile_type.as_str(),
            "checksum_sha256": self.artifact.artifact.checksum_sha256,
            "size_bytes": self.artifact.artifact.size_bytes,
            "start_time_unix_nano": self.artifact.start_time_unix_nano,
            "duration_nanos": self.artifact.duration_nanos,
        })
    }
}

impl Profile {
    pub fn encode_bytes(&self) -> Vec<u8> {
        self.encode_to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folded() -> BTreeMap<Vec<String>, u64> {
        let mut f = BTreeMap::new();
        f.insert(vec!["nginx".into(), "main".into(), "handle".into()], 30);
        f.insert(vec!["nginx".into(), "main".into(), "parse".into()], 10);
        f
    }

    #[test]
    fn encodes_a_decodable_cpu_profile() {
        let p = cpu_profile(&folded(), 99, 1_700_000_000_000_000_000, 10_000_000_000);
        let bytes = p.encode_bytes();
        let back = Profile::decode(bytes.as_slice()).unwrap();
        assert_eq!(back, p);
        let s = |i: i64| back.string_table[i as usize].as_str();
        assert_eq!(s(0), "", "string 0 is empty");
        assert_eq!(
            back.sample_type
                .iter()
                .map(|v| (s(v.r#type), s(v.unit)))
                .collect::<Vec<_>>(),
            vec![("samples", "count"), ("cpu", "nanoseconds")]
        );
        assert_eq!(s(back.default_sample_type), "cpu");
        assert_eq!(back.period, 10_101_010);
        assert_eq!(back.sample.len(), 2);
        // Leaf first: handle, main, nginx.
        let names = |sample: &Sample| -> Vec<&str> {
            sample
                .location_id
                .iter()
                .map(|id| {
                    let loc = &back.location[*id as usize - 1];
                    let f = &back.function[loc.line[0].function_id as usize - 1];
                    s(f.name)
                })
                .collect()
        };
        assert_eq!(names(&back.sample[0]), vec!["handle", "main", "nginx"]);
        assert_eq!(back.sample[0].value, vec![30, 30 * 10_101_010]);
        assert_eq!(back.function.len(), 4, "one function per distinct frame");
        assert!(back.location.iter().all(|l| l.id >= 1), "ids are non-zero");
    }

    #[test]
    fn references_carry_the_checksum() {
        let r = artifact_reference(b"abc");
        assert_eq!(
            r.checksum_sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(r.size_bytes, 3);
    }
}

#[cfg(test)]
mod offcpu_tests {
    use super::*;

    #[test]
    fn offcpu_profiles_carry_time_as_the_default_value() {
        let mut f = BTreeMap::new();
        f.insert(
            vec![
                "mysqld".to_string(),
                "[blocked]".to_string(),
                "fsync".to_string(),
            ],
            (3u64, 45_000_000u64),
        );
        let p = offcpu_profile(&f, 1, 10);
        let s = |i: i64| p.string_table[i as usize].as_str();
        assert_eq!(s(p.default_sample_type), "off_cpu");
        assert_eq!(p.sample[0].value, vec![3, 45_000_000]);
        assert!(p.period_type.is_none());
        let back = Profile::decode(p.encode_bytes().as_slice()).unwrap();
        assert_eq!(back, p);
    }
}

/// Comparison against reference pprof fixtures: the files under
/// `testdata/pprof-fixtures/` are reference encodings of the stacks in
/// `fixture.folded`, and the encoder output for the same stacks is compared
/// against them. Stack identity and the primary values must agree; the
/// differences below are the allowed, documented ones:
///
/// | field | fixture | encoder |
/// | --- | --- | --- |
/// | sample types (on-CPU) | `cpu/nanoseconds` | `samples/count` + `cpu/nanoseconds` (default `cpu`) |
/// | sample types (off-CPU) | `offcpu/nanoseconds` | `samples/count` + `off_cpu/nanoseconds` (default `off_cpu`) |
/// | sample types (memory) | `alloc_space/bytes` for every mode | `alloc_objects/count` + `alloc_space/bytes`; usage `inuse_space/bytes` |
/// | period | on-CPU `cpu/nanoseconds` 1e9/Hz; others period 1 | on-CPU identical; others no period |
/// | duration_nanos | never set (0) | the window |
/// | labels / truncation | none / full | none / full |
#[cfg(test)]
mod fixture_tests {
    use super::*;
    use std::collections::BTreeMap;

    const START: i64 = 1_795_500_000_000_000_000;

    fn folded_stacks() -> Vec<(Vec<String>, u64)> {
        include_str!("testdata/pprof-fixtures/fixture.folded")
            .lines()
            .filter_map(|l| {
                let (stack, n) = l.rsplit_once(' ')?;
                Some((
                    stack.split(';').map(str::to_string).collect(),
                    n.parse().ok()?,
                ))
            })
            .collect()
    }

    /// Root-first path -> value.
    type Paths = BTreeMap<Vec<String>, i64>;

    /// Root-first paths -> value at `index`, plus the sample type names.
    fn paths(bytes: &[u8], index: usize) -> (Paths, Vec<(String, String)>) {
        let p = Profile::decode(bytes).unwrap();
        let s = |i: i64| p.string_table[i as usize].clone();
        let functions: HashMap<u64, String> =
            p.function.iter().map(|f| (f.id, s(f.name))).collect();
        let locations: HashMap<u64, String> = p
            .location
            .iter()
            .map(|l| (l.id, functions[&l.line[0].function_id].clone()))
            .collect();
        let mut out = BTreeMap::new();
        for sample in &p.sample {
            let path: Vec<String> = sample
                .location_id
                .iter()
                .rev()
                .map(|id| locations[id].clone())
                .collect();
            *out.entry(path).or_insert(0) += sample.value[index];
        }
        let types = p
            .sample_type
            .iter()
            .map(|t| (s(t.r#type), s(t.unit)))
            .collect();
        (out, types)
    }

    fn fixture(name: &str) -> Profile {
        let bytes: &[u8] = match name {
            "cpu" => include_bytes!("testdata/pprof-fixtures/cpu.pb"),
            "offcpu" => include_bytes!("testdata/pprof-fixtures/offcpu.pb"),
            _ => include_bytes!("testdata/pprof-fixtures/memory.pb"),
        };
        Profile::decode(bytes).unwrap()
    }

    fn type_of(p: &Profile, vt: &Option<ValueType>) -> Option<(String, String)> {
        vt.as_ref().map(|t| {
            (
                p.string_table[t.r#type as usize].clone(),
                p.string_table[t.unit as usize].clone(),
            )
        })
    }

    #[test]
    fn on_cpu_matches_the_reference_fixture() {
        let folded: BTreeMap<Vec<String>, u64> = folded_stacks().into_iter().collect();
        let ours = cpu_profile(&folded, 99, START, 5_000_000_000).encode_bytes();
        let reference = fixture("cpu");
        let (fixture_paths, fixture_types) = paths(&reference.encode_bytes(), 0);
        let (our_paths, our_types) = paths(&ours, 1);
        assert_eq!(fixture_types, vec![("cpu".into(), "nanoseconds".into())]);
        assert_eq!(
            our_types,
            vec![
                ("samples".into(), "count".into()),
                ("cpu".into(), "nanoseconds".into())
            ]
        );
        assert_eq!(
            our_paths, fixture_paths,
            "same stacks, same cpu nanoseconds"
        );
        let ours = Profile::decode(ours.as_slice()).unwrap();
        assert_eq!((ours.period, reference.period), (10_101_010, 10_101_010));
        assert_eq!(
            type_of(&ours, &ours.period_type),
            type_of(&reference, &reference.period_type)
        );
        assert_eq!(ours.time_nanos, reference.time_nanos);
        assert_eq!(
            reference.duration_nanos, 0,
            "the fixture never sets the duration"
        );
        assert_eq!(ours.duration_nanos, 5_000_000_000);
        assert!(
            reference
                .sample
                .iter()
                .chain(&ours.sample)
                .all(|s| s.label.is_empty())
        );
    }

    #[test]
    fn off_cpu_matches_the_reference_fixture() {
        let folded: BTreeMap<Vec<String>, (u64, u64)> = folded_stacks()
            .into_iter()
            .map(|(p, ns)| (p, (1, ns)))
            .collect();
        let ours = offcpu_profile(&folded, START, 5_000_000_000).encode_bytes();
        let reference = fixture("offcpu");
        let (fixture_paths, fixture_types) = paths(&reference.encode_bytes(), 0);
        let (our_paths, our_types) = paths(&ours, 1);
        assert_eq!(fixture_types, vec![("offcpu".into(), "nanoseconds".into())]);
        assert_eq!(our_types[1], ("off_cpu".into(), "nanoseconds".into()));
        assert_eq!(our_paths, fixture_paths, "same stacks, same nanoseconds");
        let ours = Profile::decode(ours.as_slice()).unwrap();
        assert_eq!(reference.period, 1);
        assert!(ours.period_type.is_none() && ours.period == 0);
    }

    #[test]
    fn memory_matches_the_reference_fixture() {
        let folded: BTreeMap<Vec<String>, (u64, u64)> = folded_stacks()
            .into_iter()
            .map(|(p, bytes)| (p, (1, bytes)))
            .collect();
        let reference = fixture("memory");
        let (fixture_paths, fixture_types) = paths(&reference.encode_bytes(), 0);
        assert_eq!(fixture_types, vec![("alloc_space".into(), "bytes".into())]);
        for in_use in [false, true] {
            let ours = memory_profile(&folded, in_use, START, 5_000_000_000).encode_bytes();
            let index = if in_use { 0 } else { 1 };
            let (our_paths, our_types) = paths(&ours, index);
            let expected = if in_use { "inuse_space" } else { "alloc_space" };
            assert_eq!(our_types[index], (expected.into(), "bytes".into()));
            assert_eq!(
                our_paths, fixture_paths,
                "same stacks, same bytes ({expected})"
            );
        }
    }
}
