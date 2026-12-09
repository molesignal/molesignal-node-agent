//! CLI output: NDJSON (the event body plus `observed_timestamp`) and a
//! one-line text format. Text is rendered from the same JSON record, so
//! both formats always agree.

use std::io::Write;

use serde_json::Value;

use super::{ToolRecord, ToolSink};

/// RFC 3339 timestamp in UTC with nanosecond precision: fractional seconds
/// without trailing zeros, none at all on a whole second.
pub fn rfc3339_nano(unix_nano: i64) -> String {
    let secs = unix_nano.div_euclid(1_000_000_000);
    let nanos = unix_nano.rem_euclid(1_000_000_000) as u32;
    let base = chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%S").to_string())
        .unwrap_or_default();
    if nanos == 0 {
        return format!("{base}Z");
    }
    let frac = format!("{nanos:09}");
    format!("{base}.{}Z", frac.trim_end_matches('0'))
}

/// The NDJSON object of a record (keys sorted, deterministic).
pub fn json_value(record: &ToolRecord) -> Value {
    let mut value = record.body.clone();
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "observed_timestamp".into(),
            Value::String(rfc3339_nano(record.observed_unix_nano)),
        );
    }
    value
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn u64_of(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// `host:port`, with an IPv6 host bracketed (`[::1]:80`).
fn host_port(host: &str, port: u64) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// One-line summary of the `layers` JSON.
pub fn layers_summary(layers: Option<&Value>) -> String {
    let Some(p) = layers else {
        return "unknown".into();
    };
    let mut out = str_of(p, "label").to_string();
    if let Some(e) = p.get("ether") {
        out += &format!(" smac={} dmac={}", str_of(e, "saddr"), str_of(e, "daddr"));
    }
    if let Some(a) = p.get("arp") {
        out += &format!(
            " {} sender={}/{} target={}/{}",
            str_of(a, "operation"),
            str_of(a, "sender_ip"),
            str_of(a, "sender_mac"),
            str_of(a, "target_ip"),
            str_of(a, "target_mac")
        );
        return out;
    }
    let Some(ip) = p.get("ipv4").or_else(|| p.get("ipv6")) else {
        return out;
    };
    let (mut saddr, mut daddr) = (
        str_of(ip, "saddr").to_string(),
        str_of(ip, "daddr").to_string(),
    );
    if saddr.is_empty() {
        return out;
    }
    let l4 = p.get("tcp").or_else(|| p.get("udp"));
    if let Some(l4) = l4 {
        saddr = host_port(&saddr, u64_of(l4, "sport"));
        daddr = host_port(&daddr, u64_of(l4, "dport"));
    }
    out += &format!(" {saddr} > {daddr}");
    if let Some(t) = p.get("tcp") {
        out += &format!(
            " [{}] seq={} ack={} win={}",
            str_of(t, "flags"),
            u64_of(t, "seq"),
            u64_of(t, "ack_seq"),
            u64_of(t, "window")
        );
        let sk = str_of(t, "sk_state");
        if !sk.is_empty() {
            out += &format!(" sk={sk}");
        }
    } else if let Some(u) = p.get("udp") {
        out += &format!(
            " len={} chk=0x{:04x}",
            u64_of(u, "len"),
            u64_of(u, "checksum")
        );
    } else if let Some(i) = p.get("icmp") {
        out += &format!(" type={}", str_of(i, "type"));
        let (id, seq) = (u64_of(i, "id"), u64_of(i, "seq"));
        if id != 0 || seq != 0 {
            out += &format!(" id={id} seq={seq}");
        }
    }
    out
}

/// Append stack frames, one indented `#<n>` line each.
fn stack_lines(out: &mut String, stack: &str) {
    for (i, frame) in stack
        .trim_end_matches('\n')
        .split('\n')
        .filter(|f| !f.is_empty())
        .enumerate()
    {
        out.push_str(&format!("\t#{i:<2}  {frame}\n"));
    }
}

fn dropwatch_text(ts: &str, b: &Value) -> String {
    let mut line = format!("{ts} {} reason=", layers_summary(b.get("layers")));
    let group = str_of(b, "drop_reason_group");
    if !group.is_empty() {
        line += &format!("{group}/");
    }
    line += str_of(b, "drop_reason");
    for key in ["drop_source", "drop_location"] {
        let v = str_of(b, key);
        if !v.is_empty() {
            line += &format!(" {key}={v}");
        }
    }
    line += &format!(
        " len={} dev={} pid={}[{}] addr={} source={}\n",
        u64_of(b, "packet_len"),
        str_of(b, "netdev_name"),
        u64_of(b, "pid"),
        str_of(b, "comm"),
        str_of(b, "packet_skb_addr"),
        str_of(b, "source")
    );
    stack_lines(&mut line, str_of(b, "stack"));
    line
}

fn tcpshark_text(ts: &str, b: &Value) -> String {
    // Address and port are concatenated as-is, IPv6 included.
    let mut line = format!(
        "{ts} [{}/{}] {}:{} > {}:{} state={} event_type={}",
        str_of(b, "phase"),
        str_of(b, "tcp_reason"),
        str_of(b, "tcp_saddr"),
        u64_of(b, "tcp_sport"),
        str_of(b, "tcp_daddr"),
        u64_of(b, "tcp_dport"),
        str_of(b, "tcp_state"),
        str_of(b, "event_type")
    );
    if str_of(b, "event_type") == "tcp_retransmit_synack" {
        line += " [SYNACK]";
    }
    let skb = str_of(b, "skb_addr");
    if !skb.is_empty() {
        line += &format!(" skb={skb}");
    }
    line += &format!(" seq={}", u64_of(b, "tcp_seq"));
    let end = u64_of(b, "tcp_end_seq");
    if end != 0 {
        line += &format!(" end={end}");
    }
    line += &format!(" ack={}", u64_of(b, "tcp_ack_seq"));
    let flags = str_of(b, "tcp_flags");
    if !flags.is_empty() {
        line += &format!(" flags={flags}");
    }
    line += &format!(
        " pid={} comm={} ca={} retrans={} icsk_pending={}",
        u64_of(b, "pid"),
        str_of(b, "comm"),
        u64_of(b, "ca_state"),
        u64_of(b, "icsk_retransmits"),
        u64_of(b, "icsk_pending")
    );
    for key in ["reord_seen", "dsack_dups"] {
        let v = u64_of(b, key);
        if v != 0 {
            line += &format!(" {key}={v}");
        }
    }
    let css = str_of(b, "memory_cgroup_css_addr");
    if !css.is_empty() {
        line += &format!(" memory_cgroup_css_addr={css}");
    }
    for key in ["net_namespace_cookie", "net_namespace_inum"] {
        let v = u64_of(b, key);
        if v != 0 {
            line += &format!(" {key}={v}");
        }
    }
    for key in ["drop_location", "source"] {
        let v = str_of(b, key);
        if !v.is_empty() {
            line += &format!(" {key}={v}");
        }
    }
    line.push('\n');
    line
}

/// perf as folded-ish text: one line per flame node, indented by depth,
/// with total and self samples (greppable).
fn perf_text(b: &Value) -> String {
    let unit = match str_of(b, "value_unit") {
        "" => "samples",
        u => u,
    };
    let mode = str_of(b, "mode");
    let mut out = if mode.ends_with("_alloc") || mode == "physical_usage" {
        let probability = b
            .get("probability")
            .and_then(Value::as_u64)
            .map(|p| format!(" probability={p}%"))
            .unwrap_or_default();
        format!(
            "mode={mode}{probability} events={} total={} duration={}s (values in {unit})\n",
            u64_of(b, "samples"),
            u64_of(b, "total_bytes"),
            u64_of(b, "duration_secs")
        )
    } else if mode == "offcpu" {
        format!(
            "mode=offcpu phase={} intervals={} offcpu={}ms duration={}s (values in {unit})\n",
            str_of(b, "phase"),
            u64_of(b, "samples"),
            u64_of(b, "total_offcpu_ns") / 1_000_000,
            u64_of(b, "duration_secs")
        )
    } else {
        format!(
            "samples={} duration={}s frequency={}Hz\n",
            u64_of(b, "samples"),
            u64_of(b, "duration_secs"),
            u64_of(b, "frequency_hz")
        )
    };
    if let Some(floor) = b.get("flamedata_min_value").and_then(Value::as_u64) {
        out += &format!("(nodes below {floor} {unit} pruned)\n");
    }
    for row in b
        .get("flamedata")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        out += &format!(
            "{:>8} {:>8}  {}{}\n",
            u64_of(row, "value"),
            u64_of(row, "self"),
            "  ".repeat(u64_of(row, "level") as usize),
            str_of(row, "label")
        );
    }
    out
}

/// The text rendering of a record (one line; dropwatch adds its
/// stack frames).
pub fn text(record: &ToolRecord) -> String {
    let ts = rfc3339_nano(record.observed_unix_nano);
    match record.event_name {
        "dropwatch" => dropwatch_text(&ts, &record.body),
        "iotracing" => crate::iotracing::snapshot_text(&record.body),
        "perf" => perf_text(&record.body),
        _ => tcpshark_text(&ts, &record.body),
    }
}

/// `--output json`.
pub struct JsonSink<W: Write> {
    out: W,
}

impl<W: Write> JsonSink<W> {
    pub fn new(out: W) -> Self {
        Self { out }
    }
}

impl<W: Write> ToolSink for JsonSink<W> {
    fn write(&mut self, record: &ToolRecord) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(&json_value(record))?;
        line.push(b'\n');
        self.out.write_all(&line)
    }

    fn finish(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// `--output text`.
pub struct TextSink<W: Write> {
    out: W,
}

impl<W: Write> TextSink<W> {
    pub fn new(out: W) -> Self {
        Self { out }
    }
}

impl<W: Write> ToolSink for TextSink<W> {
    fn write(&mut self, record: &ToolRecord) -> std::io::Result<()> {
        self.out.write_all(text(record).as_bytes())
    }

    fn finish(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}
