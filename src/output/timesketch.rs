//! Timesketch JSONL timeline writer.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io::Write;

use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::Value;

use crate::model::TimelineEvent;

pub fn write(out: &mut dyn Write, events: &[TimelineEvent]) -> anyhow::Result<()> {
    for event in events {
        serde_json::to_writer(&mut *out, &TimesketchEvent(event))?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

struct TimesketchEvent<'a>(&'a TimelineEvent);

impl Serialize for TimesketchEvent<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ev = self.0;
        let mut map = serializer.serialize_map(None)?;

        let datetime = ev.ts.strftime("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string();
        // Floor nanoseconds to microseconds so `timestamp` matches `datetime` before 1970.
        let timestamp = ev
            .ts
            .as_nanosecond()
            .div_euclid(1_000)
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

        map.serialize_entry("message", &ev.summary)?;
        map.serialize_entry("datetime", &datetime)?;
        map.serialize_entry("timestamp_desc", "Event Recorded")?;
        map.serialize_entry("timestamp", &timestamp)?;

        map.serialize_entry("host", &ev.host)?;
        map.serialize_entry("source", ev.source.as_str())?;
        if let Some(channel) = &ev.channel {
            map.serialize_entry("channel", channel)?;
        }
        if let Some(provider) = &ev.provider {
            map.serialize_entry("provider", provider)?;
        }
        if let Some(event_id) = ev.event_id {
            map.serialize_entry("event_id", &event_id)?;
        }
        if let Some(record_id) = ev.record_id {
            map.serialize_entry("record_id", &record_id)?;
        }
        map.serialize_entry("kind", ev.kind.as_str())?;
        if let Some(user) = &ev.user {
            map.serialize_entry("user", user)?;
        }
        if let Some(src_ip) = &ev.src_ip {
            map.serialize_entry("src_ip", src_ip)?;
        }
        if let Some(logon_type) = ev.logon_type {
            map.serialize_entry("logon_type", &logon_type)?;
        }
        if let Some(logon_id) = &ev.logon_id {
            map.serialize_entry("logon_id", logon_id)?;
        }
        if let Some(process) = &ev.process {
            map.serialize_entry("process", process)?;
        }
        if let Some(pid) = ev.pid {
            map.serialize_entry("pid", &pid)?;
        }
        if let Some(parent_process) = &ev.parent_process {
            map.serialize_entry("parent_process", parent_process)?;
        }
        if let Some(ppid) = ev.ppid {
            map.serialize_entry("ppid", &ppid)?;
        }
        if let Some(command_line) = &ev.command_line {
            map.serialize_entry("command_line", command_line)?;
        }
        if let Some(target) = &ev.target {
            map.serialize_entry("target", target)?;
        }
        map.serialize_entry("file", &ev.file)?;

        for (key, value) in &ev.details {
            if is_reserved_field(key) {
                continue;
            }
            let flat_key = format!("details_{key}");
            // OpenSearch rejects mixed types on one field across events, so flatten every value to text.
            let flat_val: Cow<'_, str> = match value {
                Value::String(s) => Cow::Borrowed(s.as_str()),
                other => {
                    Cow::Owned(serde_json::to_string(other).map_err(serde::ser::Error::custom)?)
                }
            };
            map.serialize_entry(&flat_key, flat_val.as_ref())?;
        }

        if let Some(severity) = ev.flags.iter().map(|f| f.severity).max() {
            let tags: BTreeSet<&str> = ev.flags.iter().map(|f| f.rule.as_ref()).collect();
            let attack: BTreeSet<&str> = ev
                .flags
                .iter()
                .flat_map(|f| f.attack.iter().map(AsRef::as_ref))
                .collect();
            let reasons: Vec<&str> = ev.flags.iter().map(|f| f.reason.as_str()).collect();

            map.serialize_entry("tag", &tags)?;
            map.serialize_entry("severity", severity.as_str())?;
            map.serialize_entry("attack", &attack)?;
            map.serialize_entry("flag_reasons", &reasons)?;
        }

        map.end()
    }
}

fn is_reserved_field(key: &str) -> bool {
    matches!(
        key,
        "message"
            | "datetime"
            | "timestamp_desc"
            | "timestamp"
            | "host"
            | "source"
            | "channel"
            | "provider"
            | "event_id"
            | "record_id"
            | "kind"
            | "user"
            | "src_ip"
            | "logon_type"
            | "logon_id"
            | "process"
            | "pid"
            | "parent_process"
            | "ppid"
            | "command_line"
            | "target"
            | "file"
    )
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::{Value, json};

    use crate::model::{EventKind, Flag, Severity, SourceKind, TimelineEvent};

    use super::write;

    #[test]
    fn empty_timeline_writes_nothing() {
        let mut buf = Vec::new();
        write(&mut buf, &[]).unwrap();
        assert!(buf.is_empty());
    }

    #[test]
    fn writes_exact_output_for_full_and_minimal_events() {
        let ts_full = Timestamp::from_microsecond(1_550_080_901_123_456).unwrap();
        let mut full = TimelineEvent::new(
            ts_full,
            "PC01.example.corp",
            SourceKind::Evtx,
            EventKind::ProcessCreate,
            "Security.evtx",
        );
        full.channel = Some("Security".into());
        full.provider = Some("Microsoft-Windows-Security-Auditing".into());
        full.event_id = Some(4688);
        full.record_id = Some(42);
        full.user = Some(r"EXAMPLE\admin01".into());
        full.src_ip = Some("10.0.2.15".into());
        full.logon_type = Some(2);
        full.logon_id = Some("0x3e7".into());
        full.process = Some(r"C:\Windows\System32\cmd.exe".into());
        full.pid = Some(1234);
        full.parent_process = Some(r"C:\Windows\explorer.exe".into());
        full.ppid = Some(1000);
        full.command_line = Some("cmd.exe /c whoami".into());
        full.target = Some("whoami".into());
        full.summary = r"Process C:\Windows\System32\cmd.exe (pid 1234)".into();
        full.details
            .insert("token_elevation".into(), json!("%%1936"));
        full.flags.push(Flag {
            rule: "suspicious_proc".into(),
            severity: Severity::High,
            reason: "spawned shell".into(),
            related: vec![full.as_ref()],
            attack: vec!["T1059.003".into()],
        });

        let ts_min = Timestamp::from_second(1_700_000_000).unwrap();
        let mut minimal = TimelineEvent::new(
            ts_min,
            "web01",
            SourceKind::Journald,
            EventKind::ServiceStart,
            "journald.json",
        );
        minimal.summary = "Service nginx started".into();

        let mut buf = Vec::new();
        write(&mut buf, &[full, minimal]).unwrap();
        let text = String::from_utf8(buf).unwrap();

        let expected_full = r#"{"message":"Process C:\\Windows\\System32\\cmd.exe (pid 1234)","datetime":"2019-02-13T18:01:41.123456+00:00","timestamp_desc":"Event Recorded","timestamp":1550080901123456,"host":"PC01.example.corp","source":"evtx","channel":"Security","provider":"Microsoft-Windows-Security-Auditing","event_id":4688,"record_id":42,"kind":"process_create","user":"EXAMPLE\\admin01","src_ip":"10.0.2.15","logon_type":2,"logon_id":"0x3e7","process":"C:\\Windows\\System32\\cmd.exe","pid":1234,"parent_process":"C:\\Windows\\explorer.exe","ppid":1000,"command_line":"cmd.exe /c whoami","target":"whoami","file":"Security.evtx","details_token_elevation":"%%1936","tag":["suspicious_proc"],"severity":"high","attack":["T1059.003"],"flag_reasons":["spawned shell"]}"#;
        let expected_min = r#"{"message":"Service nginx started","datetime":"2023-11-14T22:13:20.000000+00:00","timestamp_desc":"Event Recorded","timestamp":1700000000000000,"host":"web01","source":"journald","kind":"service_start","file":"journald.json"}"#;

        assert_eq!(text, format!("{expected_full}\n{expected_min}\n"));
    }

    #[test]
    fn flattens_mixed_details_as_strings_and_skips_colliding_keys() {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        let mut ev = TimelineEvent::new(
            ts,
            "real-host",
            SourceKind::Evtx,
            EventKind::DefenderDetection,
            "defender.evtx",
        );
        ev.user = Some("alice".into());
        ev.summary = "detection".into();
        ev.details.insert("text".into(), json!("plain string"));
        ev.details.insert("count".into(), json!(42));
        ev.details.insert("signed".into(), json!(true));
        ev.details
            .insert("meta".into(), json!({"a": 1, "b": "two"}));
        ev.details.insert("items".into(), json!(["x", 2]));
        ev.details.insert("empty".into(), json!(null));
        ev.details.insert("severity".into(), json!("Severe"));
        // Keys that collide with fields above must be skipped.
        ev.details.insert("host".into(), json!("fake-host"));
        ev.details.insert("user".into(), json!("fake-user"));
        ev.details.insert("message".into(), json!("fake-message"));
        ev.details.insert("datetime".into(), json!("fake-datetime"));
        ev.details.insert("timestamp".into(), json!(0));
        ev.details
            .insert("timestamp_desc".into(), json!("fake-desc"));

        let mut buf = Vec::new();
        write(&mut buf, &[ev]).unwrap();
        let line = String::from_utf8(buf).unwrap();
        let v: Value = serde_json::from_str(line.trim_end()).unwrap();

        assert_eq!(v["host"], "real-host");
        assert_eq!(v["user"], "alice");
        assert_eq!(v["message"], "detection");
        assert_eq!(v["details_text"], "plain string");
        assert_eq!(v["details_count"], "42");
        assert_eq!(v["details_signed"], "true");
        assert_eq!(v["details_meta"], r#"{"a":1,"b":"two"}"#);
        assert_eq!(v["details_items"], r#"["x",2]"#);
        assert_eq!(v["details_empty"], "null");
        assert_eq!(v["details_severity"], "Severe");

        for skipped in [
            "details_host",
            "details_user",
            "details_message",
            "details_datetime",
            "details_timestamp",
            "details_timestamp_desc",
        ] {
            assert!(v.get(skipped).is_none(), "expected {skipped} to be skipped");
        }
    }

    #[test]
    fn flags_deduplicate_sort_and_preserve_reason_order() {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        let mut ev = TimelineEvent::new(
            ts,
            "host1",
            SourceKind::Evtx,
            EventKind::ProcessCreate,
            "a.evtx",
        );
        ev.summary = "proc".into();
        ev.flags.push(Flag {
            rule: "zeta_rule".into(),
            severity: Severity::Medium,
            reason: "first reason".into(),
            related: vec![],
            attack: vec!["T1059.001".into(), "T1027".into()],
        });
        ev.flags.push(Flag {
            rule: "alpha_rule".into(),
            severity: Severity::High,
            reason: "second reason".into(),
            related: vec![],
            attack: vec!["T1027".into(), "T1003.001".into()],
        });
        ev.flags.push(Flag {
            rule: "zeta_rule".into(),
            severity: Severity::Low,
            reason: "third reason".into(),
            related: vec![],
            attack: vec!["T1059.001".into()],
        });

        let mut buf = Vec::new();
        write(&mut buf, &[ev]).unwrap();
        let v: Value = serde_json::from_slice(&buf).unwrap();

        assert_eq!(v["tag"], json!(["alpha_rule", "zeta_rule"]));
        assert_eq!(v["severity"], "high");
        assert_eq!(v["attack"], json!(["T1003.001", "T1027", "T1059.001"]));
        assert_eq!(
            v["flag_reasons"],
            json!(["first reason", "second reason", "third reason"])
        );

        let mut no_attack = TimelineEvent::new(
            ts,
            "host1",
            SourceKind::Evtx,
            EventKind::ProcessCreate,
            "a.evtx",
        );
        no_attack.summary = "proc".into();
        no_attack.flags.push(Flag {
            rule: "custom_rule".into(),
            severity: Severity::Low,
            reason: "matched".into(),
            related: vec![],
            attack: vec![],
        });
        let mut buf2 = Vec::new();
        write(&mut buf2, &[no_attack]).unwrap();
        let v2: Value = serde_json::from_slice(&buf2).unwrap();
        assert_eq!(v2["tag"], json!(["custom_rule"]));
        assert_eq!(v2["severity"], "low");
        assert_eq!(v2["attack"], json!([]));
        assert_eq!(v2["flag_reasons"], json!(["matched"]));
    }

    #[test]
    fn hostile_summary_and_host_stay_on_one_valid_json_line() {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        let mut ev = TimelineEvent::new(
            ts,
            "host|one\n\r\t\x1b[31m",
            SourceKind::Auditd,
            EventKind::ProcessCreate,
            "audit.log",
        );
        ev.summary = "cmd | a\nb\rc\td\x1b[2J".into();

        let mut buf = Vec::new();
        write(&mut buf, &[ev]).unwrap();
        let text = String::from_utf8(buf).unwrap();

        assert_eq!(text.lines().count(), 1);
        let raw_line = text.trim_end_matches('\n');
        assert!(!raw_line.contains('\n'));
        assert!(!raw_line.contains('\r'));
        assert!(!raw_line.contains('\t'));
        assert!(!raw_line.contains('\x1b'));

        let v: Value = serde_json::from_str(raw_line).unwrap();
        assert_eq!(v["host"], "host|one\n\r\t\x1b[31m");
        assert_eq!(v["message"], "cmd | a\nb\rc\td\x1b[2J");
    }

    #[test]
    fn handles_pre_1970_and_subsecond_timestamps() {
        let pre_whole = Timestamp::from_second(-10).unwrap();
        let pre_sub = Timestamp::from_microsecond(-500_000).unwrap();
        let pre_ns = Timestamp::from_nanosecond(-1).unwrap();
        let post_sub = Timestamp::from_nanosecond(1_550_080_901_123_456_789).unwrap();

        let events: Vec<TimelineEvent> = [pre_whole, pre_sub, pre_ns, post_sub]
            .into_iter()
            .map(|ts| {
                let mut e =
                    TimelineEvent::new(ts, "host", SourceKind::Evtx, EventKind::LogClear, "f.evtx");
                e.summary = "ev".into();
                e
            })
            .collect();

        let mut buf = Vec::new();
        write(&mut buf, &events).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let parsed: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(parsed[0]["datetime"], "1969-12-31T23:59:50.000000+00:00");
        assert_eq!(parsed[0]["timestamp"], -10_000_000_i64);

        assert_eq!(parsed[1]["datetime"], "1969-12-31T23:59:59.500000+00:00");
        assert_eq!(parsed[1]["timestamp"], -500_000_i64);

        assert_eq!(parsed[2]["datetime"], "1969-12-31T23:59:59.999999+00:00");
        assert_eq!(parsed[2]["timestamp"], -1_i64);

        assert_eq!(parsed[3]["datetime"], "2019-02-13T18:01:41.123456+00:00");
        assert_eq!(parsed[3]["timestamp"], 1_550_080_901_123_456_i64);
    }
}
