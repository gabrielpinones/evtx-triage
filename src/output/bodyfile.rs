//! mactime body file timeline writer.

use std::collections::BTreeSet;
use std::io::Write;

use crate::model::TimelineEvent;

pub fn write(out: &mut dyn Write, events: &[TimelineEvent]) -> anyhow::Result<()> {
    for event in events {
        let sec = event.ts.as_nanosecond().div_euclid(1_000_000_000);
        let name = format_name(event);
        writeln!(out, "0|{name}|0|0|0|0|0|{sec}|{sec}|{sec}|{sec}")?;
    }
    Ok(())
}

fn format_name(event: &TimelineEvent) -> String {
    let mut raw = format!("{} [{}] {}", event.host, event.kind.as_str(), event.summary);
    if !event.flags.is_empty() {
        let rules: BTreeSet<&str> = event.flags.iter().map(|f| f.rule.as_ref()).collect();
        raw.push_str(" [flags: ");
        for (i, rule) in rules.into_iter().enumerate() {
            if i > 0 {
                raw.push(',');
            }
            raw.push_str(rule);
        }
        raw.push(']');
    }
    sanitize_name(&raw)
}

// `|` shifts columns and line breaks split records in mactime body files.
fn sanitize_name(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '|' => '\u{00a6}',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::json;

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
        full.details.insert("count".into(), json!(42));
        full.details.insert("signed".into(), json!(true));
        full.details.insert("meta".into(), json!({"a": 1}));
        full.details.insert("host".into(), json!("ignored"));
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

        let expected = concat!(
            r"0|PC01.example.corp [process_create] Process C:\Windows\System32\cmd.exe (pid 1234) [flags: suspicious_proc]|0|0|0|0|0|1550080901|1550080901|1550080901|1550080901",
            "\n",
            "0|web01 [service_start] Service nginx started|0|0|0|0|0|1700000000|1700000000|1700000000|1700000000\n"
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn flags_deduplicate_and_sort_rules() {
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
            reason: "first".into(),
            related: vec![],
            attack: vec!["T1059.001".into(), "T1027".into()],
        });
        ev.flags.push(Flag {
            rule: "alpha_rule".into(),
            severity: Severity::High,
            reason: "second".into(),
            related: vec![],
            attack: vec!["T1027".into()],
        });
        ev.flags.push(Flag {
            rule: "zeta_rule".into(),
            severity: Severity::Low,
            reason: "third".into(),
            related: vec![],
            attack: vec!["T1059.001".into()],
        });

        let mut buf = Vec::new();
        write(&mut buf, &[ev]).unwrap();
        let line = String::from_utf8(buf).unwrap();
        assert_eq!(
            line,
            "0|host1 [process_create] proc [flags: alpha_rule,zeta_rule]|0|0|0|0|0|1700000000|1700000000|1700000000|1700000000\n"
        );
    }

    #[test]
    fn replaces_pipes_and_control_characters_in_host_and_summary() {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        let mut ev = TimelineEvent::new(
            ts,
            "h|1\n\r\t\x1b",
            SourceKind::Auditd,
            EventKind::ProcessCreate,
            "audit.log",
        );
        ev.summary = "a|b\nc\rd\te\x1b[2J".into();

        let mut buf = Vec::new();
        write(&mut buf, &[ev]).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let line = text.strip_suffix('\n').unwrap();
        assert!(!line.contains('\n'));
        assert!(!line.contains('\r'));
        assert!(!line.contains('\t'));
        assert!(!line.contains('\x1b'));

        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields.len(), 11);
        assert_eq!(
            fields[1],
            "h\u{00a6}1     [process_create] a\u{00a6}b c d e [2J"
        );
    }

    #[test]
    fn rounds_down_pre_1970_and_subsecond_timestamps() {
        let pre_exact = Timestamp::from_second(-10).unwrap();
        let pre_half = Timestamp::from_microsecond(-500_000).unwrap();
        let pre_below_minus_one = Timestamp::from_microsecond(-1_500_000).unwrap();
        let pre_one_ns = Timestamp::from_nanosecond(-1).unwrap();
        let post_sub = Timestamp::from_microsecond(1_550_080_901_999_999).unwrap();

        let events: Vec<TimelineEvent> = [
            pre_exact,
            pre_half,
            pre_below_minus_one,
            pre_one_ns,
            post_sub,
        ]
        .into_iter()
        .map(|ts| {
            let mut e = TimelineEvent::new(ts, "h", SourceKind::Evtx, EventKind::LogClear, "f");
            e.summary = "s".into();
            e
        })
        .collect();

        let mut buf = Vec::new();
        write(&mut buf, &events).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);

        assert_eq!(lines[0], "0|h [log_clear] s|0|0|0|0|0|-10|-10|-10|-10");
        assert_eq!(lines[1], "0|h [log_clear] s|0|0|0|0|0|-1|-1|-1|-1");
        assert_eq!(lines[2], "0|h [log_clear] s|0|0|0|0|0|-2|-2|-2|-2");
        assert_eq!(lines[3], "0|h [log_clear] s|0|0|0|0|0|-1|-1|-1|-1");
        assert_eq!(
            lines[4],
            "0|h [log_clear] s|0|0|0|0|0|1550080901|1550080901|1550080901|1550080901"
        );
    }
}
