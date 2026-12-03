//! Event count tables and JSON summary across hosts, users, source addresses, kinds and rules.

use std::collections::HashMap;
use std::hash::Hash;
use std::io::Write;

use anstyle::Style;
use jiff::Timestamp;
use serde::{Serialize, Serializer};

use crate::model::{EventKind, Severity, TimelineEvent, format_ts};
use crate::output::table::{printable, severity_style};

const VALUE_MAX_CHARS: usize = 80;

const TITLE: Style = Style::new().bold();
const HEADER: Style = Style::new().bold().underline();
const DIM: Style = Style::new().dimmed();

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct BucketRow<'a> {
    value: &'a str,
    count: usize,
    #[serde(serialize_with = "serialize_ts")]
    first: Timestamp,
    #[serde(serialize_with = "serialize_ts")]
    last: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RuleRow<'a> {
    rule: &'a str,
    severity: Severity,
    count: usize,
    #[serde(serialize_with = "serialize_ts")]
    first: Timestamp,
    #[serde(serialize_with = "serialize_ts")]
    last: Timestamp,
}

#[derive(Debug, Serialize)]
struct StatsReport<'a> {
    events: usize,
    flagged: usize,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_ts"
    )]
    first: Option<Timestamp>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_ts"
    )]
    last: Option<Timestamp>,
    hosts: Vec<BucketRow<'a>>,
    users: Vec<BucketRow<'a>>,
    src_ips: Vec<BucketRow<'a>>,
    kinds: Vec<BucketRow<'a>>,
    rules: Vec<RuleRow<'a>>,
}

pub fn write_stats(
    out: &mut dyn Write,
    events: &[TimelineEvent],
    json: bool,
    top: usize,
) -> anyhow::Result<()> {
    let report = collect_stats(events);
    if json {
        serde_json::to_writer_pretty(&mut *out, &report)?;
        writeln!(out)?;
    } else {
        write_text(out, &report, top)?;
    }
    Ok(())
}

fn collect_stats(events: &[TimelineEvent]) -> StatsReport<'_> {
    let mut flagged = 0usize;
    let mut first: Option<Timestamp> = None;
    let mut last: Option<Timestamp> = None;

    let mut hosts: HashMap<String, BucketRow<'_>> = HashMap::new();
    let mut users: HashMap<String, BucketRow<'_>> = HashMap::new();
    let mut src_ips: HashMap<&str, BucketRow<'_>> = HashMap::new();
    let mut kinds: HashMap<EventKind, BucketRow<'_>> = HashMap::new();
    let mut rules: HashMap<(&str, Severity), RuleRow<'_>> = HashMap::new();

    for event in events {
        let ts = event.ts;
        first = Some(first.map_or(ts, |f| f.min(ts)));
        last = Some(last.map_or(ts, |l| l.max(ts)));
        if !event.flags.is_empty() {
            flagged += 1;
        }

        record_bucket(&mut hosts, event.host.to_lowercase(), &event.host, ts);
        if let Some(user) = event.user.as_deref() {
            record_bucket(&mut users, user.to_lowercase(), user, ts);
        }
        if let Some(src_ip) = event.src_ip.as_deref() {
            record_bucket(&mut src_ips, src_ip, src_ip, ts);
        }
        record_bucket(&mut kinds, event.kind, event.kind.as_str(), ts);

        for flag in &event.flags {
            let rule = flag.rule.as_ref();
            let entry = rules
                .entry((rule, flag.severity))
                .or_insert_with(|| RuleRow {
                    rule,
                    severity: flag.severity,
                    count: 0,
                    first: ts,
                    last: ts,
                });
            entry.count += 1;
            entry.first = entry.first.min(ts);
            entry.last = entry.last.max(ts);
        }
    }

    StatsReport {
        events: events.len(),
        flagged,
        first,
        last,
        hosts: sort_buckets(hosts),
        users: sort_buckets(users),
        src_ips: sort_buckets(src_ips),
        kinds: sort_buckets(kinds),
        rules: sort_rules(rules),
    }
}

fn record_bucket<'a, K: Eq + Hash>(
    map: &mut HashMap<K, BucketRow<'a>>,
    key: K,
    value: &'a str,
    ts: Timestamp,
) {
    let entry = map.entry(key).or_insert_with(|| BucketRow {
        value,
        count: 0,
        first: ts,
        last: ts,
    });
    entry.count += 1;
    entry.first = entry.first.min(ts);
    entry.last = entry.last.max(ts);
}

fn sort_buckets<'a, K>(map: HashMap<K, BucketRow<'a>>) -> Vec<BucketRow<'a>> {
    let mut rows: Vec<BucketRow<'a>> = map.into_values().collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(b.value)));
    rows
}

fn sort_rules<'a, K>(map: HashMap<K, RuleRow<'a>>) -> Vec<RuleRow<'a>> {
    let mut rows: Vec<RuleRow<'a>> = map.into_values().collect();
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.rule.cmp(b.rule))
            .then_with(|| a.severity.cmp(&b.severity))
    });
    rows
}

fn write_text(out: &mut dyn Write, report: &StatsReport<'_>, top: usize) -> anyhow::Result<()> {
    writeln!(
        out,
        "{TITLE}Events:{TITLE:#} {} ({} flagged)",
        report.events, report.flagged
    )?;
    match (report.first, report.last) {
        (Some(first), Some(last)) => writeln!(
            out,
            "{TITLE}Range:{TITLE:#}  {} .. {} (UTC)",
            format_text_ts(&first),
            format_text_ts(&last)
        )?,
        _ => writeln!(out, "{TITLE}Range:{TITLE:#}  none")?,
    }

    let bucket_meta = |row: &BucketRow<'_>| (row.count, row.first, row.last);
    let bucket_val = |row: &BucketRow<'_>| format_value(row.value);

    write_table(
        out,
        "Hosts",
        "HOST",
        &report.hosts,
        top,
        bucket_meta,
        bucket_val,
    )?;
    write_table(
        out,
        "Users",
        "USER",
        &report.users,
        top,
        bucket_meta,
        bucket_val,
    )?;
    write_table(
        out,
        "Source IPs",
        "SRC_IP",
        &report.src_ips,
        top,
        bucket_meta,
        bucket_val,
    )?;
    write_table(
        out,
        "Event kinds",
        "KIND",
        &report.kinds,
        top,
        bucket_meta,
        bucket_val,
    )?;
    write_table(
        out,
        "Rules",
        "RULE",
        &report.rules,
        top,
        |row| (row.count, row.first, row.last),
        |row| {
            format!(
                "{}  {}",
                format_severity(row.severity),
                format_value(row.rule)
            )
        },
    )?;

    Ok(())
}

fn write_table<T>(
    out: &mut dyn Write,
    title: &str,
    value_header: &str,
    rows: &[T],
    top: usize,
    meta: impl Fn(&T) -> (usize, Timestamp, Timestamp),
    format_row_value: impl Fn(&T) -> String,
) -> anyhow::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }

    writeln!(out)?;
    writeln!(out, "{TITLE}{title}{TITLE:#}")?;

    let shown = rows.len().min(top);
    if shown > 0 {
        let count_width = rows[..shown]
            .iter()
            .map(|r| digits(meta(r).0))
            .max()
            .unwrap_or(0)
            .max(5);

        writeln!(
            out,
            "{HEADER}{:>count_width$}{HEADER:#}  {HEADER}{:<19}{HEADER:#}  {HEADER}{:<19}{HEADER:#}  {HEADER}{value_header}{HEADER:#}",
            "COUNT", "FIRST", "LAST"
        )?;

        for row in &rows[..shown] {
            let (count, first, last) = meta(row);
            writeln!(
                out,
                "{:>count_width$}  {DIM}{}{DIM:#}  {DIM}{}{DIM:#}  {}",
                count,
                format_text_ts(&first),
                format_text_ts(&last),
                format_row_value(row)
            )?;
        }
    }

    if rows.len() > shown {
        writeln!(out, "{DIM}... and {} more{DIM:#}", rows.len() - shown)?;
    }
    Ok(())
}

fn format_text_ts(ts: &Timestamp) -> String {
    ts.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

fn format_severity(severity: Severity) -> String {
    let style = severity_style(severity);
    format!("{style}{:<6}{style:#}", severity.as_str())
}

fn format_value(raw: &str) -> String {
    let safe = printable(raw);
    if safe.chars().count() <= VALUE_MAX_CHARS {
        safe
    } else {
        let mut cut: String = safe.chars().take(VALUE_MAX_CHARS - 1).collect();
        cut.push('\u{2026}');
        cut
    }
}

fn digits(mut n: usize) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

fn serialize_ts<S: Serializer>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format_ts(ts))
}

fn serialize_opt_ts<S: Serializer>(
    ts: &Option<Timestamp>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match ts {
        Some(t) => serializer.serialize_str(&format_ts(t)),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use serde_json::{Value, json};

    use crate::model::{EventKind, Flag, Severity, SourceKind, TimelineEvent, format_ts};

    use super::*;

    fn ts(sec: i64) -> Timestamp {
        Timestamp::from_second(sec).unwrap()
    }

    fn event(sec: i64, host: &str, kind: EventKind) -> TimelineEvent {
        TimelineEvent::new(ts(sec), host, SourceKind::Evtx, kind, "f.evtx")
    }

    fn flag(rule: &'static str, severity: Severity) -> Flag {
        Flag {
            rule: rule.into(),
            severity,
            reason: "test".into(),
            related: vec![],
            attack: vec![],
        }
    }

    fn render_text(events: &[TimelineEvent], top: usize) -> String {
        let mut raw = Vec::new();
        write_stats(&mut raw, events, false, top).unwrap();
        let mut plain = anstream::StripStream::new(Vec::new());
        plain.write_all(&raw).unwrap();
        String::from_utf8(plain.into_inner()).unwrap()
    }

    fn render_json(events: &[TimelineEvent], top: usize) -> Value {
        let mut buf = Vec::new();
        write_stats(&mut buf, events, true, top).unwrap();
        let text = String::from_utf8(buf).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn empty_timeline_in_both_modes() {
        let text = render_text(&[], 20);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines, ["Events: 0 (0 flagged)", "Range:  none"]);

        let v = render_json(&[], 20);
        assert_eq!(
            v,
            json!({
                "events": 0,
                "flagged": 0,
                "hosts": [],
                "users": [],
                "src_ips": [],
                "kinds": [],
                "rules": [],
            })
        );
        assert!(v.get("first").is_none());
        assert!(v.get("last").is_none());
    }

    #[test]
    fn counts_first_last_case_insensitive_hosts_users_and_missing_fields() {
        let mut e1 = event(100, "Web01", EventKind::LogonSuccess);
        e1.user = Some("Alice".into());
        e1.src_ip = Some("10.0.0.1".into());

        let mut e2 = event(200, "web01", EventKind::ProcessCreate);
        e2.user = Some("ALICE".into());
        // No src_ip on e2.

        let mut e3 = event(300, "DC01", EventKind::LogonFailure);
        e3.user = None;
        e3.src_ip = Some("10.0.0.2".into());
        e3.flags.push(flag("rule_a", Severity::High));
        e3.flags.push(flag("rule_b", Severity::Medium));

        let mut e4 = event(400, "dc01", EventKind::LogonFailure);
        e4.user = Some("bob".into());
        e4.src_ip = Some("10.0.0.1".into());

        let events = [e1, e2, e3, e4];
        let v = render_json(&events, 20);

        assert_eq!(v["events"], 4);
        assert_eq!(v["flagged"], 1);
        assert_eq!(v["first"], format_ts(&ts(100)));
        assert_eq!(v["last"], format_ts(&ts(400)));

        // Hosts: DC01 (2) and Web01 (2), sorted by count desc then value asc ("DC01" < "Web01").
        assert_eq!(
            v["hosts"],
            json!([
                {
                    "value": "DC01",
                    "count": 2,
                    "first": format_ts(&ts(300)),
                    "last": format_ts(&ts(400)),
                },
                {
                    "value": "Web01",
                    "count": 2,
                    "first": format_ts(&ts(100)),
                    "last": format_ts(&ts(200)),
                },
            ])
        );

        // Users: Alice (2), bob (1); e3 has no user and is not counted.
        assert_eq!(
            v["users"],
            json!([
                {
                    "value": "Alice",
                    "count": 2,
                    "first": format_ts(&ts(100)),
                    "last": format_ts(&ts(200)),
                },
                {
                    "value": "bob",
                    "count": 1,
                    "first": format_ts(&ts(400)),
                    "last": format_ts(&ts(400)),
                },
            ])
        );

        // Source IPs: 10.0.0.1 (2), 10.0.0.2 (1); e2 has no src_ip.
        assert_eq!(
            v["src_ips"],
            json!([
                {
                    "value": "10.0.0.1",
                    "count": 2,
                    "first": format_ts(&ts(100)),
                    "last": format_ts(&ts(400)),
                },
                {
                    "value": "10.0.0.2",
                    "count": 1,
                    "first": format_ts(&ts(300)),
                    "last": format_ts(&ts(300)),
                },
            ])
        );

        // Kinds: logon_failure (2), logon_success (1), process_create (1).
        assert_eq!(
            v["kinds"],
            json!([
                {
                    "value": "logon_failure",
                    "count": 2,
                    "first": format_ts(&ts(300)),
                    "last": format_ts(&ts(400)),
                },
                {
                    "value": "logon_success",
                    "count": 1,
                    "first": format_ts(&ts(100)),
                    "last": format_ts(&ts(100)),
                },
                {
                    "value": "process_create",
                    "count": 1,
                    "first": format_ts(&ts(200)),
                    "last": format_ts(&ts(200)),
                },
            ])
        );

        // Rules: two flags on e3 count as two rows.
        assert_eq!(
            v["rules"],
            json!([
                {
                    "rule": "rule_a",
                    "severity": "high",
                    "count": 1,
                    "first": format_ts(&ts(300)),
                    "last": format_ts(&ts(300)),
                },
                {
                    "rule": "rule_b",
                    "severity": "medium",
                    "count": 1,
                    "first": format_ts(&ts(300)),
                    "last": format_ts(&ts(300)),
                },
            ])
        );
    }

    #[test]
    fn top_cuts_text_tables_with_more_line_and_json_ignores_top() {
        let events = vec![
            event(10, "host1", EventKind::LogonSuccess),
            event(20, "host2", EventKind::LogonSuccess),
            event(30, "host3", EventKind::LogonSuccess),
            event(40, "host1", EventKind::ProcessCreate),
        ];

        let text = render_text(&events, 2);
        assert!(text.contains("Hosts\n"));
        assert!(text.contains("host1"));
        assert!(text.contains("host2"));
        assert!(!text.contains("host3"));
        assert!(text.contains("... and 1 more"));
        // Tables with no rows (Users, Source IPs, Rules) are omitted.
        assert!(!text.contains("Users\n"));
        assert!(!text.contains("Source IPs\n"));
        assert!(!text.contains("Rules\n"));

        let top_zero = render_text(&events, 0);
        assert!(top_zero.contains("Hosts\n"));
        assert!(!top_zero.contains("host1"));
        assert!(top_zero.contains("... and 3 more"));
        assert!(top_zero.contains("... and 2 more"));

        // JSON ignores --top.
        let v = render_json(&events, 1);
        assert_eq!(v["hosts"].as_array().unwrap().len(), 3);
        let v_zero = render_json(&events, 0);
        assert_eq!(v_zero["hosts"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn hostile_text_is_scrubbed_and_truncated_in_text_but_kept_in_json() {
        let long_host = format!("evil-\u{1b}[31m{}\u{7}", "a".repeat(100));
        let mut e = event(1_700_000_000, &long_host, EventKind::LogClear);
        e.user = Some("u\u{1b}]0;pwn\u{7}".into());
        e.src_ip = Some("1.2.3.4\r\n".into());
        e.flags.push(Flag {
            rule: "bad\u{1b}[31m_rule".into(),
            severity: Severity::High,
            reason: "test".into(),
            related: vec![],
            attack: vec![],
        });

        let text = render_text(&[e.clone()], 20);
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains('\u{7}'));
        assert!(!text.contains('\r'));
        assert!(text.contains("evil-\u{b7}[31m"));
        assert!(text.contains("u\u{b7}]0;pwn\u{b7}"));
        assert!(text.contains("1.2.3.4\u{b7}\u{b7}"));
        assert!(text.contains("bad\u{b7}[31m_rule"));
        let host_line = text.lines().find(|l| l.contains("evil-")).unwrap();
        let val_part = host_line.split("evil-").nth(1).unwrap();
        assert_eq!(format!("evil-{val_part}").chars().count(), VALUE_MAX_CHARS);
        assert!(host_line.ends_with('\u{2026}'));

        let v = render_json(&[e], 20);
        assert_eq!(v["hosts"][0]["value"], long_host);
        assert_eq!(v["users"][0]["value"], "u\u{1b}]0;pwn\u{7}");
        assert_eq!(v["src_ips"][0]["value"], "1.2.3.4\r\n");
        assert_eq!(v["rules"][0]["rule"], "bad\u{1b}[31m_rule");
    }

    #[test]
    fn src_ip_is_counted_as_logged() {
        let mut e1 = event(10, "h", EventKind::LogonSuccess);
        e1.src_ip = Some("fe80::AB".into());
        let mut e2 = event(20, "h", EventKind::LogonSuccess);
        e2.src_ip = Some("fe80::ab".into());

        let v = render_json(&[e1, e2], 20);
        assert_eq!(v["src_ips"].as_array().unwrap().len(), 2);
    }
}
