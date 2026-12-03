//! Logon session grouping and reporting.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;

use anstyle::Style;
use jiff::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::Value;

use crate::detect::format_duration;
use crate::model::{EventKind, EventRef, Severity, SourceKind, TimelineEvent, format_ts};
use crate::output::table::{printable, severity_style};

const HEADER: Style = Style::new().bold().underline();
const DIM: Style = Style::new().dimmed();
const FLAGS_MAX_WIDTH: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct SessionRow {
    host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    logon_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logon_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logon_type_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    src_ip: Option<String>,
    #[serde(serialize_with = "serialize_ts")]
    start: Timestamp,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_ts"
    )]
    end: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration: Option<String>,
    privileged: bool,
    events: usize,
    processes: Vec<String>,
    flags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_severity: Option<Severity>,
    opened_by: EventRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    closed_by: Option<EventRef>,
}

struct OpenSession {
    host: String,
    logon_id: Option<String>,
    session: Option<String>,
    user: Option<String>,
    logon_type: Option<u32>,
    logon_type_name: Option<&'static str>,
    src_ip: Option<String>,
    start: Timestamp,
    privileged: bool,
    events: usize,
    processes: Vec<String>,
    seen_processes: HashSet<String>,
    flags: BTreeSet<String>,
    max_severity: Option<Severity>,
    opened_by: EventRef,
}

impl OpenSession {
    fn open_windows(ev: &TimelineEvent, raw_logon_id: String) -> Self {
        let logon_type = ev.logon_type;
        let logon_type_name = logon_type.and_then(windows_logon_type_name);
        let mut s = Self {
            host: ev.host.clone(),
            logon_id: Some(raw_logon_id),
            session: None,
            user: non_empty_raw(ev.user.as_deref()),
            logon_type,
            logon_type_name,
            src_ip: non_empty_raw(ev.src_ip.as_deref()),
            start: ev.ts,
            privileged: false,
            events: 0,
            processes: Vec::new(),
            seen_processes: HashSet::new(),
            flags: BTreeSet::new(),
            max_severity: None,
            opened_by: ev.as_ref(),
        };
        s.attach(ev);
        s
    }

    fn open_linux(ev: &TimelineEvent, session_id: String) -> Self {
        let is_logon = ev.kind == EventKind::LogonSuccess;
        let mut s = Self {
            host: ev.host.clone(),
            logon_id: None,
            session: Some(session_id),
            user: non_empty_raw(ev.user.as_deref()),
            logon_type: if is_logon { ev.logon_type } else { None },
            logon_type_name: None,
            src_ip: if is_logon {
                non_empty_raw(ev.src_ip.as_deref())
            } else {
                None
            },
            start: ev.ts,
            privileged: false,
            events: 0,
            processes: Vec::new(),
            seen_processes: HashSet::new(),
            flags: BTreeSet::new(),
            max_severity: None,
            opened_by: ev.as_ref(),
        };
        s.attach(ev);
        s
    }

    fn attach(&mut self, ev: &TimelineEvent) {
        self.events = self.events.saturating_add(1);
        if ev.kind == EventKind::SpecialPrivileges {
            self.privileged = true;
        }
        if ev.kind == EventKind::ProcessCreate
            && let Some(proc_name) = ev.process.as_deref().filter(|s| !s.is_empty())
            && self.seen_processes.insert(proc_name.to_string())
        {
            self.processes.push(proc_name.to_string());
        }
        for flag in &ev.flags {
            self.flags.insert(flag.rule.to_string());
            self.max_severity = Some(
                self.max_severity
                    .map_or(flag.severity, |cur| cur.max(flag.severity)),
            );
        }
    }

    fn finish(self, closed_by_ev: Option<&TimelineEvent>) -> SessionRow {
        let (end, duration, closed_by) = match closed_by_ev {
            Some(ev) => {
                let elapsed = if ev.ts >= self.start {
                    self.start.duration_until(ev.ts)
                } else {
                    SignedDuration::ZERO
                };
                (
                    Some(ev.ts),
                    Some(format_duration(elapsed)),
                    Some(ev.as_ref()),
                )
            }
            None => (None, None, None),
        };

        SessionRow {
            host: self.host,
            logon_id: self.logon_id,
            session: self.session,
            user: self.user,
            logon_type: self.logon_type,
            logon_type_name: self.logon_type_name,
            src_ip: self.src_ip,
            start: self.start,
            end,
            duration,
            privileged: self.privileged,
            events: self.events,
            processes: self.processes,
            flags: self.flags.into_iter().collect(),
            max_severity: self.max_severity,
            opened_by: self.opened_by,
            closed_by,
        }
    }
}

fn serialize_ts<S>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&format_ts(ts))
}

fn serialize_opt_ts<S>(ts: &Option<Timestamp>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match ts {
        Some(ts) => serializer.serialize_str(&format_ts(ts)),
        None => serializer.serialize_none(),
    }
}

fn non_empty_raw(value: Option<&str>) -> Option<String> {
    value.filter(|s| !s.is_empty()).map(str::to_string)
}

fn normalize_logon_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if without_prefix.is_empty() {
        return None;
    }
    let without_zeros = without_prefix.trim_start_matches('0');
    if without_zeros.is_empty() {
        return None;
    }
    Some(without_zeros.to_ascii_lowercase())
}

fn windows_logon_type_name(code: u32) -> Option<&'static str> {
    match code {
        2 => Some("interactive"),
        3 => Some("network"),
        4 => Some("batch"),
        5 => Some("service"),
        7 => Some("unlock"),
        8 => Some("network cleartext"),
        9 => Some("new credentials"),
        10 => Some("remote interactive"),
        11 => Some("cached interactive"),
        _ => None,
    }
}

fn linux_session_id(ev: &TimelineEvent) -> Option<String> {
    match ev.details.get("session") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn is_windows_logon_open(ev: &TimelineEvent) -> bool {
    ev.source == SourceKind::Evtx
        && ev.kind == EventKind::LogonSuccess
        && ev.event_id.is_none_or(|id| id == 4624)
}

fn is_windows_logoff(ev: &TimelineEvent) -> bool {
    ev.source == SourceKind::Evtx
        && ev.kind == EventKind::Logoff
        && ev.event_id.is_none_or(|id| id == 4634 || id == 4647)
}

fn build_sessions(events: &[TimelineEvent]) -> Vec<SessionRow> {
    type Key = (String, String);

    let mut open_win: HashMap<Key, OpenSession> = HashMap::new();
    let mut open_linux: HashMap<Key, OpenSession> = HashMap::new();
    // Windows frequently logs 4672 with a lower record_id at the exact same timestamp as 4624,
    // so the timeline sort places 4672 right before its 4624. Buffer same-timestamp 4672s until
    // the matching 4624 opens the session.
    let mut pending_priv: HashMap<Key, Vec<&TimelineEvent>> = HashMap::new();
    let mut completed: Vec<SessionRow> = Vec::new();

    for ev in events {
        if ev.source == SourceKind::Evtx {
            let Some(raw_id) = ev.logon_id.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(norm_id) = normalize_logon_id(raw_id) else {
                continue;
            };
            let key = (ev.host.to_ascii_lowercase(), norm_id);

            if is_windows_logon_open(ev) {
                if let Some(prev) = open_win.remove(&key) {
                    completed.push(prev.finish(None));
                }
                let mut session = OpenSession::open_windows(ev, raw_id.to_string());
                if let Some(priv_events) = pending_priv.remove(&key) {
                    for priv_ev in priv_events {
                        if priv_ev.ts == ev.ts {
                            session.attach(priv_ev);
                        }
                    }
                }
                open_win.insert(key, session);
            } else if is_windows_logoff(ev) {
                pending_priv.remove(&key);
                if let Some(mut session) = open_win.remove(&key) {
                    session.attach(ev);
                    completed.push(session.finish(Some(ev)));
                }
            } else if let Some(session) = open_win.get_mut(&key) {
                session.attach(ev);
            } else if ev.kind == EventKind::SpecialPrivileges {
                let entry = pending_priv.entry(key).or_default();
                if entry.first().is_some_and(|first| first.ts != ev.ts) {
                    entry.clear();
                }
                entry.push(ev);
            }
        } else if matches!(ev.source, SourceKind::Journald | SourceKind::Auditd)
            && let Some(session_id) = linux_session_id(ev)
        {
            let key = (ev.host.to_ascii_lowercase(), session_id.clone());
            match open_linux.get_mut(&key) {
                Some(session) => session.attach(ev),
                None => {
                    open_linux.insert(key, OpenSession::open_linux(ev, session_id));
                }
            }
        }
    }

    for (_, session) in open_win {
        completed.push(session.finish(None));
    }
    for (_, session) in open_linux {
        completed.push(session.finish(None));
    }

    completed.sort_by(|a, b| {
        let a_id = a.logon_id.as_deref().or(a.session.as_deref()).unwrap_or("");
        let b_id = b.logon_id.as_deref().or(b.session.as_deref()).unwrap_or("");
        a.start
            .cmp(&b.start)
            .then_with(|| {
                a.host
                    .to_ascii_lowercase()
                    .cmp(&b.host.to_ascii_lowercase())
            })
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a_id.to_ascii_lowercase().cmp(&b_id.to_ascii_lowercase()))
            .then_with(|| a_id.cmp(b_id))
            .then_with(|| a.opened_by.channel.cmp(&b.opened_by.channel))
            .then_with(|| a.opened_by.record_id.cmp(&b.opened_by.record_id))
    });

    completed
}

pub fn write_sessions(
    out: &mut dyn Write,
    events: &[TimelineEvent],
    json: bool,
) -> anyhow::Result<()> {
    let sessions = build_sessions(events);
    if json {
        for session in &sessions {
            serde_json::to_writer(&mut *out, session)?;
            out.write_all(b"\n")?;
        }
        return Ok(());
    }

    write_table(out, &sessions)
}

struct TableRow {
    start: String,
    duration: String,
    duration_is_open: bool,
    host: String,
    user: String,
    user_missing: bool,
    logon_type: String,
    type_missing: bool,
    from: String,
    from_missing: bool,
    events: String,
    procs: String,
    flags: String,
    max_severity: Option<Severity>,
}

fn format_table_ts(ts: &Timestamp) -> String {
    ts.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out: String = text.chars().take(width - 1).collect();
    out.push('\u{2026}');
    out
}

fn write_table(out: &mut dyn Write, sessions: &[SessionRow]) -> anyhow::Result<()> {
    if sessions.is_empty() {
        writeln!(out, "No sessions.")?;
        return Ok(());
    }

    let rows: Vec<TableRow> = sessions
        .iter()
        .map(|s| {
            let (duration, duration_is_open) = match &s.duration {
                Some(d) => (printable(d), false),
                None => ("open".to_string(), true),
            };
            let (user, user_missing) = match &s.user {
                Some(u) => (printable(u), false),
                None => ("-".to_string(), true),
            };
            let (logon_type, type_missing) = match s.logon_type_name {
                Some(name) => (name.to_string(), false),
                None => match s.logon_type {
                    Some(code) => (code.to_string(), false),
                    None => ("-".to_string(), true),
                },
            };
            let (from, from_missing) = match &s.src_ip {
                Some(ip) => (printable(ip), false),
                None => ("-".to_string(), true),
            };
            let joined_flags: String = s
                .flags
                .iter()
                .map(|id| printable(id))
                .collect::<Vec<_>>()
                .join(", ");

            TableRow {
                start: format_table_ts(&s.start),
                duration,
                duration_is_open,
                host: printable(&s.host),
                user,
                user_missing,
                logon_type,
                type_missing,
                from,
                from_missing,
                events: s.events.to_string(),
                procs: s.processes.len().to_string(),
                flags: fit(&joined_flags, FLAGS_MAX_WIDTH),
                max_severity: s.max_severity,
            }
        })
        .collect();

    let mut w_start = "START".len();
    let mut w_dur = "DURATION".len();
    let mut w_host = "HOST".len();
    let mut w_user = "USER".len();
    let mut w_type = "TYPE".len();
    let mut w_from = "FROM".len();
    let mut w_events = "EVENTS".len();
    let mut w_procs = "PROCS".len();

    for r in &rows {
        w_start = w_start.max(r.start.chars().count());
        w_dur = w_dur.max(r.duration.chars().count());
        w_host = w_host.max(r.host.chars().count());
        w_user = w_user.max(r.user.chars().count());
        w_type = w_type.max(r.logon_type.chars().count());
        w_from = w_from.max(r.from.chars().count());
        w_events = w_events.max(r.events.chars().count());
        w_procs = w_procs.max(r.procs.chars().count());
    }

    writeln!(
        out,
        "{HEADER}{:<w_start$}  {:<w_dur$}  {:<w_host$}  {:<w_user$}  {:<w_type$}  {:<w_from$}  {:>w_events$}  {:>w_procs$}  FLAGS{HEADER:#}",
        "START", "DURATION", "HOST", "USER", "TYPE", "FROM", "EVENTS", "PROCS",
    )?;

    for r in &rows {
        let dur_cell = format!("{:<w_dur$}", r.duration);
        let user_cell = format!("{:<w_user$}", r.user);
        let type_cell = format!("{:<w_type$}", r.logon_type);
        let from_cell = format!("{:<w_from$}", r.from);

        write!(out, "{DIM}{:<w_start$}{DIM:#}  ", r.start)?;
        if r.duration_is_open {
            write!(out, "{DIM}{dur_cell}{DIM:#}  ")?;
        } else {
            write!(out, "{dur_cell}  ")?;
        }
        write!(out, "{:<w_host$}  ", r.host)?;
        if r.user_missing {
            write!(out, "{DIM}{user_cell}{DIM:#}  ")?;
        } else {
            write!(out, "{user_cell}  ")?;
        }
        if r.type_missing {
            write!(out, "{DIM}{type_cell}{DIM:#}  ")?;
        } else {
            write!(out, "{type_cell}  ")?;
        }
        if r.from_missing {
            write!(out, "{DIM}{from_cell}{DIM:#}  ")?;
        } else {
            write!(out, "{from_cell}  ")?;
        }
        write!(out, "{:>w_events$}  {:>w_procs$}", r.events, r.procs)?;
        if !r.flags.is_empty() {
            let sev_style = r.max_severity.map(severity_style).unwrap_or_default();
            write!(out, "  {sev_style}{}{sev_style:#}", r.flags)?;
        }
        writeln!(out)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use anstream::StripStream;

    use crate::model::{Flag, TimelineEvent};

    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().expect("valid timestamp")
    }

    fn base_event(ts_str: &str, host: &str, source: SourceKind, kind: EventKind) -> TimelineEvent {
        let mut ev = TimelineEvent::new(ts(ts_str), host, source, kind, "test.evtx");
        ev.channel = Some("Security".into());
        ev.provider = Some("Microsoft-Windows-Security-Auditing".into());
        ev.record_id = Some(1);
        ev
    }

    fn win_4624(
        ts_str: &str,
        host: &str,
        logon_id: &str,
        user: &str,
        logon_type: u32,
        src_ip: Option<&str>,
        record_id: u64,
    ) -> TimelineEvent {
        let mut ev = base_event(ts_str, host, SourceKind::Evtx, EventKind::LogonSuccess);
        ev.event_id = Some(4624);
        ev.record_id = Some(record_id);
        ev.logon_id = Some(logon_id.into());
        ev.user = Some(user.into());
        ev.logon_type = Some(logon_type);
        ev.src_ip = src_ip.map(str::to_string);
        ev
    }

    fn win_4672(ts_str: &str, host: &str, logon_id: &str, record_id: u64) -> TimelineEvent {
        let mut ev = base_event(ts_str, host, SourceKind::Evtx, EventKind::SpecialPrivileges);
        ev.event_id = Some(4672);
        ev.record_id = Some(record_id);
        ev.logon_id = Some(logon_id.into());
        ev
    }

    fn win_4688(
        ts_str: &str,
        host: &str,
        logon_id: &str,
        process: &str,
        record_id: u64,
    ) -> TimelineEvent {
        let mut ev = base_event(ts_str, host, SourceKind::Evtx, EventKind::ProcessCreate);
        ev.event_id = Some(4688);
        ev.record_id = Some(record_id);
        ev.logon_id = Some(logon_id.into());
        ev.process = Some(process.into());
        ev
    }

    fn win_4634(ts_str: &str, host: &str, logon_id: &str, record_id: u64) -> TimelineEvent {
        let mut ev = base_event(ts_str, host, SourceKind::Evtx, EventKind::Logoff);
        ev.event_id = Some(4634);
        ev.record_id = Some(record_id);
        ev.logon_id = Some(logon_id.into());
        ev
    }

    fn render_json(events: &[TimelineEvent]) -> Vec<serde_json::Value> {
        let mut buf = Vec::new();
        write_sessions(&mut buf, events, true).expect("json write");
        let text = String::from_utf8(buf).expect("utf8");
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect()
    }

    fn render_text(events: &[TimelineEvent]) -> String {
        let mut buf = Vec::new();
        let mut stripped = StripStream::new(&mut buf);
        write_sessions(&mut stripped, events, false).expect("text write");
        String::from_utf8(buf).expect("utf8")
    }

    #[test]
    fn closed_privileged_windows_session() {
        let events = vec![
            win_4624(
                "2024-05-01T10:00:00Z",
                "WS01",
                "0x3e7",
                "CORP\\alice",
                10,
                Some("10.0.0.5"),
                100,
            ),
            win_4672("2024-05-01T10:00:00Z", "WS01", "0x3e7", 101),
            win_4688(
                "2024-05-01T10:00:05Z",
                "WS01",
                "0x3e7",
                "C:\\Windows\\System32\\cmd.exe",
                102,
            ),
            win_4688(
                "2024-05-01T10:00:06Z",
                "WS01",
                "0x3e7",
                "C:\\Windows\\System32\\whoami.exe",
                103,
            ),
            win_4688(
                "2024-05-01T10:00:07Z",
                "WS01",
                "0x3e7",
                "C:\\Windows\\System32\\cmd.exe",
                104,
            ),
            win_4634("2024-05-01T10:02:05Z", "WS01", "0x3e7", 105),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r["host"], "WS01");
        assert_eq!(r["logon_id"], "0x3e7");
        assert_eq!(r["user"], "CORP\\alice");
        assert_eq!(r["logon_type"], 10);
        assert_eq!(r["logon_type_name"], "remote interactive");
        assert_eq!(r["src_ip"], "10.0.0.5");
        assert_eq!(r["start"], "2024-05-01T10:00:00.000000Z");
        assert_eq!(r["end"], "2024-05-01T10:02:05.000000Z");
        assert_eq!(r["duration"], "2m 5s");
        assert_eq!(r["privileged"], true);
        assert_eq!(r["events"], 6);
        assert_eq!(
            r["processes"],
            serde_json::json!([
                "C:\\Windows\\System32\\cmd.exe",
                "C:\\Windows\\System32\\whoami.exe"
            ])
        );
        assert_eq!(r["opened_by"]["record_id"], 100);
        assert_eq!(r["closed_by"]["record_id"], 105);
    }

    #[test]
    fn windows_4672_before_4624_at_same_timestamp_marks_privileged() {
        // Real EVTX Security logs often write 4672 one record_id before 4624 at identical ts.
        let events = vec![
            win_4672("2019-02-13T18:04:43.171852Z", "PC01", "0x14871d", 227739),
            win_4624(
                "2019-02-13T18:04:43.171852Z",
                "PC01",
                "0x14871d",
                "EXAMPLE\\admin01",
                2,
                None,
                227740,
            ),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["privileged"], true);
        assert_eq!(rows[0]["events"], 2);
        assert_eq!(rows[0]["opened_by"]["record_id"], 227740);
    }

    #[test]
    fn distinct_hosts_with_same_logon_id_stay_separate() {
        let events = vec![
            win_4624(
                "2024-05-01T10:00:00Z",
                "HOSTA",
                "0x3e7",
                "CORP\\alice",
                2,
                None,
                1,
            ),
            win_4624(
                "2024-05-01T10:00:01Z",
                "HOSTB",
                "0x3e7",
                "CORP\\bob",
                3,
                Some("10.0.0.8"),
                2,
            ),
            win_4688("2024-05-01T10:00:02Z", "HOSTA", "0x3e7", "a.exe", 3),
            win_4688("2024-05-01T10:00:03Z", "HOSTB", "0x3e7", "b.exe", 4),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["host"], "HOSTA");
        assert_eq!(rows[0]["processes"], serde_json::json!(["a.exe"]));
        assert_eq!(rows[1]["host"], "HOSTB");
        assert_eq!(rows[1]["processes"], serde_json::json!(["b.exe"]));
    }

    #[test]
    fn host_and_logon_id_normalized_case_and_leading_zeros() {
        let events = vec![
            win_4624(
                "2024-05-01T10:00:00Z",
                "Server01.Corp",
                "0x0003E7",
                "CORP\\alice",
                2,
                None,
                1,
            ),
            win_4688(
                "2024-05-01T10:00:05Z",
                "server01.corp",
                "0x3e7",
                "cmd.exe",
                2,
            ),
            win_4672("2024-05-01T10:00:06Z", "SERVER01.CORP", "3E7", 3),
            win_4634("2024-05-01T10:00:10Z", "server01.CORP", "0x03e7", 4),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["host"], "Server01.Corp");
        assert_eq!(rows[0]["logon_id"], "0x0003E7");
        assert_eq!(rows[0]["privileged"], true);
        assert_eq!(rows[0]["events"], 4);
        assert_eq!(rows[0]["duration"], "10s");
    }

    #[test]
    fn reused_logon_id_closes_earlier_session_without_end() {
        let events = vec![
            win_4624(
                "2024-05-01T08:00:00Z",
                "WS01",
                "0x3e7",
                "CORP\\alice",
                2,
                None,
                1,
            ),
            win_4688("2024-05-01T08:01:00Z", "WS01", "0x3e7", "first.exe", 2),
            win_4624(
                "2024-05-01T09:00:00Z",
                "ws01",
                "0x03E7",
                "CORP\\bob",
                10,
                Some("10.0.0.9"),
                3,
            ),
            win_4688("2024-05-01T09:01:00Z", "WS01", "0x3e7", "second.exe", 4),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 2);

        assert_eq!(rows[0]["user"], "CORP\\alice");
        assert_eq!(rows[0]["events"], 2);
        assert_eq!(rows[0]["processes"], serde_json::json!(["first.exe"]));
        assert!(rows[0].get("end").is_none());
        assert!(rows[0].get("duration").is_none());
        assert!(rows[0].get("closed_by").is_none());

        assert_eq!(rows[1]["user"], "CORP\\bob");
        assert_eq!(rows[1]["events"], 2);
        assert_eq!(rows[1]["processes"], serde_json::json!(["second.exe"]));
        assert!(rows[1].get("end").is_none());
    }

    #[test]
    fn event_after_logoff_does_not_belong() {
        let events = vec![
            win_4624(
                "2024-05-01T10:00:00Z",
                "WS01",
                "0xabc",
                "CORP\\alice",
                2,
                None,
                1,
            ),
            win_4634("2024-05-01T10:01:00Z", "WS01", "0xabc", 2),
            win_4688("2024-05-01T10:02:00Z", "WS01", "0xabc", "stray.exe", 3),
        ];

        let rows = render_json(&events);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["events"], 2);
        assert_eq!(rows[0]["processes"], serde_json::json!([]));
    }

    #[test]
    fn zero_and_unknown_logon_ids_ignored() {
        let events = vec![
            win_4624("2024-05-01T10:00:00Z", "WS01", "0x0", "SYSTEM", 5, None, 1),
            win_4624("2024-05-01T10:00:01Z", "WS01", "0", "SYSTEM", 5, None, 2),
            win_4624(
                "2024-05-01T10:00:02Z",
                "WS01",
                "0x0000",
                "SYSTEM",
                5,
                None,
                3,
            ),
            win_4688("2024-05-01T10:00:03Z", "WS01", "0x0", "ignored.exe", 4),
            win_4688("2024-05-01T10:00:04Z", "WS01", "0xdead", "unknown.exe", 5),
        ];

        let rows = render_json(&events);
        assert!(rows.is_empty());
    }

    #[test]
    fn linux_details_session_grouping() {
        let mut logon = base_event(
            "2024-05-01T11:00:00Z",
            "web01",
            SourceKind::Journald,
            EventKind::LogonSuccess,
        );
        logon.channel = None;
        logon.provider = Some("systemd-logind".into());
        logon.record_id = Some(10);
        logon.user = Some("alice".into());
        logon.src_ip = Some("192.0.2.10".into());
        logon
            .details
            .insert("session".into(), Value::String("12".into()));

        let mut proc_in_12 = base_event(
            "2024-05-01T11:00:05Z",
            "web01",
            SourceKind::Auditd,
            EventKind::ProcessCreate,
        );
        proc_in_12.channel = None;
        proc_in_12.provider = Some("auditd".into());
        proc_in_12.record_id = Some(11);
        proc_in_12.user = Some("uid:1000".into());
        proc_in_12.process = Some("/usr/bin/id".into());
        proc_in_12
            .details
            .insert("session".into(), Value::String("12".into()));

        let mut audit_only_3 = base_event(
            "2024-05-01T11:01:00Z",
            "web01",
            SourceKind::Auditd,
            EventKind::ProcessCreate,
        );
        audit_only_3.channel = None;
        audit_only_3.provider = Some("auditd".into());
        audit_only_3.record_id = Some(12);
        audit_only_3.user = Some("uid:0".into());
        audit_only_3.process = Some("/usr/bin/curl".into());
        audit_only_3
            .details
            .insert("session".into(), Value::String("3".into()));

        let rows = render_json(&[logon, proc_in_12, audit_only_3]);
        assert_eq!(rows.len(), 2);

        assert_eq!(rows[0]["host"], "web01");
        assert_eq!(rows[0]["session"], "12");
        assert!(rows[0].get("logon_id").is_none());
        assert_eq!(rows[0]["user"], "alice");
        assert_eq!(rows[0]["src_ip"], "192.0.2.10");
        assert_eq!(rows[0]["events"], 2);
        assert_eq!(rows[0]["processes"], serde_json::json!(["/usr/bin/id"]));
        assert!(rows[0].get("end").is_none());
        assert!(rows[0].get("duration").is_none());
        assert!(rows[0].get("closed_by").is_none());

        assert_eq!(rows[1]["session"], "3");
        assert_eq!(rows[1]["user"], "uid:0");
        assert_eq!(rows[1]["events"], 1);
        assert_eq!(rows[1]["processes"], serde_json::json!(["/usr/bin/curl"]));
        assert!(rows[1].get("src_ip").is_none());
    }

    #[test]
    fn flags_deduped_sorted_and_max_severity_aggregated() {
        let mut e1 = win_4624(
            "2024-05-01T10:00:00Z",
            "WS01",
            "0x555",
            "CORP\\alice",
            10,
            Some("198.51.100.7"),
            1,
        );
        e1.flags.push(Flag {
            rule: Cow::Borrowed("rdp_logon"),
            severity: Severity::Low,
            reason: "rdp".into(),
            related: vec![],
            attack: vec![Cow::Borrowed("T1021.001")],
        });

        let mut e2 = win_4688("2024-05-01T10:00:10Z", "WS01", "0x555", "cmd.exe", 2);
        e2.flags.push(Flag {
            rule: Cow::Borrowed("encoded_powershell"),
            severity: Severity::High,
            reason: "ps".into(),
            related: vec![],
            attack: vec![Cow::Borrowed("T1059.001")],
        });

        let mut e3 = win_4688("2024-05-01T10:00:20Z", "WS01", "0x555", "powershell.exe", 3);
        e3.flags.push(Flag {
            rule: Cow::Borrowed("encoded_powershell"),
            severity: Severity::Medium,
            reason: "dup".into(),
            related: vec![],
            attack: vec![],
        });
        e3.flags.push(Flag {
            rule: Cow::Borrowed("anomalous_child"),
            severity: Severity::Medium,
            reason: "child".into(),
            related: vec![],
            attack: vec![],
        });

        let events = [e1, e2, e3];
        let rows = render_json(&events);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["flags"],
            serde_json::json!(["anomalous_child", "encoded_powershell", "rdp_logon"])
        );
        assert_eq!(rows[0]["max_severity"], "high");

        let text = render_text(&events);
        assert!(text.contains("anomalous_child, encoded_powershell, rdp_logon"));
    }

    #[test]
    fn hostile_text_scrubbed_in_table_but_kept_in_json() {
        let mut e1 = win_4624(
            "2024-05-01T10:00:00Z",
            "HOST\x1b[31m1",
            "0x777",
            "alice\n\revil",
            2,
            Some("10.0.0.1\t"),
            1,
        );
        e1.flags.push(Flag {
            rule: Cow::Borrowed("rule\x1b_x"),
            severity: Severity::High,
            reason: "bad".into(),
            related: vec![],
            attack: vec![],
        });

        let events = [e1];
        let rows = render_json(&events);
        assert_eq!(rows[0]["host"], "HOST\x1b[31m1");
        assert_eq!(rows[0]["user"], "alice\n\revil");
        assert_eq!(rows[0]["src_ip"], "10.0.0.1\t");
        assert_eq!(rows[0]["flags"], serde_json::json!(["rule\x1b_x"]));

        let text = render_text(&events);
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\t'));
        // Two lines only: header + single row (embedded newlines scrubbed).
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("HOST\u{b7}[31m1"));
        assert!(text.contains("alice\u{b7}\u{b7}evil"));
        assert!(text.contains("10.0.0.1\u{b7}"));
        assert!(text.contains("rule\u{b7}_x"));
    }

    #[test]
    fn empty_input() {
        assert!(render_json(&[]).is_empty());
        assert_eq!(render_text(&[]), "No sessions.\n");
    }

    #[test]
    fn logoff_4647_closes_and_stale_4672_does_not_leak_across_timestamps() {
        let orphan_4672 = win_4672("2024-05-01T09:00:00Z", "WS01", "0x3e8", 1);
        let logon = win_4624(
            "2024-05-01T10:00:00Z",
            "WS01",
            "0x3e8",
            "CORP\\alice",
            2,
            None,
            2,
        );
        let mut logoff_4647 = base_event(
            "2024-05-01T10:05:00Z",
            "WS01",
            SourceKind::Evtx,
            EventKind::Logoff,
        );
        logoff_4647.event_id = Some(4647);
        logoff_4647.record_id = Some(3);
        logoff_4647.logon_id = Some("0x3e8".into());

        let rows = render_json(&[orphan_4672, logon, logoff_4647]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["privileged"], false);
        assert_eq!(rows[0]["events"], 2);
        assert_eq!(rows[0]["duration"], "5m");
        assert_eq!(rows[0]["closed_by"]["record_id"], 3);
    }

    #[test]
    fn rows_sorted_by_start_host_logon_id_and_flags_truncated() {
        let mut e_b = win_4624("2024-05-01T10:00:00Z", "host-b", "0x20", "bob", 2, None, 1);
        for name in [
            "alpha_long_rule_name_one",
            "beta_long_rule_name_two",
            "gamma_long_rule_name_three",
        ] {
            e_b.flags.push(Flag {
                rule: Cow::Owned(name.to_string()),
                severity: Severity::Medium,
                reason: "r".into(),
                related: vec![],
                attack: vec![],
            });
        }
        let e_a2 = win_4624("2024-05-01T10:00:00Z", "HOST-A", "0x2", "alice", 2, None, 2);
        let e_a1 = win_4624("2024-05-01T10:00:00Z", "HOST-A", "0x1", "alice", 2, None, 3);

        let rows = render_json(&[e_b.clone(), e_a2.clone(), e_a1.clone()]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["host"], "HOST-A");
        assert_eq!(rows[0]["logon_id"], "0x1");
        assert_eq!(rows[1]["host"], "HOST-A");
        assert_eq!(rows[1]["logon_id"], "0x2");
        assert_eq!(rows[2]["host"], "host-b");

        let text = render_text(&[e_b, e_a2, e_a1]);
        let host_b_line = text.lines().find(|l| l.contains("host-b")).expect("row");
        assert!(host_b_line.contains('\u{2026}'));
        assert!(!host_b_line.contains("gamma_long_rule_name_three"));
    }
}
