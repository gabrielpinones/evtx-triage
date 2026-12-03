//! Identity, authentication and lateral-movement detection rules.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;

use crate::detect::{Rule, format_duration, non_empty};
use crate::model::{EventKind, EventRef, Flag, Severity, TimelineEvent};

const ADMIN_GROUPS_RULE_ID: &str = "user_added_to_admins";
const KERBEROASTING_RULE_ID: &str = "kerberoasting";
const PASSWORD_SPRAY_RULE_ID: &str = "password_spray";
const RDP_PUBLIC_RULE_ID: &str = "rdp_from_public_ip";
const RDP_TUNNEL_RULE_ID: &str = "rdp_tunnel";
const TASK_TEMP_RULE_ID: &str = "task_created_and_deleted";

struct UserCreateInfo {
    ts: Timestamp,
    event_ref: EventRef,
}

/// Detects a user account being added to a privileged or administrative group.
pub struct UserAddedToAdmins {
    window: SignedDuration,
}

impl UserAddedToAdmins {
    pub fn new(window: SignedDuration) -> Self {
        Self { window }
    }
}

impl Rule for UserAddedToAdmins {
    fn id(&self) -> &str {
        ADMIN_GROUPS_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        let mut creates: HashMap<(String, String), UserCreateInfo> = HashMap::new();
        let mut create_cursor = 0usize;

        for i in 0..events.len() {
            if events[i].kind != EventKind::GroupMemberAdd {
                continue;
            }
            let Some(group_sid) = detail_str(&events[i].details, "group_sid") else {
                continue;
            };
            let Some((severity, fallback_group)) = privileged_group(group_sid) else {
                continue;
            };

            let add_ts = events[i].ts;
            while create_cursor < events.len() && events[create_cursor].ts <= add_ts {
                let ev = &events[create_cursor];
                if ev.kind == EventKind::UserCreate
                    && let Some(target_sid) = detail_str(&ev.details, "target_sid")
                {
                    creates.insert(
                        (
                            ev.host.to_ascii_lowercase(),
                            target_sid.to_ascii_lowercase(),
                        ),
                        UserCreateInfo {
                            ts: ev.ts,
                            event_ref: ev.as_ref(),
                        },
                    );
                }
                create_cursor += 1;
            }

            let host_key = events[i].host.to_ascii_lowercase();
            let member_sid = detail_str(&events[i].details, "member_sid");
            let recent_create = member_sid.and_then(|sid| {
                let info = creates.get(&(host_key, sid.to_ascii_lowercase()))?;
                is_within_window(info.ts, add_ts, self.window).then_some(info)
            });

            let member = detail_str(&events[i].details, "member_name")
                .or(member_sid)
                .unwrap_or("unknown account");
            let group = non_empty(events[i].target.as_deref()).unwrap_or(fallback_group);
            let actor = non_empty(events[i].user.as_deref()).unwrap_or("unknown user");

            let (reason, related, attack) = match recent_create {
                Some(create) => {
                    let delta = format_duration(add_ts.duration_since(create.ts));
                    (
                        format!(
                            "{member} added to {group} by {actor}, {delta} after the account was created"
                        ),
                        vec![create.event_ref.clone()],
                        vec![Cow::Borrowed("T1098"), Cow::Borrowed("T1136.001")],
                    )
                }
                None => (
                    format!("{member} added to {group} by {actor}"),
                    Vec::new(),
                    vec![Cow::Borrowed("T1098")],
                ),
            };

            events[i].flags.push(Flag {
                rule: Cow::Borrowed(ADMIN_GROUPS_RULE_ID),
                severity,
                reason,
                related,
                attack,
            });
        }
    }
}

fn privileged_group(sid: &str) -> Option<(Severity, &'static str)> {
    if sid.eq_ignore_ascii_case("S-1-5-32-544") {
        return Some((Severity::High, r"BUILTIN\Administrators"));
    }
    if starts_with_ignore_ascii_case(sid, "S-1-5-21-") {
        if ends_with_ignore_ascii_case(sid, "-512") {
            return Some((Severity::High, "Domain Admins"));
        }
        if ends_with_ignore_ascii_case(sid, "-518") {
            return Some((Severity::High, "Schema Admins"));
        }
        if ends_with_ignore_ascii_case(sid, "-519") {
            return Some((Severity::High, "Enterprise Admins"));
        }
    }
    if sid.eq_ignore_ascii_case("S-1-5-32-548") {
        return Some((Severity::Medium, r"BUILTIN\Account Operators"));
    }
    if sid.eq_ignore_ascii_case("S-1-5-32-551") {
        return Some((Severity::Medium, r"BUILTIN\Backup Operators"));
    }
    if sid.eq_ignore_ascii_case("S-1-5-32-555") {
        return Some((Severity::Medium, r"BUILTIN\Remote Desktop Users"));
    }
    None
}

/// Detects Kerberoasting when one account requests service tickets for many distinct services in a window.
pub struct Kerberoasting {
    window: SignedDuration,
    threshold: usize,
}

impl Kerberoasting {
    pub fn new(window: SignedDuration, threshold: usize) -> Self {
        Self { window, threshold }
    }
}

impl Rule for Kerberoasting {
    fn id(&self) -> &str {
        KERBEROASTING_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        if self.threshold == 0 || self.window.is_negative() {
            return;
        }

        let mut windows: HashMap<(String, String), DistinctWindowState> = HashMap::new();

        for event in events {
            let Some((user, target)) = kerberoast_candidate(event) else {
                continue;
            };
            let key = (event.host.to_ascii_lowercase(), user.to_ascii_lowercase());
            let state = windows.entry(key).or_default();
            state.prune(event.ts, self.window);
            state.push(event.ts, target.to_ascii_lowercase());

            let count = state.counts.len();
            if !state.flagged_in_window && count >= self.threshold {
                state.flagged_in_window = true;
                let noun = if count == 1 { "service" } else { "services" };
                let window = format_duration(self.window);
                event.flags.push(Flag {
                    rule: Cow::Borrowed(KERBEROASTING_RULE_ID),
                    severity: Severity::High,
                    reason: format!(
                        "{user} requested RC4 tickets for {count} {noun} within {window}"
                    ),
                    related: Vec::new(),
                    attack: vec![Cow::Borrowed("T1558.003")],
                });
            }
        }
    }
}

fn kerberoast_candidate(event: &TimelineEvent) -> Option<(&str, &str)> {
    if event.kind != EventKind::KerberosServiceTicket {
        return None;
    }
    let enc = event.details.get("ticket_encryption_type")?;
    if !is_rc4_enc_type(enc) || !is_kerberos_success(&event.details) {
        return None;
    }
    let user = non_empty(event.user.as_deref())?;
    let target = non_empty(event.target.as_deref())?;
    if target.ends_with('$') || is_krbtgt_service(target) {
        return None;
    }
    Some((user, target))
}

fn is_rc4_enc_type(value: &Value) -> bool {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            let hex = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"));
            hex.and_then(|h| u32::from_str_radix(h, 16).ok())
                .is_some_and(|code| code == 0x17 || code == 0x18)
        }
        Value::Number(n) => matches!(n.as_u64(), Some(0x17 | 0x18)),
        _ => false,
    }
}

fn is_kerberos_success(details: &BTreeMap<String, Value>) -> bool {
    if details.contains_key("failure") {
        return false;
    }
    is_status_success_or_absent(details)
}

fn is_status_success_or_absent(details: &BTreeMap<String, Value>) -> bool {
    let Some(status) = details.get("status") else {
        return true;
    };
    match status {
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16).is_ok_and(|code| code == 0)
            } else {
                trimmed.parse::<u64>().is_ok_and(|code| code == 0)
            }
        }
        Value::Number(n) => n.as_u64() == Some(0),
        _ => false,
    }
}

fn is_krbtgt_service(target: &str) -> bool {
    target.eq_ignore_ascii_case("krbtgt") || starts_with_ignore_ascii_case(target, "krbtgt/")
}

#[derive(Default)]
struct DistinctWindowState {
    entries: VecDeque<(Timestamp, String)>,
    counts: HashMap<String, usize>,
    flagged_in_window: bool,
}

impl DistinctWindowState {
    fn prune(&mut self, now: Timestamp, window: SignedDuration) -> bool {
        if let Ok(cutoff) = now.checked_sub(window) {
            while let Some((ts, _)) = self.entries.front() {
                if *ts < cutoff {
                    if let Some((_, key)) = self.entries.pop_front()
                        && let Some(count) = self.counts.get_mut(&key)
                    {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.counts.remove(&key);
                        }
                    }
                } else {
                    break;
                }
            }
        }
        if self.entries.is_empty() {
            self.flagged_in_window = false;
            true
        } else {
            false
        }
    }

    fn push(&mut self, ts: Timestamp, key: String) {
        self.entries.push_back((ts, key.clone()));
        *self.counts.entry(key).or_insert(0) += 1;
    }
}

#[derive(Default)]
struct SprayState {
    failures: DistinctWindowState,
    last_failure: Option<(Timestamp, EventRef)>,
    burst_flag: Option<(usize, usize)>,
    success_flagged: bool,
}

enum SprayEventKind {
    Failure,
    Success,
}

/// Detects password spraying when one origin fails logons against many distinct accounts in a window.
pub struct PasswordSpray {
    window: SignedDuration,
    threshold: usize,
}

impl PasswordSpray {
    pub fn new(window: SignedDuration, threshold: usize) -> Self {
        Self { window, threshold }
    }
}

impl Rule for PasswordSpray {
    fn id(&self) -> &str {
        PASSWORD_SPRAY_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        if self.threshold == 0 || self.window.is_negative() {
            return;
        }

        let mut by_origin: HashMap<(String, String), SprayState> = HashMap::new();

        for i in 0..events.len() {
            let Some(kind) = classify_spray_event(&events[i]) else {
                continue;
            };
            let Some(origin) = spray_origin(&events[i]) else {
                continue;
            };
            let key = (
                events[i].host.to_ascii_lowercase(),
                origin.to_ascii_lowercase(),
            );
            let now = events[i].ts;

            match kind {
                SprayEventKind::Failure => {
                    let Some(user) = non_empty(events[i].user.as_deref()) else {
                        continue;
                    };
                    let origin = origin.to_owned();
                    let user_key = user.to_ascii_lowercase();
                    let event_ref = events[i].as_ref();

                    let state = by_origin.entry(key).or_default();
                    if state.failures.prune(now, self.window) {
                        state.last_failure = None;
                        state.burst_flag = None;
                        state.success_flagged = false;
                    }
                    state.failures.push(now, user_key);
                    state.last_failure = Some((now, event_ref));

                    let count = state.failures.counts.len();
                    if !state.failures.flagged_in_window && count >= self.threshold {
                        state.failures.flagged_in_window = true;
                        let noun = if count == 1 { "account" } else { "accounts" };
                        let window = format_duration(self.window);
                        events[i].flags.push(Flag {
                            rule: Cow::Borrowed(PASSWORD_SPRAY_RULE_ID),
                            severity: Severity::Medium,
                            reason: format!(
                                "Failed logons for {count} {noun} from {origin} within {window}"
                            ),
                            related: Vec::new(),
                            attack: vec![Cow::Borrowed("T1110.003")],
                        });
                        state.burst_flag = Some((i, events[i].flags.len().saturating_sub(1)));
                    }
                }
                SprayEventKind::Success => {
                    let Some(state) = by_origin.get_mut(&key) else {
                        continue;
                    };
                    if state.failures.prune(now, self.window) {
                        state.last_failure = None;
                        state.burst_flag = None;
                        state.success_flagged = false;
                        continue;
                    }
                    if !state.failures.flagged_in_window || state.success_flagged {
                        continue;
                    }
                    let Some((last_ts, last_ref)) = state.last_failure.clone() else {
                        continue;
                    };
                    if !is_within_window(last_ts, now, self.window) {
                        continue;
                    }

                    state.success_flagged = true;
                    let burst_flag = state.burst_flag;
                    let origin = origin.to_owned();
                    let user = non_empty(events[i].user.as_deref())
                        .unwrap_or("unknown user")
                        .to_owned();
                    let delta = format_duration(now.duration_since(last_ts));

                    if let Some((burst_idx, flag_idx)) = burst_flag
                        && let Some(flag) = events
                            .get_mut(burst_idx)
                            .and_then(|ev| ev.flags.get_mut(flag_idx))
                    {
                        flag.severity = Severity::High;
                    }

                    events[i].flags.push(Flag {
                        rule: Cow::Borrowed(PASSWORD_SPRAY_RULE_ID),
                        severity: Severity::High,
                        reason: format!(
                            "Logon by {user} from {origin} succeeded {delta} after password spray failures"
                        ),
                        related: vec![last_ref],
                        attack: vec![Cow::Borrowed("T1110.003")],
                    });
                }
            }
        }
    }
}

fn classify_spray_event(event: &TimelineEvent) -> Option<SprayEventKind> {
    match event.kind {
        EventKind::LogonFailure | EventKind::KerberosPreauthFailure => {
            Some(SprayEventKind::Failure)
        }
        EventKind::KerberosTgt => {
            if event.details.contains_key("failure") {
                Some(SprayEventKind::Failure)
            } else if is_status_success_or_absent(&event.details) {
                Some(SprayEventKind::Success)
            } else {
                None
            }
        }
        EventKind::NtlmAuth => event
            .details
            .contains_key("failure")
            .then_some(SprayEventKind::Failure),
        EventKind::LogonSuccess => Some(SprayEventKind::Success),
        _ => None,
    }
}

fn spray_origin(event: &TimelineEvent) -> Option<&str> {
    non_empty(event.src_ip.as_deref()).or_else(|| detail_str(&event.details, "workstation"))
}

/// Detects RDP connections or logons originating from a public IP address.
pub struct RdpFromPublicIp;

impl Rule for RdpFromPublicIp {
    fn id(&self) -> &str {
        RDP_PUBLIC_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if !is_rdp_logon_or_connect(event) {
                continue;
            }
            let Some(src_ip) = non_empty(event.src_ip.as_deref()) else {
                continue;
            };
            let Some(ip) = parse_normalized_ip(src_ip) else {
                continue;
            };
            if !is_public_ip(ip) {
                continue;
            }
            let user = non_empty(event.user.as_deref()).unwrap_or("unknown user");
            event.flags.push(Flag {
                rule: Cow::Borrowed(RDP_PUBLIC_RULE_ID),
                severity: Severity::Medium,
                reason: format!("RDP logon by {user} from {src_ip}"),
                related: Vec::new(),
                attack: vec![Cow::Borrowed("T1021.001"), Cow::Borrowed("T1133")],
            });
        }
    }
}

/// Detects RDP connections tunneled through localhost or a local forwarding process.
pub struct RdpTunnel;

impl Rule for RdpTunnel {
    fn id(&self) -> &str {
        RDP_TUNNEL_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if !is_rdp_logon_or_connect(event) {
                continue;
            }
            let Some(src_ip) = non_empty(event.src_ip.as_deref()) else {
                continue;
            };
            let Some(ip) = parse_normalized_ip(src_ip) else {
                continue;
            };
            if !ip.is_loopback() {
                continue;
            }
            let user = non_empty(event.user.as_deref()).unwrap_or("unknown user");
            event.flags.push(Flag {
                rule: Cow::Borrowed(RDP_TUNNEL_RULE_ID),
                severity: Severity::High,
                reason: format!(
                    "RDP connection for {user} from {src_ip}, which points to a tunnel"
                ),
                related: Vec::new(),
                attack: vec![Cow::Borrowed("T1572"), Cow::Borrowed("T1021.001")],
            });
        }
    }
}

fn is_rdp_logon_or_connect(event: &TimelineEvent) -> bool {
    match event.kind {
        EventKind::LogonSuccess => event.logon_type == Some(10),
        EventKind::RdpConnect => true,
        EventKind::RdpSession => matches!(
            detail_str(&event.details, "action"),
            Some("logon" | "reconnect")
        ),
        _ => false,
    }
}

fn parse_normalized_ip(raw: &str) -> Option<IpAddr> {
    let addr: IpAddr = non_empty(Some(raw))?.parse().ok()?;
    Some(match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    })
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    let is_cgnat = a == 100 && (64..=127).contains(&b);
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || is_cgnat
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast())
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || v6.is_multicast())
}

struct TaskCreateInfo {
    ts: Timestamp,
    user: Option<String>,
    event_ref: EventRef,
}

/// Detects scheduled tasks that are created and deleted again within a short window.
pub struct TaskCreatedAndDeleted {
    window: SignedDuration,
}

impl TaskCreatedAndDeleted {
    pub fn new(window: SignedDuration) -> Self {
        Self { window }
    }
}

impl Rule for TaskCreatedAndDeleted {
    fn id(&self) -> &str {
        TASK_TEMP_RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        if self.window.is_negative() {
            return;
        }

        let mut creates: HashMap<(String, String), TaskCreateInfo> = HashMap::new();
        let mut create_cursor = 0usize;

        for i in 0..events.len() {
            if events[i].kind != EventKind::TaskDelete {
                continue;
            }
            let Some(task_name) = non_empty(events[i].target.as_deref()) else {
                continue;
            };
            let delete_ts = events[i].ts;
            while create_cursor < events.len() && events[create_cursor].ts <= delete_ts {
                let ev = &events[create_cursor];
                if ev.kind == EventKind::TaskCreate
                    && let Some(target) = non_empty(ev.target.as_deref())
                {
                    creates.insert(
                        (ev.host.to_ascii_lowercase(), target.to_ascii_lowercase()),
                        TaskCreateInfo {
                            ts: ev.ts,
                            user: ev.user.clone(),
                            event_ref: ev.as_ref(),
                        },
                    );
                }
                create_cursor += 1;
            }

            let key = (
                events[i].host.to_ascii_lowercase(),
                task_name.to_ascii_lowercase(),
            );
            let Some(create) = creates.get(&key) else {
                continue;
            };
            if !is_within_window(create.ts, delete_ts, self.window) {
                continue;
            }

            let delta = format_duration(delete_ts.duration_since(create.ts));
            let creator = non_empty(create.user.as_deref())
                .or_else(|| non_empty(events[i].user.as_deref()))
                .unwrap_or("unknown user");
            events[i].flags.push(Flag {
                rule: Cow::Borrowed(TASK_TEMP_RULE_ID),
                severity: Severity::Medium,
                reason: format!(
                    "Scheduled task {task_name} deleted {delta} after it was created by {creator}"
                ),
                related: vec![create.event_ref.clone()],
                attack: vec![Cow::Borrowed("T1053.005"), Cow::Borrowed("T1070")],
            });
        }
    }
}

fn detail_str<'a>(details: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a str> {
    details
        .get(key)
        .and_then(Value::as_str)
        .and_then(|s| non_empty(Some(s)))
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len()
        .checked_sub(suffix.len())
        .and_then(|start| s.as_bytes().get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

fn is_within_window(earlier: Timestamp, later: Timestamp, window: SignedDuration) -> bool {
    if later < earlier || window.is_negative() {
        return false;
    }
    match later.checked_sub(window) {
        Ok(cutoff) => earlier >= cutoff,
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use jiff::{SignedDuration, Timestamp};
    use serde_json::json;

    use super::*;
    use crate::detect::{DetectOptions, default_rules, run};
    use crate::model::{EventKind, SourceKind};
    use crate::source::{Format, ReadOptions, source_for};

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + secs).expect("valid test timestamp")
    }

    fn base_event(
        secs: i64,
        host: &str,
        record_id: u64,
        channel: &str,
        provider: &str,
        event_id: u32,
        kind: EventKind,
    ) -> TimelineEvent {
        let mut ev = TimelineEvent::new(ts(secs), host, SourceKind::Evtx, kind, "test.evtx");
        ev.channel = Some(channel.to_owned());
        ev.provider = Some(provider.to_owned());
        ev.event_id = Some(event_id);
        ev.record_id = Some(record_id);
        ev
    }

    fn make_user_create(
        host: &str,
        secs: i64,
        record_id: u64,
        target_sid: &str,
        actor: &str,
    ) -> TimelineEvent {
        let mut ev = base_event(
            secs,
            host,
            record_id,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4720,
            EventKind::UserCreate,
        );
        ev.user = Some(actor.to_owned());
        ev.target = Some(r"CORP\backdoor".to_owned());
        ev.details
            .insert("target_sid".to_owned(), json!(target_sid));
        ev
    }

    fn make_group_add(
        host: &str,
        secs: i64,
        record_id: u64,
        group_sid: &str,
        target: Option<&str>,
        member_sid: Option<&str>,
        member_name: Option<&str>,
    ) -> TimelineEvent {
        let mut ev = base_event(
            secs,
            host,
            record_id,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4732,
            EventKind::GroupMemberAdd,
        );
        ev.user = Some(r"CORP\admin".to_owned());
        ev.target = target.map(str::to_owned);
        ev.details.insert("group_sid".to_owned(), json!(group_sid));
        if let Some(sid) = member_sid {
            ev.details.insert("member_sid".to_owned(), json!(sid));
        }
        if let Some(name) = member_name {
            ev.details.insert("member_name".to_owned(), json!(name));
        }
        ev
    }

    fn make_tgs(
        host: &str,
        secs: i64,
        record_id: u64,
        user: Option<&str>,
        target: Option<&str>,
        enc: &str,
        status: Option<&str>,
    ) -> TimelineEvent {
        let mut ev = base_event(
            secs,
            host,
            record_id,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4769,
            EventKind::KerberosServiceTicket,
        );
        ev.user = user.map(str::to_owned);
        ev.target = target.map(str::to_owned);
        ev.details
            .insert("ticket_encryption_type".to_owned(), json!(enc));
        if let Some(st) = status {
            ev.details.insert("status".to_owned(), json!(st));
        }
        ev
    }

    fn fixture_path(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(rel)
    }

    #[test]
    fn user_added_to_admins_severities_and_creation_correlation() {
        let rule = UserAddedToAdmins::new(SignedDuration::from_mins(5));
        let create = make_user_create("DC01", 100, 1, "S-1-5-21-1-2-3-1001", r"CORP\admin");
        let add_correlated = make_group_add(
            "dc01",
            112,
            2,
            "S-1-5-32-544",
            Some(r"BUILTIN\Administrators"),
            Some("S-1-5-21-1-2-3-1001"),
            None,
        );
        let add_domain_admin = make_group_add(
            "DC01",
            200,
            3,
            "S-1-5-21-1-2-3-512",
            Some(r"CORP\Domain Admins"),
            Some("S-1-5-21-1-2-3-1002"),
            Some(r"CORP\alice"),
        );
        let add_schema = make_group_add(
            "DC01",
            201,
            4,
            "S-1-5-21-1-2-3-518",
            None,
            Some("S-1-5-21-1-2-3-1003"),
            None,
        );
        let add_enterprise = make_group_add(
            "DC01",
            202,
            5,
            "S-1-5-21-1-2-3-519",
            None,
            Some("S-1-5-21-1-2-3-1004"),
            None,
        );
        let add_acct_ops = make_group_add(
            "DC01",
            203,
            6,
            "S-1-5-32-548",
            None,
            Some("S-1-5-21-1-2-3-1005"),
            None,
        );
        let add_backup_ops = make_group_add(
            "DC01",
            204,
            7,
            "S-1-5-32-551",
            None,
            Some("S-1-5-21-1-2-3-1006"),
            None,
        );
        let add_rdp_users = make_group_add(
            "DC01",
            205,
            8,
            "S-1-5-32-555",
            None,
            Some("S-1-5-21-1-2-3-1007"),
            None,
        );
        let add_edge = make_group_add(
            "DC01",
            400, // exactly 300s after t=100
            9,
            "S-1-5-32-544",
            Some(r"BUILTIN\Administrators"),
            Some("S-1-5-21-1-2-3-1001"),
            None,
        );
        let add_outside = make_group_add(
            "DC01",
            401, // 301s after t=100 -> too old to correlate creation
            10,
            "S-1-5-32-544",
            Some(r"BUILTIN\Administrators"),
            Some("S-1-5-21-1-2-3-1001"),
            None,
        );

        let mut events = vec![
            create.clone(),
            add_correlated,
            add_domain_admin,
            add_schema,
            add_enterprise,
            add_acct_ops,
            add_backup_ops,
            add_rdp_users,
            add_edge,
            add_outside,
        ];
        rule.apply(&mut events);

        let f1 = &events[1].flags[0];
        assert_eq!(f1.rule, "user_added_to_admins");
        assert_eq!(f1.severity, Severity::High);
        assert_eq!(
            f1.reason,
            r"S-1-5-21-1-2-3-1001 added to BUILTIN\Administrators by CORP\admin, 12s after the account was created"
        );
        assert_eq!(f1.related, vec![create.as_ref()]);
        assert_eq!(f1.attack, vec!["T1098", "T1136.001"]);

        assert_eq!(events[2].flags[0].severity, Severity::High);
        assert_eq!(events[2].flags[0].attack, vec!["T1098"]);
        assert!(events[2].flags[0].related.is_empty());

        assert_eq!(events[3].flags[0].severity, Severity::High);
        assert_eq!(events[4].flags[0].severity, Severity::High);
        assert_eq!(events[5].flags[0].severity, Severity::Medium);
        assert_eq!(events[6].flags[0].severity, Severity::Medium);
        assert_eq!(events[7].flags[0].severity, Severity::Medium);

        // Edge at 300s still includes UserCreate correlation.
        assert_eq!(events[8].flags[0].attack, vec!["T1098", "T1136.001"]);
        assert_eq!(events[8].flags[0].related, vec![create.as_ref()]);

        // 301s stays flagged for group add, without UserCreate correlation.
        assert_eq!(events[9].flags[0].attack, vec!["T1098"]);
        assert!(events[9].flags[0].related.is_empty());
    }

    #[test]
    fn user_added_to_admins_ignores_unprivileged_wrong_host_and_future_create() {
        let rule = UserAddedToAdmins::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_user_create("DC02", 10, 1, "S-1-5-21-1-2-3-1001", r"CORP\admin"),
            make_user_create("DC01", 11, 6, "S-1-5-21-1-2-3-9999", r"CORP\admin"),
            make_group_add(
                "DC01",
                20,
                2,
                "S-1-5-32-545", // regular Users group
                Some(r"BUILTIN\Users"),
                Some("S-1-5-21-1-2-3-1001"),
                None,
            ),
            make_group_add(
                "DC01",
                21,
                3,
                "S-1-5-32-512", // not a domain SID (S-1-5-21-...)
                None,
                Some("S-1-5-21-1-2-3-1001"),
                None,
            ),
            make_group_add(
                "DC01",
                22,
                4,
                "S-1-5-32-544",
                Some(r"BUILTIN\Administrators"),
                Some("S-1-5-21-1-2-3-1001"),
                None,
            ),
            make_user_create("DC01", 30, 5, "S-1-5-21-1-2-3-1001", r"CORP\admin"),
        ];

        rule.apply(&mut events);

        assert!(events[2].flags.is_empty());
        assert!(events[3].flags.is_empty());
        // Wrong host, different SID, and future create on DC01 must NOT correlate to events[4].
        assert_eq!(events[4].flags.len(), 1);
        assert!(events[4].flags[0].related.is_empty());
        assert_eq!(events[4].flags[0].attack, vec!["T1098"]);
    }

    #[test]
    fn user_added_to_admins_respects_custom_window() {
        let rule = UserAddedToAdmins::new(SignedDuration::from_secs(10));
        let create = make_user_create("DC01", 100, 1, "S-1-5-21-1-2-3-1001", r"CORP\admin");
        let add_at_edge = make_group_add(
            "DC01",
            110,
            2,
            "S-1-5-32-544",
            Some(r"BUILTIN\Administrators"),
            Some("S-1-5-21-1-2-3-1001"),
            None,
        );
        let add_outside = make_group_add(
            "DC01",
            111,
            3,
            "S-1-5-32-544",
            Some(r"BUILTIN\Administrators"),
            Some("S-1-5-21-1-2-3-1001"),
            None,
        );

        let mut events = vec![create.clone(), add_at_edge, add_outside];
        rule.apply(&mut events);

        assert_eq!(events[1].flags[0].related, vec![create.as_ref()]);
        assert_eq!(events[1].flags[0].attack, vec!["T1098", "T1136.001"]);
        assert!(events[2].flags[0].related.is_empty());
        assert_eq!(events[2].flags[0].attack, vec!["T1098"]);
    }

    #[test]
    fn kerberoasting_detects_burst_deduplicates_services_and_rearms_after_empty_window() {
        let rule = Kerberoasting::new(SignedDuration::from_mins(5), 3);
        let mut events = vec![
            // Duplicate casing for mssqlsvc/db1 counts as 1 service.
            make_tgs(
                "DC01",
                0,
                1,
                Some("alice@CORP.LOCAL"),
                Some("MSSQLSvc/db1"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "dc01",
                5,
                2,
                Some("ALICE@corp.local"),
                Some("mssqlsvc/DB1"),
                "0x17",
                Some("0x0"),
            ),
            // Below threshold still (only 2 distinct services).
            make_tgs(
                "DC01",
                10,
                3,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/web1"),
                "0X18",
                Some("0x0"),
            ),
            // Reaches threshold 3 -> flag!
            make_tgs(
                "DC01",
                20,
                4,
                Some("alice@CORP.LOCAL"),
                Some("CIFS/fs1"),
                "0x17",
                Some("0x0"),
            ),
            // Additional service within active burst -> NOT flagged again.
            make_tgs(
                "DC01",
                30,
                5,
                Some("alice@CORP.LOCAL"),
                Some("LDAP/dc2"),
                "0x17",
                Some("0x0"),
            ),
            // Window empties completely (30 + 301 = 331), new burst begins at 400..420 -> second flag!
            make_tgs(
                "DC01",
                400,
                6,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/a"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                410,
                7,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/b"),
                "0x18",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                420,
                8,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/c"),
                "0x17",
                Some("0x0"),
            ),
        ];

        rule.apply(&mut events);

        let flagged: Vec<usize> = events
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| (!e.flags.is_empty()).then_some(idx))
            .collect();
        assert_eq!(flagged, vec![3, 7]);
        assert_eq!(events[3].flags[0].rule, "kerberoasting");
        assert_eq!(events[3].flags[0].severity, Severity::High);
        assert_eq!(events[3].flags[0].attack, vec!["T1558.003"]);
        assert_eq!(
            events[3].flags[0].reason,
            "alice@CORP.LOCAL requested RC4 tickets for 3 services within 5m"
        );
    }

    #[test]
    fn kerberoasting_ignores_aes_failures_machine_krbtgt_and_boundary_evictions() {
        let rule = Kerberoasting::new(SignedDuration::from_mins(5), 3);
        let mut failed = make_tgs(
            "DC01",
            3,
            4,
            Some("alice@CORP.LOCAL"),
            Some("HTTP/fail"),
            "0x17",
            Some("0x7"),
        );
        failed
            .details
            .insert("failure".to_owned(), json!("service unknown"));

        let mut events = vec![
            // AES (0x12) ignored.
            make_tgs(
                "DC01",
                0,
                1,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/aes"),
                "0x12",
                Some("0x0"),
            ),
            // Machine account ($) ignored.
            make_tgs(
                "DC01",
                1,
                2,
                Some("alice@CORP.LOCAL"),
                Some("WS01$"),
                "0x17",
                Some("0x0"),
            ),
            // krbtgt ignored.
            make_tgs(
                "DC01",
                2,
                3,
                Some("alice@CORP.LOCAL"),
                Some("krbtgt"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                2,
                30,
                Some("alice@CORP.LOCAL"),
                Some("KRBTGT/CORP.LOCAL"),
                "0x17",
                Some("0x0"),
            ),
            // Failed request ignored.
            failed,
            // Different user / different host ignored for alice@DC01.
            make_tgs(
                "DC01",
                4,
                5,
                Some("bob@CORP.LOCAL"),
                Some("HTTP/bob"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC02",
                5,
                6,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/otherhost"),
                "0x17",
                Some("0x0"),
            ),
            // Window eviction boundary: t=100, t=200, then t=401 (evicts t=100 since 401 - 300 = 101 > 100).
            make_tgs(
                "DC01",
                100,
                7,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/one"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                200,
                8,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/two"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                401,
                9,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/three"),
                "0x17",
                Some("0x0"),
            ),
        ];
        rule.apply(&mut events);
        assert!(events.iter().all(|e| e.flags.is_empty()));

        // Exact edge (t=100, t=200, t=400 -> delta=300s == window) STILL in window and flags!
        let mut edge_events = vec![
            make_tgs(
                "DC01",
                100,
                1,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/one"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                200,
                2,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/two"),
                "0x17",
                Some("0x0"),
            ),
            make_tgs(
                "DC01",
                400,
                3,
                Some("alice@CORP.LOCAL"),
                Some("HTTP/three"),
                "0x18",
                Some("0x0"),
            ),
        ];
        rule.apply(&mut edge_events);
        assert_eq!(edge_events[2].flags.len(), 1);
    }

    #[test]
    fn password_spray_medium_without_success_and_high_with_success() {
        let rule = PasswordSpray::new(SignedDuration::from_mins(5), 3);

        let mut fail_tgt = base_event(
            0,
            "DC01",
            1,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4768,
            EventKind::KerberosTgt,
        );
        fail_tgt.user = Some("user1".to_owned());
        fail_tgt.src_ip = Some("172.16.66.1".to_owned());
        fail_tgt
            .details
            .insert("failure".to_owned(), json!("unknown principal"));

        let mut fail_preauth = base_event(
            1,
            "DC01",
            2,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4771,
            EventKind::KerberosPreauthFailure,
        );
        fail_preauth.user = Some("user2".to_owned());
        fail_preauth.src_ip = Some("172.16.66.1".to_owned());

        let mut fail_ntlm = base_event(
            2,
            "DC01",
            3,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4776,
            EventKind::NtlmAuth,
        );
        fail_ntlm.user = Some("USER3".to_owned());
        fail_ntlm
            .details
            .insert("workstation".to_owned(), json!("172.16.66.1"));
        fail_ntlm
            .details
            .insert("failure".to_owned(), json!("wrong password"));

        // Burst without success stays Medium.
        let mut no_success = vec![fail_tgt.clone(), fail_preauth.clone(), fail_ntlm.clone()];
        rule.apply(&mut no_success);
        assert_eq!(no_success[2].flags.len(), 1);
        assert_eq!(no_success[2].flags[0].severity, Severity::Medium);
        assert_eq!(no_success[2].flags[0].attack, vec!["T1110.003"]);
        assert_eq!(
            no_success[2].flags[0].reason,
            "Failed logons for 3 accounts from 172.16.66.1 within 5m"
        );

        // Additional failure (4th account) becomes last_failure, followed by two KerberosTgt successes.
        let mut last_fail = base_event(
            5,
            "DC01",
            4,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4625,
            EventKind::LogonFailure,
        );
        last_fail.user = Some("user4".to_owned());
        last_fail.src_ip = Some("172.16.66.1".to_owned());

        let mut ok_tgt1 = base_event(
            10,
            "dc01",
            5,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4768,
            EventKind::KerberosTgt,
        );
        ok_tgt1.user = Some("alice".to_owned());
        ok_tgt1.src_ip = Some("172.16.66.1".to_owned());
        ok_tgt1.details.insert("status".to_owned(), json!("0x0"));

        let mut ok_tgt2 = ok_tgt1.clone();
        ok_tgt2.ts = ts(11);
        ok_tgt2.record_id = Some(6);

        let mut with_success = vec![
            fail_tgt,
            fail_preauth,
            fail_ntlm,
            last_fail.clone(),
            ok_tgt1,
            ok_tgt2,
        ];
        rule.apply(&mut with_success);

        assert_eq!(with_success[2].flags.len(), 1);
        assert_eq!(with_success[2].flags[0].severity, Severity::High);
        assert_eq!(with_success[4].flags.len(), 1);
        assert_eq!(with_success[4].flags[0].severity, Severity::High);
        assert_eq!(with_success[4].flags[0].related, vec![last_fail.as_ref()]);
        assert_eq!(with_success[4].flags[0].attack, vec!["T1110.003"]);
        // Second duplicate success in the same burst is not noisily double-flagged.
        assert!(with_success[5].flags.is_empty());
    }

    #[test]
    fn password_spray_ignores_no_origin_ntlm_ok_duplicate_users_and_expired_success() {
        let rule = PasswordSpray::new(SignedDuration::from_mins(5), 3);

        // Failure with no src_ip and no workstation must be ignored.
        let mut no_origin = base_event(
            0,
            "DC01",
            1,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4625,
            EventKind::LogonFailure,
        );
        no_origin.user = Some("a".to_owned());

        // Same user repeated 5 times is 1 distinct account (< threshold 3).
        let mut same_user = Vec::new();
        for idx in 0..4 {
            let mut ev = base_event(
                idx,
                "DC01",
                10 + idx as u64,
                "sshd",
                "sshd",
                0,
                EventKind::LogonFailure,
            );
            ev.user = Some(if idx % 2 == 0 { "Alice" } else { "alice" }.to_owned());
            ev.src_ip = Some("10.0.0.9".to_owned());
            same_user.push(ev);
        }
        same_user.insert(0, no_origin);
        rule.apply(&mut same_user);
        assert!(same_user.iter().all(|e| e.flags.is_empty()));

        // NTLM without failure is not a spray failure or success; success > window after last failure is not flagged.
        let mut ntlm_ok = base_event(
            3,
            "DC01",
            20,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4776,
            EventKind::NtlmAuth,
        );
        ntlm_ok.user = Some("u4".to_owned());
        ntlm_ok
            .details
            .insert("workstation".to_owned(), json!("WS1"));

        let mut f1 = ntlm_ok.clone();
        f1.ts = ts(0);
        f1.record_id = Some(21);
        f1.user = Some("u1".to_owned());
        f1.details
            .insert("failure".to_owned(), json!("wrong password"));

        let mut f2 = f1.clone();
        f2.ts = ts(1);
        f2.record_id = Some(22);
        f2.user = Some("u2".to_owned());

        let mut f3 = f1.clone();
        f3.ts = ts(2);
        f3.record_id = Some(23);
        f3.user = Some("u3".to_owned());

        let mut late_success = base_event(
            303, // 301s after last failure at t=2
            "DC01",
            24,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4624,
            EventKind::LogonSuccess,
        );
        late_success.user = Some("victim".to_owned());
        late_success
            .details
            .insert("workstation".to_owned(), json!("WS1"));

        let mut events = vec![f1, f2, f3, ntlm_ok, late_success];
        rule.apply(&mut events);
        assert_eq!(events[2].flags.len(), 1);
        assert_eq!(events[2].flags[0].severity, Severity::Medium);
        assert!(events[3].flags.is_empty());
        assert!(events[4].flags.is_empty());
    }

    #[test]
    fn rdp_from_public_ip_and_rdp_tunnel_cover_all_sources_and_ip_classes() {
        let public_rule = RdpFromPublicIp;
        let tunnel_rule = RdpTunnel;

        let mk_logon10 = |ip: &str| {
            let mut ev = base_event(
                0,
                "SRV1",
                1,
                "Security",
                "Microsoft-Windows-Security-Auditing",
                4624,
                EventKind::LogonSuccess,
            );
            ev.logon_type = Some(10);
            ev.user = Some(r"CORP\alice".to_owned());
            ev.src_ip = Some(ip.to_owned());
            ev
        };
        let mk_1149 = |ip: &str| {
            let mut ev = base_event(
                1,
                "SRV1",
                2,
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
                1149,
                EventKind::RdpConnect,
            );
            ev.user = Some(r"CORP\alice".to_owned());
            ev.src_ip = Some(ip.to_owned());
            ev
        };
        let mk_lsm = |action: &str, ip: &str| {
            let mut ev = base_event(
                2,
                "SRV1",
                3,
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                "Microsoft-Windows-TerminalServices-LocalSessionManager",
                21,
                EventKind::RdpSession,
            );
            ev.user = Some(r"CORP\alice".to_owned());
            ev.src_ip = Some(ip.to_owned());
            ev.details.insert("action".to_owned(), json!(action));
            ev
        };

        let mut public_cases = vec![
            mk_logon10("203.0.113.7"),
            mk_1149("8.8.8.8"),
            mk_lsm("logon", "2606:4700:4700::1111"),
            mk_lsm("reconnect", "::ffff:203.0.113.7"),
            mk_logon10("100.63.255.255"),
            mk_logon10("100.128.0.1"),
        ];
        public_rule.apply(&mut public_cases);
        tunnel_rule.apply(&mut public_cases);
        for ev in &public_cases {
            assert_eq!(ev.flags.len(), 1);
            assert_eq!(ev.flags[0].rule, "rdp_from_public_ip");
            assert_eq!(ev.flags[0].severity, Severity::Medium);
            assert_eq!(ev.flags[0].attack, vec!["T1021.001", "T1133"]);
        }
        assert_eq!(
            public_cases[0].flags[0].reason,
            r"RDP logon by CORP\alice from 203.0.113.7"
        );

        let mut non_public = vec![
            mk_logon10("10.0.0.1"),
            mk_logon10("172.16.0.5"),
            mk_logon10("192.168.1.5"),
            mk_logon10("169.254.1.2"),
            mk_logon10("100.64.0.1"),
            mk_logon10("100.127.255.254"),
            mk_logon10("0.0.0.0"),
            mk_logon10("::"),
            mk_logon10("fd12:3456:789a::1"),
            mk_logon10("fe80::1"),
            mk_logon10("WORKSTATION-PC"),
            mk_lsm("disconnect", "203.0.113.7"),
            {
                let mut t3 = mk_logon10("203.0.113.7");
                t3.logon_type = Some(3);
                t3
            },
        ];
        public_rule.apply(&mut non_public);
        tunnel_rule.apply(&mut non_public);
        assert!(non_public.iter().all(|e| e.flags.is_empty()));

        let mut tunnels = vec![
            mk_logon10("127.0.0.1"),
            mk_1149("127.0.1.5"),
            mk_lsm("logon", "::1"),
            mk_lsm("reconnect", "::ffff:127.0.0.1"),
        ];
        public_rule.apply(&mut tunnels);
        tunnel_rule.apply(&mut tunnels);
        for ev in &tunnels {
            assert_eq!(ev.flags.len(), 1);
            assert_eq!(ev.flags[0].rule, "rdp_tunnel");
            assert_eq!(ev.flags[0].severity, Severity::High);
            assert_eq!(ev.flags[0].attack, vec!["T1572", "T1021.001"]);
        }
        assert_eq!(
            tunnels[0].flags[0].reason,
            r"RDP connection for CORP\alice from 127.0.0.1, which points to a tunnel"
        );
    }

    #[test]
    fn task_created_and_deleted_correlates_and_checks_boundaries() {
        let rule = TaskCreatedAndDeleted::new(SignedDuration::from_mins(5));

        let mut create = base_event(
            100,
            "HOST1",
            1,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4698,
            EventKind::TaskCreate,
        );
        create.user = Some(r"CORP\bob".to_owned());
        create.target = Some(r"\X".to_owned());

        let mut delete_ok = base_event(
            140,
            "host1",
            2,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4699,
            EventKind::TaskDelete,
        );
        delete_ok.target = Some(r"\x".to_owned());

        let mut delete_edge = delete_ok.clone();
        delete_edge.ts = ts(400); // 300s after t=100
        delete_edge.record_id = Some(3);

        let mut delete_too_late = delete_ok.clone();
        delete_too_late.ts = ts(401); // 301s after t=100
        delete_too_late.record_id = Some(4);

        let mut delete_wrong_host = delete_ok.clone();
        delete_wrong_host.host = "HOST2".to_owned();
        delete_wrong_host.record_id = Some(5);

        let mut delete_wrong_task = delete_ok.clone();
        delete_wrong_task.target = Some(r"\other".to_owned());
        delete_wrong_task.record_id = Some(6);

        let mut events = vec![
            create.clone(),
            delete_ok,
            delete_edge,
            delete_too_late,
            delete_wrong_host,
            delete_wrong_task,
        ];
        rule.apply(&mut events);

        assert_eq!(events[1].flags.len(), 1);
        let f = &events[1].flags[0];
        assert_eq!(f.rule, "task_created_and_deleted");
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.related, vec![create.as_ref()]);
        assert_eq!(f.attack, vec!["T1053.005", "T1070"]);
        assert_eq!(
            f.reason,
            r"Scheduled task \x deleted 40s after it was created by CORP\bob"
        );

        assert_eq!(events[2].flags.len(), 1);
        assert!(events[3].flags.is_empty());
        assert!(events[4].flags.is_empty());
        assert!(events[5].flags.is_empty());
    }

    fn run_fixture(rel: &str) -> Vec<TimelineEvent> {
        let mut events = Vec::new();
        source_for(Format::Evtx)
            .read(&fixture_path(rel), &ReadOptions::default(), &mut events)
            .expect("read evtx fixture");
        events.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        let rules = default_rules(&DetectOptions::default());
        run(&mut events, &rules);
        events
    }

    #[test]
    fn attack_sample_fixtures_trigger_expected_identity_rules() {
        // rdp_tunnel on TerminalServices 1149 sample.
        let rdp_events = run_fixture(
            "attack-samples/DE_RDP_Tunneling_TerminalServices-RemoteConnectionManagerOperational_1149.evtx",
        );
        assert!(
            rdp_events
                .iter()
                .any(|e| e.flags.iter().any(|f| f.rule == "rdp_tunnel")),
            "expected rdp_tunnel flag in DE_RDP_Tunneling 1149 fixture"
        );

        // kerberos_pwd_spray_4771.evtx -> password_spray (both burst and following success at High).
        let spray_events = run_fixture("attack-samples/kerberos_pwd_spray_4771.evtx");
        let spray_flags: Vec<_> = spray_events
            .iter()
            .flat_map(|e| e.flags.iter().filter(|f| f.rule == "password_spray"))
            .collect();
        assert_eq!(spray_flags.len(), 2);
        assert!(spray_flags.iter().all(|f| f.severity == Severity::High));

        // Scheduled task fixtures -> task_created_and_deleted.
        for file in [
            "attack-samples/temp_scheduled_task_4698_4699.evtx",
            "attack-samples/LM_ScheduledTask_ATSVC_target_host.evtx",
        ] {
            let task_events = run_fixture(file);
            assert!(
                task_events
                    .iter()
                    .any(|e| { e.flags.iter().any(|f| f.rule == "task_created_and_deleted") }),
                "expected task_created_and_deleted flag in {file}"
            );
        }
    }

    #[test]
    fn password_spray_rearms_after_empty_window_and_coexists_with_failed_logon_burst() {
        let mut events = Vec::new();
        // First spray burst at t=0..2 with LogonSuccess follow-up at t=10.
        for (idx, user) in ["u1", "u2", "u3"].iter().enumerate() {
            let mut ev = base_event(
                idx as i64,
                "DC01",
                (idx + 1) as u64,
                "Security",
                "Microsoft-Windows-Security-Auditing",
                4625,
                EventKind::LogonFailure,
            );
            ev.user = Some((*user).to_owned());
            ev.src_ip = Some("10.1.1.5".to_owned());
            events.push(ev);
        }
        let mut ok1 = base_event(
            10,
            "DC01",
            4,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4624,
            EventKind::LogonSuccess,
        );
        ok1.user = Some("u2".to_owned());
        ok1.src_ip = Some("10.1.1.5".to_owned());
        events.push(ok1);

        // Window empties after 300s; second burst at t=400..402 (re-arms, stays Medium).
        for (idx, user) in ["a1", "a2", "a3"].iter().enumerate() {
            let mut ev = base_event(
                400 + idx as i64,
                "DC01",
                (10 + idx) as u64,
                "Security",
                "Microsoft-Windows-Security-Auditing",
                4625,
                EventKind::LogonFailure,
            );
            ev.user = Some((*user).to_owned());
            ev.src_ip = Some("10.1.1.5".to_owned());
            events.push(ev);
        }

        let opts = DetectOptions {
            window: SignedDuration::from_mins(5),
            burst_threshold: 3,
            kerberoast_threshold: 5,
            spray_threshold: 3,
        };
        run(&mut events, &default_rules(&opts));

        assert!(
            events[2]
                .flags
                .iter()
                .any(|f| f.rule == "password_spray" && f.severity == Severity::High)
        );
        assert!(
            events[2]
                .flags
                .iter()
                .any(|f| f.rule == "failed_logon_burst")
        );
        assert!(
            events[3]
                .flags
                .iter()
                .any(|f| f.rule == "password_spray" && f.severity == Severity::High)
        );
        assert!(
            events[6]
                .flags
                .iter()
                .any(|f| f.rule == "password_spray" && f.severity == Severity::Medium)
        );
    }

    #[test]
    fn task_created_and_deleted_ignores_delete_before_create_and_handles_equal_ts() {
        let rule = TaskCreatedAndDeleted::new(SignedDuration::from_mins(5));

        let mut early_delete = base_event(
            10,
            "HOST1",
            1,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4699,
            EventKind::TaskDelete,
        );
        early_delete.target = Some(r"\x".to_owned());

        // Delete ordered before create at equal timestamp t=50.
        let mut eq_delete = early_delete.clone();
        eq_delete.ts = ts(50);
        eq_delete.record_id = Some(2);

        let mut eq_create = base_event(
            50,
            "HOST1",
            3,
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4698,
            EventKind::TaskCreate,
        );
        eq_create.user = Some(r"CORP\bob".to_owned());
        eq_create.target = Some(r"\x".to_owned());

        let mut events = vec![early_delete, eq_delete, eq_create.clone()];
        rule.apply(&mut events);

        assert!(events[0].flags.is_empty());
        assert_eq!(events[1].flags.len(), 1);
        assert_eq!(events[1].flags[0].related, vec![eq_create.as_ref()]);
    }
}
