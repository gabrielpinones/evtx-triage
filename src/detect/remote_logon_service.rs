//! Detects PsExec-style lateral movement: a network logon followed shortly by
//! a service installation on the same host.

use std::borrow::Cow;
use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};

use crate::detect::{Rule, format_duration, non_empty};
use crate::model::{EventKind, EventRef, Flag, Severity, TimelineEvent};

/// Flags a `ServiceInstall` preceded within `window` by a non-loopback,
/// non-anonymous type-3 `LogonSuccess` on the same host.
pub struct RemoteLogonThenService {
    window: SignedDuration,
}

impl RemoteLogonThenService {
    pub fn new(window: SignedDuration) -> Self {
        Self { window }
    }
}

struct LogonInfo {
    ts: Timestamp,
    user: Option<String>,
    src_ip: String,
    event_ref: EventRef,
}

struct ExactLogonInfo {
    user: Option<String>,
    src_ip: Option<String>,
    event_ref: EventRef,
}

const RULE_ID: &str = "remote_logon_then_service";

impl Rule for RemoteLogonThenService {
    fn id(&self) -> &str {
        RULE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        let mut latest_by_host: HashMap<String, LogonInfo> = HashMap::new();
        let mut exact_by_session: HashMap<(String, String), ExactLogonInfo> = HashMap::new();
        // Separate cursor ensures equal-timestamp logons sorted after the
        // service event are still visible while keeping total work O(N).
        let mut logon_cursor = 0usize;

        for i in 0..events.len() {
            if events[i].kind != EventKind::ServiceInstall {
                continue;
            }
            let service_ts = events[i].ts;
            while logon_cursor < events.len() && events[logon_cursor].ts <= service_ts {
                let logon_ev = &events[logon_cursor];
                let host_key = logon_ev.host.to_ascii_lowercase();
                if !self.window.is_negative()
                    && let Some(info) = qualifying_logon(logon_ev)
                {
                    latest_by_host.insert(host_key.clone(), info);
                }
                if let Some((norm_id, exact_info)) = exact_logon_entry(logon_ev) {
                    exact_by_session.insert((host_key, norm_id), exact_info);
                }
                logon_cursor += 1;
            }

            let host_key = events[i].host.to_ascii_lowercase();
            let exact_match = events[i]
                .logon_id
                .as_deref()
                .and_then(normalize_logon_id)
                .and_then(|norm_id| exact_by_session.get(&(host_key.clone(), norm_id)));

            if let Some(logon) = exact_match {
                let svc_name = non_empty(events[i].target.as_deref()).unwrap_or("unknown");
                let user = non_empty(logon.user.as_deref()).unwrap_or("unknown user");
                let reason = match logon.src_ip.as_deref() {
                    Some(ip) => format!(
                        "Service \"{svc_name}\" installed by the network logon of {user} from {ip} (same logon session)"
                    ),
                    None => format!(
                        "Service \"{svc_name}\" installed by the network logon of {user} (same logon session)"
                    ),
                };
                events[i].flags.push(Flag {
                    rule: Cow::Borrowed(RULE_ID),
                    severity: Severity::High,
                    reason,
                    related: vec![logon.event_ref.clone()],
                    attack: vec![Cow::Borrowed("T1021.002"), Cow::Borrowed("T1569.002")],
                });
                continue;
            }

            if self.window.is_negative() {
                continue;
            }

            let Some(logon) = latest_by_host.get(&host_key) else {
                continue;
            };
            let within_window = match service_ts.checked_sub(self.window) {
                Ok(cutoff) => logon.ts >= cutoff,
                Err(_) => true,
            };
            if within_window && logon.ts <= service_ts {
                let delta = format_duration(service_ts.duration_since(logon.ts));
                let svc_name = non_empty(events[i].target.as_deref()).unwrap_or("unknown");
                let user = non_empty(logon.user.as_deref()).unwrap_or("unknown user");
                events[i].flags.push(Flag {
                    rule: Cow::Borrowed(RULE_ID),
                    severity: Severity::High,
                    reason: format!(
                        "Service \"{svc_name}\" installed {delta} after a network logon by {user} from {}",
                        logon.src_ip
                    ),
                    related: vec![logon.event_ref.clone()],
                    attack: vec![Cow::Borrowed("T1021.002"), Cow::Borrowed("T1569.002")],
                });
            }
        }
    }
}

fn normalize_logon_id(raw: &str) -> Option<String> {
    let trimmed = non_empty(Some(raw))?;
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let stripped = hex.trim_start_matches('0');
    let norm = if stripped.is_empty() { "0" } else { stripped };
    Some(norm.to_ascii_lowercase())
}

fn exact_logon_entry(event: &TimelineEvent) -> Option<(String, ExactLogonInfo)> {
    if event.kind != EventKind::LogonSuccess || event.logon_type != Some(3) {
        return None;
    }
    let norm_id = event.logon_id.as_deref().and_then(normalize_logon_id)?;
    Some((
        norm_id,
        ExactLogonInfo {
            user: event.user.clone(),
            src_ip: non_empty(event.src_ip.as_deref()).map(str::to_owned),
            event_ref: event.as_ref(),
        },
    ))
}

fn qualifying_logon(event: &TimelineEvent) -> Option<LogonInfo> {
    if event.kind != EventKind::LogonSuccess || event.logon_type != Some(3) {
        return None;
    }
    let ip = non_empty(event.src_ip.as_deref())?;
    if is_loopback(ip) || is_anonymous_logon(event.user.as_deref()) {
        return None;
    }
    Some(LogonInfo {
        ts: event.ts,
        user: event.user.clone(),
        src_ip: ip.to_owned(),
        event_ref: event.as_ref(),
    })
}

fn is_loopback(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.")
}

fn is_anonymous_logon(user: Option<&str>) -> bool {
    let Some(user) = user else {
        return false;
    };
    let name = user.rsplit_once('\\').map_or(user, |(_, name)| name);
    name.eq_ignore_ascii_case("ANONYMOUS LOGON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SourceKind;

    fn make_logon(
        ts_sec: i64,
        host: &str,
        logon_type: Option<u32>,
        ip: Option<&str>,
        user: Option<&str>,
        record_id: u64,
    ) -> TimelineEvent {
        let mut ev = TimelineEvent::new(
            Timestamp::from_second(ts_sec).unwrap(),
            host,
            SourceKind::Evtx,
            EventKind::LogonSuccess,
            "Security.evtx",
        );
        ev.channel = Some("Security".into());
        ev.record_id = Some(record_id);
        ev.logon_type = logon_type;
        ev.src_ip = ip.map(str::to_owned);
        ev.user = user.map(str::to_owned);
        ev
    }

    fn make_service(ts_sec: i64, host: &str, name: &str, record_id: u64) -> TimelineEvent {
        let mut ev = TimelineEvent::new(
            Timestamp::from_second(ts_sec).unwrap(),
            host,
            SourceKind::Evtx,
            EventKind::ServiceInstall,
            "System.evtx",
        );
        ev.channel = Some("System".into());
        ev.record_id = Some(record_id);
        ev.target = Some(name.into());
        ev
    }

    #[test]
    fn flags_service_shortly_after_network_logon_case_insensitive_host() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_logon(
                1000,
                "WS01",
                Some(3),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                11,
            ),
            make_logon(
                1002,
                "WS01",
                Some(3),
                Some("10.0.0.9"),
                Some(r"CORP\bob"),
                12,
            ),
            make_service(1006, "ws01", "PSEXESVC", 99),
        ];

        rule.apply(&mut events);

        assert_eq!(events[2].flags.len(), 1);
        let flag = &events[2].flags[0];
        assert_eq!(flag.rule, "remote_logon_then_service");
        assert_eq!(flag.severity, Severity::High);
        assert_eq!(
            flag.reason,
            r#"Service "PSEXESVC" installed 4s after a network logon by CORP\bob from 10.0.0.9"#
        );
        assert_eq!(flag.related, vec![events[1].as_ref()]);
        assert_eq!(
            flag.attack,
            vec![Cow::Borrowed("T1021.002"), Cow::Borrowed("T1569.002")]
        );
    }

    #[test]
    fn flags_exactly_at_window_edge_and_ignores_one_second_outside() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_secs(300));
        let mut at_edge = vec![
            make_logon(
                1000,
                "H1",
                Some(3),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                1,
            ),
            make_service(1300, "H1", "SVC", 2),
        ];
        rule.apply(&mut at_edge);
        assert_eq!(at_edge[1].flags.len(), 1);

        let mut outside = vec![
            make_logon(
                1000,
                "H1",
                Some(3),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                1,
            ),
            make_service(1301, "H1", "SVC", 2),
        ];
        rule.apply(&mut outside);
        assert!(outside[1].flags.is_empty());
    }

    #[test]
    fn ignores_wrong_host_and_logon_after_service() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_logon(
                1000,
                "OTHER",
                Some(3),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                1,
            ),
            make_service(1005, "TARGET", "SVC", 2),
            make_logon(
                1006,
                "TARGET",
                Some(3),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                3,
            ),
        ];
        rule.apply(&mut events);
        assert!(events[1].flags.is_empty());
    }

    #[test]
    fn ignores_loopback_missing_ip_wrong_logon_type_and_anonymous_logon() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_logon(
                1000,
                "H1",
                Some(3),
                Some("127.0.0.1"),
                Some(r"CORP\alice"),
                1,
            ),
            make_logon(
                1001,
                "H1",
                Some(3),
                Some("127.0.1.1"),
                Some(r"CORP\alice"),
                2,
            ),
            make_logon(1002, "H1", Some(3), Some("::1"), Some(r"CORP\alice"), 3),
            make_logon(1003, "H1", Some(3), None, Some(r"CORP\alice"), 4),
            make_logon(
                1004,
                "H1",
                Some(2),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
                5,
            ),
            make_logon(
                1005,
                "H1",
                Some(3),
                Some("10.0.0.5"),
                Some(r"NT AUTHORITY\anonymous logon"),
                6,
            ),
            make_logon(
                1006,
                "H1",
                Some(3),
                Some("10.0.0.5"),
                Some("ANONYMOUS LOGON"),
                7,
            ),
            make_service(1010, "H1", "SVC", 8),
        ];
        rule.apply(&mut events);
        assert!(events[7].flags.is_empty());
    }

    #[test]
    fn matches_equal_timestamp_logon_even_if_ordered_after_service_and_skips_ignored_later_logon() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_logon(995, "H1", Some(3), Some("10.0.0.5"), Some(r"CORP\alice"), 1),
            // Loopback logon right after must not overwrite the qualifying logon.
            make_logon(998, "H1", Some(3), Some("127.0.0.1"), Some(r"CORP\bob"), 2),
            make_service(1000, "H1", "SVC1", 3),
            // Equal-timestamp logon sorted after SVC2.
            make_service(2000, "H2", "SVC2", 4),
            make_logon(
                2000,
                "H2",
                Some(3),
                Some("10.0.0.8"),
                Some(r"CORP\carol"),
                5,
            ),
        ];
        rule.apply(&mut events);
        assert_eq!(events[2].flags.len(), 1);
        assert_eq!(events[2].flags[0].related, vec![events[0].as_ref()]);
        assert_eq!(events[3].flags.len(), 1);
        assert_eq!(events[3].flags[0].related, vec![events[4].as_ref()]);
    }
}

#[cfg(test)]
mod exact_tests {
    use super::*;
    use crate::model::SourceKind;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + secs).expect("valid test timestamp")
    }

    fn make_net_logon(
        host: &str,
        secs: i64,
        record_id: u64,
        logon_type: u32,
        logon_id: Option<&str>,
        src_ip: Option<&str>,
        user: Option<&str>,
    ) -> TimelineEvent {
        let mut ev = TimelineEvent::new(
            ts(secs),
            host,
            SourceKind::Evtx,
            EventKind::LogonSuccess,
            "Security.evtx",
        );
        ev.channel = Some("Security".to_owned());
        ev.provider = Some("Microsoft-Windows-Security-Auditing".to_owned());
        ev.event_id = Some(4624);
        ev.record_id = Some(record_id);
        ev.logon_type = Some(logon_type);
        ev.logon_id = logon_id.map(str::to_owned);
        ev.src_ip = src_ip.map(str::to_owned);
        ev.user = user.map(str::to_owned);
        ev
    }

    fn make_svc(
        host: &str,
        secs: i64,
        record_id: u64,
        target: &str,
        logon_id: Option<&str>,
    ) -> TimelineEvent {
        let is_security = logon_id.is_some();
        let mut ev = TimelineEvent::new(
            ts(secs),
            host,
            SourceKind::Evtx,
            EventKind::ServiceInstall,
            if is_security {
                "Security.evtx"
            } else {
                "System.evtx"
            },
        );
        ev.channel = Some(if is_security { "Security" } else { "System" }.to_owned());
        ev.provider = Some(
            if is_security {
                "Microsoft-Windows-Security-Auditing"
            } else {
                "Service Control Manager"
            }
            .to_owned(),
        );
        ev.event_id = Some(if is_security { 4697 } else { 7045 });
        ev.record_id = Some(record_id);
        ev.target = Some(target.to_owned());
        ev.logon_id = logon_id.map(str::to_owned);
        ev
    }

    #[test]
    fn exact_correlation_normalizes_hex_and_works_beyond_window() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let logon = make_net_logon(
            "DC01",
            0,
            10,
            3,
            Some("0x001A2b"),
            Some("10.0.0.5"),
            Some(r"CORP\alice"),
        );
        let svc = make_svc("dc01", 7200, 11, "x", Some("1a2B"));
        let mut events = vec![logon.clone(), svc];

        rule.apply(&mut events);

        assert!(events[0].flags.is_empty());
        assert_eq!(events[1].flags.len(), 1);
        let flag = &events[1].flags[0];
        assert_eq!(flag.rule, "remote_logon_then_service");
        assert_eq!(flag.severity, Severity::High);
        assert_eq!(
            flag.reason,
            r#"Service "x" installed by the network logon of CORP\alice from 10.0.0.5 (same logon session)"#
        );
        assert_eq!(flag.related, vec![logon.as_ref()]);
        assert_eq!(flag.attack, vec!["T1021.002", "T1569.002"]);
    }

    #[test]
    fn exact_correlation_suppresses_duplicate_time_window_flag() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_net_logon(
                "SRV1",
                0,
                1,
                3,
                Some("0xAB12"),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
            ),
            make_svc("SRV1", 10, 2, "PSEXESVC", Some("0X00ab12")),
        ];

        rule.apply(&mut events);

        assert_eq!(events[1].flags.len(), 1);
        assert!(events[1].flags[0].reason.contains("(same logon session)"));
    }

    #[test]
    fn exact_correlation_handles_missing_src_ip_and_equal_timestamp() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        // Service placed before logon at identical timestamp.
        let svc = make_svc("SRV1", 100, 1, "RemoteSvc", Some("0x42"));
        let logon = make_net_logon("SRV1", 100, 2, 3, Some("0x42"), None, Some(r"CORP\alice"));
        let mut events = vec![svc, logon.clone()];

        rule.apply(&mut events);

        assert_eq!(events[0].flags.len(), 1);
        assert_eq!(
            events[0].flags[0].reason,
            r#"Service "RemoteSvc" installed by the network logon of CORP\alice (same logon session)"#
        );
        assert_eq!(events[0].flags[0].related, vec![logon.as_ref()]);
    }

    #[test]
    fn exact_correlation_rejects_wrong_host_wrong_type_or_later_logon() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut wrong_host = vec![
            make_net_logon(
                "SRV1",
                0,
                1,
                3,
                Some("0x1234"),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
            ),
            make_svc("SRV2", 10, 2, "Svc", Some("0x1234")),
        ];
        rule.apply(&mut wrong_host);
        assert!(wrong_host[1].flags.is_empty());

        let mut wrong_type = vec![
            make_net_logon(
                "SRV1",
                0,
                1,
                2,
                Some("0x1234"),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
            ),
            make_svc("SRV1", 10, 2, "Svc", Some("0x1234")),
        ];
        rule.apply(&mut wrong_type);
        assert!(wrong_type[1].flags.is_empty());

        let mut svc_before_logon = vec![
            make_svc("SRV1", 10, 1, "Svc", Some("0x1234")),
            make_net_logon(
                "SRV1",
                11,
                2,
                3,
                Some("0x1234"),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
            ),
        ];
        rule.apply(&mut svc_before_logon);
        assert!(svc_before_logon[0].flags.is_empty());
    }

    #[test]
    fn falls_back_to_time_window_when_logon_id_absent_or_unmatched() {
        let rule = RemoteLogonThenService::new(SignedDuration::from_mins(5));
        let mut events = vec![
            make_net_logon(
                "SRV1",
                0,
                1,
                3,
                Some("0x1111"),
                Some("10.0.0.5"),
                Some(r"CORP\alice"),
            ),
            make_svc("SRV1", 15, 2, "SvcNoId", None),
            make_svc("SRV1", 20, 3, "SvcOtherId", Some("0x9999")),
            make_svc("SRV1", 301, 4, "SvcTooLate", Some("0x9999")),
        ];

        rule.apply(&mut events);

        assert_eq!(events[1].flags.len(), 1);
        assert!(
            events[1].flags[0]
                .reason
                .contains("15s after a network logon")
        );
        assert_eq!(events[2].flags.len(), 1);
        assert!(
            events[2].flags[0]
                .reason
                .contains("20s after a network logon")
        );
        assert!(events[3].flags.is_empty());
    }

    #[test]
    fn logon_id_normalization_edge_cases() {
        assert_eq!(normalize_logon_id("0x000A1"), Some("a1".to_owned()));
        assert_eq!(normalize_logon_id("0X0"), Some("0".to_owned()));
        assert_eq!(normalize_logon_id("000"), Some("0".to_owned()));
        assert_eq!(normalize_logon_id("0x"), None);
        assert_eq!(normalize_logon_id("  "), None);
        assert_eq!(normalize_logon_id("0xxyz"), None);
    }
}
