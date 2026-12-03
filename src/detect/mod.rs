//! Detection rules. Each rule walks the sorted timeline and attaches flags.

pub mod encoded_powershell;
pub mod evasion_rules;
pub mod extras;
pub mod identity_rules;
pub mod process_rules;
pub mod remote_logon_service;
pub mod yaml;

use std::fmt::Write as _;

use jiff::SignedDuration;

use crate::model::TimelineEvent;

/// Tunables shared by the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectOptions {
    /// How far back a correlation rule looks for the earlier event.
    pub window: SignedDuration,
    /// Failed logons from one origin inside the window that count as a burst.
    pub burst_threshold: usize,
    /// Distinct services requested by one account inside the window that count as Kerberoasting.
    pub kerberoast_threshold: usize,
    /// Distinct accounts targeted from one origin inside the window that count as a password spray.
    pub spray_threshold: usize,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            window: SignedDuration::from_mins(5),
            burst_threshold: 5,
            kerberoast_threshold: 5,
            spray_threshold: 5,
        }
    }
}

/// A detection rule.
///
/// `apply` receives the whole timeline sorted by `TimelineEvent::sort_key` and
/// pushes onto `TimelineEvent::flags`. It must not reorder, add or remove
/// events.
pub trait Rule {
    /// Stable id written to `Flag::rule`.
    fn id(&self) -> &str;
    fn apply(&self, events: &mut [TimelineEvent]);
}

/// Every built-in rule, configured with `options`.
pub fn default_rules(options: &DetectOptions) -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(remote_logon_service::RemoteLogonThenService::new(
            options.window,
        )),
        Box::new(encoded_powershell::EncodedPowershell),
        Box::new(extras::LogCleared),
        Box::new(extras::ServiceSuspiciousPath),
        Box::new(extras::FailedLogonBurst::new(
            options.window,
            options.burst_threshold,
        )),
        Box::new(extras::LogonAfterFailedBurst::new(
            options.window,
            options.burst_threshold,
        )),
        Box::new(extras::ExecFromTmp),
        Box::new(process_rules::LsassAccess),
        Box::new(process_rules::RemoteThread),
        Box::new(process_rules::LolbinDownload),
        Box::new(process_rules::OfficeSpawnsShell),
        Box::new(identity_rules::UserAddedToAdmins::new(options.window)),
        Box::new(identity_rules::Kerberoasting::new(
            options.window,
            options.kerberoast_threshold,
        )),
        Box::new(identity_rules::PasswordSpray::new(
            options.window,
            options.spray_threshold,
        )),
        Box::new(identity_rules::RdpFromPublicIp),
        Box::new(identity_rules::RdpTunnel),
        Box::new(identity_rules::TaskCreatedAndDeleted::new(options.window)),
        Box::new(evasion_rules::DefenderDisabled),
        Box::new(evasion_rules::DefenderDetection),
        Box::new(evasion_rules::WmiPersistence),
        Box::new(evasion_rules::BitsRemoteDownload),
    ]
}

/// Runs the rules in order over a sorted timeline.
pub fn run(events: &mut [TimelineEvent], rules: &[Box<dyn Rule>]) {
    for rule in rules {
        rule.apply(events);
    }
}

pub(crate) fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Formats a duration concisely for an analyst: whole milliseconds under 1s,
/// whole seconds from 1s up with largest non-zero units, using absolute value.
pub(crate) fn format_duration(d: SignedDuration) -> String {
    let abs = d.unsigned_abs();
    if abs < std::time::Duration::from_secs(1) {
        let ms = (abs.subsec_nanos() + 500_000) / 1_000_000;
        if ms < 1_000 {
            return format!("{ms}ms");
        }
        return "1s".to_owned();
    }

    let total_secs = abs
        .as_secs()
        .saturating_add(u64::from(abs.subsec_nanos() >= 500_000_000));
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;

    let mut out = String::new();
    for (value, unit) in [(hours, 'h'), (mins, 'm'), (secs, 's')] {
        if value > 0 {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{value}{unit}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use jiff::Timestamp;

    use super::*;
    use crate::model::{EventKind, SourceKind};

    #[test]
    fn default_rules_returns_each_rule_id_exactly_once() {
        let rules = default_rules(&DetectOptions::default());
        let ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
        let unique: HashSet<&str> = ids.iter().copied().collect();

        assert_eq!(
            ids.len(),
            unique.len(),
            "duplicate rule id in default_rules"
        );
        assert_eq!(
            unique,
            HashSet::from([
                "remote_logon_then_service",
                "encoded_powershell",
                "log_cleared",
                "service_suspicious_path",
                "failed_logon_burst",
                "logon_after_failed_burst",
                "exec_from_tmp",
                "lsass_access",
                "remote_thread",
                "lolbin_download",
                "office_spawns_shell",
                "user_added_to_admins",
                "kerberoasting",
                "password_spray",
                "rdp_from_public_ip",
                "rdp_tunnel",
                "task_created_and_deleted",
                "defender_disabled",
                "defender_detection",
                "wmi_persistence",
                "bits_remote_download",
            ])
        );
    }

    #[test]
    fn run_preserves_event_order() {
        let t0 = Timestamp::from_second(1_700_000_000).unwrap();
        let t1 = Timestamp::from_second(1_700_000_010).unwrap();
        let t2 = Timestamp::from_second(1_700_000_020).unwrap();

        let mut e0 = TimelineEvent::new(t0, "SRV1", SourceKind::Evtx, EventKind::LogonSuccess, "a");
        e0.record_id = Some(10);
        e0.logon_type = Some(3);
        e0.src_ip = Some("10.0.0.5".into());
        e0.user = Some("CORP\\alice".into());

        let mut e1 =
            TimelineEvent::new(t1, "SRV1", SourceKind::Evtx, EventKind::ServiceInstall, "b");
        e1.record_id = Some(20);
        e1.target = Some("PSEXESVC".into());
        e1.command_line = Some(r"cmd.exe /c powershell -enc SQBFAFgAKAApAA==".into());

        let mut e2 = TimelineEvent::new(t2, "SRV1", SourceKind::Evtx, EventKind::LogClear, "c");
        e2.record_id = Some(30);
        e2.user = Some("CORP\\alice".into());

        let mut events = vec![e0, e1, e2];
        let rules = default_rules(&DetectOptions::default());
        run(&mut events, &rules);

        let record_ids: Vec<_> = events.iter().map(|e| e.record_id).collect();
        assert_eq!(record_ids, vec![Some(10), Some(20), Some(30)]);
        assert!(events[0].flags.is_empty());
        assert!(!events[1].flags.is_empty());
        assert_eq!(events[2].flags.len(), 1);
    }

    #[test]
    fn format_duration_rounds_units_and_handles_boundaries() {
        assert_eq!(format_duration(SignedDuration::ZERO), "0ms");
        assert_eq!(format_duration(SignedDuration::from_micros(400)), "0ms");
        assert_eq!(format_duration(SignedDuration::from_micros(600)), "1ms");
        assert_eq!(
            format_duration(
                SignedDuration::from_millis(31)
                    + SignedDuration::from_micros(307)
                    + SignedDuration::from_nanos(500)
            ),
            "31ms"
        );
        assert_eq!(format_duration(SignedDuration::from_millis(999)), "999ms");
        assert_eq!(
            format_duration(SignedDuration::from_millis(999) + SignedDuration::from_micros(600)),
            "1s"
        );
        assert_eq!(format_duration(SignedDuration::from_secs(1)), "1s");
        assert_eq!(format_duration(SignedDuration::from_millis(1_400)), "1s");
        assert_eq!(format_duration(SignedDuration::from_millis(1_600)), "2s");
        assert_eq!(format_duration(SignedDuration::from_secs(12)), "12s");
        assert_eq!(format_duration(SignedDuration::from_secs(59)), "59s");
        assert_eq!(
            format_duration(SignedDuration::from_secs(59) + SignedDuration::from_millis(600)),
            "1m"
        );
        assert_eq!(format_duration(SignedDuration::from_secs(60)), "1m");
        assert_eq!(
            format_duration(SignedDuration::from_secs(4 * 60 + 5)),
            "4m 5s"
        );
        assert_eq!(format_duration(SignedDuration::from_secs(3_600)), "1h");
        assert_eq!(
            format_duration(SignedDuration::from_secs(3_600 + 2 * 60)),
            "1h 2m"
        );
        assert_eq!(
            format_duration(SignedDuration::from_secs(3_600 + 5)),
            "1h 5s"
        );
        assert_eq!(format_duration(SignedDuration::from_secs(-12)), "12s");
        assert_eq!(format_duration(SignedDuration::from_millis(-31)), "31ms");
        assert!(!format_duration(SignedDuration::MIN).is_empty());
    }
}
