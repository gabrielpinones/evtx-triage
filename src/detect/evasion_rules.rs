//! Defense-evasion and persistence detection rules.

use serde_json::Value;

use crate::detect::{Rule, non_empty};
use crate::model::{EventKind, Flag, Severity, TimelineEvent};

const DEFENDER_DISABLED_ID: &str = "defender_disabled";
const DEFENDER_DETECTION_ID: &str = "defender_detection";
const WMI_PERSISTENCE_ID: &str = "wmi_persistence";
const BITS_REMOTE_DOWNLOAD_ID: &str = "bits_remote_download";

const ATTACK_DISABLE_DEFENDER: &str = "T1562.001";
const ATTACK_USER_EXECUTION: &str = "T1204";
const ATTACK_WMI_PERSISTENCE: &str = "T1546.003";
const ATTACK_BITS_JOBS: &str = "T1197";

const REG_DISABLE_ANTISPYWARE: &str = r"\Windows Defender\DisableAntiSpyware";
const REG_DISABLE_ANTIVIRUS: &str = r"\Windows Defender\DisableAntiVirus";
const REG_DISABLE_REALTIME: &str = r"\Real-Time Protection\DisableRealtimeMonitoring";
const REG_DWORD_ONE: &str = "DWORD (0x00000001)";

const ALLOWED_BITS_DOMAINS: &[&str] = &[
    "microsoft.com",
    "windowsupdate.com",
    "msftconnecttest.com",
    "gvt1.com",
];

// Exact hosts whose parent domain serves arbitrary user or customer content.
const ALLOWED_BITS_HOSTS: &[&str] = &[
    "g.live.com",
    "site-cdn.onenote.net",
    "oneclient.sfx.ms",
    "img-s-msn-com.akamaized.net",
];

const SET_MP_DISABLE_PARAMS: &[(&str, &str, &str)] = &[
    (
        "disablerealtimemonitoring",
        "disablerealtime",
        "PowerShell disables Defender real-time monitoring",
    ),
    (
        "disablebehaviormonitoring",
        "disablebehavior",
        "PowerShell disables Defender behavior monitoring",
    ),
    (
        "disableioavprotection",
        "disableioav",
        "PowerShell disables Defender IOAV protection",
    ),
    (
        "disablescriptscanning",
        "disablescript",
        "PowerShell disables Defender script scanning",
    ),
];

const ADD_MP_EXCLUSION_PARAMS: &[(&str, &str)] = &[
    ("exclusionpath", "exclusionp"),
    ("exclusionprocess", "exclusionp"),
    ("exclusionextension", "exclusione"),
];

/// Detects Windows Defender protections or exclusions being disabled or weakened.
pub struct DefenderDisabled;

impl Rule for DefenderDisabled {
    fn id(&self) -> &str {
        DEFENDER_DISABLED_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if let Some(reason) = match_defender_disabled(event) {
                event.flags.push(Flag {
                    rule: DEFENDER_DISABLED_ID.into(),
                    severity: Severity::High,
                    reason,
                    related: Vec::new(),
                    attack: vec![ATTACK_DISABLE_DEFENDER.into()],
                });
            }
        }
    }
}

/// Flags Windows Defender threat detections and remediation actions.
pub struct DefenderDetection;

impl Rule for DefenderDetection {
    fn id(&self) -> &str {
        DEFENDER_DETECTION_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if event.kind != EventKind::DefenderDetection {
                continue;
            }
            let (severity, reason) = format_defender_detection(event);
            event.flags.push(Flag {
                rule: DEFENDER_DETECTION_ID.into(),
                severity,
                reason,
                related: Vec::new(),
                attack: vec![ATTACK_USER_EXECUTION.into()],
            });
        }
    }
}

/// Detects WMI event filter, consumer, or binding persistence activity.
pub struct WmiPersistence;

impl Rule for WmiPersistence {
    fn id(&self) -> &str {
        WMI_PERSISTENCE_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if !is_wmi_registration(event) {
                continue;
            }
            let severity = wmi_severity(event);
            let reason = format_wmi_reason(event);
            event.flags.push(Flag {
                rule: WMI_PERSISTENCE_ID.into(),
                severity,
                reason,
                related: Vec::new(),
                attack: vec![ATTACK_WMI_PERSISTENCE.into()],
            });
        }
    }
}

/// Detects BITS transfer jobs downloading from an untrusted remote host.
pub struct BitsRemoteDownload;

impl Rule for BitsRemoteDownload {
    fn id(&self) -> &str {
        BITS_REMOTE_DOWNLOAD_ID
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if event.kind != EventKind::BitsJob {
                continue;
            }
            if !details_str(event, "action").is_some_and(|a| a.eq_ignore_ascii_case("start")) {
                continue;
            }
            let Some(target) = non_empty(event.target.as_deref()) else {
                continue;
            };
            if !is_remote_http_url(target) {
                continue;
            }

            let target_preview = single_line_preview(target, 160);
            let reason = match details_str(event, "job_name") {
                Some(job) => format!(
                    "BITS job \"{}\" downloads from {target_preview}",
                    single_line_preview(job, 60)
                ),
                None => format!("BITS job downloads from {target_preview}"),
            };

            event.flags.push(Flag {
                rule: BITS_REMOTE_DOWNLOAD_ID.into(),
                severity: Severity::Medium,
                reason,
                related: Vec::new(),
                attack: vec![ATTACK_BITS_JOBS.into()],
            });
        }
    }
}

fn raw_details_str<'a>(event: &'a TimelineEvent, key: &str) -> Option<&'a str> {
    event
        .details
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn details_str<'a>(event: &'a TimelineEvent, key: &str) -> Option<&'a str> {
    non_empty(event.details.get(key).and_then(Value::as_str))
}

fn single_line_preview(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    let mut count = 0usize;

    for ch in text.trim().chars() {
        if ch.is_control() {
            if !prev_ws && !out.is_empty() {
                if count >= max_chars {
                    out.push_str("...");
                    break;
                }
                out.push(' ');
                count += 1;
                prev_ws = true;
            }
            continue;
        }
        prev_ws = false;
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
        count += 1;
    }

    out.trim_end().to_string()
}

fn match_defender_disabled(event: &TimelineEvent) -> Option<String> {
    match event.kind {
        EventKind::DefenderConfigChange => {
            if !event.event_id.is_none_or(|id| id == 5001) {
                return None;
            }
            if let Some(state) = details_str(event, "state")
                && !state.eq_ignore_ascii_case("disabled")
            {
                return None;
            }
            let reason = match details_str(event, "setting") {
                Some(setting) if !setting.eq_ignore_ascii_case("real_time_protection") => {
                    format!(
                        "Defender configuration turned off: {}",
                        single_line_preview(setting, 80)
                    )
                }
                _ => "Defender real-time protection turned off".to_string(),
            };
            Some(reason)
        }
        EventKind::ProcessCreate => {
            let cmd = non_empty(event.command_line.as_deref())?;
            find_powershell_defender_tampering(cmd, 0, true)
        }
        EventKind::ScriptBlock => {
            let script = details_str(event, "script")?;
            find_powershell_defender_tampering(script, 0, false)
        }
        EventKind::RegistryChange => match_registry_defender_disabled(event),
        _ => None,
    }
}

fn match_registry_defender_disabled(event: &TimelineEvent) -> Option<String> {
    if !event.event_id.is_none_or(|id| id == 13) {
        return None;
    }
    let value = details_str(event, "value")?;
    if !value.eq_ignore_ascii_case(REG_DWORD_ONE) {
        return None;
    }
    let target = non_empty(event.target.as_deref())?;
    let preview = single_line_preview(target, 140);

    if ends_with_ignore_ascii_case(target, REG_DISABLE_ANTISPYWARE) {
        Some(format!("Registry disables Defender AntiSpyware: {preview}"))
    } else if ends_with_ignore_ascii_case(target, REG_DISABLE_ANTIVIRUS) {
        Some(format!("Registry disables Defender AntiVirus: {preview}"))
    } else if ends_with_ignore_ascii_case(target, REG_DISABLE_REALTIME) {
        Some(format!(
            "Registry disables Defender real-time monitoring: {preview}"
        ))
    } else {
        None
    }
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let h_len = haystack.len();
    let s_len = suffix.len();
    h_len >= s_len
        && haystack
            .get(h_len - s_len..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

#[derive(Debug)]
struct PsToken {
    text: String,
    contains_whitespace: bool,
}

/// Splits PowerShell text into statements on unquoted `;`, newlines, `|`, and `&`,
/// tracking `"` and `'` quotes so spaces inside quoted arguments stay intact.
fn tokenize_ps_statements(input: &str, allow_backslash_escape: bool) -> Vec<Vec<PsToken>> {
    let mut statements = Vec::new();
    let mut current_stmt = Vec::new();
    let mut buf = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut has_ws = false;
    let mut chars = input.chars().peekable();

    let flush_token =
        |stmt: &mut Vec<PsToken>, buf: &mut String, in_token: &mut bool, has_ws: &mut bool| {
            if *in_token {
                stmt.push(PsToken {
                    text: std::mem::take(buf),
                    contains_whitespace: *has_ws,
                });
                *in_token = false;
                *has_ws = false;
            }
        };

    let flush_stmt = |stmts: &mut Vec<Vec<PsToken>>,
                      stmt: &mut Vec<PsToken>,
                      buf: &mut String,
                      in_token: &mut bool,
                      has_ws: &mut bool| {
        flush_token(stmt, buf, in_token, has_ws);
        if !stmt.is_empty() {
            stmts.push(std::mem::take(stmt));
        }
    };

    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => {
                if allow_backslash_escape && ch == '\\' && chars.peek() == Some(&'"') {
                    chars.next();
                    buf.push('"');
                } else if ch == '`'
                    && chars.peek().is_some_and(|next| matches!(next, '"' | '`'))
                    && let Some(escaped) = chars.next()
                {
                    buf.push(escaped);
                } else if ch == '"' {
                    quote = None;
                } else {
                    if ch.is_whitespace() {
                        has_ws = true;
                    }
                    buf.push(ch);
                }
            }
            Some('\'') => {
                if ch == '\'' && chars.peek() == Some(&'\'') {
                    chars.next();
                    buf.push('\'');
                } else if ch == '\'' {
                    quote = None;
                } else {
                    if ch.is_whitespace() {
                        has_ws = true;
                    }
                    buf.push(ch);
                }
            }
            Some(_) => {}
            None => {
                if !in_token && ch == '#' {
                    for next in chars.by_ref() {
                        if matches!(next, '\n' | '\r') {
                            break;
                        }
                    }
                    flush_stmt(
                        &mut statements,
                        &mut current_stmt,
                        &mut buf,
                        &mut in_token,
                        &mut has_ws,
                    );
                } else if !in_token && ch == '<' && chars.peek() == Some(&'#') {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '#' && chars.peek() == Some(&'>') {
                            chars.next();
                            break;
                        }
                    }
                } else if ch == '`'
                    && chars
                        .peek()
                        .is_some_and(|next| *next == '\n' || *next == '\r')
                {
                    if chars.peek() == Some(&'\r') {
                        chars.next();
                    }
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    flush_token(&mut current_stmt, &mut buf, &mut in_token, &mut has_ws);
                } else if ch == '"' || ch == '\'' {
                    in_token = true;
                    quote = Some(ch);
                } else if matches!(ch, ';' | '\n' | '\r' | '|' | '&') {
                    flush_stmt(
                        &mut statements,
                        &mut current_stmt,
                        &mut buf,
                        &mut in_token,
                        &mut has_ws,
                    );
                } else if ch.is_whitespace() {
                    flush_token(&mut current_stmt, &mut buf, &mut in_token, &mut has_ws);
                } else {
                    in_token = true;
                    buf.push(ch);
                }
            }
        }
    }

    flush_stmt(
        &mut statements,
        &mut current_stmt,
        &mut buf,
        &mut in_token,
        &mut has_ws,
    );
    statements
}

fn strip_outer_grouping(mut token: &str) -> &str {
    loop {
        let next = if let Some(rest) = token
            .strip_prefix("$(")
            .or_else(|| token.strip_prefix("@("))
        {
            rest
        } else {
            token.trim_matches(|c| matches!(c, '(' | ')' | '{' | '}'))
        };
        if next.len() == token.len() {
            return next;
        }
        token = next;
    }
}

fn find_powershell_defender_tampering(
    input: &str,
    depth: usize,
    allow_backslash_escape: bool,
) -> Option<String> {
    if depth > 2 {
        return None;
    }

    for stmt in tokenize_ps_statements(input, allow_backslash_escape) {
        if let Some(reason) = match_ps_statement(&stmt) {
            return Some(reason);
        }

        // Unwrap nested script strings such as `powershell -Command "Set-MpPreference ..."`.
        for tok in &stmt {
            if tok.contains_whitespace {
                let lower = tok.text.to_ascii_lowercase();
                if (lower.contains("set-mppreference") || lower.contains("add-mppreference"))
                    && let Some(reason) =
                        find_powershell_defender_tampering(&tok.text, depth + 1, false)
                {
                    return Some(reason);
                }
            }
        }
    }
    None
}

fn match_ps_statement(stmt: &[PsToken]) -> Option<String> {
    let mut i = 0usize;
    while i < stmt.len() {
        let cmd = strip_outer_grouping(&stmt[i].text);
        if cmd.eq_ignore_ascii_case("Set-MpPreference")
            && let Some(reason) = match_set_mp_preference(stmt.get(i + 1..).unwrap_or(&[]))
        {
            return Some(reason);
        }
        if cmd.eq_ignore_ascii_case("Add-MpPreference")
            && let Some(reason) = match_add_mp_preference(stmt.get(i + 1..).unwrap_or(&[]))
        {
            return Some(reason);
        }
        i += 1;
    }
    None
}

fn parse_ps_param(token: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = strip_outer_grouping(token);
    let after_dash = trimmed.strip_prefix('-')?;
    if let Some((name, val)) = after_dash.split_once(':') {
        Some((name, non_empty(Some(val))))
    } else {
        Some((after_dash, None))
    }
}

fn matches_param_prefix(param_lower: &str, full: &str, min_prefix: &str) -> bool {
    param_lower.starts_with(min_prefix) && full.starts_with(param_lower)
}

fn is_ps_true_or_one(raw: &str) -> bool {
    let cleaned = raw
        .trim()
        .trim_matches(|c| matches!(c, '(' | ')' | '{' | '}' | '"' | '\'' | ','));
    cleaned.eq_ignore_ascii_case("$true") || cleaned == "1"
}

fn match_set_mp_preference(args: &[PsToken]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        if let Some((param, inline_val)) = parse_ps_param(&args[i].text) {
            let param_lower = param.to_ascii_lowercase();
            let val = match inline_val {
                Some(v) => Some(v),
                None => args.get(i + 1).map(|t| t.text.as_str()),
            };

            if let Some(&(_, _, reason)) =
                SET_MP_DISABLE_PARAMS
                    .iter()
                    .find(|&&(full, min_prefix, _)| {
                        matches_param_prefix(&param_lower, full, min_prefix)
                    })
                && val.is_some_and(is_ps_true_or_one)
            {
                return Some(reason.to_string());
            }

            if inline_val.is_none() && args.get(i + 1).is_some_and(|t| !t.text.starts_with('-')) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn match_add_mp_preference(args: &[PsToken]) -> Option<String> {
    let mut i = 0usize;
    while i < args.len() {
        if let Some((param, inline_val)) = parse_ps_param(&args[i].text) {
            let param_lower = param.to_ascii_lowercase();
            let is_exclusion = ADD_MP_EXCLUSION_PARAMS
                .iter()
                .any(|&(full, min_prefix)| matches_param_prefix(&param_lower, full, min_prefix));

            if is_exclusion {
                let raw_val = match inline_val {
                    Some(v) => non_empty(Some(v)),
                    None => args
                        .get(i + 1)
                        .map(|t| t.text.as_str())
                        .filter(|v| !v.starts_with('-'))
                        .and_then(|v| non_empty(Some(v))),
                };
                return Some(match raw_val {
                    Some(v) => format!(
                        "PowerShell adds a Defender exclusion: {}",
                        single_line_preview(v, 120)
                    ),
                    None => "PowerShell adds a Defender exclusion".to_string(),
                });
            }

            if inline_val.is_none() && args.get(i + 1).is_some_and(|t| !t.text.starts_with('-')) {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn format_defender_detection(event: &TimelineEvent) -> (Severity, String) {
    let is_action = event.event_id == Some(1117)
        || (event.event_id.is_none() && details_str(event, "stage") == Some("action_taken"));
    let severity = if is_action {
        Severity::Low
    } else {
        Severity::Medium
    };

    let threat = non_empty(event.target.as_deref()).map(|t| single_line_preview(t, 100));
    let path = details_str(event, "path").map(clean_defender_path);

    let reason = if is_action {
        // Real EVTX 1117 logs sometimes carry unexpanded message-table IDs such as `%%809`.
        let action = details_str(event, "action")
            .filter(|a| !a.starts_with("%%"))
            .map(|a| single_line_preview(a, 40));

        match (threat.as_deref(), action.as_deref(), path.as_deref()) {
            (Some(t), Some(a), Some(p)) => format!("Defender action ({a}) on {t} in {p}"),
            (Some(t), Some(a), None) => format!("Defender action ({a}) on {t}"),
            (Some(t), None, Some(p)) => format!("Defender took action on {t} in {p}"),
            (Some(t), None, None) => format!("Defender took action on {t}"),
            (None, Some(a), Some(p)) => format!("Defender action ({a}) on threat in {p}"),
            (None, Some(a), None) => format!("Defender action ({a}) on a threat"),
            (None, None, Some(p)) => format!("Defender took action on threat in {p}"),
            (None, None, None) => "Defender took action on a threat".to_string(),
        }
    } else {
        match (threat.as_deref(), path.as_deref()) {
            (Some(t), Some(p)) => format!("Defender detected {t} in {p}"),
            (Some(t), None) => format!("Defender detected {t}"),
            (None, Some(p)) => format!("Defender detected threat in {p}"),
            (None, None) => "Defender detected a threat".to_string(),
        }
    };

    (severity, reason)
}

fn clean_defender_path(raw: &str) -> String {
    let first = raw.split("; ").next().unwrap_or(raw).trim();
    let stripped = first
        .strip_prefix("file:_")
        .or_else(|| first.strip_prefix("containerfile:_"))
        .unwrap_or(first);
    let extra_count = raw.matches("; ").count();
    if extra_count > 0 {
        format!(
            "{} (+{extra_count} more)",
            single_line_preview(stripped, 110)
        )
    } else {
        single_line_preview(stripped, 120)
    }
}

fn is_wmi_registration(event: &TimelineEvent) -> bool {
    if event.kind != EventKind::WmiPersistence {
        return false;
    }
    let op = details_str(event, "operation");
    match event.event_id {
        Some(5861) => op.is_none_or(|o| !o.eq_ignore_ascii_case("Deleted")),
        Some(19..=21) | None => op.is_some_and(|o| o.eq_ignore_ascii_case("Created")),
        Some(_) => false,
    }
}

fn wmi_severity(event: &TimelineEvent) -> Severity {
    let allow_mof_unwrap = event.event_id != Some(5861);
    if event
        .command_line
        .as_deref()
        .and_then(|s| clean_wmi_field(s, allow_mof_unwrap))
        .is_some()
    {
        return Severity::High;
    }
    if details_str(event, "consumer_type").is_some_and(is_command_or_script_consumer) {
        return Severity::High;
    }
    Severity::Medium
}

fn is_command_or_script_consumer(consumer_type: &str) -> bool {
    let lower = consumer_type.to_ascii_lowercase();
    lower.contains("command") || lower.contains("script")
}

fn has_unescaped_quote(s: &str) -> bool {
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return true;
        }
    }
    false
}

fn unescape_mof(inner: &str) -> String {
    let mut unescaped = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => unescaped.push('\\'),
                Some('"') => unescaped.push('"'),
                Some(other) => {
                    unescaped.push('\\');
                    unescaped.push(other);
                }
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(ch);
        }
    }
    unescaped
}

/// Unwraps Sysmon WMI MOF string quoting (` "..."` with `\\` and `\"` escapes)
/// while leaving WMI-Activity 5861 fields (already unescaped by the extractor) intact.
fn clean_wmi_field(raw: &str, allow_mof_unwrap: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned = if allow_mof_unwrap
        && let Some(inner) = raw.strip_prefix(" \"").and_then(|s| s.strip_suffix('"'))
    {
        single_line_preview(&unescape_mof(inner), 140)
    } else if allow_mof_unwrap
        && let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        && !has_unescaped_quote(inner)
    {
        single_line_preview(&unescape_mof(inner), 140)
    } else {
        single_line_preview(trimmed, 140)
    };
    (!cleaned.is_empty()).then_some(cleaned)
}

fn quote_label_if_needed(label: &str) -> String {
    if label.contains('"') {
        label.to_string()
    } else {
        format!("\"{label}\"")
    }
}

fn format_wmi_reason(event: &TimelineEvent) -> String {
    let allow_mof_unwrap = event.event_id != Some(5861);
    let target = event
        .target
        .as_deref()
        .and_then(|s| clean_wmi_field(s, allow_mof_unwrap));
    let cmd = event
        .command_line
        .as_deref()
        .and_then(|s| clean_wmi_field(s, allow_mof_unwrap));
    let filter =
        raw_details_str(event, "filter").and_then(|s| clean_wmi_field(s, allow_mof_unwrap));
    let consumer_type =
        raw_details_str(event, "consumer_type").and_then(|s| clean_wmi_field(s, allow_mof_unwrap));

    if let Some(cmd) = cmd {
        return match target {
            Some(t) => format!("WMI subscription {} runs {cmd}", quote_label_if_needed(&t)),
            None => format!("WMI subscription runs {cmd}"),
        };
    }

    if let (Some(t), Some(f)) = (target.as_deref(), filter.as_deref()) {
        return format!("WMI subscription binds {t} to {f}");
    }

    if let (Some(t), Some(ct)) = (target.as_deref(), consumer_type.as_deref()) {
        return format!(
            "WMI consumer {} registered ({ct})",
            quote_label_if_needed(t)
        );
    }

    if event.event_id == Some(19) {
        return match target {
            Some(t) => format!("WMI event filter {} registered", quote_label_if_needed(&t)),
            None => "WMI event filter registered".to_string(),
        };
    }

    match target {
        Some(t) => format!("WMI subscription {} registered", quote_label_if_needed(&t)),
        None => "WMI persistence subscription registered".to_string(),
    }
}

fn is_remote_http_url(url: &str) -> bool {
    let Some(after_scheme) = strip_http_scheme(url.trim()) else {
        return false;
    };
    let Some(host) = parse_url_host(after_scheme) else {
        // Unparsable http/https URLs count as remote rather than allowed hosts.
        return true;
    };
    !is_allowed_bits_host(host)
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    if url.len() >= 8
        && url
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
    {
        url.get(8..)
    } else if url.len() >= 7
        && url
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    {
        url.get(7..)
    } else {
        None
    }
}

fn parse_url_host(after_scheme: &str) -> Option<&str> {
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }

    // Strip `user[:pass]@` before checking `:port` so `user:pass@host` cannot masquerade via `:`.
    let host_port = match authority.split_once('@') {
        Some((_, rest)) if rest.contains('@') => return None,
        Some((_, rest)) => rest,
        None => authority,
    };

    if host_port.is_empty() {
        return None;
    }

    let host = if let Some(inner_and_rest) = host_port.strip_prefix('[') {
        let (addr, remainder) = inner_and_rest.split_once(']')?;
        if addr.is_empty() {
            return None;
        }
        if !remainder.is_empty() {
            let port = remainder.strip_prefix(':')?;
            if port.parse::<u16>().is_err() {
                return None;
            }
        }
        addr
    } else {
        let (host_part, port_opt) = match host_port.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        };
        if let Some(port) = port_opt
            && port.parse::<u16>().is_err()
        {
            return None;
        }
        if host_part.is_empty()
            || host_part.starts_with('.')
            || host_part.ends_with('.')
            || host_part.contains("..")
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }
        host_part
    };

    Some(host)
}

fn is_allowed_bits_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    ALLOWED_BITS_HOSTS.contains(&lower.as_str())
        || ALLOWED_BITS_DOMAINS.iter().any(|domain| {
            lower == *domain
                || lower
                    .strip_suffix(domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::Timestamp;
    use serde_json::json;

    use super::*;
    use crate::model::{EventKind, SourceKind};

    fn base_event(kind: EventKind) -> TimelineEvent {
        let ts = Timestamp::from_second(1_700_000_000).unwrap();
        TimelineEvent::new(ts, "SRV1", SourceKind::Evtx, kind, "a.evtx")
    }

    fn details_map(value: Value) -> BTreeMap<String, Value> {
        serde_json::from_value(value).unwrap()
    }

    // --- defender_disabled ---

    #[test]
    fn defender_disabled_flags_event_5001() {
        let mut e = base_event(EventKind::DefenderConfigChange);
        e.event_id = Some(5001);
        e.details = details_map(json!({
            "setting": "real_time_protection",
            "state": "disabled"
        }));
        DefenderDisabled.apply(std::slice::from_mut(&mut e));
        assert_eq!(e.flags.len(), 1);
        assert_eq!(e.flags[0].rule, "defender_disabled");
        assert_eq!(e.flags[0].severity, Severity::High);
        assert_eq!(e.flags[0].attack, ["T1562.001"]);
        assert_eq!(
            e.flags[0].reason,
            "Defender real-time protection turned off"
        );
    }

    #[test]
    fn defender_disabled_ignores_non_disabled_config_change() {
        let mut e = base_event(EventKind::DefenderConfigChange);
        e.details = details_map(json!({
            "setting": "real_time_protection",
            "state": "enabled"
        }));
        DefenderDisabled.apply(std::slice::from_mut(&mut e));
        assert!(e.flags.is_empty());

        let mut wrong_id = base_event(EventKind::DefenderConfigChange);
        wrong_id.event_id = Some(5000);
        DefenderDisabled.apply(std::slice::from_mut(&mut wrong_id));
        assert!(wrong_id.flags.is_empty());
    }

    #[test]
    fn defender_disabled_flags_set_mppreference_full_and_prefixes_on_process_and_script() {
        let cases = [
            (
                EventKind::ProcessCreate,
                "powershell.exe -NoP -Command \"Set-MpPreference -DisableRealtimeMonitoring $true\"",
                "real-time monitoring",
            ),
            (
                EventKind::ProcessCreate,
                "pwsh -c 'set-mppreference -DisableBehavior 1'",
                "behavior monitoring",
            ),
            (
                EventKind::ScriptBlock,
                "Set-MpPreference -DisableIOAV:$true",
                "IOAV protection",
            ),
            (
                EventKind::ScriptBlock,
                "Import-Module Defender; SET-MPPREFERENCE -DisableScriptScanning 1",
                "script scanning",
            ),
            (
                EventKind::ScriptBlock,
                "Set-MpPreference -DisableArchiveScanning $false; Set-MpPreference -disablescript $true",
                "script scanning",
            ),
            (
                EventKind::ScriptBlock,
                "$(Set-MpPreference -DisableRealtime: $true)",
                "real-time monitoring",
            ),
            (
                EventKind::ScriptBlock,
                "Write-Host \"C:\\Temp\\\"; Set-MpPreference -DisableRealtimeMonitoring $true",
                "real-time monitoring",
            ),
        ];

        for (kind, payload, expected_phrase) in cases {
            let mut e = base_event(kind);
            if kind == EventKind::ProcessCreate {
                e.command_line = Some(payload.to_string());
            } else {
                e.details = details_map(json!({ "script": payload }));
            }
            DefenderDisabled.apply(std::slice::from_mut(&mut e));
            assert_eq!(e.flags.len(), 1, "expected flag for {payload}");
            assert_eq!(e.flags[0].severity, Severity::High);
            assert!(
                e.flags[0].reason.contains(expected_phrase),
                "unexpected reason '{}' for {payload}",
                e.flags[0].reason
            );
        }
    }

    #[test]
    fn defender_disabled_flags_add_mppreference_exclusions() {
        let cases = [
            (
                EventKind::ProcessCreate,
                r#"powershell.exe -Command Add-MpPreference -ExclusionPath C:\Users\Public"#,
                r"C:\Users\Public",
            ),
            (
                EventKind::ProcessCreate,
                r#"powershell -c "Add-MpPreference -ExclusionP 'C:\Program Files\Evil App'""#,
                r"C:\Program Files\Evil App",
            ),
            (
                EventKind::ScriptBlock,
                "add-mppreference -ExclusionProcess payload.exe",
                "payload.exe",
            ),
            (
                EventKind::ScriptBlock,
                "Add-MpPreference -ExclusionE .ps1",
                ".ps1",
            ),
            (
                EventKind::ScriptBlock,
                "Add-MpPreference -ExclusionPath:C:\\Temp",
                r"C:\Temp",
            ),
        ];

        for (kind, payload, expected_target) in cases {
            let mut e = base_event(kind);
            if kind == EventKind::ProcessCreate {
                e.command_line = Some(payload.to_string());
            } else {
                e.details = details_map(json!({ "script": payload }));
            }
            DefenderDisabled.apply(std::slice::from_mut(&mut e));
            assert_eq!(e.flags.len(), 1, "expected flag for {payload}");
            assert!(
                e.flags[0].reason.contains(expected_target),
                "unexpected reason '{}' for {payload}",
                e.flags[0].reason
            );
        }
    }

    #[test]
    fn defender_disabled_ignores_powershell_negative_cases() {
        let negatives = [
            "Set-MpPreference -DisableRealtimeMonitoring $false",
            "Set-MpPreference -DisableBehaviorMonitoring 0",
            "Set-MpPreference -DisableRealtimeMonitoring $false -Force $true",
            "Set-MpPreference -DisableRealtime $false; Write-Host $true",
            "Set-MpPreference -DisableReal $true",
            "Set-MpPreference -DisableBehav $true",
            "Set-MpPreference -DisableIOA $true",
            "Set-MpPreference -DisableScrip $true",
            "Set-MpPreference -DisableRealtimeGarbage $true",
            "Set-MpPreference -DisableArchiveScanning $true",
            r"Remove-MpPreference -ExclusionPath C:\Users\Public",
            "Add-MpPreference -ExclusionIpAddress 10.0.0.1",
            r"Add-MpPreference -ExclusionPath C:\Users\Public; Write-Host ok"
                .strip_prefix("Add")
                .unwrap(),
            r"Get-MpPreference -DisableRealtimeMonitoring $true",
            "# Set-MpPreference -DisableRealtimeMonitoring $true",
            "<# Set-MpPreference -DisableRealtimeMonitoring $true #> Get-Process",
        ];

        for payload in negatives {
            let mut proc_event = base_event(EventKind::ProcessCreate);
            proc_event.command_line = Some(payload.to_string());
            DefenderDisabled.apply(std::slice::from_mut(&mut proc_event));
            assert!(
                proc_event.flags.is_empty(),
                "false positive on ProcessCreate: {payload}"
            );

            let mut sb_event = base_event(EventKind::ScriptBlock);
            sb_event.details = details_map(json!({ "script": payload }));
            DefenderDisabled.apply(std::slice::from_mut(&mut sb_event));
            assert!(
                sb_event.flags.is_empty(),
                "false positive on ScriptBlock: {payload}"
            );
        }
    }

    #[test]
    fn defender_disabled_flags_registry_changes_and_rejects_non_matches() {
        let positives = [
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware",
            r"HKLM\software\policies\microsoft\windows defender\disableantivirus",
            r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring",
        ];

        for target in positives {
            let mut e = base_event(EventKind::RegistryChange);
            e.event_id = Some(13);
            e.target = Some(target.to_string());
            e.details = details_map(json!({
                "event_type": "SetValue",
                "value": "DWORD (0x00000001)"
            }));
            DefenderDisabled.apply(std::slice::from_mut(&mut e));
            assert_eq!(e.flags.len(), 1, "expected registry flag for {target}");
            assert_eq!(e.flags[0].severity, Severity::High);
        }

        // Value is 0 instead of 1.
        let mut zero_val = base_event(EventKind::RegistryChange);
        zero_val.event_id = Some(13);
        zero_val.target =
            Some(r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware".into());
        zero_val.details = details_map(json!({ "value": "DWORD (0x00000000)" }));
        DefenderDisabled.apply(std::slice::from_mut(&mut zero_val));
        assert!(zero_val.flags.is_empty());

        // Missing value in details.
        let mut missing_val = base_event(EventKind::RegistryChange);
        missing_val.event_id = Some(13);
        missing_val.target =
            Some(r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware".into());
        DefenderDisabled.apply(std::slice::from_mut(&mut missing_val));
        assert!(missing_val.flags.is_empty());

        // Wrong Sysmon event ID (CreateKey 12).
        let mut wrong_id = base_event(EventKind::RegistryChange);
        wrong_id.event_id = Some(12);
        wrong_id.target =
            Some(r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware".into());
        wrong_id.details = details_map(json!({ "value": "DWORD (0x00000001)" }));
        DefenderDisabled.apply(std::slice::from_mut(&mut wrong_id));
        assert!(wrong_id.flags.is_empty());

        // Different registry path.
        let mut wrong_path = base_event(EventKind::RegistryChange);
        wrong_path.event_id = Some(13);
        wrong_path.target = Some(r"HKLM\SYSTEM\CurrentControlSet\Services\Foo\ImagePath".into());
        wrong_path.details = details_map(json!({ "value": "DWORD (0x00000001)" }));
        DefenderDisabled.apply(std::slice::from_mut(&mut wrong_path));
        assert!(wrong_path.flags.is_empty());
    }

    // --- defender_detection ---

    #[test]
    fn defender_detection_assigns_medium_for_1116_and_low_for_1117() {
        let mut d = base_event(EventKind::DefenderDetection);
        d.event_id = Some(1116);
        d.target = Some("Trojan:PowerShell/Powersploit.M".into());
        d.details = details_map(json!({
            "stage": "detected",
            "path": r"file:_C:\Users\Public\evil.ps1"
        }));

        let mut a_human = base_event(EventKind::DefenderDetection);
        a_human.event_id = Some(1117);
        a_human.target = Some("Trojan:PowerShell/Powersploit.M".into());
        a_human.details = details_map(json!({
            "stage": "action_taken",
            "action": "Quarantine",
            "path": r"file:_C:\Users\Public\evil.ps1"
        }));

        let mut a_placeholder = base_event(EventKind::DefenderDetection);
        a_placeholder.event_id = Some(1117);
        a_placeholder.target = Some("HackTool:Win32/Mimikatz!MTB".into());
        a_placeholder.details = details_map(json!({
            "stage": "action_taken",
            "action": "%%809",
            "path": r"containerfile:_C:\Users\Public\m.zip; file:_C:\Users\Public\m.zip->m.exe"
        }));

        let mut stage_only_action = base_event(EventKind::DefenderDetection);
        stage_only_action.details = details_map(json!({ "stage": "action_taken" }));

        let benign = base_event(EventKind::ProcessCreate);

        let mut events = vec![d, a_human, a_placeholder, stage_only_action, benign];
        DefenderDetection.apply(&mut events);

        assert_eq!(events[0].flags.len(), 1);
        assert_eq!(events[0].flags[0].rule, "defender_detection");
        assert_eq!(events[0].flags[0].severity, Severity::Medium);
        assert_eq!(events[0].flags[0].attack, ["T1204"]);
        assert_eq!(
            events[0].flags[0].reason,
            r"Defender detected Trojan:PowerShell/Powersploit.M in C:\Users\Public\evil.ps1"
        );

        assert_eq!(events[1].flags.len(), 1);
        assert_eq!(events[1].flags[0].severity, Severity::Low);
        assert!(events[1].flags[0].reason.contains("Quarantine"));

        assert_eq!(events[2].flags.len(), 1);
        assert_eq!(events[2].flags[0].severity, Severity::Low);
        assert!(!events[2].flags[0].reason.contains("%%809"));
        assert!(events[2].flags[0].reason.contains("(+1 more)"));

        assert_eq!(events[3].flags.len(), 1);
        assert_eq!(events[3].flags[0].severity, Severity::Low);

        assert!(events[4].flags.is_empty());
    }

    // --- wmi_persistence ---

    #[test]
    fn wmi_persistence_handles_sysmon_created_deleted_and_5861() {
        let mut sysmon_19_created = base_event(EventKind::WmiPersistence);
        sysmon_19_created.event_id = Some(19);
        sysmon_19_created.target = Some(r#" "BotFilter82""#.into());
        sysmon_19_created.details = details_map(json!({ "operation": "Created" }));

        let mut sysmon_20_created = base_event(EventKind::WmiPersistence);
        sysmon_20_created.event_id = Some(20);
        sysmon_20_created.target = Some(r#" "BotConsumer23""#.into());
        sysmon_20_created.command_line = Some(r#" "c:\\Windows\\System32\\cmd.exe""#.into());
        sysmon_20_created.details = details_map(json!({
            "operation": "Created",
            "consumer_type": "Command Line"
        }));

        let mut sysmon_20_script_type_only = base_event(EventKind::WmiPersistence);
        sysmon_20_script_type_only.event_id = Some(20);
        sysmon_20_script_type_only.target = Some("MyScriptConsumer".into());
        sysmon_20_script_type_only.details = details_map(json!({
            "operation": "Created",
            "consumer_type": "Script"
        }));

        let mut sysmon_20_log_consumer = base_event(EventKind::WmiPersistence);
        sysmon_20_log_consumer.event_id = Some(20);
        sysmon_20_log_consumer.target = Some("MyLogConsumer".into());
        sysmon_20_log_consumer.command_line = Some(r#" """#.into());
        sysmon_20_log_consumer.details = details_map(json!({
            "operation": "Created",
            "consumer_type": "Log File"
        }));

        let mut sysmon_21_created = base_event(EventKind::WmiPersistence);
        sysmon_21_created.event_id = Some(21);
        sysmon_21_created.target =
            Some(r#" "CommandLineEventConsumer.Name=\"BotConsumer23\"""#.into());
        sysmon_21_created.details = details_map(json!({
            "operation": "Created",
            "filter": r#" "__EventFilter.Name=\"BotFilter82\"""#
        }));

        let mut sysmon_19_deleted = base_event(EventKind::WmiPersistence);
        sysmon_19_deleted.event_id = Some(19);
        sysmon_19_deleted.target = Some(r#" "BotFilter82""#.into());
        sysmon_19_deleted.details = details_map(json!({ "operation": "Deleted" }));

        let mut sysmon_20_deleted = base_event(EventKind::WmiPersistence);
        sysmon_20_deleted.event_id = Some(20);
        sysmon_20_deleted.target = Some(r#" "BotConsumer23""#.into());
        sysmon_20_deleted.command_line = Some(r#" "c:\\Windows\\System32\\cmd.exe""#.into());
        sysmon_20_deleted.details = details_map(json!({
            "operation": "Deleted",
            "consumer_type": "Command Line"
        }));

        let mut sysmon_21_deleted = base_event(EventKind::WmiPersistence);
        sysmon_21_deleted.event_id = Some(21);
        sysmon_21_deleted.target =
            Some(r#" "CommandLineEventConsumer.Name=\"BotConsumer23\"""#.into());
        sysmon_21_deleted.details = details_map(json!({ "operation": "Deleted" }));

        let mut sysmon_20_no_op = base_event(EventKind::WmiPersistence);
        sysmon_20_no_op.event_id = Some(20);
        sysmon_20_no_op.target = Some("MissingOp".into());

        let mut wmi_5861 = base_event(EventKind::WmiPersistence);
        wmi_5861.event_id = Some(5861);
        wmi_5861.target = Some("CommandLineEventConsumer.Name=\"Evil\"".into());
        wmi_5861.command_line = Some(r#"\\10.0.0.5\share\evil.exe"#.into());
        wmi_5861.details = details_map(json!({ "filter": "EvilFilter" }));

        let mut wmi_5861_no_cmd = base_event(EventKind::WmiPersistence);
        wmi_5861_no_cmd.event_id = Some(5861);
        wmi_5861_no_cmd.target = Some("NTEventLogEventConsumer.Name=\"Audit\"".into());
        wmi_5861_no_cmd.details = details_map(json!({ "filter": "AuditFilter" }));

        let mut events = vec![
            sysmon_19_created,
            sysmon_20_created,
            sysmon_20_script_type_only,
            sysmon_20_log_consumer,
            sysmon_21_created,
            sysmon_19_deleted,
            sysmon_20_deleted,
            sysmon_21_deleted,
            sysmon_20_no_op,
            wmi_5861,
            wmi_5861_no_cmd,
        ];
        WmiPersistence.apply(&mut events);

        assert_eq!(events[0].flags[0].severity, Severity::Medium);
        assert_eq!(events[0].flags[0].attack, ["T1546.003"]);
        assert!(events[0].flags[0].reason.contains("BotFilter82"));

        assert_eq!(events[1].flags[0].severity, Severity::High);
        assert_eq!(
            events[1].flags[0].reason,
            r#"WMI subscription "BotConsumer23" runs c:\Windows\System32\cmd.exe"#
        );

        assert_eq!(events[2].flags[0].severity, Severity::High);
        assert_eq!(events[3].flags[0].severity, Severity::Medium);
        assert_eq!(events[4].flags[0].severity, Severity::Medium);
        assert_eq!(
            events[4].flags[0].reason,
            r#"WMI subscription binds CommandLineEventConsumer.Name="BotConsumer23" to __EventFilter.Name="BotFilter82""#
        );
        assert!(events[5].flags.is_empty(), "Deleted 19 must be ignored");
        assert!(events[6].flags.is_empty(), "Deleted 20 must be ignored");
        assert!(events[7].flags.is_empty(), "Deleted 21 must be ignored");
        assert!(
            events[8].flags.is_empty(),
            "Missing operation must be ignored"
        );
        assert_eq!(events[9].flags[0].severity, Severity::High);
        assert_eq!(
            events[9].flags[0].reason,
            r#"WMI subscription CommandLineEventConsumer.Name="Evil" runs \\10.0.0.5\share\evil.exe"#
        );
        assert_eq!(events[10].flags[0].severity, Severity::Medium);
    }

    // --- bits_remote_download ---

    #[test]
    fn bits_remote_download_distinguishes_remote_from_microsoft_and_non_start() {
        let positive_urls = [
            "https://a.uguu.se/Hv0bgvgHGNeH_Bin.7z",
            "https://i.imgur.com/payload.png",
            "https://storage.googleapis.com/bucket/payload.bin",
            "HTTP://evil.example.com:8080/payload.exe?v=1#frag",
            "https://user:pass@evil.example.com/a.exe",
            "https://download.microsoft.com@evil.example.com/a.exe",
            "https://evilmicrosoft.com/a.exe",
            "https://microsoft.com.evil.net/a.exe",
            "https://evilwindowsupdate.com/a.exe",
            "https://windowsupdate.com.evil.org/a.exe",
            "https://evilmsftconnecttest.com/a.exe",
            "https://msftconnecttest.com.evil.net/a.exe",
            "https://evilgvt1.com/a.exe",
            "https://gvt1.com.evil.net/a.exe",
            "https://onedrive.live.com/download?resid=123",
            "https://sub.g.live.com/a.exe",
            "https://evilg.live.com/a.exe",
            "https://x.onenote.net/a.exe",
            "https://sub.site-cdn.onenote.net/a.exe",
            "https://evil.sfx.ms/a.exe",
            "https://sub.oneclient.sfx.ms/a.exe",
            "https://x.akamaized.net/a.exe",
            "https://sub.img-s-msn-com.akamaized.net/a.exe",
            "https://198.51.100.10/a.exe",
            "https://[2001:db8::1]:8443/a.exe",
            "https://",
            "http://:8080/a.exe",
            "https://.windowsupdate.com/a.exe",
            "https://a@b@download.microsoft.com/a.exe",
            "https://download.microsoft.com:99999/a.exe",
        ];

        for url in positive_urls {
            let mut e = base_event(EventKind::BitsJob);
            e.target = Some(url.to_string());
            e.details = details_map(json!({
                "action": "start",
                "job_name": "x"
            }));
            BitsRemoteDownload.apply(std::slice::from_mut(&mut e));
            assert_eq!(e.flags.len(), 1, "expected flag for {url}");
            assert_eq!(e.flags[0].rule, "bits_remote_download");
            assert_eq!(e.flags[0].severity, Severity::Medium);
            assert_eq!(e.flags[0].attack, ["T1197"]);
            assert_eq!(
                e.flags[0].reason,
                format!("BITS job \"x\" downloads from {url}")
            );
        }

        let allowed_urls = [
            "https://microsoft.com/a",
            "https://fs.microsoft.com/fs/4.10/raw/font.woff2",
            "https://blob.weather.microsoft.com/static/icon.png",
            "https://windowsupdate.com/v1/cab",
            "http://au.download.WindowsUpdate.com/msdownload/update.cab",
            "https://ctldl.update.microsoft.com/update.stl",
            "https://update.microsoft.com/v6",
            "http://tlu.dl.delivery.mp.microsoft.com/filestreamingservice/files/a",
            "https://delivery.mp.microsoft.com/a",
            "https://download.microsoft.com/download/1/2/a.exe",
            "https://download.microsoft.com",
            "https://user:secret@download.microsoft.com:443/a.exe",
            "http://www.msftconnecttest.com/connecttest.txt",
            "http://msftconnecttest.com/ncsi.txt",
            "https://gvt1.com/edgedl/release2/chrome/update.exe",
            "https://redirector.gvt1.com/edgedl/chrome/install.exe",
            "https://r2---sn-5hne6nsr.gvt1.com/edgedl/release2/chrome/payload.crx",
            "https://Redirector.GVT1.com/edgedl/chrome/install.exe",
            "https://g.live.com/od/settings.xml",
            "https://G.Live.Com/od/settings.xml",
            "https://site-cdn.onenote.net/tiles/tile.png",
            "https://SITE-CDN.ONENOTE.NET/tiles/tile.png",
            "https://oneclient.sfx.ms/Win/Installers/OneDriveSetup.exe",
            "https://OneClient.Sfx.Ms/Win/Installers/OneDriveSetup.exe",
            "https://img-s-msn-com.akamaized.net/tenant/amp/entityid/AA123.img",
            "https://Img-S-Msn-Com.Akamaized.Net/tenant/amp/entityid/AA123.img",
            // Non-HTTP(S) schemes and local/UNC paths are ignored.
            r"\\fileserver\share\installer.msi",
            r"C:\Temp\payload.exe",
            "file:///C:/Temp/payload.exe",
            "ftp://evil.example.com/a.exe",
        ];

        for url in allowed_urls {
            let mut e = base_event(EventKind::BitsJob);
            e.target = Some(url.to_string());
            e.details = details_map(json!({
                "action": "start",
                "job_name": "x"
            }));
            BitsRemoteDownload.apply(std::slice::from_mut(&mut e));
            assert!(e.flags.is_empty(), "false positive on {url}");
        }

        // Case-insensitive `START` and missing `job_name`.
        let mut no_job_name = base_event(EventKind::BitsJob);
        no_job_name.target = Some("https://evil.example.com/p.bin".into());
        no_job_name.details = details_map(json!({ "action": "START" }));
        BitsRemoteDownload.apply(std::slice::from_mut(&mut no_job_name));
        assert_eq!(no_job_name.flags.len(), 1);
        assert_eq!(
            no_job_name.flags[0].reason,
            "BITS job downloads from https://evil.example.com/p.bin"
        );

        // Non-start action, missing action, missing target, and wrong kind must not fire.
        let mut stopped = base_event(EventKind::BitsJob);
        stopped.target = Some("https://a.uguu.se/Hv0bgvgHGNeH_Bin.7z".into());
        stopped.details = details_map(json!({
            "action": "stop",
            "job_name": "x"
        }));
        let mut missing_action = base_event(EventKind::BitsJob);
        missing_action.target = Some("https://a.uguu.se/Hv0bgvgHGNeH_Bin.7z".into());
        let mut missing_target = base_event(EventKind::BitsJob);
        missing_target.details = details_map(json!({ "action": "start" }));
        let mut wrong_kind = base_event(EventKind::ProcessCreate);
        wrong_kind.target = Some("https://a.uguu.se/Hv0bgvgHGNeH_Bin.7z".into());
        wrong_kind.details = details_map(json!({ "action": "start" }));

        let mut negs = vec![stopped, missing_action, missing_target, wrong_kind];
        BitsRemoteDownload.apply(&mut negs);
        assert!(negs.iter().all(|e| e.flags.is_empty()));
    }
}
