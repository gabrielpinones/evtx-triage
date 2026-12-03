//! Loader for detection rules defined in YAML files.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Context;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde_saphyr::{
    DuplicateKeyPolicy, Error as YamlError, Location, MergeKeyPolicy, MessageFormatter, Options,
    Spanned, UserMessageFormatter, alias_limits, budget, from_str_with_options, options,
};

use crate::detect::{DetectOptions, Rule, default_rules};
use crate::model::{EventKind, Flag, Severity, TimelineEvent};

const MAX_RULE_FILE_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_RULES: usize = 1000;
const MAX_REGEX_BYTES: usize = 1024 * 1024;
const MAX_PLACEHOLDER_VALUE_CHARS: usize = 200;
const MAX_YAML_DEPTH: usize = 16;

const EXPECTED_RULE_FIELDS: &str = "id, title, severity, attack, kinds, all or any";
const EXPECTED_OPERATORS: &str = "equals, contains, starts_with, ends_with or regex";

/// Loads YAML rule definitions from `*.yml` and `*.yaml` files in `dir` (non-recursive).
pub fn load_rules(dir: &Path) -> anyhow::Result<Vec<Box<dyn Rule>>> {
    let builtins = default_rules(&DetectOptions::default());
    let builtin_ids: Vec<&str> = builtins.iter().map(|rule| rule.id()).collect();
    load_rules_with_builtin_ids(dir, &builtin_ids)
}

/// Loads YAML rules from `dir` while rejecting collisions with `builtin_ids`.
pub fn load_rules_with_builtin_ids(
    dir: &Path,
    builtin_ids: &[&str],
) -> anyhow::Result<Vec<Box<dyn Rule>>> {
    let files = list_rule_files(dir)?;
    let builtin_set: HashSet<&str> = builtin_ids.iter().copied().collect();
    let mut seen_ids = HashSet::new();
    let mut rules: Vec<Box<dyn Rule>> = Vec::new();

    for path in files {
        let content = read_rule_file(&path)?;
        let parsed = parse_rule_document(&path, &content)?;
        for (rule_loc, raw_rule) in parsed {
            if rules.len() >= MAX_TOTAL_RULES {
                return Err(format_loc_error(
                    &path,
                    Some(rule_loc),
                    &format!("too many rules (maximum {MAX_TOTAL_RULES} allowed)"),
                ));
            }
            let compiled = compile_rule(&path, rule_loc, raw_rule, &builtin_set, &mut seen_ids)?;
            rules.push(Box::new(compiled));
        }
    }

    Ok(rules)
}

fn list_rule_files(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("cannot read rules directory {}", dir.display()))?;

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot read entry in {}", dir.display()))?;
        let path = entry.path();
        if path.is_file() && is_yaml_file(&path) {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn is_yaml_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn read_rule_file(path: &Path) -> anyhow::Result<String> {
    let file = fs::File::open(path)
        .with_context(|| format!("{}: cannot open rule file", path.display()))?;
    let mut buf = Vec::new();
    file.take((MAX_RULE_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("{}: cannot read rule file", path.display()))?;
    if buf.len() > MAX_RULE_FILE_BYTES {
        anyhow::bail!(
            "{}: file exceeds maximum size of {MAX_RULE_FILE_BYTES} bytes (1 MiB)",
            path.display()
        );
    }
    String::from_utf8(buf)
        .map_err(|err| anyhow::anyhow!("{}: rule file is not valid UTF-8: {err}", path.display()))
}

fn yaml_parse_options() -> Options {
    options! {
        budget: budget! {
            max_reader_input_bytes: Some(MAX_RULE_FILE_BYTES),
            max_depth: MAX_YAML_DEPTH,
            flow_nesting_limit: MAX_YAML_DEPTH,
            max_events: 200_000,
            max_nodes: 150_000,
            max_documents: 2,
            max_aliases: 200,
            max_anchors: 200,
            max_recorded_anchor_events: 10_000,
            max_recorded_anchor_bytes: 256 * 1024,
            max_total_scalar_bytes: 2 * MAX_RULE_FILE_BYTES,
            max_total_comment_bytes: MAX_RULE_FILE_BYTES,
            max_merge_keys: 0,
            enforce_alias_anchor_ratio: true,
            alias_anchor_min_aliases: 20,
            alias_anchor_ratio_multiplier: 5,
        },
        alias_limits: alias_limits! {
            max_total_replayed_events: 20_000,
            max_replay_stack_depth: 8,
            max_alias_expansions_per_anchor: 64,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::Error,
        emit_comments: false,
        strict_booleans: true,
        reject_unsupported_tags: true,
        reject_tagged_field_names: true,
        with_snippet: false,
    }
}

fn parse_rule_document(path: &Path, content: &str) -> anyhow::Result<Vec<(Location, RawRule)>> {
    let parsed: Spanned<Option<RawDoc>> = from_str_with_options(content, yaml_parse_options())
        .map_err(|err| format_yaml_error(path, &err))?;
    let doc_loc = parsed.referenced;
    Ok(match parsed.value {
        None => Vec::new(),
        Some(RawDoc::Single(rule)) => vec![(doc_loc, *rule)],
        Some(RawDoc::Many(rules)) => rules
            .into_iter()
            .map(|spanned| (spanned.referenced, spanned.value))
            .collect(),
    })
}

fn unwrap_yaml_error(mut err: &YamlError) -> &YamlError {
    loop {
        match err {
            YamlError::WithSnippet { error, .. } | YamlError::AliasError { error, .. } => {
                err = error;
            }
            _ => return err,
        }
    }
}

fn format_yaml_error(path: &Path, err: &YamlError) -> anyhow::Error {
    let loc = err.location();
    let msg = UserMessageFormatter.format_message(unwrap_yaml_error(err));
    format_loc_error(path, loc, &msg)
}

fn format_loc_error(path: &Path, loc: Option<Location>, msg: &str) -> anyhow::Error {
    let clean_msg = msg.replace(['\r', '\n'], " ");
    match loc.filter(|l| l.line() > 0 && l.column() > 0) {
        Some(loc) => anyhow::anyhow!(
            "{}:{}:{}: {clean_msg}",
            path.display(),
            loc.line(),
            loc.column()
        ),
        None => anyhow::anyhow!("{}: {clean_msg}", path.display()),
    }
}

enum RawDoc {
    Single(Box<RawRule>),
    Many(Vec<Spanned<RawRule>>),
}

impl<'de> Deserialize<'de> for RawDoc {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct DocVisitor;

        impl<'de> Visitor<'de> for DocVisitor {
            type Value = RawDoc;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML rule mapping or a sequence of rule mappings")
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                RawRuleVisitor
                    .visit_map(map)
                    .map(|rule| RawDoc::Single(Box::new(rule)))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut rules = Vec::new();
                while let Some(rule) = seq.next_element::<Spanned<RawRule>>()? {
                    rules.push(rule);
                }
                Ok(RawDoc::Many(rules))
            }
        }

        deserializer.deserialize_any(DocVisitor)
    }
}

#[derive(Default)]
struct RawRule {
    id: Option<Spanned<String>>,
    title: Option<Spanned<String>>,
    severity: Option<Spanned<String>>,
    attack: Option<Vec<Spanned<String>>>,
    kinds: Option<Vec<Spanned<String>>>,
    all: Option<Spanned<Vec<Spanned<RawCondition>>>>,
    any: Option<Spanned<Vec<Spanned<RawCondition>>>>,
    // Deferred so we can attach the key's exact source location (de::Error::custom drops it).
    error: Option<(Location, String)>,
}

struct RawRuleVisitor;

impl<'de> Visitor<'de> for RawRuleVisitor {
    type Value = RawRule;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a rule mapping")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut raw = RawRule::default();
        while let Some(key) = map.next_key::<Spanned<String>>()? {
            match key.value.as_str() {
                "id" => raw.id = Some(map.next_value()?),
                "title" => raw.title = Some(map.next_value()?),
                "severity" => raw.severity = Some(map.next_value()?),
                "attack" => raw.attack = Some(map.next_value()?),
                "kinds" => raw.kinds = Some(map.next_value()?),
                "all" => raw.all = Some(map.next_value()?),
                "any" => raw.any = Some(map.next_value()?),
                other => {
                    if raw.error.is_none() {
                        raw.error = Some((
                            key.referenced,
                            format!(
                                "unknown rule field {other:?} (expected {EXPECTED_RULE_FIELDS})"
                            ),
                        ));
                    }
                    let _ = map.next_value::<de::IgnoredAny>()?;
                }
            }
        }
        Ok(raw)
    }
}

impl<'de> Deserialize<'de> for RawRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_map(RawRuleVisitor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawOpKind {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
}

impl RawOpKind {
    fn from_key(key: &str) -> Option<Self> {
        match key {
            "equals" => Some(Self::Equals),
            "contains" => Some(Self::Contains),
            "starts_with" => Some(Self::StartsWith),
            "ends_with" => Some(Self::EndsWith),
            "regex" => Some(Self::Regex),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Equals => "equals",
            Self::Contains => "contains",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
            Self::Regex => "regex",
        }
    }
}

#[derive(Default)]
struct RawCondition {
    field: Option<Spanned<String>>,
    case_insensitive: Option<bool>,
    operator: Option<(RawOpKind, Spanned<String>)>,
    error: Option<(Location, String)>,
}

impl<'de> Deserialize<'de> for RawCondition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ConditionVisitor;

        impl<'de> Visitor<'de> for ConditionVisitor {
            type Value = RawCondition;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a condition mapping")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut raw = RawCondition::default();
                while let Some(key) = map.next_key::<Spanned<String>>()? {
                    match key.value.as_str() {
                        "field" => raw.field = Some(map.next_value()?),
                        "case_insensitive" => raw.case_insensitive = Some(map.next_value()?),
                        other => {
                            let Some(op) = RawOpKind::from_key(other) else {
                                if raw.error.is_none() {
                                    let msg = if raw.operator.is_none() {
                                        format!(
                                            "unknown operator {other:?} (expected {EXPECTED_OPERATORS})"
                                        )
                                    } else {
                                        format!(
                                            "unknown condition field {other:?} (expected field, case_insensitive or {EXPECTED_OPERATORS})"
                                        )
                                    };
                                    raw.error = Some((key.referenced, msg));
                                }
                                let _ = map.next_value::<de::IgnoredAny>()?;
                                continue;
                            };
                            if let Some((prev, _)) = &raw.operator {
                                if raw.error.is_none() {
                                    raw.error = Some((
                                        key.referenced,
                                        format!(
                                            "condition has multiple operators ({other:?} conflicts with {:?})",
                                            prev.as_str()
                                        ),
                                    ));
                                }
                                let _ = map.next_value::<de::IgnoredAny>()?;
                                continue;
                            }
                            raw.operator = Some((op, map.next_value()?));
                        }
                    }
                }
                Ok(raw)
            }
        }

        deserializer.deserialize_map(ConditionVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldTarget {
    Host,
    User,
    SrcIp,
    Process,
    ParentProcess,
    CommandLine,
    Target,
    Channel,
    Provider,
    Summary,
    LogonId,
    EventId,
    LogonType,
    Pid,
    Ppid,
    Source,
    Kind,
    Details(String),
}

impl FieldTarget {
    fn parse(name: &str) -> Result<Self, String> {
        match name {
            "host" => Ok(Self::Host),
            "user" => Ok(Self::User),
            "src_ip" => Ok(Self::SrcIp),
            "process" => Ok(Self::Process),
            "parent_process" => Ok(Self::ParentProcess),
            "command_line" => Ok(Self::CommandLine),
            "target" => Ok(Self::Target),
            "channel" => Ok(Self::Channel),
            "provider" => Ok(Self::Provider),
            "summary" => Ok(Self::Summary),
            "logon_id" => Ok(Self::LogonId),
            "event_id" => Ok(Self::EventId),
            "logon_type" => Ok(Self::LogonType),
            "pid" => Ok(Self::Pid),
            "ppid" => Ok(Self::Ppid),
            "source" => Ok(Self::Source),
            "kind" => Ok(Self::Kind),
            _ => match name.strip_prefix("details.") {
                Some(key) if !key.is_empty() => Ok(Self::Details(key.to_string())),
                Some(_) => Err("empty key after \"details.\"".to_string()),
                None => Err(format!("unknown field {name:?}")),
            },
        }
    }

    fn extract<'a>(&self, event: &'a TimelineEvent) -> Option<Cow<'a, str>> {
        match self {
            Self::Host => Some(Cow::Borrowed(event.host.as_str())),
            Self::User => event.user.as_deref().map(Cow::Borrowed),
            Self::SrcIp => event.src_ip.as_deref().map(Cow::Borrowed),
            Self::Process => event.process.as_deref().map(Cow::Borrowed),
            Self::ParentProcess => event.parent_process.as_deref().map(Cow::Borrowed),
            Self::CommandLine => event.command_line.as_deref().map(Cow::Borrowed),
            Self::Target => event.target.as_deref().map(Cow::Borrowed),
            Self::Channel => event.channel.as_deref().map(Cow::Borrowed),
            Self::Provider => event.provider.as_deref().map(Cow::Borrowed),
            Self::Summary => Some(Cow::Borrowed(event.summary.as_str())),
            Self::LogonId => event.logon_id.as_deref().map(Cow::Borrowed),
            Self::EventId => event.event_id.map(|v| Cow::Owned(v.to_string())),
            Self::LogonType => event.logon_type.map(|v| Cow::Owned(v.to_string())),
            Self::Pid => event.pid.map(|v| Cow::Owned(v.to_string())),
            Self::Ppid => event.ppid.map(|v| Cow::Owned(v.to_string())),
            Self::Source => Some(Cow::Borrowed(event.source.as_str())),
            Self::Kind => Some(Cow::Borrowed(event.kind.as_str())),
            Self::Details(key) => event.details.get(key).map(|value| match value {
                serde_json::Value::String(s) => Cow::Borrowed(s.as_str()),
                other => Cow::Owned(other.to_string()),
            }),
        }
    }
}

#[derive(Debug, Clone)]
enum TitlePart {
    Literal(String),
    Field(FieldTarget),
}

#[derive(Debug)]
enum MatchOp {
    Equals(String),
    EqualsFold { exact: String, lower: String },
    Contains(String),
    ContainsFold { exact: String, lower: String },
    StartsWith(String),
    StartsWithFold { exact: String, lower: String },
    EndsWith(String),
    EndsWithFold { exact: String, lower: String },
    Regex(Regex),
}

impl MatchOp {
    fn matches(&self, haystack: &str) -> bool {
        match self {
            Self::Equals(needle) => haystack == needle,
            Self::EqualsFold { exact, lower } => {
                if haystack.is_ascii() && exact.is_ascii() {
                    haystack.eq_ignore_ascii_case(exact)
                } else {
                    haystack.to_lowercase() == *lower
                }
            }
            Self::Contains(needle) => haystack.contains(needle),
            Self::ContainsFold { exact, lower } => {
                if exact.is_empty() {
                    return true;
                }
                if haystack.is_ascii() && exact.is_ascii() {
                    haystack
                        .as_bytes()
                        .windows(exact.len())
                        .any(|win| win.eq_ignore_ascii_case(exact.as_bytes()))
                } else {
                    haystack.to_lowercase().contains(lower)
                }
            }
            Self::StartsWith(needle) => haystack.starts_with(needle),
            Self::StartsWithFold { exact, lower } => {
                if haystack.is_ascii() && exact.is_ascii() {
                    haystack
                        .get(..exact.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(exact))
                } else {
                    haystack.to_lowercase().starts_with(lower)
                }
            }
            Self::EndsWith(needle) => haystack.ends_with(needle),
            Self::EndsWithFold { exact, lower } => {
                if haystack.is_ascii() && exact.is_ascii() {
                    haystack
                        .len()
                        .checked_sub(exact.len())
                        .and_then(|start| haystack.get(start..))
                        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(exact))
                } else {
                    haystack.to_lowercase().ends_with(lower)
                }
            }
            Self::Regex(re) => re.is_match(haystack),
        }
    }
}

#[derive(Debug)]
struct Condition {
    field: FieldTarget,
    op: MatchOp,
}

impl Condition {
    fn matches(&self, event: &TimelineEvent) -> bool {
        self.field
            .extract(event)
            .is_some_and(|value| self.op.matches(value.as_ref()))
    }
}

#[derive(Debug)]
struct YamlRule {
    id: String,
    title_parts: Vec<TitlePart>,
    severity: Severity,
    attack: Vec<String>,
    kinds: Vec<EventKind>,
    all: Vec<Condition>,
    any: Vec<Condition>,
}

impl YamlRule {
    fn matches(&self, event: &TimelineEvent) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&event.kind) {
            return false;
        }
        if !self.all.iter().all(|cond| cond.matches(event)) {
            return false;
        }
        if !self.any.is_empty() && !self.any.iter().any(|cond| cond.matches(event)) {
            return false;
        }
        true
    }

    fn render_title(&self, event: &TimelineEvent) -> String {
        let mut out = String::new();
        for part in &self.title_parts {
            match part {
                TitlePart::Literal(lit) => out.push_str(lit),
                TitlePart::Field(field) => match field.extract(event) {
                    None => out.push('-'),
                    Some(val) => {
                        out.extend(
                            val.chars()
                                .take(MAX_PLACEHOLDER_VALUE_CHARS)
                                .map(sanitize_log_char),
                        );
                    }
                },
            }
        }
        out
    }
}

impl Rule for YamlRule {
    fn id(&self) -> &str {
        &self.id
    }

    fn apply(&self, events: &mut [TimelineEvent]) {
        for event in events {
            if !self.matches(event) {
                continue;
            }
            event.flags.push(Flag {
                rule: Cow::Owned(self.id.clone()),
                severity: self.severity,
                reason: self.render_title(event),
                related: Vec::new(),
                attack: self.attack.iter().cloned().map(Cow::Owned).collect(),
            });
        }
    }
}

fn sanitize_log_char(c: char) -> char {
    if c.is_control() { ' ' } else { c }
}

fn compile_rule(
    path: &Path,
    rule_loc: Location,
    raw: RawRule,
    builtin_ids: &HashSet<&str>,
    seen_ids: &mut HashSet<String>,
) -> anyhow::Result<YamlRule> {
    if let Some((loc, msg)) = raw.error {
        return Err(format_loc_error(path, Some(loc), &msg));
    }
    let id = raw
        .id
        .ok_or_else(|| format_loc_error(path, Some(rule_loc), "missing required field \"id\""))?;
    if !is_valid_rule_id(&id.value) {
        return Err(format_loc_error(
            path,
            Some(id.referenced),
            &format!(
                "invalid rule id {:?} (must be non-empty [a-z0-9_]+)",
                id.value
            ),
        ));
    }
    if builtin_ids.contains(id.value.as_str()) {
        return Err(format_loc_error(
            path,
            Some(id.referenced),
            &format!("rule id {:?} conflicts with a built-in rule", id.value),
        ));
    }
    if seen_ids.contains(&id.value) {
        return Err(format_loc_error(
            path,
            Some(id.referenced),
            &format!("duplicate rule id {:?}", id.value),
        ));
    }

    let title = raw.title.ok_or_else(|| {
        format_loc_error(path, Some(rule_loc), "missing required field \"title\"")
    })?;
    let title_parts = parse_title(&title.value)
        .map_err(|msg| format_loc_error(path, Some(title.referenced), &msg))?;

    let severity_spanned = raw.severity.ok_or_else(|| {
        format_loc_error(path, Some(rule_loc), "missing required field \"severity\"")
    })?;
    let severity = parse_severity(&severity_spanned.value).ok_or_else(|| {
        format_loc_error(
            path,
            Some(severity_spanned.referenced),
            &format!(
                "invalid severity {:?} (expected low, medium or high)",
                severity_spanned.value
            ),
        )
    })?;

    let mut attack = Vec::new();
    if let Some(raw_attack) = raw.attack {
        for item in raw_attack {
            if !is_valid_attack_id(&item.value) {
                return Err(format_loc_error(
                    path,
                    Some(item.referenced),
                    &format!(
                        "invalid ATT&CK technique {:?} (expected T followed by 4 digits and optional .3 digits)",
                        item.value
                    ),
                ));
            }
            attack.push(item.value);
        }
    }

    let mut kinds = Vec::new();
    if let Some(raw_kinds) = raw.kinds {
        for item in raw_kinds {
            let kind = item.value.parse::<EventKind>().map_err(|_| {
                format_loc_error(
                    path,
                    Some(item.referenced),
                    &format!("unknown event kind {:?}", item.value),
                )
            })?;
            kinds.push(kind);
        }
    }

    if raw.all.is_none() && raw.any.is_none() {
        return Err(format_loc_error(
            path,
            Some(rule_loc),
            "rule must specify at least one of \"all\" or \"any\"",
        ));
    }

    let all = compile_condition_list(path, "all", raw.all)?;
    let any = compile_condition_list(path, "any", raw.any)?;

    seen_ids.insert(id.value.clone());

    Ok(YamlRule {
        id: id.value,
        title_parts,
        severity,
        attack,
        kinds,
        all,
        any,
    })
}

fn compile_condition_list(
    path: &Path,
    key: &str,
    list: Option<Spanned<Vec<Spanned<RawCondition>>>>,
) -> anyhow::Result<Vec<Condition>> {
    let Some(spanned_list) = list else {
        return Ok(Vec::new());
    };
    if spanned_list.value.is_empty() {
        return Err(format_loc_error(
            path,
            Some(spanned_list.referenced),
            &format!("{key:?} condition list cannot be empty"),
        ));
    }
    let mut compiled = Vec::with_capacity(spanned_list.value.len());
    for item in spanned_list.value {
        compiled.push(compile_condition(path, item.referenced, item.value)?);
    }
    Ok(compiled)
}

fn compile_condition(
    path: &Path,
    cond_loc: Location,
    raw: RawCondition,
) -> anyhow::Result<Condition> {
    if let Some((loc, msg)) = raw.error {
        return Err(format_loc_error(path, Some(loc), &msg));
    }
    let field_spanned = raw.field.ok_or_else(|| {
        format_loc_error(
            path,
            Some(cond_loc),
            "condition missing required field \"field\"",
        )
    })?;
    let field = FieldTarget::parse(&field_spanned.value)
        .map_err(|msg| format_loc_error(path, Some(field_spanned.referenced), &msg))?;

    let (op_kind, op_val) = raw.operator.ok_or_else(|| {
        format_loc_error(
            path,
            Some(cond_loc),
            &format!("condition missing operator (expected {EXPECTED_OPERATORS})"),
        )
    })?;

    let case_insensitive = raw.case_insensitive.unwrap_or(false);
    let op = compile_operator(path, op_kind, op_val, case_insensitive)?;
    Ok(Condition { field, op })
}

fn compile_operator(
    path: &Path,
    op_kind: RawOpKind,
    val: Spanned<String>,
    case_insensitive: bool,
) -> anyhow::Result<MatchOp> {
    let loc = val.referenced;
    let text = val.value;
    match op_kind {
        RawOpKind::Regex => {
            let re = RegexBuilder::new(&text)
                .size_limit(MAX_REGEX_BYTES)
                .case_insensitive(case_insensitive)
                .build()
                .map_err(|err| {
                    format_loc_error(path, Some(loc), &format!("invalid regex {text:?}: {err}"))
                })?;
            Ok(MatchOp::Regex(re))
        }
        RawOpKind::Equals if case_insensitive => {
            let lower = text.to_lowercase();
            Ok(MatchOp::EqualsFold { exact: text, lower })
        }
        RawOpKind::Equals => Ok(MatchOp::Equals(text)),
        RawOpKind::Contains if case_insensitive => {
            let lower = text.to_lowercase();
            Ok(MatchOp::ContainsFold { exact: text, lower })
        }
        RawOpKind::Contains => Ok(MatchOp::Contains(text)),
        RawOpKind::StartsWith if case_insensitive => {
            let lower = text.to_lowercase();
            Ok(MatchOp::StartsWithFold { exact: text, lower })
        }
        RawOpKind::StartsWith => Ok(MatchOp::StartsWith(text)),
        RawOpKind::EndsWith if case_insensitive => {
            let lower = text.to_lowercase();
            Ok(MatchOp::EndsWithFold { exact: text, lower })
        }
        RawOpKind::EndsWith => Ok(MatchOp::EndsWith(text)),
    }
}

fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        _ => None,
    }
}

fn is_valid_attack_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let valid_main =
        bytes.len() >= 5 && bytes[0] == b'T' && bytes[1..5].iter().all(u8::is_ascii_digit);
    if !valid_main {
        return false;
    }
    match bytes.len() {
        5 => true,
        9 => bytes[5] == b'.' && bytes[6..9].iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

fn parse_title(title: &str) -> Result<Vec<TitlePart>, String> {
    if title.trim().is_empty() {
        return Err("rule title must not be empty".to_string());
    }
    let mut parts = Vec::new();
    let mut rest = title;

    while let Some(brace_pos) = rest.find(['{', '}']) {
        let ch = rest[brace_pos..].chars().next();
        if ch == Some('}') {
            return Err("unmatched '}' in title".to_string());
        }
        if brace_pos > 0 {
            parts.push(TitlePart::Literal(rest[..brace_pos].to_string()));
        }
        let after_open = &rest[brace_pos + 1..];
        let Some(end_pos) = after_open.find(['{', '}']) else {
            return Err("unclosed '{' placeholder in title".to_string());
        };
        if after_open[end_pos..].starts_with('{') {
            return Err("nested '{' inside placeholder in title".to_string());
        }
        let name = &after_open[..end_pos];
        if name.is_empty() {
            return Err("empty '{}' placeholder in title".to_string());
        }
        let field = FieldTarget::parse(name)
            .map_err(|err| format!("invalid placeholder {{{name}}} in title: {err}"))?;
        parts.push(TitlePart::Field(field));
        rest = &after_open[end_pos + 1..];
    }

    if !rest.is_empty() {
        parts.push(TitlePart::Literal(rest.to_string()));
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn load_rules_missing_dir_errors_naming_dir() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let err = load_rules(&missing).err().expect("missing dir should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("does-not-exist"),
            "error should name the missing dir, got: {msg}"
        );
    }

    #[test]
    fn load_rules_file_instead_of_dir_errors_naming_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rule.yml");
        fs::write(&file, "id: test\n").unwrap();
        let err = load_rules(&file).err().expect("file path should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("rule.yml"),
            "error should name the path, got: {msg}"
        );
    }

    #[test]
    fn load_rules_empty_dir_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let rules = load_rules(dir.path()).unwrap();
        assert!(rules.is_empty());
    }

    #[test]
    fn list_rule_files_sorts_yaml_files_and_skips_other_entries() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("z.yaml"), "").unwrap();
        fs::write(dir.path().join("a.yml"), "").unwrap();
        fs::write(dir.path().join("m.YAML"), "").unwrap();
        fs::write(dir.path().join("notes.txt"), "").unwrap();
        let sub = dir.path().join("nested.yml");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("inner.yml"), "").unwrap();

        let files = list_rule_files(dir.path()).unwrap();
        let names: Vec<PathBuf> = files
            .iter()
            .filter_map(|p| p.file_name().map(PathBuf::from))
            .collect();
        assert_eq!(
            names,
            vec![
                PathBuf::from("a.yml"),
                PathBuf::from("m.YAML"),
                PathBuf::from("z.yaml"),
            ]
        );
        assert!(load_rules(dir.path()).unwrap().is_empty());
    }

    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use crate::model::SourceKind;

    fn sample_event() -> TimelineEvent {
        let mut details = BTreeMap::new();
        details.insert("logon_process".to_string(), serde_json::json!("NtLmSsp"));
        details.insert("attempts".to_string(), serde_json::json!(3));
        details.insert("elevated".to_string(), serde_json::json!(true));
        details.insert("tags".to_string(), serde_json::json!(["alpha", "beta"]));

        let mut ev = TimelineEvent::new(
            "2026-01-01T00:00:00Z".parse().expect("valid timestamp"),
            "WS01",
            SourceKind::Evtx,
            EventKind::ProcessCreate,
            "Security.evtx",
        );
        ev.summary = "cmd.exe spawned by explorer.exe".to_string();
        ev.user = Some("CORP\\alice".to_string());
        ev.src_ip = Some("10.0.0.42".to_string());
        ev.event_id = Some(4688);
        ev.channel = Some("Security".to_string());
        ev.provider = Some("Microsoft-Windows-Security-Auditing".to_string());
        ev.process = Some("C:\\Windows\\System32\\cmd.exe".to_string());
        ev.parent_process = Some("C:\\Windows\\explorer.exe".to_string());
        ev.pid = Some(1234);
        ev.ppid = Some(567);
        ev.command_line = Some("cmd.exe /c whoami /all".to_string());
        ev.target = Some("C:\\Temp\\out.txt".to_string());
        ev.logon_id = Some("0x3e7".to_string());
        ev.logon_type = Some(2);
        ev.record_id = Some(99);
        ev.details = details;
        ev
    }

    fn write_yaml(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write yaml");
        path
    }

    fn load_single_error(name: &str, body: &str, builtins: &[&str]) -> String {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(tmp.path(), name, body);
        let err = match load_rules_with_builtin_ids(tmp.path(), builtins) {
            Ok(_) => panic!("expected error for {name}"),
            Err(e) => e,
        };
        err.to_string()
    }

    #[test]
    fn loads_single_and_sequence_rules_and_skips_empty_doc() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(tmp.path(), "00_empty.yml", "# just a comment\n");
        write_yaml(
            tmp.path(),
            "01_single.yml",
            r"
id: win_whoami
title: whoami run by {user}
severity: medium
attack: [T1033, T1059.003]
kinds: [process_create]
all:
  - field: command_line
    contains: whoami
",
        );
        write_yaml(
            tmp.path(),
            "02_multi.yaml",
            r"
- id: first_seq_rule
  title: first in sequence
  severity: low
  any:
    - field: host
      equals: WS01
- id: second_seq_rule
  title: second in sequence
  severity: high
  kinds: []
  all:
    - field: user
      contains: alice
",
        );

        let rules = load_rules_with_builtin_ids(tmp.path(), &["builtin_one"])
            .expect("valid rules should load");
        let ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
        assert_eq!(ids, vec!["win_whoami", "first_seq_rule", "second_seq_rule"]);

        let mut events = vec![sample_event()];
        for rule in &rules {
            rule.apply(&mut events);
        }
        assert_eq!(events[0].flags.len(), 3);
        assert_eq!(events[0].flags[0].rule, "win_whoami");
        assert_eq!(events[0].flags[0].severity, Severity::Medium);
        assert_eq!(events[0].flags[0].reason, "whoami run by CORP\\alice");
        assert_eq!(events[0].flags[0].attack, vec!["T1033", "T1059.003"]);
        assert_eq!(events[0].flags[2].severity, Severity::High);
    }

    #[test]
    fn supports_all_operators_and_case_insensitivity() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(
            tmp.path(),
            "ops.yml",
            r#"
- id: op_equals_ci
  title: equals ci
  severity: low
  all:
    - field: details.logon_process
      equals: ntlmssp
      case_insensitive: true
- id: op_equals_cs_miss
  title: equals cs miss
  severity: low
  all:
    - field: details.logon_process
      equals: ntlmssp
- id: op_contains
  title: contains
  severity: low
  all:
    - field: command_line
      contains: WHOAMI
      case_insensitive: true
- id: op_starts_with
  title: starts_with
  severity: low
  all:
    - field: process
      starts_with: c:\windows\system32
      case_insensitive: true
- id: op_ends_with
  title: ends_with
  severity: low
  all:
    - field: target
      ends_with: out.txt
- id: op_regex
  title: regex
  severity: low
  all:
    - field: command_line
      regex: ^cmd\.exe\s+/c\s+WHOAMI
      case_insensitive: true
"#,
        );

        let rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load ops");
        let mut events = vec![sample_event()];
        for rule in &rules {
            rule.apply(&mut events);
        }
        let flagged: Vec<&str> = events[0].flags.iter().map(|f| f.rule.as_ref()).collect();
        assert_eq!(
            flagged,
            vec![
                "op_equals_ci",
                "op_contains",
                "op_starts_with",
                "op_ends_with",
                "op_regex",
            ]
        );

        write_yaml(
            tmp.path(),
            "ops_extra.yml",
            r#"
- id: op_contains_cs_miss
  title: contains cs miss
  severity: low
  all:
    - field: command_line
      contains: WHOAMI
- id: op_starts_cs_miss
  title: starts cs miss
  severity: low
  all:
    - field: process
      starts_with: c:\windows
- id: op_ends_cs_miss
  title: ends cs miss
  severity: low
  all:
    - field: target
      ends_with: OUT.TXT
- id: op_regex_cs_miss
  title: regex cs miss
  severity: low
  all:
    - field: command_line
      regex: ^CMD\.EXE
- id: op_unicode_ci
  title: unicode ci
  severity: low
  all:
    - field: details.greeting
      equals: cafÉ
      case_insensitive: true
    - field: details.greeting
      contains: FÉ
      case_insensitive: true
    - field: details.greeting
      starts_with: CAFé
      case_insensitive: true
    - field: details.greeting
      ends_with: É
      case_insensitive: true
    - field: details.greeting
      regex: ^CAFÉ$
      case_insensitive: true
"#,
        );
        let extra_rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load extra ops");
        let mut ev2 = sample_event();
        ev2.details
            .insert("greeting".to_string(), serde_json::json!("Café"));
        for rule in &extra_rules {
            rule.apply(std::slice::from_mut(&mut ev2));
        }
        let flagged2: Vec<&str> = ev2.flags.iter().map(|f| f.rule.as_ref()).collect();
        assert!(flagged2.contains(&"op_unicode_ci"));
        assert!(!flagged2.contains(&"op_contains_cs_miss"));
        assert!(!flagged2.contains(&"op_starts_cs_miss"));
        assert!(!flagged2.contains(&"op_ends_cs_miss"));
        assert!(!flagged2.contains(&"op_regex_cs_miss"));
    }

    #[test]
    fn matches_all_event_fields_and_details_types() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(
            tmp.path(),
            "fields.yml",
            r#"
- id: all_builtin_fields
  title: all builtin fields
  severity: medium
  all:
    - field: host
      equals: WS01
    - field: user
      equals: CORP\alice
    - field: src_ip
      equals: 10.0.0.42
    - field: process
      ends_with: \cmd.exe
    - field: parent_process
      ends_with: \explorer.exe
    - field: command_line
      contains: /all
    - field: target
      contains: out.txt
    - field: channel
      equals: Security
    - field: provider
      starts_with: Microsoft-Windows
    - field: summary
      contains: spawned
    - field: logon_id
      equals: "0x3e7"
    - field: event_id
      equals: "4688"
    - field: logon_type
      equals: "2"
    - field: pid
      equals: "1234"
    - field: ppid
      equals: "567"
    - field: source
      equals: evtx
    - field: kind
      equals: process_create
    - field: details.attempts
      equals: "3"
    - field: details.elevated
      equals: "true"
    - field: details.tags
      contains: alpha
- id: missing_field_false
  title: missing
  severity: low
  all:
    - field: details.nonexistent
      equals: ""
"#,
        );

        let rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load fields");
        let mut events = vec![sample_event()];
        for rule in &rules {
            rule.apply(&mut events);
        }
        assert_eq!(events[0].flags.len(), 1);
        assert_eq!(events[0].flags[0].rule, "all_builtin_fields");
    }

    #[test]
    fn enforces_all_and_any_kinds_and_single_flag_per_rule() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(
            tmp.path(),
            "combo.yml",
            r"
id: combo_rule
title: matched {host} {details.logon_process} {details.missing}
severity: high
kinds: [process_create, logon_success]
all:
  - field: target
    ends_with: out.txt
any:
  - field: user
    equals: nobody
  - field: command_line
    contains: whoami
",
        );

        let rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load combo");
        let ev_match = sample_event();
        let mut ev_wrong_kind = sample_event();
        ev_wrong_kind.kind = EventKind::NetworkConnect;
        let mut ev_miss_all = sample_event();
        ev_miss_all.target = None;
        let mut ev_miss_any = sample_event();
        ev_miss_any.command_line = Some("cmd.exe /c dir".to_string());

        let mut events = vec![ev_match, ev_wrong_kind, ev_miss_all, ev_miss_any];
        rules[0].apply(&mut events);

        assert_eq!(events[0].flags.len(), 1);
        assert_eq!(events[0].flags[0].reason, "matched WS01 NtLmSsp -");
        assert!(events[1].flags.is_empty());
        assert!(events[2].flags.is_empty());
        assert!(events[3].flags.is_empty());

        write_yaml(
            tmp.path(),
            "any_only.yml",
            r"
id: any_only_rule
title: matched {host}
severity: low
any:
  - field: host
    equals: WS01
  - field: command_line
    contains: whoami
",
        );
        let all_rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load any_only");
        let any_rule = all_rules
            .iter()
            .find(|r| r.id() == "any_only_rule")
            .unwrap();
        let mut single = vec![sample_event()];
        any_rule.apply(&mut single);
        assert_eq!(single[0].flags.len(), 1);
    }

    #[test]
    fn placeholder_truncates_sanitizes_and_is_single_pass() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(
            tmp.path(),
            "title.yml",
            r"
id: title_sanitize
title: cmd={command_line} missing={target}
severity: low
all:
  - field: host
    equals: WS01
",
        );

        let rules = load_rules_with_builtin_ids(tmp.path(), &[]).expect("load title rule");
        let mut ev = sample_event();
        ev.target = None;
        // Inject `{target}` and control chars plus multi-byte UTF-8 exceeding 200 chars.
        let mut injected = String::from("{target}\n\t\r\x1b");
        for _ in 0..220 {
            injected.push('\u{00e9}');
        }
        ev.command_line = Some(injected);

        let mut events = vec![ev];
        rules[0].apply(&mut events);

        let reason = &events[0].flags[0].reason;
        assert!(reason.starts_with("cmd={target}    "));
        assert!(reason.ends_with(" missing=-"));
        assert!(!reason.contains(['\n', '\t', '\r', '\x1b']));
        let cmd_part = reason
            .strip_prefix("cmd=")
            .and_then(|s| s.strip_suffix(" missing=-"))
            .expect("expected wrapper text");
        assert_eq!(cmd_part.chars().count(), 200);
    }

    #[test]
    fn error_reports_file_line_and_column_for_unknown_operator_and_fields() {
        let yaml = "id: bad_op\ntitle: bad\nseverity: low\nall:\n  - field: command_line\n    containz: whoami\n";
        let msg = load_single_error("bad.yml", yaml, &[]);
        assert!(msg.contains("bad.yml:6:5:"), "got: {msg}");
        assert!(
            msg.contains("unknown operator \"containz\" (expected equals, contains, starts_with, ends_with or regex)"),
            "got: {msg}"
        );

        let extra_rule_field = "id: bad_key\ntitle: bad\nseverity: low\nextra: 1\nall:\n  - field: host\n    equals: a\n";
        let msg = load_single_error("extra.yml", extra_rule_field, &[]);
        assert!(msg.contains("extra.yml:4:1:"), "got: {msg}");
        assert!(msg.contains("unknown rule field \"extra\""), "got: {msg}");

        let multi_op = "id: multi\ntitle: bad\nseverity: low\nall:\n  - field: host\n    equals: a\n    contains: b\n";
        let msg = load_single_error("multi.yml", multi_op, &[]);
        assert!(msg.contains("multi.yml:7:5:"), "got: {msg}");
        assert!(msg.contains("multiple operators"), "got: {msg}");

        let extra_cond = "id: cond\ntitle: bad\nseverity: low\nall:\n  - field: host\n    equals: a\n    extra: b\n";
        let msg = load_single_error("cond.yml", extra_cond, &[]);
        assert!(msg.contains("cond.yml:7:5:"), "got: {msg}");
        assert!(
            msg.contains("unknown condition field \"extra\""),
            "got: {msg}"
        );
    }

    #[test]
    fn rejects_invalid_rule_fields_and_values_with_context() {
        let cases: &[(&str, &str)] = &[
            (
                "id: Bad-Id\ntitle: t\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "[a-z0-9_]+",
            ),
            (
                "title: t\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "id",
            ),
            (
                "id: ok\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "title",
            ),
            (
                "id: ok\ntitle: \"   \"\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "title",
            ),
            (
                "id: ok\ntitle: \"bad {bogus}\"\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "unknown field",
            ),
            (
                "id: ok\ntitle: \"bad {}\"\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "empty '{}'",
            ),
            (
                "id: ok\ntitle: \"bad {unclosed\"\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "unclosed",
            ),
            (
                "id: ok\ntitle: \"bad stray}\"\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "unmatched '}'",
            ),
            (
                "id: ok\ntitle: t\nseverity: critical\nall:\n  - field: host\n    equals: a\n",
                "severity",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nattack: [T1059.1]\nall:\n  - field: host\n    equals: a\n",
                "technique",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nattack: [t1059]\nall:\n  - field: host\n    equals: a\n",
                "technique",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nattack: [T105]\nall:\n  - field: host\n    equals: a\n",
                "technique",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nkinds: [no_such_kind]\nall:\n  - field: host\n    equals: a\n",
                "kind",
            ),
            ("id: ok\ntitle: t\nseverity: low\n", "at least one of"),
            (
                "id: ok\ntitle: t\nseverity: low\nall: []\n",
                "cannot be empty",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nany: []\n",
                "cannot be empty",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nextra: 1\nall:\n  - field: host\n    equals: a\n",
                "unknown rule field",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - equals: a\n",
                "missing required field \"field\"",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: nope\n    equals: a\n",
                "unknown field",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: details.\n    equals: a\n",
                "details.",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n",
                "missing operator",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    equals: a\n    contains: b\n",
                "multiple operators",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    equals: a\n    case_insensitive: yes\n",
                "boolean",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    equals: [1, 2]\n",
                "string",
            ),
            (
                "id: ok\ntitle: !custom t\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "tag",
            ),
            ("\"just a string\"\n", "mapping"),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    regex: \"[unclosed\"\n",
                "invalid regex",
            ),
            (
                "id: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    regex: \"a{50000}\"\n",
                "invalid regex",
            ),
            (
                "id: ok\nid: ok\ntitle: t\nseverity: low\nall:\n  - field: host\n    equals: a\n",
                "duplicate",
            ),
        ];

        for (yaml, needle) in cases {
            let msg = load_single_error("case.yml", yaml, &[]);
            assert!(msg.contains("case.yml:"), "missing filename in: {msg}");
            assert!(
                msg.to_ascii_lowercase()
                    .contains(&needle.to_ascii_lowercase()),
                "expected {needle:?} in: {msg}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_and_builtin_ids_across_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_yaml(
            tmp.path(),
            "a.yml",
            "id: shared_id\ntitle: a\nseverity: low\nall:\n  - field: host\n    equals: x\n",
        );
        write_yaml(
            tmp.path(),
            "b.yml",
            "id: shared_id\ntitle: b\nseverity: low\nall:\n  - field: host\n    equals: x\n",
        );
        let err = match load_rules_with_builtin_ids(tmp.path(), &[]) {
            Ok(_) => panic!("expected duplicate id error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("b.yml:"), "got: {err}");
        assert!(
            err.contains("duplicate rule id \"shared_id\""),
            "got: {err}"
        );

        let msg = load_single_error(
            "builtin.yml",
            "id: encoded_powershell\ntitle: a\nseverity: low\nall:\n  - field: host\n    equals: x\n",
            &["encoded_powershell"],
        );
        assert!(msg.contains("builtin.yml:"), "got: {msg}");
        assert!(msg.contains("conflicts with a built-in rule"), "got: {msg}");

        // Also verify `load_rules` itself checks against `default_rules`.
        let builtin_dir = tempfile::tempdir().expect("tempdir");
        write_yaml(
            builtin_dir.path(),
            "collide.yml",
            "id: log_cleared\ntitle: a\nseverity: low\nall:\n  - field: host\n    equals: x\n",
        );
        let err = match load_rules(builtin_dir.path()) {
            Ok(_) => panic!("expected default_rules collision error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("collide.yml:1:5:"), "got: {err}");
        assert!(err.contains("conflicts with a built-in rule"), "got: {err}");
    }

    #[test]
    fn rejects_oversized_file_invalid_utf8_and_too_many_rules() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let big = vec![b'a'; MAX_RULE_FILE_BYTES + 1];
        std::fs::write(tmp.path().join("big.yml"), big).expect("write big");
        let err = match load_rules_with_builtin_ids(tmp.path(), &[]) {
            Ok(_) => panic!("expected size error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("big.yml"), "got: {err}");
        assert!(err.contains("1 MiB"), "got: {err}");

        let bad_utf8_dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(bad_utf8_dir.path().join("bad_utf8.yml"), [0xff, 0xfe, 0xfd])
            .expect("write bad utf8");
        let err = match load_rules_with_builtin_ids(bad_utf8_dir.path(), &[]) {
            Ok(_) => panic!("expected utf8 error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("bad_utf8.yml"), "got: {err}");

        let many_dir = tempfile::tempdir().expect("tempdir");
        let mut seq = String::new();
        for i in 0..=MAX_TOTAL_RULES {
            seq.push_str(&format!(
                "- id: rule_{i}\n  title: r\n  severity: low\n  all:\n    - field: host\n      equals: x\n"
            ));
        }
        write_yaml(many_dir.path(), "many.yml", &seq);
        let err = match load_rules_with_builtin_ids(many_dir.path(), &[]) {
            Ok(_) => panic!("expected max rules error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("many.yml:"), "got: {err}");
        assert!(err.contains("too many rules"), "got: {err}");
    }

    #[test]
    fn rejects_hostile_yaml_quickly() {
        // Deep nesting.
        let mut deep = String::new();
        for i in 0..150 {
            for _ in 0..i {
                deep.push(' ');
            }
            deep.push_str("a:\n");
        }
        let start = Instant::now();
        let err = load_single_error("deep.yml", &deep, &[]);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.contains("deep.yml:"), "got: {err}");

        // Deep flow nesting.
        let deep_flow = format!("{}{}", "[".repeat(40), "]".repeat(40));
        let start = Instant::now();
        let err = load_single_error("deep_flow.yml", &deep_flow, &[]);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.contains("deep_flow.yml:"), "got: {err}");

        // Alias bomb (billion laughs style).
        let bomb = "\
a0: &a0 \"lol\"
a1: &a1 [*a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0]
a2: &a2 [*a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1]
a3: &a3 [*a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2]
a4: &a4 [*a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3]
a5: &a5 [*a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4]
a6: &a6 [*a5, *a5, *a5, *a5, *a5, *a5, *a5, *a5, *a5]
id: bomb
title: bomb
severity: low
all:
  - field: host
    equals: x
";
        let start = Instant::now();
        let err = load_single_error("bomb.yml", bomb, &[]);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.contains("bomb.yml:"), "got: {err}");

        // Alias fan-out inside valid rule fields.
        let mut valid_shape_bomb = String::from(
            "id: fanout\ntitle: t\nseverity: low\nall:\n  - &c\n    field: host\n    equals: x\n",
        );
        for _ in 0..80 {
            valid_shape_bomb.push_str("  - *c\n");
        }
        let start = Instant::now();
        let err = load_single_error("fanout.yml", &valid_shape_bomb, &[]);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(err.contains("fanout.yml:"), "got: {err}");

        // Merge keys disabled.
        let merge = "\
base: &base
  field: host
  equals: WS01
id: merge_test
title: t
severity: low
all:
  - <<: *base
";
        let err = load_single_error("merge.yml", merge, &[]);
        assert!(err.contains("merge.yml:"), "got: {err}");

        // Multi-document YAML stream rejected.
        let multi_doc = "id: a\ntitle: a\nseverity: low\nall:\n  - field: host\n    equals: x\n---\nid: b\ntitle: b\nseverity: low\nall:\n  - field: host\n    equals: y\n";
        let err = load_single_error("multi.yml", multi_doc, &[]);
        assert!(err.contains("multi.yml:"), "got: {err}");
    }
}
