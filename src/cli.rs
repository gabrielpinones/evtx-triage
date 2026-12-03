//! Command-line interface definition.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use jiff::{SignedDuration, Timestamp};

use crate::model::EventKind;

const EXAMPLES: &str = "\
Examples:
  evtx-triage timeline Security.evtx System.evtx
  evtx-triage timeline ./winevt/Logs --flagged-only
  evtx-triage timeline ./logs --profile full
  evtx-triage timeline ./logs --kind process_create,logon_success --exclude-kind logoff
  evtx-triage timeline ./logs --format csv -o timeline.csv
  evtx-triage timeline ./logs --format html -o report.html
  evtx-triage timeline ./logs --from 2024-05-01T00:00:00Z --to 2024-05-02T00:00:00Z
  evtx-triage timeline audit.log --host web01
  evtx-triage stats ./logs
  evtx-triage sessions Security.evtx --json
  evtx-triage inspect Security.evtx

Exit status:
  0  everything was read
  1  nothing could be produced
  2  output was produced, but some input was damaged or unreadable
     (for inspect: the file shows damage or signs of tampering)

Colors follow the NO_COLOR and CLICOLOR_FORCE environment variables.";

/// Forensic timeline from Windows EVTX, journald and auditd logs
///
/// Reads logs offline, keeps the events that matter for triage (logons,
/// process creation, new services, scheduled tasks, PowerShell script blocks,
/// account creation, log clearing), orders them by time and flags a few
/// suspicious patterns.
#[derive(Debug, Parser)]
#[command(name = "evtx-triage", version, after_help = EXAMPLES)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Build a timeline from .evtx, journald JSON or auditd logs
    Timeline(Box<TimelineArgs>),
    /// Count events by host, user, source address, kind and rule
    Stats(Box<StatsArgs>),
    /// Group events into logon sessions, one row per session
    Sessions(Box<SessionsArgs>),
    /// Parse the EVTX file and chunk headers by hand and report anomalies
    Inspect(InspectArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Aligned text for reading on a terminal
    Table,
    /// One JSON object per line, lossless
    Jsonl,
    /// Spreadsheet-friendly, one row per event
    Csv,
    /// JSONL for import into Timesketch
    Timesketch,
    /// mactime body file, one line per event
    Bodyfile,
    /// Self-contained HTML report
    Html,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputProfile {
    /// Drop unflagged image_load, file_create and registry_change events
    #[default]
    Triage,
    /// Keep every extracted event
    Full,
}

#[derive(Debug, Args)]
pub struct SelectArgs {
    /// Log files or directories (searched recursively)
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,

    /// Keep events at or after this UTC time (RFC 3339)
    #[arg(long)]
    pub from: Option<Timestamp>,

    /// Keep events before this UTC time (RFC 3339)
    #[arg(long)]
    pub to: Option<Timestamp>,

    /// Keep only these Windows event ids (comma separated)
    #[arg(long, value_delimiter = ',')]
    pub event_id: Vec<u32>,

    /// Keep only events that raised at least one flag
    #[arg(long)]
    pub flagged_only: bool,

    /// Output profile controlling high-volume events
    #[arg(long, value_enum, default_value_t = OutputProfile::Triage)]
    pub profile: OutputProfile,

    /// Keep only these event kinds (comma separated; disables the profile)
    #[arg(long, value_delimiter = ',')]
    pub kind: Vec<EventKind>,

    /// Drop these event kinds (comma separated; applied after everything else)
    #[arg(long, value_delimiter = ',')]
    pub exclude_kind: Vec<EventKind>,

    /// Correlation window for detection rules, for example 5m or 90s
    #[arg(long, default_value = "5m")]
    pub window: SignedDuration,

    /// Directory containing YAML detection rules (*.yml, *.yaml)
    #[arg(long, value_name = "DIR")]
    pub rules: Option<PathBuf>,

    /// Host name for logs that do not record one
    #[arg(long)]
    pub host: Option<String>,
}

#[derive(Debug, Args)]
pub struct TimelineArgs {
    #[command(flatten)]
    pub select: SelectArgs,

    /// Write the timeline to this file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Output format [default: table on a terminal, jsonl otherwise]
    #[arg(long, value_enum)]
    pub format: Option<OutputFormat>,

    /// Do not print the run summary on stderr
    #[arg(short, long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    #[command(flatten)]
    pub select: SelectArgs,

    /// Write the counts to this file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Print the counts as one JSON object
    #[arg(long)]
    pub json: bool,

    /// Rows per table in the text output
    #[arg(long, default_value_t = 20)]
    pub top: usize,

    /// Do not print the run summary on stderr
    #[arg(short, long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct SessionsArgs {
    #[command(flatten)]
    pub select: SelectArgs,

    /// Write the sessions to this file instead of stdout
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// One JSON object per session (JSONL)
    #[arg(long)]
    pub json: bool,

    /// Do not print the run summary on stderr
    #[arg(short, long)]
    pub quiet: bool,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// EVTX file to inspect
    pub file: PathBuf,

    /// Print the report as JSON
    #[arg(long)]
    pub json: bool,

    /// List every record of every chunk
    #[arg(long)]
    pub records: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_timeline_arguments() {
        let cli = Cli::parse_from([
            "evtx-triage",
            "timeline",
            "a.evtx",
            "logs/",
            "--format",
            "csv",
            "--event-id",
            "4624,7045",
            "--window",
            "90s",
            "--from",
            "2024-01-01T00:00:00Z",
        ]);
        let Command::Timeline(args) = cli.command else {
            panic!("expected timeline");
        };
        assert_eq!(args.select.paths.len(), 2);
        assert_eq!(args.format, Some(OutputFormat::Csv));
        assert_eq!(args.select.event_id, [4624, 7045]);
        assert_eq!(args.select.window, SignedDuration::from_secs(90));
        assert!(args.select.from.is_some());
    }

    #[test]
    fn window_defaults_to_five_minutes() {
        let cli = Cli::parse_from(["evtx-triage", "timeline", "a.evtx"]);
        let Command::Timeline(args) = cli.command else {
            panic!("expected timeline");
        };
        assert_eq!(args.select.window, SignedDuration::from_mins(5));
        assert_eq!(args.format, None);
        assert_eq!(args.select.profile, OutputProfile::Triage);
        assert!(args.select.kind.is_empty());
        assert!(args.select.exclude_kind.is_empty());
        assert!(!args.quiet);
    }

    #[test]
    fn parses_profile_and_kind_filters() {
        let cli = Cli::parse_from([
            "evtx-triage",
            "timeline",
            "a.evtx",
            "--profile",
            "full",
            "--kind",
            "process_create,network_connect",
            "--exclude-kind",
            "logoff,image_load",
        ]);
        let Command::Timeline(args) = cli.command else {
            panic!("expected timeline");
        };
        assert_eq!(args.select.profile, OutputProfile::Full);
        assert_eq!(
            args.select.kind,
            [EventKind::ProcessCreate, EventKind::NetworkConnect]
        );
        assert_eq!(
            args.select.exclude_kind,
            [EventKind::Logoff, EventKind::ImageLoad]
        );
    }

    #[test]
    fn parses_rules_directory() {
        let cli = Cli::parse_from(["evtx-triage", "timeline", "a.evtx", "--rules", "rules/"]);
        let Command::Timeline(args) = cli.command else {
            panic!("expected timeline");
        };
        assert_eq!(args.select.rules, Some(PathBuf::from("rules/")));
    }

    #[test]
    fn parses_new_output_formats() {
        for (raw, expected) in [
            ("timesketch", OutputFormat::Timesketch),
            ("bodyfile", OutputFormat::Bodyfile),
            ("html", OutputFormat::Html),
        ] {
            let cli = Cli::parse_from(["evtx-triage", "timeline", "a.evtx", "--format", raw]);
            let Command::Timeline(args) = cli.command else {
                panic!("expected timeline");
            };
            assert_eq!(args.format, Some(expected));
        }
    }

    #[test]
    fn parses_stats_arguments_and_defaults() {
        let defaults = Cli::parse_from(["evtx-triage", "stats", "a.evtx"]);
        let Command::Stats(args) = defaults.command else {
            panic!("expected stats");
        };
        assert_eq!(args.select.paths, [PathBuf::from("a.evtx")]);
        assert_eq!(args.output, None);
        assert!(!args.json);
        assert_eq!(args.top, 20);
        assert!(!args.quiet);

        let custom = Cli::parse_from([
            "evtx-triage",
            "stats",
            "logs/",
            "--json",
            "--top",
            "5",
            "-o",
            "counts.json",
            "-q",
            "--flagged-only",
            "--host",
            "web01",
        ]);
        let Command::Stats(args) = custom.command else {
            panic!("expected stats");
        };
        assert_eq!(args.select.paths, [PathBuf::from("logs/")]);
        assert_eq!(args.output, Some(PathBuf::from("counts.json")));
        assert!(args.json);
        assert_eq!(args.top, 5);
        assert!(args.quiet);
        assert!(args.select.flagged_only);
        assert_eq!(args.select.host.as_deref(), Some("web01"));
    }

    #[test]
    fn parses_sessions_arguments_and_defaults() {
        let defaults = Cli::parse_from(["evtx-triage", "sessions", "Security.evtx"]);
        let Command::Sessions(args) = defaults.command else {
            panic!("expected sessions");
        };
        assert_eq!(args.select.paths, [PathBuf::from("Security.evtx")]);
        assert_eq!(args.output, None);
        assert!(!args.json);
        assert!(!args.quiet);

        let custom = Cli::parse_from([
            "evtx-triage",
            "sessions",
            "Security.evtx",
            "--json",
            "-o",
            "sessions.jsonl",
            "--quiet",
            "--profile",
            "full",
        ]);
        let Command::Sessions(args) = custom.command else {
            panic!("expected sessions");
        };
        assert_eq!(args.select.paths, [PathBuf::from("Security.evtx")]);
        assert_eq!(args.output, Some(PathBuf::from("sessions.jsonl")));
        assert!(args.json);
        assert!(args.quiet);
        assert_eq!(args.select.profile, OutputProfile::Full);
    }
}
