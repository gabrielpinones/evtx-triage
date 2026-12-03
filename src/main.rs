use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use anyhow::Context;
use clap::Parser;

use evtx_triage::cli::{
    Cli, Command, InspectArgs, OutputFormat, SelectArgs, SessionsArgs, StatsArgs, TimelineArgs,
};
use evtx_triage::model::TimelineEvent;
use evtx_triage::pipeline::{self, RunSummary, TimelineOptions};
use evtx_triage::{inspect, sessions, source, stats};

/// Everything was read.
const EXIT_OK: u8 = 0;
/// Nothing useful could be produced.
const EXIT_FATAL: u8 = 1;
/// A timeline or report was produced, but some input was unreadable or damaged.
const EXIT_PARTIAL: u8 = 2;

const ERROR: Style = AnsiColor::Red.on_default().bold();

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Timeline(args) => run_timeline(*args),
        Command::Stats(args) => run_stats(*args),
        Command::Sessions(args) => run_sessions(*args),
        Command::Inspect(args) => run_inspect(args),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        // The reader went away (`| head`): that is the reader's choice, not a failure.
        Err(error) if is_broken_pipe(&error) => ExitCode::from(EXIT_OK),
        Err(error) => {
            anstream::eprintln!("{ERROR}error:{ERROR:#} {error:#}");
            ExitCode::from(EXIT_FATAL)
        }
    }
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    // The JSON and CSV writers wrap the I/O error in their own type.
    error.chain().any(|cause| {
        let kind = if let Some(io_error) = cause.downcast_ref::<io::Error>() {
            Some(io_error.kind())
        } else if let Some(json_error) = cause.downcast_ref::<serde_json::Error>() {
            json_error.io_error_kind()
        } else if let Some(csv_error) = cause.downcast_ref::<csv::Error>() {
            match csv_error.kind() {
                csv::ErrorKind::Io(io_error) => Some(io_error.kind()),
                _ => None,
            }
        } else {
            None
        };
        kind == Some(io::ErrorKind::BrokenPipe)
    })
}

fn timeline_options(select: SelectArgs) -> TimelineOptions {
    TimelineOptions {
        paths: select.paths,
        from: select.from,
        to: select.to,
        event_ids: select.event_id,
        flagged_only: select.flagged_only,
        profile: select.profile,
        kinds: select.kind,
        exclude_kinds: select.exclude_kind,
        window: select.window,
        rules_dir: select.rules,
        read: source::ReadOptions {
            host_fallback: select.host,
        },
    }
}

fn open_output(path: Option<&Path>) -> anyhow::Result<Box<dyn Write>> {
    // `anstream` drops the table's ANSI styles when the destination is a file
    // or a pipe, and honors NO_COLOR.
    match path {
        Some(path) => {
            let file =
                File::create(path).with_context(|| format!("cannot create {}", path.display()))?;
            Ok(Box::new(BufWriter::new(anstream::StripStream::new(file))))
        }
        None => Ok(Box::new(BufWriter::new(anstream::stdout().lock()))),
    }
}

fn finish_output(
    mut out: Box<dyn Write>,
    summary: &RunSummary,
    quiet: bool,
    what: &str,
) -> anyhow::Result<u8> {
    out.flush()
        .with_context(|| format!("cannot write the {what}"))?;
    drop(out);

    if !quiet {
        anstream::eprint!("{}", summary.render());
    }
    Ok(if summary.is_partial() {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    })
}

fn run_collected(
    select: SelectArgs,
    output: Option<PathBuf>,
    quiet: bool,
    what: &str,
    write: impl FnOnce(&mut dyn Write, &[TimelineEvent]) -> anyhow::Result<()>,
) -> anyhow::Result<u8> {
    let options = timeline_options(select);
    let mut out = open_output(output.as_deref())?;
    let (events, summary) = pipeline::collect_timeline(&options)?;
    write(&mut out, &events)?;
    finish_output(out, &summary, quiet, what)
}

fn run_timeline(args: TimelineArgs) -> anyhow::Result<u8> {
    // A person at a terminal gets the readable table; a pipe or a file gets
    // JSONL, which is what the next tool wants.
    let format = args.format.unwrap_or_else(|| {
        if args.output.is_none() && io::stdout().is_terminal() {
            OutputFormat::Table
        } else {
            OutputFormat::Jsonl
        }
    });

    let options = timeline_options(args.select);
    let mut out = open_output(args.output.as_deref())?;
    let summary = pipeline::run_timeline(&options, format, &mut out)?;
    finish_output(out, &summary, args.quiet, "timeline")
}

fn run_stats(args: StatsArgs) -> anyhow::Result<u8> {
    run_collected(
        args.select,
        args.output,
        args.quiet,
        "stats",
        |out, events| stats::write_stats(out, events, args.json, args.top),
    )
}

fn run_sessions(args: SessionsArgs) -> anyhow::Result<u8> {
    run_collected(
        args.select,
        args.output,
        args.quiet,
        "sessions",
        |out, events| sessions::write_sessions(out, events, args.json),
    )
}

fn run_inspect(args: InspectArgs) -> anyhow::Result<u8> {
    let report = inspect::inspect_file(&args.file)
        .with_context(|| format!("cannot inspect {}", args.file.display()))?;
    let mut out = BufWriter::new(anstream::stdout().lock());
    if args.json {
        serde_json::to_writer_pretty(&mut out, &report.as_json(args.records))?;
        writeln!(out)?;
    } else {
        write!(out, "{}", report.render_text(args.records))?;
    }
    out.flush()?;
    Ok(if report.has_findings() {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    })
}
