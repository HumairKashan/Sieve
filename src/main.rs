use anyhow::Result;
use clap::Parser;
use sieve::alert::Severity;
use sieve::cli::Args;
use sieve::output::{self, OutputMode};
use sieve::reader::{self, Source};
use sieve::rules::{BruteForceConfig, Engine};
use sieve::{parser, stats::Stats};
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        // Downstream closed the pipe (e.g. `sieve ... | head`): not an error.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sieve: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<()> {
    let mode = if args.json {
        OutputMode::Jsonl
    } else {
        OutputMode::Pretty
    };
    let min_severity: Severity = args.min_severity.into();
    let live = args.follow || args.stdin;

    let source = match (&args.file, args.follow) {
        (Some(path), true) => Source::Follow(path.clone()),
        (Some(path), false) => Source::File(path.clone()),
        (None, _) => Source::Stdin,
    };
    let lines = reader::open(source)?;

    let mut engine = Engine::new(BruteForceConfig {
        threshold: args.brute_threshold,
        window_secs: args.brute_window_secs,
        cooldown_secs: args.brute_cooldown_secs,
    });
    let mut stats = Stats::default();
    let mut out = BufWriter::new(io::stdout().lock());

    for line in lines {
        let Some(ev) = parser::parse_line(&line?) else {
            continue;
        };
        for alert in engine.process(&ev) {
            if alert.severity < min_severity {
                continue;
            }
            stats.observe(&alert);
            output::write_alert(&mut out, &alert, mode)?;
        }
        if live {
            out.flush()?;
        }
    }
    out.flush()?;

    if args.summary {
        // Keep stdout pure JSON Lines in --json mode.
        if mode == OutputMode::Jsonl {
            output::write_summary(&mut io::stderr().lock(), &stats)?;
        } else {
            output::write_summary(&mut out, &stats)?;
            out.flush()?;
        }
    }
    Ok(())
}
