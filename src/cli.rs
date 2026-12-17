use crate::alert::Severity;
use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "sieve",
    version,
    about = "Lightweight auth-log monitoring and intrusion alerting"
)]
pub struct Args {
    /// Path to a log file (e.g. /var/log/auth.log)
    #[arg(long, conflicts_with = "stdin", required_unless_present = "stdin")]
    pub file: Option<PathBuf>,

    /// Read log lines from stdin
    #[arg(long)]
    pub stdin: bool,

    /// Keep watching the file for new lines, like `tail -f`
    #[arg(long, requires = "file", conflicts_with = "stdin")]
    pub follow: bool,

    /// Output alerts as JSON Lines (the summary then goes to stderr)
    #[arg(long)]
    pub json: bool,

    /// Print a summary at the end
    #[arg(long)]
    pub summary: bool,

    /// Only report alerts at or above this severity
    #[arg(long, value_enum, default_value_t = MinSeverity::Info)]
    pub min_severity: MinSeverity,

    /// Brute-force threshold: failures from one IP within the window
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(1..))]
    pub brute_threshold: u32,

    /// Brute-force sliding window, in seconds
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..))]
    pub brute_window_secs: u32,

    /// Minimum seconds between two brute-force alerts for the same IP
    #[arg(long, default_value_t = 300)]
    pub brute_cooldown_secs: u32,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
}

impl From<MinSeverity> for Severity {
    fn from(m: MinSeverity) -> Self {
        match m {
            MinSeverity::Info => Severity::Info,
            MinSeverity::Low => Severity::Low,
            MinSeverity::Medium => Severity::Medium,
            MinSeverity::High => Severity::High,
        }
    }
}
