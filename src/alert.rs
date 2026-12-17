use chrono::{DateTime, Local};
use serde::Serialize;
use std::fmt;
use std::net::IpAddr;

/// Alert severity, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub ts: Option<DateTime<Local>>,
    pub ip: Option<IpAddr>,
    pub user: Option<String>,
    pub message: String,
    pub raw: String,
}
