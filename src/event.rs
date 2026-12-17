use chrono::{DateTime, Local};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct LogEvent {
    /// Timestamp parsed from the line, if any.
    pub ts: Option<DateTime<Local>>,
    /// Remote address (the `from <ip>` / `rhost=<ip>` side of the line).
    pub ip: Option<IpAddr>,
    /// Account the line is about. For sudo lines this is the invoking user.
    pub user: Option<String>,
    /// How many times syslog says this line happened ("message repeated N times").
    pub repeat: u32,
    pub raw: String,
}

impl LogEvent {
    /// Build an event from a raw line with nothing parsed. Handy in tests.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self {
            ts: None,
            ip: None,
            user: None,
            repeat: 1,
            raw: raw.into(),
        }
    }
}
