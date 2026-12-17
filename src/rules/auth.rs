use crate::alert::{Alert, Severity};
use crate::event::LogEvent;

/// Called by the engine for lines it has already classified as failed logins.
pub fn auth_failure(ev: &LogEvent) -> Alert {
    let message = if ev.repeat > 1 {
        format!(
            "Authentication failure detected (repeated {} times)",
            ev.repeat
        )
    } else {
        "Authentication failure detected".to_string()
    };
    Alert {
        rule_id: "auth_failure",
        severity: Severity::Medium,
        ts: ev.ts,
        ip: ev.ip,
        user: ev.user.clone(),
        message,
        raw: ev.raw.clone(),
    }
}

pub fn check_ssh_success(ev: &LogEvent, lower: &str) -> Option<Alert> {
    let accepted = lower.contains("accepted password")
        || lower.contains("accepted publickey")
        || lower.contains("accepted keyboard-interactive");
    accepted.then(|| Alert {
        rule_id: "ssh_success",
        severity: Severity::Info,
        ts: ev.ts,
        ip: ev.ip,
        user: ev.user.clone(),
        message: "Successful SSH login".to_string(),
        raw: ev.raw.clone(),
    })
}
