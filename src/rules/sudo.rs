use crate::alert::{Alert, Severity};
use crate::event::LogEvent;

pub fn check_sudo_usage(ev: &LogEvent, lower: &str) -> Option<Alert> {
    // "sudo: alice : ..." or "pam_unix(sudo:auth): ..."
    if !lower.contains("sudo:") {
        return None;
    }

    let (severity, message) = if lower.contains("not in sudoers") {
        (Severity::High, "User not in sudoers attempted sudo")
    } else if lower.contains("authentication failure")
        || lower.contains("incorrect password attempt")
    {
        (Severity::High, "Failed sudo authentication")
    } else if ev.raw.contains("COMMAND=") {
        (Severity::Low, "Sudo command executed")
    } else {
        (Severity::Info, "Sudo activity")
    };

    Some(Alert {
        rule_id: "sudo_usage",
        severity,
        ts: ev.ts,
        ip: ev.ip,
        user: ev.user.clone(),
        message: message.to_string(),
        raw: ev.raw.clone(),
    })
}
