mod auth;
mod brute;
mod sudo;

pub use brute::BruteForceConfig;

use crate::alert::Alert;
use crate::event::LogEvent;

/// Runs every detection rule over each event.
pub struct Engine {
    brute_detector: brute::BruteForceDetector,
}

impl Engine {
    pub fn new(cfg: BruteForceConfig) -> Self {
        Self {
            brute_detector: brute::BruteForceDetector::new(cfg),
        }
    }

    pub fn process(&mut self, ev: &LogEvent) -> Vec<Alert> {
        let lower = ev.raw.to_ascii_lowercase();
        let failed_login = is_failed_login(&lower);

        [
            failed_login.then(|| auth::auth_failure(ev)),
            auth::check_ssh_success(ev, &lower),
            sudo::check_sudo_usage(ev, &lower),
            self.brute_detector.check(ev, failed_login),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// Whether a (lowercased) line records a failed login attempt.
///
/// sshd logs every failed password twice: once through PAM
/// ("pam_unix(sshd:auth): authentication failure") and once itself
/// ("Failed password for ..."). Only the second is counted, so one attempt
/// is one failure.
pub(crate) fn is_failed_login(lower: &str) -> bool {
    const SSHD_FAILURES: [&str; 3] = [
        "failed password",
        "failed publickey",
        "failed keyboard-interactive",
    ];
    if SSHD_FAILURES.iter().any(|p| lower.contains(p)) {
        return true;
    }
    lower.contains("authentication failure") && !lower.contains("(sshd:auth)")
}
