use crate::alert::Alert;
use crate::stats::{ranked, Stats};
use std::fmt::Write as _;
use std::io::{self, Write};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Pretty,
    Jsonl,
}

pub fn write_alert(w: &mut impl Write, a: &Alert, mode: OutputMode) -> io::Result<()> {
    match mode {
        OutputMode::Pretty => writeln!(w, "{}", pretty(a)),
        OutputMode::Jsonl => {
            serde_json::to_writer(&mut *w, a)?;
            writeln!(w)
        }
    }
}

/// One human-readable line, e.g.
/// `2026-01-02 14:30:12 [Medium] auth_failure ip=1.2.3.4 user=root :: Authentication failure detected`
pub fn pretty(a: &Alert) -> String {
    let mut s = String::new();
    if let Some(ts) = a.ts {
        let _ = write!(s, "{} ", ts.format("%Y-%m-%d %H:%M:%S"));
    }
    let _ = write!(s, "[{}] {}", a.severity, a.rule_id);
    if let Some(ip) = a.ip {
        let _ = write!(s, " ip={ip}");
    }
    if let Some(u) = &a.user {
        let _ = write!(s, " user={}", sanitize(u));
    }
    let _ = write!(s, " :: {}", sanitize(&a.message));
    s
}

/// Escape control characters so log content (which an attacker can partly
/// choose, e.g. a username) can't inject terminal escape sequences.
pub fn sanitize(s: &str) -> String {
    if !s.chars().any(char::is_control) {
        return s.to_string();
    }
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

pub fn write_summary(w: &mut impl Write, stats: &Stats) -> io::Result<()> {
    writeln!(w, "\n== Summary ==")?;
    writeln!(w, "Total alerts: {}", stats.total())?;
    writeln!(w, "By rule:")?;
    for (rule, n) in ranked(&stats.by_rule) {
        writeln!(w, "  {rule}: {n}")?;
    }
    if !stats.by_ip.is_empty() {
        writeln!(w, "Top IPs:")?;
        for (ip, n) in ranked(&stats.by_ip).into_iter().take(5) {
            writeln!(w, "  {ip}: {n}")?;
        }
    }
    if !stats.by_user.is_empty() {
        writeln!(w, "Top users:")?;
        for (user, n) in ranked(&stats.by_user).into_iter().take(5) {
            writeln!(w, "  {}: {n}", sanitize(&user))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alert::Severity;

    #[test]
    fn pretty_escapes_control_characters() {
        let a = Alert {
            rule_id: "auth_failure",
            severity: Severity::Medium,
            ts: None,
            ip: None,
            user: Some("evil\x1b[2Jname".into()),
            message: "m".into(),
            raw: String::new(),
        };
        let line = pretty(&a);
        assert!(!line.contains('\x1b'));
        assert!(line.contains(r"user=evil\u{1b}[2Jname"));
    }
}
