//! Best-effort parsing of syslog / auth.log lines.

use crate::event::LogEvent;
use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone};
use regex::Regex;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::LazyLock;

static SYSLOG_TS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\b",
    )
    .unwrap()
});
static ISO_TS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?").unwrap()
});
/// Address fields that name the remote side of an auth event.
static REMOTE_IP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\bfrom|\brhost=)\s*(?P<ip>[0-9A-Fa-f:.]+)").unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\d.])(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:$|[^\d.])").unwrap()
});
static REPEATED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"message repeated (?P<n>\d+) times").unwrap());

/// User patterns, most specific first. Order matters: "Failed password for
/// invalid user X" must yield X, not "invalid".
static USER_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"[Ii]nvalid user (?P<u>\S+)",
        r"(?:Failed|Accepted) \S+ for (?P<u>\S+) from",
        r"\bsudo:\s+(?P<u>[^\s:]+) :",
        r"\buser=(?P<u>\S+)",
        r"\bfor user (?P<u>[^\s(]+)",
        r"\bfor (?P<u>\S+) from",
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

pub fn parse_line(line: &str) -> Option<LogEvent> {
    parse_line_at(line, Local::now())
}

/// Same as [`parse_line`], with an explicit "now" used to infer the year of
/// syslog timestamps (which don't carry one).
pub fn parse_line_at(line: &str, now: DateTime<Local>) -> Option<LogEvent> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        return None;
    }
    let repeat = REPEATED
        .captures(line)
        .and_then(|c| c["n"].parse().ok())
        .unwrap_or(1u32)
        .max(1);
    Some(LogEvent {
        ts: extract_ts(line, now),
        ip: extract_ip(line),
        user: extract_user(line),
        repeat,
        raw: line.to_string(),
    })
}

fn extract_ip(s: &str) -> Option<IpAddr> {
    // Prefer the address named as the remote side ("from X", "rhost=X").
    for cap in REMOTE_IP.captures_iter(s) {
        if let Some(ip) = parse_ip_token(&cap["ip"]) {
            return Some(ip);
        }
    }
    if let Some(ip) = IPV4
        .captures_iter(s)
        .find_map(|c| c["ip"].parse::<IpAddr>().ok())
    {
        return Some(ip);
    }
    // Any whitespace-separated token that is a valid IPv6 address
    // (handles compressed forms such as 2001:db8::1).
    s.split_whitespace()
        .filter(|t| t.matches(':').count() >= 2)
        .find_map(|t| {
            let t = t.trim_matches(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'));
            t.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        })
}

fn parse_ip_token(t: &str) -> Option<IpAddr> {
    let t = t.trim_end_matches(['.', ':']);
    t.parse().ok()
}

fn extract_user(s: &str) -> Option<String> {
    USER_PATTERNS
        .iter()
        .find_map(|re| re.captures(s).map(|c| c["u"].to_string()))
        .filter(|u| !u.is_empty())
}

fn extract_ts(s: &str, now: DateTime<Local>) -> Option<DateTime<Local>> {
    if let Some(m) = ISO_TS.find(s) {
        return parse_iso(m.as_str());
    }

    let cap = SYSLOG_TS.captures(s)?;
    let mon = match &cap["mon"] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = cap["day"].parse().ok()?;
    let time = NaiveTime::from_hms_opt(
        cap["h"].parse().ok()?,
        cap["m"].parse().ok()?,
        cap["s"].parse().ok()?,
    )?;

    // Syslog omits the year. Assume the current one, unless that would put the
    // line more than a day in the future (e.g. December logs read in January).
    let build = |year: i32| {
        NaiveDate::from_ymd_opt(year, mon, day).and_then(|d| {
            Local
                .from_local_datetime(&NaiveDateTime::new(d, time))
                .earliest()
        })
    };
    let ts = build(now.year())?;
    if ts > now + Duration::days(1) {
        build(now.year() - 1)
    } else {
        Some(ts)
    }
}

fn parse_iso(s: &str) -> Option<DateTime<Local>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(&s.replacen(' ', "T", 1)) {
        return Some(dt.with_timezone(&Local));
    }
    // "+0000" style offsets, or no offset at all (treated as local time).
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%d %H:%M:%S%.f%z"] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Local));
        }
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, fmt) {
            return Local.from_local_datetime(&n).earliest();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    fn now() -> DateTime<Local> {
        Local.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap()
    }

    #[test]
    fn auth_failure_line() {
        let ev = parse_line_at(
            "Jan  2 15:04:05 server sshd[1234]: Failed password for admin from 192.168.1.100 port 22 ssh2",
            now(),
        )
        .unwrap();
        assert!(ev.ts.is_some());
        assert_eq!(ev.ip, Some("192.168.1.100".parse().unwrap()));
        assert_eq!(ev.user.as_deref(), Some("admin"));
        assert_eq!(ev.repeat, 1);
    }

    #[test]
    fn invalid_user_is_the_name_not_the_word_invalid() {
        let ev = parse_line_at(
            "Jan  2 14:42:15 server sshd[2103]: Failed password for invalid user hacker from 203.0.113.50 port 45678 ssh2",
            now(),
        )
        .unwrap();
        assert_eq!(ev.user.as_deref(), Some("hacker"));
        assert_eq!(ev.ip, Some("203.0.113.50".parse().unwrap()));
    }

    #[test]
    fn ssh_success_line() {
        let ev = parse_line_at(
            "Jan  2 15:10:23 server sshd[5678]: Accepted publickey for alice from 10.0.0.50 port 54321 ssh2",
            now(),
        )
        .unwrap();
        assert_eq!(ev.ip, Some("10.0.0.50".parse().unwrap()));
        assert_eq!(ev.user.as_deref(), Some("alice"));
    }

    #[test]
    fn sudo_line_reports_invoking_user() {
        let ev = parse_line_at(
            "Jan  2 16:20:15 server sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/cat /etc/shadow",
            now(),
        )
        .unwrap();
        assert_eq!(ev.user.as_deref(), Some("alice"));
        assert_eq!(ev.ip, None);
    }

    #[test]
    fn pam_line_uses_rhost_and_user() {
        let ev = parse_line_at(
            "Jan  2 16:20:15 server sshd[9]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root",
            now(),
        )
        .unwrap();
        assert_eq!(ev.ip, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(ev.user.as_deref(), Some("root"));
    }

    #[test]
    fn ipv6_compressed_address() {
        let ev = parse_line_at(
            "Jan  2 15:04:05 server sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2",
            now(),
        )
        .unwrap();
        assert_eq!(ev.ip, Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn version_numbers_are_not_ips() {
        assert_eq!(extract_ip("openssh 9.6.1.2.3 started"), None);
        assert_eq!(extract_ip("value 999.1.1.1 here"), None);
    }

    #[test]
    fn message_repeated_count() {
        let ev = parse_line_at(
            "Jan  2 15:04:05 server sshd[1]: message repeated 5 times: [ Failed password for root from 10.1.1.1 port 22 ssh2]",
            now(),
        )
        .unwrap();
        assert_eq!(ev.repeat, 5);
        assert_eq!(ev.user.as_deref(), Some("root"));
    }

    #[test]
    fn syslog_timestamp() {
        let dt = extract_ts("Jan  2 15:04:05 server message", now()).unwrap();
        assert_eq!((dt.year(), dt.month(), dt.day()), (2026, 1, 2));
        assert_eq!((dt.hour(), dt.minute(), dt.second()), (15, 4, 5));
    }

    #[test]
    fn syslog_timestamp_from_last_year() {
        let jan = Local.with_ymd_and_hms(2027, 1, 3, 9, 0, 0).unwrap();
        let dt = extract_ts("Dec 31 23:59:00 server message", jan).unwrap();
        assert_eq!(dt.year(), 2026);
    }

    #[test]
    fn iso_timestamp() {
        let dt = extract_ts(
            "2026-01-02T14:30:12.123456+00:00 server sshd[1]: Failed password",
            now(),
        )
        .unwrap();
        assert_eq!(dt.with_timezone(&chrono::Utc).hour(), 14);
    }

    #[test]
    fn blank_lines_are_skipped() {
        assert!(parse_line("").is_none());
        assert!(parse_line("   \r\n").is_none());
    }
}
