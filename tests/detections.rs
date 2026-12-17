//! Detection-engine tests against the real library code.

use chrono::{DateTime, Duration, Local, TimeZone};
use sieve::alert::{Alert, Severity};
use sieve::event::LogEvent;
use sieve::parser::parse_line_at;
use sieve::rules::{BruteForceConfig, Engine};
use std::net::IpAddr;

fn t0() -> DateTime<Local> {
    Local.with_ymd_and_hms(2026, 1, 2, 15, 0, 0).unwrap()
}

fn failure(ip: &str, at: DateTime<Local>) -> LogEvent {
    LogEvent {
        ts: Some(at),
        ip: Some(ip.parse().unwrap()),
        user: Some("admin".into()),
        repeat: 1,
        raw: format!("sshd[1]: Failed password for admin from {ip} port 22 ssh2"),
    }
}

fn engine() -> Engine {
    Engine::new(BruteForceConfig::default())
}

fn run(engine: &mut Engine, events: &[LogEvent]) -> Vec<Alert> {
    events.iter().flat_map(|e| engine.process(e)).collect()
}

fn count(alerts: &[Alert], rule: &str) -> usize {
    alerts.iter().filter(|a| a.rule_id == rule).count()
}

/// Parse lines as if read a day after they were written.
fn parse_all(lines: &[&str]) -> Vec<LogEvent> {
    let now = t0() + Duration::days(1);
    lines.iter().filter_map(|l| parse_line_at(l, now)).collect()
}

#[test]
fn eight_failures_in_window_raise_one_brute_force_alert() {
    let ip = "192.168.1.100";
    let events: Vec<_> = (0..8)
        .map(|i| failure(ip, t0() + Duration::seconds(i * 7)))
        .collect();
    let mut e = engine();

    let first_seven = run(&mut e, &events[..7]);
    assert_eq!(count(&first_seven, "brute_force"), 0);
    assert_eq!(count(&first_seven, "auth_failure"), 7);

    let last = e.process(&events[7]);
    let brute: Vec<_> = last.iter().filter(|a| a.rule_id == "brute_force").collect();
    assert_eq!(brute.len(), 1);
    assert_eq!(brute[0].ip, Some(ip.parse::<IpAddr>().unwrap()));
    assert_eq!(brute[0].severity, Severity::High);
}

#[test]
fn cooldown_suppresses_repeat_alerts_then_expires() {
    let ip = "192.168.1.100";
    let mut e = engine();
    let burst = |start: DateTime<Local>| -> Vec<LogEvent> {
        (0..8)
            .map(|i| failure(ip, start + Duration::seconds(i)))
            .collect()
    };

    assert_eq!(count(&run(&mut e, &burst(t0())), "brute_force"), 1);
    // Second burst 2 minutes later: inside the 5-minute cooldown.
    let second = run(&mut e, &burst(t0() + Duration::minutes(2)));
    assert_eq!(count(&second, "brute_force"), 0);
    // Third burst 6 minutes after the first alert: alerts again.
    let third = run(&mut e, &burst(t0() + Duration::minutes(6)));
    assert_eq!(count(&third, "brute_force"), 1);
}

#[test]
fn different_ips_are_tracked_separately() {
    let mut events = Vec::new();
    for i in 0..4 {
        events.push(failure("192.168.1.100", t0() + Duration::seconds(i * 5)));
        events.push(failure("192.168.1.101", t0() + Duration::seconds(i * 5)));
    }
    assert_eq!(count(&run(&mut engine(), &events), "brute_force"), 0);
}

#[test]
fn failures_outside_the_window_do_not_count() {
    // 8 failures 10s apart span 70s, so at most 7 fall in any 60s window.
    let events: Vec<_> = (0..8)
        .map(|i| failure("192.168.1.100", t0() + Duration::seconds(i * 10)))
        .collect();
    assert_eq!(count(&run(&mut engine(), &events), "brute_force"), 0);
}

#[test]
fn out_of_order_lines_still_count() {
    let mut events: Vec<_> = (0..8)
        .map(|i| failure("10.9.9.9", t0() + Duration::seconds(i)))
        .collect();
    events.swap(2, 5);
    assert_eq!(count(&run(&mut engine(), &events), "brute_force"), 1);
}

#[test]
fn custom_thresholds_are_respected() {
    let mut e = Engine::new(BruteForceConfig {
        threshold: 3,
        window_secs: 10,
        cooldown_secs: 0,
    });
    let events: Vec<_> = (0..3)
        .map(|i| failure("10.0.0.1", t0() + Duration::seconds(i)))
        .collect();
    assert_eq!(count(&run(&mut e, &events), "brute_force"), 1);
}

#[test]
fn pam_and_sshd_lines_for_one_attempt_count_once() {
    // Real sshd logs each bad password twice: via PAM and via sshd itself.
    let mut lines = Vec::new();
    for i in 0..5 {
        lines.push(format!("Jan  2 15:00:{i:02} host sshd[{i}]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.7  user=root"));
        lines.push(format!("Jan  2 15:00:{i:02} host sshd[{i}]: Failed password for root from 198.51.100.7 port 4000 ssh2"));
    }
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let alerts = run(&mut engine(), &parse_all(&refs));
    // 5 attempts: 5 auth_failure alerts and no brute_force (threshold 8).
    assert_eq!(count(&alerts, "auth_failure"), 5);
    assert_eq!(count(&alerts, "brute_force"), 0);
}

#[test]
fn message_repeated_counts_toward_brute_force() {
    let events = parse_all(&[
        "Jan  2 15:00:00 host sshd[1]: Failed password for root from 10.1.1.1 port 22 ssh2",
        "Jan  2 15:00:20 host sshd[1]: message repeated 7 times: [ Failed password for root from 10.1.1.1 port 22 ssh2]",
    ]);
    assert_eq!(count(&run(&mut engine(), &events), "brute_force"), 1);
}

#[test]
fn ssh_success_and_sudo_rules() {
    let events = parse_all(&[
        "Jan  2 14:35:10 server sshd[2001]: Accepted publickey for alice from 10.0.0.50 port 54321 ssh2",
        "Jan  2 14:40:22 server sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",
        "Jan  2 14:41:00 server sudo: mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh",
        "Jan  2 14:42:00 server sudo: pam_unix(sudo:auth): authentication failure; logname=eve uid=1000 euid=0 tty=/dev/pts/1 ruser=eve rhost=  user=eve",
    ]);
    let alerts = run(&mut engine(), &events);

    let ssh: Vec<_> = alerts
        .iter()
        .filter(|a| a.rule_id == "ssh_success")
        .collect();
    assert_eq!(ssh.len(), 1);
    assert_eq!(ssh[0].user.as_deref(), Some("alice"));

    let sudo: Vec<_> = alerts
        .iter()
        .filter(|a| a.rule_id == "sudo_usage")
        .collect();
    assert_eq!(sudo.len(), 3);
    assert_eq!(sudo[0].severity, Severity::Low);
    assert_eq!(sudo[0].user.as_deref(), Some("alice"));
    assert_eq!(sudo[1].severity, Severity::High);
    assert_eq!(sudo[1].user.as_deref(), Some("mallory"));
    assert_eq!(sudo[2].severity, Severity::High);
    assert_eq!(sudo[2].user.as_deref(), Some("eve"));
    // A failed sudo password is also a failed login.
    assert_eq!(count(&alerts, "auth_failure"), 1);
}

#[test]
fn unrelated_lines_raise_nothing() {
    let ev =
        LogEvent::from_raw("Jan  2 15:00:00 host CRON[1]: (root) CMD (run-parts /etc/cron.hourly)");
    assert!(engine().process(&ev).is_empty());
}
