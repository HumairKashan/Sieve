//! End-to-end tests of the `sieve` binary.

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

fn sieve() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sieve"))
}

fn sample() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples/auth_sample.log")
}

fn temp_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sieve-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// Start `sieve --follow --json` on a file; stdout lines arrive on the channel.
fn follow(path: &PathBuf) -> (Child, Receiver<String>) {
    let mut child = sieve()
        .args(["--follow", "--json", "--file"])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    (child, rx)
}

fn recv(rx: &Receiver<String>) -> String {
    rx.recv_timeout(Duration::from_secs(5))
        .expect("timed out waiting for an alert")
}

fn stop(mut child: Child) {
    child.kill().unwrap();
    let _ = child.wait();
}

#[test]
fn sample_log_json_output() {
    let out = sieve()
        .args(["--json", "--file"])
        .arg(sample())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let alerts: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every stdout line is JSON"))
        .collect();
    let n = |r: &str| alerts.iter().filter(|a| a["rule_id"] == r).count();

    assert_eq!(n("auth_failure"), 10);
    assert_eq!(n("brute_force"), 1);
    assert_eq!(n("ssh_success"), 3);
    assert_eq!(n("sudo_usage"), 2);

    let hacker = alerts.iter().find(|a| a["ip"] == "203.0.113.50").unwrap();
    assert_eq!(hacker["user"], "hacker");
}

#[test]
fn json_summary_goes_to_stderr() {
    let out = sieve()
        .args(["--json", "--summary", "--file"])
        .arg(sample())
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.lines().all(|l| l.starts_with('{')));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Total alerts: 16"), "{stderr}");
    assert!(stderr.contains("192.168.1.100: 9"), "{stderr}");
}

#[test]
fn pretty_output_and_min_severity() {
    let out = sieve()
        .args(["--min-severity", "high", "--file"])
        .arg(sample())
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    assert!(lines[0].contains("[High] brute_force ip=192.168.1.100"));
    assert!(lines[0].ends_with(":: Possible brute-force attack: 8 failures in 60 seconds"));
}

#[test]
fn stdin_input() {
    let mut child = sieve()
        .args(["--stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"Jan  2 14:45:30 server sshd[2201]: Accepted password for bob from 10.0.0.75 port 61234 ssh2\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(r#""rule_id":"ssh_success""#), "{stdout}");
}

#[test]
fn invalid_utf8_in_log_is_tolerated() {
    let path = temp_file("bad-utf8.log");
    fs::write(
        &path,
        b"Jan  2 15:00:00 h sshd[1]: Failed password for invalid user \xff\xfe from 10.2.2.2 port 22 ssh2\n\
          Jan  2 15:00:01 h sshd[1]: Failed password for root from 10.2.2.2 port 22 ssh2\n",
    )
    .unwrap();
    let out = sieve().arg("--file").arg(&path).output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 2);
}

#[test]
fn bad_arguments_are_rejected() {
    let fails = |args: &[&str]| !sieve().args(args).output().unwrap().status.success();
    assert!(fails(&[]), "no input given");
    assert!(fails(&["--stdin", "--file", "x.log"]), "both inputs");
    assert!(fails(&["--stdin", "--follow"]), "--follow needs a file");
    assert!(
        fails(&["--brute-threshold", "0", "--stdin"]),
        "zero threshold would alert on every failure"
    );
}

#[test]
fn missing_file_gives_a_clear_error() {
    let out = sieve()
        .args(["--file", "does/not/exist.log"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("cannot open does/not/exist.log"),
        "{stderr}"
    );
}

/// Follow mode must report new lines once each. The old version re-read the
/// whole file on every poll, repeating every alert forever.
#[test]
fn follow_reports_each_new_line_once() {
    let path = temp_file("follow.log");
    fs::write(
        &path,
        "Jan  2 14:35:10 server sshd[1]: Accepted publickey for alice from 10.0.0.50 port 1 ssh2\n",
    )
    .unwrap();
    let (child, rx) = follow(&path);
    assert!(recv(&rx).contains("alice"));

    // Append a line in two pieces, to exercise partial-line handling.
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"Jan  2 14:36:00 server sshd[2]: Accepted password ")
        .unwrap();
    f.flush().unwrap();
    thread::sleep(Duration::from_millis(400));
    f.write_all(b"for bob from 10.0.0.75 port 2 ssh2\n")
        .unwrap();
    drop(f);

    let second = recv(&rx);
    assert!(second.contains(r#""user":"bob""#), "{second}");

    // Several polls later, nothing has been repeated.
    thread::sleep(Duration::from_millis(1000));
    let extra: Vec<String> = rx.try_iter().collect();
    stop(child);
    assert!(extra.is_empty(), "unexpected repeats: {extra:?}");
}

#[test]
fn follow_handles_truncation() {
    let path = temp_file("truncate.log");
    fs::write(
        &path,
        "Jan  2 14:35:10 server sshd[1]: Accepted publickey for alice from 10.0.0.50 port 1 ssh2\n\
         Jan  2 14:35:11 server sshd[1]: Accepted publickey for alice from 10.0.0.50 port 1 ssh2\n",
    )
    .unwrap();
    let (child, rx) = follow(&path);
    recv(&rx);
    recv(&rx);

    // copytruncate-style rotation: emptied in place, then written again.
    fs::write(&path, "").unwrap();
    thread::sleep(Duration::from_millis(600));
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(
        b"Jan  2 14:40:00 server sshd[3]: Accepted password for carol from 10.0.0.9 port 3 ssh2\n",
    )
    .unwrap();
    drop(f);

    let line = recv(&rx);
    stop(child);
    assert!(line.contains("carol"), "{line}");
}
