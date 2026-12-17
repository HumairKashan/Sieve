# Sieve

A small, fast command-line tool that reads Linux auth logs (`/var/log/auth.log`,
`/var/log/secure`, `journalctl` output) and raises alerts for failed logins,
brute-force attempts, successful SSH logins and sudo activity.

Sieve grew out of the earlier *Sentinel* project. It keeps the same rules and
flags, and fixes follow mode, parsing and output problems (see
[CHANGELOG.md](CHANGELOG.md)).

## Install

```bash
cargo install --path .
# or
cargo build --release   # binary at target/release/sieve
```

Needs Rust 1.80 or newer.

## Usage

```bash
# Scan a file once
sieve --file /var/log/auth.log

# Keep watching it, like tail -f (handles truncation and log rotation)
sieve --file /var/log/auth.log --follow

# Read from a pipe
journalctl -u ssh -o short | sieve --stdin

# JSON Lines for scripts and SIEMs (the --summary goes to stderr, so stdout stays pure JSON)
sieve --file /var/log/auth.log --json --summary

# Only what matters
sieve --file /var/log/auth.log --min-severity medium
```

| Flag | Default | Meaning |
|------|---------|---------|
| `--file <path>` | | Log file to read (use this or `--stdin`) |
| `--stdin` | | Read lines from standard input |
| `--follow` | off | Keep reading new lines from `--file` |
| `--json` | off | One JSON object per alert |
| `--summary` | off | Totals by rule, top IPs and top users at the end |
| `--min-severity <info\|low\|medium\|high>` | `info` | Hide alerts below this level |
| `--brute-threshold <n>` | `8` | Failures from one IP that count as brute force |
| `--brute-window-secs <n>` | `60` | Sliding window for that count |
| `--brute-cooldown-secs <n>` | `300` | Quiet period before alerting on the same IP again |

## Rules

| Rule | Severity | Fires on |
|------|----------|----------|
| `auth_failure` | Medium | `Failed password/publickey/keyboard-interactive`, and PAM `authentication failure` from services other than sshd |
| `brute_force` | High | `--brute-threshold` failures from one IP inside `--brute-window-secs` |
| `ssh_success` | Info | `Accepted password/publickey/keyboard-interactive` |
| `sudo_usage` | Low / High / Info | Low for a sudo `COMMAND=`, High for a failed sudo password or `NOT in sudoers` |

Notes on how lines are counted:

- sshd logs each bad password twice, once through PAM and once itself. Sieve
  counts it once, so the brute-force threshold means real attempts.
- `message repeated N times: [ Failed password ... ]` counts as N failures.
- For sudo lines, `user` is the person who ran sudo, not the target account.
- Timestamps: classic syslog (`Jan  2 14:30:12`, year inferred, including
  December logs read in January) and ISO 8601 / RFC 3339 (the default on newer
  rsyslog and journald exports).
- IPv4 and IPv6 (including compressed forms like `2001:db8::1`). The address
  after `from` or `rhost=` is preferred over any other number in the line.

## Output

```
2026-01-02 14:30:54 [High] brute_force ip=192.168.1.100 user=admin :: Possible brute-force attack: 8 failures in 60 seconds
2026-01-02 14:35:10 [Info] ssh_success ip=10.0.0.50 user=alice :: Successful SSH login
```

```json
{"rule_id":"brute_force","severity":"High","ts":"2026-01-02T14:30:54+04:00","ip":"192.168.1.100","user":"admin","message":"Possible brute-force attack: 8 failures in 60 seconds","raw":"Jan  2 14:30:54 server sshd[1008]: Failed password for admin from 192.168.1.100 port 55008 ssh2"}
```

`ts` is `null` when a line has no timestamp Sieve can read.

## Hardening

Log lines are partly attacker-controlled (usernames, for example), so:

- Invalid UTF-8 is replaced, never fatal: one bad byte can't stop monitoring.
- Control characters are escaped in the human-readable output, so a crafted
  username can't send escape sequences to your terminal. JSON output is escaped
  by the serializer.
- Per-IP state is pruned periodically, so a long `--follow` run against many
  source addresses doesn't grow without bound.

## Layout

```
src/
├── main.rs        entry point: wires reader → parser → rules → output
├── cli.rs         flags (clap)
├── reader.rs      file / stdin / follow readers
├── parser.rs      timestamp, IP and user extraction
├── event.rs       LogEvent
├── rules/         auth.rs, sudo.rs, brute.rs, and the Engine in mod.rs
├── alert.rs       Alert and Severity
├── output.rs      pretty and JSON Lines output, summary
└── stats.rs       counters for the summary
tests/
├── detections.rs  rule engine tests
└── cli.rs         end-to-end tests of the binary, including follow mode
```

## Development

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Roadmap

- Custom rules from `rules.yaml` (the file is a placeholder for now)
- More log formats (nginx, Apache)
- Alert sinks (webhook, Slack, email)
- GeoIP enrichment
