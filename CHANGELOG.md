# Changelog

## 0.2.0: Sieve (from Sentinel 0.1.0)

### Bugs fixed
- **Follow mode repeated every alert forever.** At each end of file it reopened
  the log from the start, so all old lines were re-processed every 250 ms. It
  now keeps its position, holds partial lines until complete, and reopens only
  when the file is truncated or replaced (rotation).
- **One invalid UTF-8 byte stopped the program.** An attacker could end
  monitoring by trying a username with invalid bytes. Lines are now decoded
  lossily.
- `Failed password for invalid user hacker` reported the user as `invalid`.
- Each sshd password failure was counted twice (PAM line and sshd line), so
  brute force fired at half the configured threshold.
- `--follow` on a missing file panicked; it now prints a clear error.
- Piping output into `head` (or anything that closes early) panicked.
- `--file` and `--stdin` together, `--follow` without a file, and a
  brute-force threshold of 0 were silently accepted. They are now errors.
- `--json --summary` mixed plain text into the JSON stream. The summary now
  goes to stderr in JSON mode.
- December logs read in January were dated in the future.
- Ambiguous local times (DST fall-back hour) lost their timestamp.
- IPv6 addresses in compressed form (`2001:db8::1`) weren't recognized, and
  version strings like `9.6.1.2.3` could be read as IPs.
- Brute-force state grew without bound during long follow runs.
- Out-of-order timestamps could break the sliding window.

### Improvements
- Crate and binary renamed to `sieve`.
- The binary uses the library crate instead of compiling every module twice.
- Regexes compile once instead of on every line.
- New flags: `--min-severity`, `--brute-cooldown-secs` (was hard-coded to 5 min).
- ISO 8601 / RFC 3339 timestamps, `rhost=` addresses, `message repeated N
  times`, `NOT in sudoers`, failed sudo passwords.
- sudo alerts now name the user who ran sudo rather than the target (`root`).
- Pretty output shows the timestamp and escapes control characters.
- Summary adds a total and top users; ordering is deterministic.

### Tests
- The old integration tests built mock types and never called the real code.
  They are replaced by 34 tests: parser and reader unit tests, rule-engine
  tests, and end-to-end tests of the binary including follow mode, truncation,
  stdin, invalid UTF-8 and argument validation.
- `samples/auth_sample.log` had leftover markdown instructions at the top;
  they are removed.
