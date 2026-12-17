use crate::alert::{Alert, Severity};
use crate::event::LogEvent;
use chrono::{DateTime, Duration, Local};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy)]
pub struct BruteForceConfig {
    /// Failures from one IP within `window_secs` that raise an alert.
    pub threshold: u32,
    pub window_secs: u32,
    /// Minimum gap between two alerts for the same IP.
    pub cooldown_secs: u32,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        Self {
            threshold: 8,
            window_secs: 60,
            cooldown_secs: 300,
        }
    }
}

/// How many events between sweeps of idle IPs, to keep memory bounded when
/// following a log for a long time.
const PRUNE_EVERY: u64 = 1024;

pub struct BruteForceDetector {
    threshold: usize,
    window: Duration,
    cooldown: Duration,
    /// Failure timestamps per IP, oldest first.
    failures: HashMap<IpAddr, VecDeque<DateTime<Local>>>,
    /// Last alert time per IP.
    alerted: HashMap<IpAddr, DateTime<Local>>,
    seen: u64,
}

impl BruteForceDetector {
    pub fn new(cfg: BruteForceConfig) -> Self {
        Self {
            threshold: cfg.threshold.max(1) as usize,
            window: Duration::seconds(cfg.window_secs.into()),
            cooldown: Duration::seconds(cfg.cooldown_secs.into()),
            failures: HashMap::new(),
            alerted: HashMap::new(),
            seen: 0,
        }
    }

    pub fn check(&mut self, ev: &LogEvent, failed_login: bool) -> Option<Alert> {
        if !failed_login {
            return None;
        }
        let ip = ev.ip?;
        let now = ev.ts.unwrap_or_else(Local::now);

        self.seen += 1;
        if self.seen % PRUNE_EVERY == 0 {
            self.prune(now);
        }

        let queue = self.failures.entry(ip).or_default();
        // Keep the queue ordered even if lines arrive slightly out of order.
        let pos = queue.partition_point(|t| *t <= now);
        for _ in 0..ev.repeat.max(1) {
            queue.insert(pos, now);
        }
        let cutoff = now - self.window;
        while queue.front().is_some_and(|t| *t < cutoff) {
            queue.pop_front();
        }
        let count = queue.iter().filter(|t| **t <= now).count();

        if count < self.threshold {
            return None;
        }
        if let Some(last) = self.alerted.get(&ip) {
            if now - *last < self.cooldown {
                return None;
            }
        }
        self.alerted.insert(ip, now);

        Some(Alert {
            rule_id: "brute_force",
            severity: Severity::High,
            ts: Some(now),
            ip: Some(ip),
            user: ev.user.clone(),
            message: format!(
                "Possible brute-force attack: {} failures in {} seconds",
                count,
                self.window.num_seconds()
            ),
            raw: ev.raw.clone(),
        })
    }

    /// Drop IPs with no failures in the window and expired cooldowns.
    fn prune(&mut self, now: DateTime<Local>) {
        let cutoff = now - self.window;
        self.failures
            .retain(|_, q| q.back().is_some_and(|t| *t >= cutoff));
        let cooldown = self.cooldown;
        self.alerted.retain(|_, t| now - *t < cooldown);
    }

    #[cfg(test)]
    fn tracked_ips(&self) -> usize {
        self.failures.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn idle_ips_are_pruned() {
        let mut d = BruteForceDetector::new(BruteForceConfig::default());
        let t0 = Local.with_ymd_and_hms(2026, 1, 2, 10, 0, 0).unwrap();
        for i in 0..PRUNE_EVERY {
            let mut ev = LogEvent::from_raw("Failed password");
            ev.ip = Some(IpAddr::from([10, 0, (i / 256) as u8, (i % 256) as u8]));
            // Each IP fails once, an hour apart from the last batch.
            ev.ts = Some(t0 + Duration::seconds(i as i64 * 3600));
            d.check(&ev, true);
        }
        assert!(d.tracked_ips() < 10, "tracked {}", d.tracked_ips());
    }
}
