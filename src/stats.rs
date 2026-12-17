use crate::alert::Alert;
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Default, Debug)]
pub struct Stats {
    pub by_rule: HashMap<&'static str, usize>,
    pub by_ip: HashMap<IpAddr, usize>,
    pub by_user: HashMap<String, usize>,
}

impl Stats {
    pub fn observe(&mut self, a: &Alert) {
        *self.by_rule.entry(a.rule_id).or_default() += 1;
        if let Some(ip) = a.ip {
            *self.by_ip.entry(ip).or_default() += 1;
        }
        if let Some(u) = &a.user {
            *self.by_user.entry(u.clone()).or_default() += 1;
        }
    }

    pub fn total(&self) -> usize {
        self.by_rule.values().sum()
    }
}

/// Entries sorted by count (descending), then key, so output is deterministic.
pub fn ranked<K: Ord + Clone>(m: &HashMap<K, usize>) -> Vec<(K, usize)> {
    let mut v: Vec<(K, usize)> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}
