use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;

use plugins::events::WebReply;

use super::signing::hmac_sha256;

const TOO_MANY: u16 = 429;
const REFUSED: [u16; 2] = [401, 403];
const MOST_REFUSALS: usize = 10;
const REFUSALS_WITHIN: f64 = 60.0;
const FIRST_WAIT: f64 = 1.0;
const LONGEST_WAIT: f64 = 600.0;
const MOST_BUCKETS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    Shared { host: String, mark: [u8; 32] },
    Own { host: String, plugin: String },
}

#[derive(Debug, Default)]
struct Bucket {
    held_until: f64,
    refusals: VecDeque<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    Fine,
    Wrong,
}

pub struct Pacer {
    key: [u8; 32],
    buckets: HashMap<Key, Bucket>,
}

impl Default for Pacer {
    fn default() -> Self {
        let state = std::collections::hash_map::RandomState::new();
        let mut key = [0u8; 32];
        for (at, part) in key.chunks_mut(8).enumerate() {
            part.copy_from_slice(&state.hash_one(at).to_le_bytes());
        }
        Self { key, buckets: HashMap::new() }
    }
}

fn seconds(reply: &WebReply, name: &str) -> Option<f64> {
    reply.header(name).and_then(|value| value.trim().parse::<f64>().ok()).filter(|wait| wait.is_finite() && *wait >= 0.0)
}

impl Pacer {
    pub fn key(&self, host: &str, plugin: &str, secret: Option<&str>) -> Key {
        match secret {
            Some(value) => Key::Shared { host: host.to_owned(), mark: hmac_sha256(&self.key, value.as_bytes()) },
            None => Key::Own { host: host.to_owned(), plugin: plugin.to_owned() },
        }
    }

    pub fn wait(&self, key: &Key, now: f64) -> Option<f64> {
        let held = self.buckets.get(key)?.held_until;
        (held > now).then_some(held - now)
    }

    pub fn heard(&mut self, key: &Key, reply: &WebReply, now: f64) -> Heard {
        if self.buckets.len() >= MOST_BUCKETS && !self.buckets.contains_key(key) {
            self.buckets.retain(|_, bucket| bucket.held_until > now || !bucket.refusals.is_empty());
        }
        let bucket = self.buckets.entry(key.clone()).or_default();
        let after = seconds(reply, "retry-after").or_else(|| seconds(reply, "x-ratelimit-reset-after"));
        let is_spent = reply.header("x-ratelimit-remaining").is_some_and(|left| left.trim() == "0");
        if reply.status == TOO_MANY || is_spent {
            let wait = after.unwrap_or(FIRST_WAIT).clamp(0.0, LONGEST_WAIT);
            bucket.held_until = bucket.held_until.max(now + wait);
        }
        if !matches!(key, Key::Shared { .. }) || !REFUSED.contains(&reply.status) {
            return Heard::Fine;
        }
        bucket.refusals.push_back(now);
        while bucket.refusals.front().is_some_and(|at| now - at > REFUSALS_WITHIN) {
            bucket.refusals.pop_front();
        }
        if bucket.refusals.len() >= MOST_REFUSALS {
            bucket.refusals.clear();
            Heard::Wrong
        } else {
            Heard::Fine
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, headers: &[(&str, &str)]) -> WebReply {
        let headers = headers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        WebReply { status, headers, ..WebReply::default() }
    }

    #[test]
    fn the_same_secret_shares_its_limits_and_nothing_else_does() {
        let pacer = Pacer::default();
        let (one, two) = (pacer.key("discord.com", "logger", Some("t")), pacer.key("discord.com", "other", Some("t")));
        assert_eq!(one, two, "two plugins with the same token");
        assert_ne!(pacer.key("discord.com", "logger", Some("u")), one);
        assert_ne!(pacer.key("discord.com", "logger", None), pacer.key("discord.com", "other", None), "no secret, no sharing");
        assert!(!format!("{one:?}").contains("\"t\""));
        assert_ne!(Pacer::default().key("discord.com", "logger", Some("t")), one, "the mark changes with every start of the client");
    }

    #[test]
    fn a_host_that_asks_to_wait_is_waited_for() {
        let mut pacer = Pacer::default();
        let key = pacer.key("discord.com", "logger", Some("t"));
        assert_eq!(pacer.wait(&key, 0.0), None);
        pacer.heard(&key, &reply(429, &[("retry-after", "2.5")]), 10.0);
        assert_eq!((pacer.wait(&key, 11.0), pacer.wait(&key, 12.5)), (Some(1.5), None));
        pacer.heard(&key, &reply(200, &[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset-after", "3")]), 20.0);
        assert_eq!(pacer.wait(&key, 21.0), Some(2.0));
        pacer.heard(&key, &reply(429, &[("retry-after", "999999")]), 30.0);
        assert_eq!(pacer.wait(&key, 30.0), Some(LONGEST_WAIT));
    }

    #[test]
    fn a_secret_refused_again_and_again_is_wrong() {
        let mut pacer = Pacer::default();
        let key = pacer.key("discord.com", "logger", Some("t"));
        let heard: Vec<Heard> = (0..MOST_REFUSALS).map(|at| pacer.heard(&key, &reply(401, &[]), at as f64)).collect();
        assert_eq!(heard.last(), Some(&Heard::Wrong));
        assert!(heard[..MOST_REFUSALS - 1].iter().all(|heard| *heard == Heard::Fine));
        let slow: Vec<Heard> = (0..MOST_REFUSALS * 2).map(|at| pacer.heard(&key, &reply(403, &[]), 100.0 + at as f64 * 10.0)).collect();
        assert!(slow.iter().all(|heard| *heard == Heard::Fine), "spread over more than a minute");
        let own = pacer.key("discord.com", "logger", None);
        assert!((0..20).all(|at| pacer.heard(&own, &reply(401, &[]), at as f64) == Heard::Fine));
    }
}
