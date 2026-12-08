// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Daemon-wide holds on hosts that answered a read with 429.
//!
//! When a read gets a 429, `retry_op()` holds the host that answered until the time its
//! `Retry-After` or the read's backoff gives. Every backend in the process shares the holds, and a
//! request to a held host waits for the hold to end before it is sent.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Longest `Retry-After` honored; a server asking for more gets this.
pub const RETRY_AFTER_MAX: Duration = Duration::from_secs(60);

/// Longest jitter added to the end of a hold, so the reads waiting for it don't all send at once.
pub const HOST_HOLD_JITTER_MAX: Duration = Duration::from_millis(250);

/// Hosts, as `host:port`, that no request may be sent to before a given instant.
#[derive(Debug, Default)]
pub struct HostHolds(Mutex<HashMap<String, Instant>>);

impl HostHolds {
    /// Holds `host` until `until`. A hold only moves forward: an earlier `until` changes nothing.
    pub fn hold(&self, host: &str, until: Instant) {
        let mut holds = self.0.lock().unwrap();
        let now = Instant::now();
        holds.retain(|_, end| *end > now);
        let end = holds.entry(host.to_string()).or_insert(until);
        *end = (*end).max(until);
    }

    /// Returns how much longer `host` is held, or `None` if it isn't.
    pub fn remaining(&self, host: &str) -> Option<Duration> {
        let holds = self.0.lock().unwrap();
        let remaining = holds.get(host)?.checked_duration_since(Instant::now())?;
        (!remaining.is_zero()).then_some(remaining)
    }

    /// Returns how long a request to `host` must wait: the rest of its hold, plus a random jitter
    /// of up to a quarter of that and at most `HOST_HOLD_JITTER_MAX`.
    pub fn wait(&self, host: &str) -> Option<Duration> {
        let remaining = self.remaining(host)?;
        Some(remaining + super::random_up_to((remaining / 4).min(HOST_HOLD_JITTER_MAX)))
    }
}

lazy_static::lazy_static! {
    /// The holds shared by every backend in the process.
    pub static ref HOST_HOLDS: HostHolds = HostHolds::default();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_hold_only_moves_forward() {
        let holds = HostHolds::default();
        assert_eq!(holds.remaining("a:443"), None);
        assert_eq!(holds.wait("a:443"), None);

        let now = Instant::now();
        holds.hold("a:443", now + Duration::from_secs(10));
        holds.hold("a:443", now + Duration::from_secs(5));
        let remaining = holds.remaining("a:443").unwrap();
        assert!(remaining > Duration::from_secs(9) && remaining <= Duration::from_secs(10));
        // Other hosts aren't held.
        assert_eq!(holds.remaining("b:443"), None);

        holds.hold("a:443", now + Duration::from_secs(20));
        assert!(holds.remaining("a:443").unwrap() > Duration::from_secs(19));

        let wait = holds.wait("a:443").unwrap();
        assert!(wait > Duration::from_secs(19));
        assert!(wait <= Duration::from_secs(20) + HOST_HOLD_JITTER_MAX);
    }

    #[test]
    fn test_host_hold_ends() {
        let holds = HostHolds::default();
        holds.hold("a:443", Instant::now() + Duration::from_millis(20));
        assert!(holds.remaining("a:443").is_some());
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(holds.remaining("a:443"), None);

        // A hold that has already ended is dropped by the next hold.
        holds.hold("b:443", Instant::now() + Duration::from_secs(1));
        assert_eq!(holds.0.lock().unwrap().len(), 1);
    }
}
