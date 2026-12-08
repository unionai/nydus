// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! The daemon-wide stop that ends reads' waits.
//!
//! A read can wait a long time while a registry rate limits it: for a host's hold, between
//! retries, or for another read of its chunk. When the daemon stops, those waits end at once and
//! the read fails, as a read whose connection is shut down does, instead of holding up the stop.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Wakes every wait in `sleep()`, so each checks again whether it should end.
static WAKE: (Mutex<()>, Condvar) = (Mutex::new(()), Condvar::new());

/// Wakes the waits in `sleep()`, after something one of them watches has changed.
pub(crate) fn notify() {
    let _guard = WAKE.0.lock().unwrap();
    WAKE.1.notify_all();
}

/// Sleeps for `duration`, unless the daemon stops or `cancelled` returns true first. Returns false
/// if the sleep ended early for either. Whatever makes `cancelled` true must call `notify()`.
pub(crate) fn sleep(duration: Duration, cancelled: impl Fn() -> bool) -> bool {
    let stop = daemon_stop();
    let deadline = Instant::now() + duration;
    let mut guard = WAKE.0.lock().unwrap();
    loop {
        if stop.is_stopped() || cancelled() {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        guard = WAKE.1.wait_timeout(guard, deadline - now).unwrap().0;
    }
}

/// A stop signal for the reads of a daemon.
pub(crate) struct Stop(AtomicBool);

impl Stop {
    /// Stops: every wait in `sleep()` ends now, and later ones end at once.
    pub(crate) fn stop(&self) {
        self.0.store(true, Ordering::Release);
        notify();
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[cfg(not(test))]
static DAEMON_STOP: Stop = Stop(AtomicBool::new(false));

/// The daemon's stop signal.
#[cfg(not(test))]
pub(crate) fn daemon_stop() -> &'static Stop {
    &DAEMON_STOP
}

// Each test thread has its own signal, so a test that stops reads doesn't stop other tests'.
#[cfg(test)]
thread_local! {
    static THREAD_STOP: &'static Stop = Box::leak(Box::new(Stop(AtomicBool::new(false))));
}

#[cfg(test)]
pub(crate) fn daemon_stop() -> &'static Stop {
    THREAD_STOP.with(|s| *s)
}

/// Ends the waits of every read in the daemon, which then fail. Call it only when the whole
/// daemon stops: unmounting one of its filesystems must leave the others' reads alone.
pub fn stop_reads() {
    daemon_stop().stop();
}

/// Returns true once the daemon has stopped its reads.
pub fn reads_stopped() -> bool {
    daemon_stop().is_stopped()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn test_sleep_runs_its_course() {
        let start = Instant::now();
        assert!(sleep(Duration::from_millis(50), || false));
        assert!(start.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn test_sleep_ends_when_the_daemon_stops() {
        let stop = daemon_stop();
        let start = Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(100));
                stop.stop();
            });
            assert!(!sleep(Duration::from_secs(30), || false));
        });
        assert!(start.elapsed() < Duration::from_secs(5));
        // Later sleeps end at once.
        assert!(!sleep(Duration::from_secs(30), || false));
        assert!(reads_stopped());
    }

    #[test]
    fn test_sleep_ends_when_cancelled() {
        let cancelled = AtomicBool::new(false);
        let start = Instant::now();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(100));
                cancelled.store(true, Ordering::Release);
                notify();
            });
            assert!(!sleep(Duration::from_secs(30), || cancelled
                .load(Ordering::Acquire)));
        });
        assert!(start.elapsed() < Duration::from_secs(5));
        // Another thread's stop signal is untouched.
        assert!(!reads_stopped());
    }
}
