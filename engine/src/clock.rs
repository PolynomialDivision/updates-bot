//! Wall time and randomness, injected so that a round on the same state with the same answers
//! gives the same result (tests, and replays with recorded answers).

use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc, Mutex,
};

/// Seconds since the Unix epoch, UTC. The store and the reports keep whole seconds.
pub type Timestamp = i64;

/// Where "now" comes from.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// The system's clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
}

/// A clock that only moves when told to (tests, replays).
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn at(now: Timestamp) -> Arc<Self> {
        Arc::new(ManualClock(AtomicI64::new(now)))
    }

    pub fn set(&self, now: Timestamp) {
        self.0.store(now, Ordering::SeqCst);
    }

    pub fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        self.0.load(Ordering::SeqCst)
    }
}

/// A small, seedable source of jitter (xorshift64*): backoff only needs "not all at once",
/// and a fixed seed makes a test's waits repeatable.
#[derive(Debug)]
pub struct Jitter(Mutex<u64>);

impl Jitter {
    pub fn seeded(seed: u64) -> Self {
        // xorshift has a fixed point at zero
        Jitter(Mutex::new(seed.max(1)))
    }

    /// Seeded from the clock: different per process, which is all backoff needs.
    pub fn from_time() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64);
        Self::seeded(nanos)
    }

    /// A number in `0..bound` (0 when `bound` is 0).
    pub fn below(&self, bound: u64) -> u64 {
        if bound == 0 {
            return 0;
        }
        let mut x = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *x ^= *x >> 12;
        *x ^= *x << 25;
        *x ^= *x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound
    }
}

/// An RFC 3339 rendering of `t` (UTC, whole seconds), as reports and logs show times.
pub fn rfc3339(t: Timestamp) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_gives_the_same_jitter() {
        let a = Jitter::seeded(7);
        let b = Jitter::seeded(7);
        let first: Vec<u64> = (0..5).map(|_| a.below(1000)).collect();
        let second: Vec<u64> = (0..5).map(|_| b.below(1000)).collect();
        assert_eq!(first, second);
        assert!(first.iter().all(|n| *n < 1000));
        assert_eq!(a.below(0), 0);
    }

    #[test]
    fn times_render_as_rfc_3339() {
        assert_eq!(rfc3339(1_796_342_400), "2026-12-04T00:00:00Z");
    }
}
