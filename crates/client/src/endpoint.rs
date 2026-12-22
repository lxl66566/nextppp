//! Remote endpoint pool: round-robin selection and per-endpoint failure
//! backoff shared by plain and bond dials.

use std::{
    collections::HashSet,
    fmt::Write as _,
    sync::Mutex,
    time::{Duration, Instant},
};

use nextppp_common::Endpoint;

/// Base delay before a failed endpoint is preferred again.
const BACKOFF_BASE: Duration = Duration::from_secs(2);
/// Backoff ceiling for an endpoint that keeps failing.
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Shared endpoint selector and health tracker.
pub struct EndpointPool {
    state: Mutex<State>,
}

struct State {
    entries: Vec<Entry>,
    cursor: usize,
}

struct Entry {
    endpoint: Endpoint,
    failures: u32,
    backoff_until: Option<Instant>,
}

impl EndpointPool {
    /// Creates a pool from a non-empty, duplicate-free endpoint list.
    ///
    /// # Errors
    ///
    /// Empty endpoint list or duplicate endpoint.
    pub fn new(endpoints: Vec<Endpoint>) -> anyhow::Result<Self> {
        anyhow::ensure!(!endpoints.is_empty(), "endpoint pool must not be empty");
        let mut seen = HashSet::with_capacity(endpoints.len());
        for endpoint in &endpoints {
            anyhow::ensure!(
                seen.insert(endpoint.clone()),
                "duplicate endpoint {endpoint}"
            );
        }
        Ok(Self {
            state: Mutex::new(State {
                entries: endpoints
                    .into_iter()
                    .map(|endpoint| Entry {
                        endpoint,
                        failures: 0,
                        backoff_until: None,
                    })
                    .collect(),
                cursor: 0,
            }),
        })
    }

    /// Picks the next endpoint. Healthy endpoints rotate round-robin; when
    /// every endpoint is in backoff the one whose backoff expires soonest is
    /// probed (ties in rotation order), so dialing never stops.
    #[must_use]
    pub fn select(&self, now: Instant) -> Endpoint {
        let mut state = self.state.lock().expect("endpoint pool poisoned");
        let n = state.entries.len();
        for offset in 0..n {
            let idx = (state.cursor + offset) % n;
            if state.entries[idx]
                .backoff_until
                .is_none_or(|until| until <= now)
            {
                state.cursor = (idx + 1) % n;
                return state.entries[idx].endpoint.clone();
            }
        }
        let mut best = state.cursor;
        for offset in 1..n {
            let idx = (state.cursor + offset) % n;
            if state.entries[idx].backoff_until < state.entries[best].backoff_until {
                best = idx;
            }
        }
        state.cursor = (best + 1) % n;
        state.entries[best].endpoint.clone()
    }

    /// Clears an endpoint's failure count and backoff after a successful
    /// dial and handshake.
    pub fn record_success(&self, endpoint: &Endpoint) {
        let mut state = self.state.lock().expect("endpoint pool poisoned");
        if let Some(entry) = state.entries.iter_mut().find(|e| &e.endpoint == endpoint) {
            entry.failures = 0;
            entry.backoff_until = None;
        }
    }

    /// Puts an endpoint into exponential backoff after a routine dial
    /// failure (RST, timeout, refusal).
    pub fn record_failure(&self, endpoint: &Endpoint, now: Instant) {
        let mut state = self.state.lock().expect("endpoint pool poisoned");
        if let Some(entry) = state.entries.iter_mut().find(|e| &e.endpoint == endpoint) {
            entry.failures = entry.failures.saturating_add(1);
            entry.backoff_until = Some(now + backoff_delay(entry.failures));
        }
    }

    /// Short endpoint list for aggregate error messages and logs.
    #[must_use]
    pub fn summary(&self) -> String {
        const MAX_LISTED: usize = 3;
        let state = self.state.lock().expect("endpoint pool poisoned");
        let total = state.entries.len();
        let mut out = String::new();
        for (i, entry) in state.entries.iter().take(MAX_LISTED).enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&entry.endpoint.to_string());
        }
        if total > MAX_LISTED {
            let _ = write!(out, " (+{} more)", total - MAX_LISTED);
        }
        out
    }
}

fn backoff_delay(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(5);
    BACKOFF_BASE.saturating_mul(1 << exponent).min(BACKOFF_MAX)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use nextppp_common::addr::Host;

    use super::*;

    fn endpoint(port: u16) -> Endpoint {
        Endpoint::new(Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), port)
    }

    fn make_pool(ports: &[u16]) -> EndpointPool {
        EndpointPool::new(ports.iter().copied().map(endpoint).collect()).unwrap()
    }

    #[test]
    fn round_robin_rotates_healthy_endpoints() {
        let pool = make_pool(&[1, 2, 3]);
        let now = Instant::now();
        assert_eq!(pool.select(now), endpoint(1));
        assert_eq!(pool.select(now), endpoint(2));
        assert_eq!(pool.select(now), endpoint(3));
        assert_eq!(pool.select(now), endpoint(1));
        assert_eq!(pool.summary(), "127.0.0.1:1, 127.0.0.1:2, 127.0.0.1:3");
    }

    #[test]
    fn failure_backs_off_and_success_resets() {
        let pool = make_pool(&[1, 2]);
        let t0 = Instant::now();
        let almost = BACKOFF_BASE.saturating_sub(Duration::from_millis(1));
        assert_eq!(pool.select(t0), endpoint(1));
        pool.record_failure(&endpoint(1), t0);
        let t1 = t0 + Duration::from_millis(100);
        assert_eq!(pool.select(t1), endpoint(2));
        // Still in backoff: the healthy endpoint keeps serving.
        assert_eq!(pool.select(t1), endpoint(2));
        // Backoff expires and rotation reaches the recovered endpoint.
        assert_eq!(pool.select(t0 + almost), endpoint(2));
        assert_eq!(pool.select(t0 + BACKOFF_BASE), endpoint(1));

        // Success clears the failure count: the next failure uses the base
        // delay, not the doubled one.
        let pool = make_pool(&[1, 2]);
        pool.record_failure(&endpoint(1), t0);
        pool.record_success(&endpoint(1));
        assert_eq!(pool.select(t0), endpoint(1));
        pool.record_failure(&endpoint(1), t0);
        assert_eq!(pool.select(t0 + almost), endpoint(2));
        assert_eq!(pool.select(t0 + BACKOFF_BASE), endpoint(1));
    }

    #[test]
    fn all_backing_off_selects_earliest_expiry() {
        let pool = make_pool(&[1, 2]);
        let t0 = Instant::now();
        pool.record_failure(&endpoint(1), t0);
        pool.record_failure(&endpoint(2), t0 + Duration::from_millis(500));
        // Endpoint 1's backoff expires first, so it is probed while every
        // endpoint is backing off.
        assert_eq!(pool.select(t0 + Duration::from_secs(1)), endpoint(1));
    }

    #[test]
    fn backoff_grows_exponentially_with_cap() {
        assert_eq!(backoff_delay(1), Duration::from_secs(2));
        assert_eq!(backoff_delay(2), Duration::from_secs(4));
        assert_eq!(backoff_delay(3), Duration::from_secs(8));
        assert_eq!(backoff_delay(6), BACKOFF_MAX);
        assert_eq!(backoff_delay(u32::MAX), BACKOFF_MAX);
    }

    #[test]
    fn rejects_empty_and_duplicate_endpoints() {
        assert!(EndpointPool::new(Vec::new()).is_err());
        assert!(EndpointPool::new(vec![endpoint(1), endpoint(1)]).is_err());
        let pool = make_pool(&[1, 2, 3, 4]);
        assert_eq!(
            pool.summary(),
            "127.0.0.1:1, 127.0.0.1:2, 127.0.0.1:3 (+1 more)"
        );
    }
}
