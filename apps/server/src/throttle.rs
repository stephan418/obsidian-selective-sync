use std::num::NonZeroU32;
use std::time::Duration;

use governor::clock::{Clock, DefaultClock};
use governor::middleware::NoOpMiddleware;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};

/// Login rate limiting via GCRA: every `POST /api/auth/login`
/// reserves a token from one global bucket - the reserve model. In OPAQUE
/// the client tests each password guess locally, right after unblinding the
/// OPRF output and recovering the envelope, so every KE1 -> KE2 exchange is
/// an online guess and is charged up front. There is no failure accounting
/// to race or lag: failed or abandoned handshakes need no bookkeeping, and
/// no counter is ever reset.
pub struct LoginLimiter(RateLimiter<NotKeyed, InMemoryState, DefaultClock, NoOpMiddleware>);

impl LoginLimiter {
    pub fn new() -> LoginLimiter {
        // Sustained: 1 attempt per 30s (~2880/day), burst: 5.
        let quota = Quota::with_period(Duration::from_secs(30))
            .expect("nonzero period")
            .allow_burst(NonZeroU32::new(5).expect("nonzero burst"));
        LoginLimiter(RateLimiter::direct(quota))
    }

    /// `Err(retry_after)` when the budget is spent. The GCRA check-then-record
    /// is atomic, so a stampede of concurrent logins cannot overdraw.
    pub fn begin(&self) -> Result<(), Duration> {
        self.0
            .check()
            .map_err(|nu| nu.wait_time_from(DefaultClock::default().now()))
    }
}

impl Default for LoginLimiter {
    fn default() -> Self {
        LoginLimiter::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_refusal_with_bounded_retry() {
        let limiter = LoginLimiter::new();
        for _ in 0..5 {
            assert!(limiter.begin().is_ok(), "burst of 5 must pass");
        }
        match limiter.begin() {
            Ok(()) => panic!("6th login within the burst window must be refused"),
            Err(retry_after) => {
                assert!(
                    retry_after <= Duration::from_secs(30),
                    "retry-after bounded by the refill period"
                );
            }
        }
    }
}
