//! Bounded in-memory authenticated-request rate limiting for backup v2.
//!
//! The limiter is consulted only after a request's Ed25519 signature and
//! timestamp have been verified. It uses a fixed window per signer DID, with a
//! hard cap on the number of signer buckets retained in memory. Expired buckets
//! are removed on each check; when the cap is full, a new signer is refused
//! (with Retry-After) rather than growing memory without bound.

use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy)]
struct Window {
    started_at: u64,
    count: u64,
}

pub(crate) struct V2RateLimiter {
    buckets: Mutex<HashMap<String, Window>>,
    max_signers: usize,
}

impl V2RateLimiter {
    pub(crate) fn new(max_signers: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_signers,
        }
    }

    /// Account one authenticated request for `signer` at `now` (unix seconds).
    ///
    /// Returns `Err(retry_after_secs)` when the per-signer request budget is
    /// exhausted or when the bounded bucket table is full.
    pub(crate) fn check(
        &self,
        signer: &str,
        now: u64,
        max_requests: u64,
        window_secs: u64,
    ) -> Result<(), u64> {
        if window_secs == 0 || max_requests == 0 || self.max_signers == 0 {
            return Err(1);
        }
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        buckets.retain(|_, bucket| now < bucket.started_at.saturating_add(window_secs));

        if let Some(bucket) = buckets.get_mut(signer) {
            if bucket.count >= max_requests {
                let retry_after = bucket
                    .started_at
                    .saturating_add(window_secs)
                    .saturating_sub(now)
                    .max(1);
                return Err(retry_after);
            }
            bucket.count = bucket.count.saturating_add(1);
            return Ok(());
        }

        if buckets.len() >= self.max_signers {
            let retry_after = buckets
                .values()
                .map(|bucket| {
                    bucket
                        .started_at
                        .saturating_add(window_secs)
                        .saturating_sub(now)
                        .max(1)
                })
                .min()
                .unwrap_or(1);
            return Err(retry_after);
        }

        buckets.insert(
            signer.to_owned(),
            Window {
                started_at: now,
                count: 1,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_signer_budget_boundary_retry_and_window_reset() {
        let limiter = V2RateLimiter::new(8);
        assert_eq!(limiter.check("signer-a", 100, 2, 60), Ok(()));
        assert_eq!(limiter.check("signer-a", 100, 2, 60), Ok(()));
        assert_eq!(limiter.check("signer-a", 100, 2, 60), Err(60));
        assert_eq!(limiter.check("signer-a", 159, 2, 60), Err(1));
        assert_eq!(limiter.check("signer-a", 160, 2, 60), Ok(()));
        assert_eq!(limiter.check("signer-b", 100, 2, 60), Ok(()));
    }

    #[test]
    fn signer_bucket_table_is_bounded_and_recovers_after_expiry() {
        let limiter = V2RateLimiter::new(1);
        assert_eq!(limiter.check("signer-a", 100, 10, 60), Ok(()));
        assert_eq!(limiter.check("signer-b", 100, 10, 60), Err(60));
        assert_eq!(limiter.check("signer-b", 160, 10, 60), Ok(()));
        assert_eq!(limiter.check("signer-a", 160, 10, 60), Err(60));
    }

    #[test]
    fn zero_configuration_is_fail_closed() {
        let limiter = V2RateLimiter::new(1);
        assert_eq!(limiter.check("signer-a", 100, 0, 60), Err(1));
        assert_eq!(limiter.check("signer-a", 100, 10, 0), Err(1));
    }
}
