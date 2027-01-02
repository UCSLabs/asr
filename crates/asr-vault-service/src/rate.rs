// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A count of what may still be done now.

use std::time::Instant;

use crate::policy::Rate;

#[derive(Debug)]
pub(crate) struct Bucket {
    rate: Rate,
    left: u32,
    /// When the count last began to fill.
    since: Instant,
}

impl Bucket {
    pub(crate) const fn new(rate: Rate, now: Instant) -> Self {
        Self {
            rate,
            left: rate.burst,
            since: now,
        }
    }

    /// Take one, if there is one.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        let every = self.rate.every.as_nanos().max(1);
        let past = now.saturating_duration_since(self.since).as_nanos();
        let more = past / every;
        if more >= u128::from(self.rate.burst - self.left.min(self.rate.burst)) {
            self.left = self.rate.burst;
            self.since = now;
        } else if let (Ok(more), Ok(rest)) = (u32::try_from(more), u64::try_from(past % every)) {
            self.left = self.left.saturating_add(more);
            // Keep the part of `every` that has passed already.
            self.since = now
                .checked_sub(std::time::Duration::from_nanos(rest))
                .unwrap_or(now);
        }
        let Some(left) = self.left.checked_sub(1) else {
            return false;
        };
        self.left = left;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn it_allows_the_burst_then_one_each_time() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let rate = Rate {
            burst: 3,
            every: Duration::from_millis(100),
        };
        let mut bucket = Bucket::new(rate, start);
        let taken = |bucket: &mut Bucket, ms, tries: usize| {
            (0..tries).filter(|_| bucket.take(at(ms))).count()
        };
        assert_eq!(taken(&mut bucket, 0, 10), 3);
        assert_eq!(taken(&mut bucket, 99, 10), 0);
        assert_eq!(taken(&mut bucket, 100, 10), 1);
        // Asking often does not put the next one off, nor bring it nearer.
        for ms in 101..200 {
            assert!(!bucket.take(at(ms)), "{ms}");
        }
        assert_eq!(taken(&mut bucket, 250, 10), 1);
        assert_eq!(taken(&mut bucket, 300, 10), 1);
        // A long rest gives no more than the burst.
        assert_eq!(taken(&mut bucket, 100_000, 10), 3);
        // A clock that stands still gives nothing.
        assert_eq!(taken(&mut bucket, 100_000, 10), 0);
    }

    #[test]
    fn over_a_long_time_the_rate_holds_however_it_is_asked() {
        let start = Instant::now();
        let rate = Rate {
            burst: 5,
            every: Duration::from_millis(10),
        };
        for step in [1u64, 3, 7, 10, 11, 49] {
            let mut bucket = Bucket::new(rate, start);
            let mut done = 0;
            for ms in (0..10_000).step_by(step as usize) {
                while bucket.take(start + Duration::from_millis(ms)) {
                    done += 1;
                }
            }
            // Never more than the rate and one burst.
            assert!(done <= 1005, "{step}: {done}");
            // And all of the rate, unless it is asked so seldom that the count is full before.
            assert!(done >= 990 || step >= 40, "{step}: {done}");
        }
    }
}
