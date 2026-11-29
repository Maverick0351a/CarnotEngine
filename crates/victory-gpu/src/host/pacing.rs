//! Application intervals between successive meter calls, including unsuccessful presents.
use std::time::Duration;

#[derive(Default, Debug)]
pub(super) struct Window {
    pub intervals: u64,
    pub elapsed_ns: u128,
    pub over_60hz: u64,
    pub over_30hz: u64,
    pub attempts: u64,
    pub refused_attempts: u64,
    pub retried: u64,
    pub accepted: u64,
    pub status: u64,
    pub failed: u64,
}

impl Window {
    pub fn observe(&mut self, interval: Option<Duration>, first: i32, retry: Option<i32>) {
        if let Some(dt) = interval {
            let ns = dt.as_nanos();
            self.intervals += 1;
            self.elapsed_ns += ns;
            self.over_60hz += u64::from(ns * 60 > 1_000_000_000);
            self.over_30hz += u64::from(ns * 30 > 1_000_000_000);
        }
        self.attempts += 1 + u64::from(retry.is_some());
        self.refused_attempts += u64::from(first < 0) + u64::from(retry.is_some_and(|hr| hr < 0));
        self.retried += u64::from(retry.is_some());
        match retry.unwrap_or(first).cmp(&0) {
            std::cmp::Ordering::Equal => self.accepted += 1,
            std::cmp::Ordering::Greater => self.status += 1,
            std::cmp::Ordering::Less => self.failed += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn irregular_windows_partition_exact_intervals_and_outcomes() {
        let mut w = Window::default();
        w.observe(None, -1, Some(0));
        w.observe(Some(Duration::from_nanos(16_666_666)), 0, None);
        w.observe(Some(Duration::from_nanos(16_666_667)), 0x087a0001, None);
        let first = std::mem::take(&mut w);
        w.observe(Some(Duration::from_nanos(33_333_333)), -1, Some(-2));
        w.observe(Some(Duration::from_nanos(33_333_334)), -1, None);
        assert_eq!(
            (first.intervals, first.over_60hz, first.over_30hz),
            (2, 1, 0)
        );
        assert_eq!((w.intervals, w.over_60hz, w.over_30hz), (2, 2, 1));
        assert_eq!(first.elapsed_ns + w.elapsed_ns, 100_000_000);
        assert_eq!(
            (
                first.attempts,
                first.retried,
                first.refused_attempts,
                first.accepted,
                first.status
            ),
            (4, 1, 1, 2, 1)
        );
        assert_eq!(
            (w.attempts, w.retried, w.refused_attempts, w.failed),
            (3, 1, 3, 2)
        );
    }
}
