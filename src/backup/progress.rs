use std::time::{Duration, Instant};

use tracing::info;

pub(crate) const RESTORE_PROGRESS_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ProgressLine {
    pub(crate) records: u64,
    pub(crate) elapsed: Duration,
    pub(crate) rate: f64,
}

pub(crate) struct RestoreProgress {
    pass: &'static str,
    member: String,
    interval: Duration,
    started: Instant,
    last_at: Instant,
    last_records: u64,
    records: u64,
}

impl RestoreProgress {
    pub(crate) fn new(pass: &'static str, interval: Duration) -> Self {
        Self::starting_at(pass, interval, Instant::now())
    }

    fn starting_at(pass: &'static str, interval: Duration, now: Instant) -> Self {
        Self {
            pass,
            member: String::new(),
            interval,
            started: now,
            last_at: now,
            last_records: 0,
            records: 0,
        }
    }

    pub(crate) fn member(&mut self, member: &str) {
        self.member.clear();
        self.member.push_str(member);
    }

    pub(crate) fn add(&mut self, n: u64) {
        if let Some(line) = self.observe(n, Instant::now()) {
            info!(
                pass = self.pass,
                member = self.member.as_str(),
                records = line.records,
                rate_per_s = line.rate.round(),
                elapsed_s = line.elapsed.as_secs(),
                "restore progress"
            );
        }
    }

    pub(crate) fn finish(&self) {
        let elapsed = self.started.elapsed();
        info!(
            pass = self.pass,
            records = self.records,
            rate_per_s = rate(self.records, elapsed).round(),
            elapsed_s = elapsed.as_secs(),
            "restore pass done"
        );
    }

    fn observe(&mut self, n: u64, now: Instant) -> Option<ProgressLine> {
        self.records += n;
        let since_last = now.saturating_duration_since(self.last_at);
        if since_last < self.interval {
            return None;
        }
        let line = ProgressLine {
            records: self.records,
            elapsed: now.saturating_duration_since(self.started),
            rate: rate(self.records - self.last_records, since_last),
        };
        self.last_at = now;
        self.last_records = self.records;
        Some(line)
    }
}

fn rate(records: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 {
        #[allow(clippy::cast_precision_loss)]
        let records = records as f64;
        records / secs
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_comes_once_per_interval_with_the_count_and_the_rate() {
        let start = Instant::now();
        let mut progress = RestoreProgress::starting_at("import", Duration::from_secs(10), start);

        assert_eq!(progress.observe(500, start + Duration::from_secs(4)), None);
        assert_eq!(progress.observe(500, start + Duration::from_secs(9)), None);
        let first = progress
            .observe(1_000, start + Duration::from_secs(10))
            .expect("a line once 10 s have passed");
        assert_eq!(first.records, 2_000);
        assert_eq!(first.elapsed, Duration::from_secs(10));
        assert!((first.rate - 200.0).abs() < 1e-9, "rate {}", first.rate);

        assert_eq!(
            progress.observe(3_000, start + Duration::from_secs(19)),
            None
        );
        let second = progress
            .observe(0, start + Duration::from_secs(20))
            .expect("a line at 20 s");
        assert_eq!(second.records, 5_000);
        assert_eq!(second.elapsed, Duration::from_secs(20));
        assert!((second.rate - 300.0).abs() < 1e-9, "rate {}", second.rate);
    }

    #[test]
    fn a_pass_shorter_than_the_interval_logs_no_progress_line() {
        let start = Instant::now();
        let mut progress = RestoreProgress::starting_at("check", Duration::from_secs(10), start);
        for s in 0..10 {
            assert_eq!(progress.observe(100, start + Duration::from_secs(s)), None);
        }
        assert_eq!(progress.records, 1_000);
    }

    #[test]
    fn the_rate_over_no_time_is_zero() {
        assert!(rate(10, Duration::ZERO).abs() < f64::EPSILON);
        assert!((rate(10, Duration::from_secs(2)) - 5.0).abs() < 1e-9);
    }
}
