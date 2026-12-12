use std::time::{Duration, Instant};

use serde::Serialize;

const DEFAULT_INTERVAL_MS: u64 = 1000;

const USER_HZ: f64 = 100.0;

#[derive(Debug, Clone, Serialize)]
pub struct ResourceReport {
    pub pid: u32,
    pub samples: usize,
    pub interval_ms: u64,
    pub rss_peak_bytes: u64,
    pub rss_mean_bytes: u64,
    pub cpu_peak_pct: f64,
    pub cpu_mean_pct: f64,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    elapsed_secs: f64,
    rss_bytes: u64,
    cpu_ticks: u64,
}

#[must_use]
fn parse_vm_rss_bytes(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

#[must_use]
fn parse_cpu_ticks(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 1..].split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

#[must_use]
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn summarize(samples: &[Sample], pid: u32, interval_ms: u64) -> Option<ResourceReport> {
    if samples.len() < 2 {
        return None;
    }
    let n = samples.len();

    let rss_peak_bytes = samples.iter().map(|s| s.rss_bytes).max()?;
    let rss_sum: u128 = samples.iter().map(|s| u128::from(s.rss_bytes)).sum();
    let rss_mean_bytes = (rss_sum / n as u128) as u64;

    let mut cpu_peak_pct = 0.0_f64;
    for w in samples.windows(2) {
        let dt = w[1].elapsed_secs - w[0].elapsed_secs;
        if dt <= 0.0 {
            continue;
        }
        let dticks = w[1].cpu_ticks.saturating_sub(w[0].cpu_ticks) as f64;
        let pct = (dticks / USER_HZ) / dt * 100.0;
        if pct > cpu_peak_pct {
            cpu_peak_pct = pct;
        }
    }

    let total_dt = samples[n - 1].elapsed_secs - samples[0].elapsed_secs;
    let cpu_mean_pct = if total_dt > 0.0 {
        let dticks = samples[n - 1]
            .cpu_ticks
            .saturating_sub(samples[0].cpu_ticks) as f64;
        (dticks / USER_HZ) / total_dt * 100.0
    } else {
        0.0
    };

    Some(ResourceReport {
        pid,
        samples: n,
        interval_ms,
        rss_peak_bytes,
        rss_mean_bytes,
        cpu_peak_pct: round2(cpu_peak_pct),
        cpu_mean_pct: round2(cpu_mean_pct),
    })
}

fn sample_proc(pid: u32, started: Instant) -> Option<Sample> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(Sample {
        elapsed_secs: started.elapsed().as_secs_f64(),
        rss_bytes: parse_vm_rss_bytes(&status)?,
        cpu_ticks: parse_cpu_ticks(&stat)?,
    })
}

pub struct ResourceSampler {
    pid: u32,
    interval_ms: u64,
    stop_tx: tokio::sync::oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<Vec<Sample>>,
}

impl ResourceSampler {
    #[must_use]
    pub fn start(pid: u32) -> Self {
        let interval_ms = DEFAULT_INTERVAL_MS;
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let started = Instant::now();
            let mut samples: Vec<Sample> = Vec::new();
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Some(s) = sample_proc(pid, started) {
                            samples.push(s);
                        }
                    }
                    _ = &mut stop_rx => break,
                }
            }
            samples
        });
        Self {
            pid,
            interval_ms,
            stop_tx,
            handle,
        }
    }

    pub async fn stop(self) -> Option<ResourceReport> {
        let _ = self.stop_tx.send(());
        let samples = self.handle.await.unwrap_or_default();
        summarize(&samples, self.pid, self.interval_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_vm_rss_scales_kb_to_bytes() {
        let status = "Name:\thearth\nVmPeak:\t  204800 kB\nVmRSS:\t   12345 kB\nThreads:\t8\n";
        assert_eq!(parse_vm_rss_bytes(status), Some(12345 * 1024));
    }

    #[test]
    fn parse_vm_rss_absent_is_none() {
        assert_eq!(parse_vm_rss_bytes("Name:\thearth\nThreads:\t8\n"), None);
    }

    #[test]
    fn parse_cpu_ticks_handles_comm_with_spaces_and_parens() {
        let stat = "42 (weird )name) R 1 1 1 0 -1 0 0 0 0 0 500 123 0 0 20 0 8 0 999";
        assert_eq!(parse_cpu_ticks(stat), Some(500 + 123));
    }

    #[test]
    fn parse_cpu_ticks_truncated_is_none() {
        assert_eq!(parse_cpu_ticks("42 (hearth) R 1 1"), None);
    }

    fn sample(elapsed_secs: f64, rss_bytes: u64, cpu_ticks: u64) -> Sample {
        Sample {
            elapsed_secs,
            rss_bytes,
            cpu_ticks,
        }
    }

    #[test]
    fn summarize_needs_two_samples() {
        assert!(summarize(&[], 1, 1000).is_none());
        assert!(summarize(&[sample(0.0, 100, 0)], 1, 1000).is_none());
    }

    #[test]
    fn summarize_folds_peak_and_mean() {
        let samples = [
            sample(0.0, 100, 0),
            sample(1.0, 300, 100),
            sample(2.0, 200, 130),
        ];
        let r = summarize(&samples, 4242, 1000).expect("two+ samples fold");
        assert_eq!(r.pid, 4242);
        assert_eq!(r.samples, 3);
        assert_eq!(r.rss_peak_bytes, 300);
        assert_eq!(r.rss_mean_bytes, 200);
        assert!(
            (r.cpu_peak_pct - 100.0).abs() < 1e-6,
            "peak {}",
            r.cpu_peak_pct
        );
        assert!(
            (r.cpu_mean_pct - 65.0).abs() < 1e-6,
            "mean {}",
            r.cpu_mean_pct
        );
    }

    #[test]
    fn summarize_ignores_nonpositive_intervals() {
        let samples = [
            sample(0.0, 100, 0),
            sample(0.0, 100, 50),
            sample(1.0, 100, 100),
        ];
        let r = summarize(&samples, 1, 1000).expect("folds");
        assert!(
            (r.cpu_peak_pct - 50.0).abs() < 1e-6,
            "peak {}",
            r.cpu_peak_pct
        );
        assert!(
            (r.cpu_mean_pct - 100.0).abs() < 1e-6,
            "mean {}",
            r.cpu_mean_pct
        );
    }
}
