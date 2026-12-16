#![allow(dead_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

pub const MAX_PRERUN_LOAD_PER_CPU: f64 = 0.05;

pub const MAX_FOREIGN_PROC_CPU_PCT: f64 = 5.0;

pub const CENSUS_INTERVAL: Duration = Duration::from_millis(750);

pub const CENSUS_TOP_N: usize = 15;

pub const MAX_CLOCK_DRIFT_PCT: f64 = 2.0;

pub const MIN_STEAL_PCT_OBJECTION: f64 = 0.001;

pub const CLOCK_PROBE_SAMPLES: usize = 5;

pub struct ClockProbe {
    pub samples: Vec<f64>,
    pub mean_ns_per_unit: f64,
    pub max_drift_pct: f64,
}

impl ClockProbe {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "samples_ns_per_unit": self.samples,
            "mean_ns_per_unit": self.mean_ns_per_unit,
            "max_drift_pct": self.max_drift_pct,
            "stable": self.max_drift_pct <= MAX_CLOCK_DRIFT_PCT,
        })
    }
}

pub fn run_clock_probe(n_samples: usize) -> ClockProbe {
    const UNITS: u32 = 5_000_000;
    const LCG_MUL: u64 = 6_364_136_223_846_793_005;
    const LCG_ADD: u64 = 1_442_695_040_888_963_407;

    let mut samples: Vec<f64> = Vec::with_capacity(n_samples);
    for _ in 0..n_samples {
        let t0 = Instant::now();
        let mut acc: u64 = 1;
        for _ in 0..UNITS {
            acc = acc.wrapping_mul(LCG_MUL).wrapping_add(LCG_ADD);
        }
        let _ = std::hint::black_box(acc);
        let elapsed_ns = t0.elapsed().as_secs_f64() * 1e9;
        samples.push(elapsed_ns / f64::from(UNITS));
    }
    let n = f64::from(u32::try_from(n_samples).expect("a few clock samples"));
    let mean = samples.iter().copied().sum::<f64>() / n;
    let max_drift_pct = if mean > 0.0 {
        samples
            .iter()
            .map(|&s| (s - mean).abs() / mean * 100.0)
            .fold(0.0_f64, f64::max)
    } else {
        f64::NAN
    };
    ClockProbe {
        samples,
        mean_ns_per_unit: mean,
        max_drift_pct,
    }
}

pub struct HostProfile {
    pub cpu_model: String,
    pub cpus: usize,
    pub governor: Option<String>,
    pub boost: Option<bool>,
    pub isolated_cpus: String,
    pub has_battery: bool,
    pub temp_c: Option<f64>,
    pub clock_probe: Option<ClockProbe>,
}

impl HostProfile {
    pub fn capture() -> Self {
        let cpu_model = read_to_string("/proc/cpuinfo")
            .lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split_once(':'))
            .map_or_else(|| "unknown".to_string(), |(_, v)| v.trim().to_string());

        let governor = read_opt("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor");
        let boost = read_opt("/sys/devices/system/cpu/cpufreq/boost").map(|s| s == "1");
        let isolated_cpus = read_opt("/sys/devices/system/cpu/isolated").unwrap_or_default();
        let has_battery = std::fs::read_dir("/sys/class/power_supply")
            .map(|d| {
                d.flatten().any(|e| {
                    read_opt(&format!("{}/type", e.path().display()))
                        .is_some_and(|t| t.eq_ignore_ascii_case("Battery"))
                })
            })
            .unwrap_or(false);

        Self {
            cpu_model,
            cpus: std::thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get),
            governor,
            boost,
            isolated_cpus,
            has_battery,
            temp_c: hottest_zone_c(),
            clock_probe: Some(run_clock_probe(CLOCK_PROBE_SAMPLES)),
        }
    }

    pub fn non_server_class_reasons(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.has_battery {
            v.push(format!(
                "mobile chassis: battery present, CPU is '{}' — a laptop part with \
                 thermal- and power-limited sustained clocks",
                self.cpu_model
            ));
        }
        if let Some(ref probe) = self.clock_probe {
            let drifted =
                !probe.max_drift_pct.is_finite() || probe.max_drift_pct > MAX_CLOCK_DRIFT_PCT;
            if drifted {
                v.push(format!(
                    "clock drift {:.1}% exceeds the {:.1}% stability threshold — CPU \
                     frequency moved during the probe window (DVFS, thermal throttle, or \
                     RAPL capping); throughput is not attributable to the code",
                    probe.max_drift_pct, MAX_CLOCK_DRIFT_PCT,
                ));
            }
        }
        v
    }

    pub fn to_json(&self) -> serde_json::Value {
        let reasons = self.non_server_class_reasons();
        serde_json::json!({
            "cpu_model": self.cpu_model,
            "logical_cpus": self.cpus,
            "scaling_governor": self.governor,
            "boost_enabled": self.boost,
            "isolated_cpus": self.isolated_cpus,
            "battery_present": self.has_battery,
            "package_temp_c": self.temp_c,
            "clock_probe": self.clock_probe.as_ref().map(ClockProbe::to_json),
            "server_class": reasons.is_empty(),
            "non_server_class_reasons": reasons,
        })
    }
}

#[derive(Clone, Copy)]
pub struct LoadSnapshot {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub running: u64,
}

impl LoadSnapshot {
    pub fn capture() -> Self {
        let s = read_to_string("/proc/loadavg");
        let f: Vec<&str> = s.split_whitespace().collect();
        let num = |i: usize| f.get(i).and_then(|v| v.parse().ok()).unwrap_or(f64::NAN);
        Self {
            load1: num(0),
            load5: num(1),
            load15: num(2),
            running: f
                .get(3)
                .and_then(|v| v.split_once('/'))
                .and_then(|(r, _)| r.parse().ok())
                .unwrap_or(0),
        }
    }

    pub fn per_cpu(&self, cpus: usize) -> f64 {
        if cpus == 0 {
            f64::NAN
        } else {
            self.load1 / f64::from(u32::try_from(cpus).expect("cpu count fits u32"))
        }
    }

    pub fn to_json(self, cpus: usize) -> serde_json::Value {
        serde_json::json!({
            "load1": self.load1,
            "load5": self.load5,
            "load15": self.load15,
            "runnable": self.running,
            "load1_per_cpu": self.per_cpu(cpus),
        })
    }
}

pub struct ProcSample {
    pub pid: u32,
    pub comm: String,
    pub cpu_pct: f64,
    pub rss_kib: u64,
}

pub struct ProcessCensus {
    pub procs: Vec<ProcSample>,
    pub total_busy_pct: f64,
    pub steal_pct: f64,
}

impl ProcessCensus {
    pub fn capture(exclude_pid: u32) -> Self {
        let first = sample_procs();
        let cpu_first = total_cpu_stats();
        std::thread::sleep(CENSUS_INTERVAL);
        let second = sample_procs();
        let cpu_second = total_cpu_stats();

        let total_d = jiffies_f64(cpu_second.1 - cpu_first.1);
        let busy_d = jiffies_f64(cpu_second.0 - cpu_first.0);
        let steal_d = cpu_second.2 - cpu_first.2;

        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let per_core_jiffies = if total_d > 0.0 {
            total_d / f64::from(u32::try_from(cpus).expect("cpu count fits u32"))
        } else {
            f64::NAN
        };

        let steal_pct = if total_d > 0.0 {
            100.0 * jiffies_f64(steal_d) / total_d
        } else {
            0.0
        };

        let mut procs: Vec<ProcSample> = second
            .into_iter()
            .filter(|(pid, _)| *pid != exclude_pid)
            .filter_map(|(pid, (comm, jiffies, rss))| {
                let prev = first.get(&pid).map_or(0, |p| p.1);
                let delta = jiffies_f64(jiffies.saturating_sub(prev));
                let cpu_pct = 100.0 * delta / per_core_jiffies;
                (cpu_pct >= 0.5).then_some(ProcSample {
                    pid,
                    comm,
                    cpu_pct,
                    rss_kib: rss,
                })
            })
            .collect();
        procs.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
        procs.truncate(CENSUS_TOP_N);

        Self {
            procs,
            total_busy_pct: 100.0 * busy_d / per_core_jiffies,
            steal_pct,
        }
    }

    pub fn worst(&self) -> Option<&ProcSample> {
        self.procs.first()
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "interval_ms": CENSUS_INTERVAL.as_millis(),
            "total_busy_pct_of_one_core": self.total_busy_pct,
            "steal_pct": self.steal_pct,
            "top": self.procs.iter().map(|p| serde_json::json!({
                "pid": p.pid,
                "comm": p.comm,
                "cpu_pct_of_one_core": p.cpu_pct,
                "rss_kib": p.rss_kib,
            })).collect::<Vec<_>>(),
        })
    }
}

pub struct Verdict {
    pub publishable: bool,
    pub contention: Vec<String>,
    pub host_class: Vec<String>,
}

impl Verdict {
    pub fn only_contention(&self) -> bool {
        self.host_class.is_empty() && !self.contention.is_empty()
    }

    pub fn explain(&self) -> String {
        let mut s = String::new();
        if !self.host_class.is_empty() {
            let _ = writeln!(s, "  host-class objections (NOT fixable by quiescing):");
            for r in &self.host_class {
                let _ = writeln!(s, "    ✗ {r}");
            }
        }
        if !self.contention.is_empty() {
            let _ = writeln!(s, "  contention objections (fixable by quiescing):");
            for r in &self.contention {
                let _ = writeln!(s, "    ✗ {r}");
            }
        }
        s
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "publishable": self.publishable,
            "contention_objections": self.contention,
            "host_class_objections": self.host_class,
            "thresholds": {
                "max_prerun_load_per_cpu": MAX_PRERUN_LOAD_PER_CPU,
                "max_foreign_proc_cpu_pct": MAX_FOREIGN_PROC_CPU_PCT,
                "max_clock_drift_pct": MAX_CLOCK_DRIFT_PCT,
                "min_steal_pct_objection": MIN_STEAL_PCT_OBJECTION,
            },
        })
    }
}

pub fn evaluate(host: &HostProfile, load: &LoadSnapshot, census: &ProcessCensus) -> Verdict {
    let mut contention = Vec::new();

    let bar =
        MAX_PRERUN_LOAD_PER_CPU * f64::from(u32::try_from(host.cpus).expect("cpu count fits u32"));
    let within_bar = matches!(
        load.load1.partial_cmp(&bar),
        Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
    );
    if !within_bar {
        contention.push(format!(
            "pre-run load average {:.2} exceeds the bar of {:.2} ({:.0}% of {} CPUs; \
             measured {:.1}% of capacity)",
            load.load1,
            bar,
            MAX_PRERUN_LOAD_PER_CPU * 100.0,
            host.cpus,
            100.0 * load.per_cpu(host.cpus),
        ));
    }
    for p in census
        .procs
        .iter()
        .filter(|p| p.cpu_pct > MAX_FOREIGN_PROC_CPU_PCT)
    {
        contention.push(format!(
            "foreign process '{}' (pid {}) is using {:.1}% of a core, over the {:.1}% bar",
            p.comm, p.pid, p.cpu_pct, MAX_FOREIGN_PROC_CPU_PCT
        ));
    }

    let mut host_class = host.non_server_class_reasons();

    if census.steal_pct > MIN_STEAL_PCT_OBJECTION {
        host_class.push(format!(
            "steal time {:.3}% is non-zero — this vCPU shares a physical core with other \
             VMs; timing measurements during stolen intervals are not attributable to the \
             code under test",
            census.steal_pct,
        ));
    }

    Verdict {
        publishable: contention.is_empty() && host_class.is_empty(),
        contention,
        host_class,
    }
}

fn read_to_string(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn read_opt(p: &str) -> Option<String> {
    std::fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
}

fn jiffies_f64(delta: u64) -> f64 {
    f64::from(u32::try_from(delta).expect("a census interval spans fewer than 2^32 jiffies"))
}

fn total_cpu_stats() -> (u64, u64, u64) {
    let s = read_to_string("/proc/stat");
    let Some(line) = s.lines().next().filter(|l| l.starts_with("cpu ")) else {
        return (0, 0, 0);
    };
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse().ok())
        .collect();
    let total: u64 = vals.iter().sum();
    let idle: u64 = vals.iter().skip(3).take(2).sum();
    let steal: u64 = vals.get(7).copied().unwrap_or(0);
    (total.saturating_sub(idle), total, steal)
}

fn sample_procs() -> HashMap<u32, (String, u64, u64)> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        let comm = stat
            .get(..close)
            .and_then(|s| s.find('(').map(|o| stat[o + 1..close].to_string()))
            .unwrap_or_default();
        let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        let jiffies = rest
            .get(11)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            + rest
                .get(12)
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        let rss_kib = rest
            .get(21)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 4;
        out.insert(pid, (comm, jiffies, rss_kib));
    }
    out
}

fn hottest_zone_c() -> Option<f64> {
    let dir = std::fs::read_dir("/sys/class/thermal").ok()?;
    dir.flatten()
        .filter_map(|e| read_opt(&format!("{}/temp", e.path().display())))
        .filter_map(|t| t.parse::<f64>().ok())
        .map(|t| t / 1000.0)
        .filter(|t| *t > 0.0 && *t < 150.0)
        .max_by(f64::total_cmp)
}
