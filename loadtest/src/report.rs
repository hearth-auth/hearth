use std::collections::HashMap;

use goose::metrics::{GooseRequestMetricTimingData, GooseRequestMetrics};
use serde::Serialize;

use crate::budget::{self, Budget};
use crate::latency::LatencyExtremes;
use crate::resources::ResourceReport;

pub const SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize)]
pub struct RunMetadata {
    pub git_sha: String,
    pub timestamp_unix: u64,
    pub mode: String,
    pub host: String,
    pub seed: u64,
    pub dataset_shape: String,
    pub users: usize,
    pub run_time: String,
    pub hatch_rate: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JourneyRow {
    pub journey: String,
    pub method: String,
    pub requests: usize,
    pub failures: usize,
    pub failure_rate: f64,
    pub p50_ms: usize,
    pub p95_ms: usize,
    pub p99_ms: usize,
    pub p999_ms: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_engine_p99_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_budget_p99_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RampStep {
    pub users: usize,
    pub rps: f64,
    pub breached: bool,
    pub journeys: Vec<JourneyRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SoakBucket {
    pub bucket: usize,
    pub journeys: Vec<JourneyRow>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Ceiling {
    Server,
    LoadGeneratorOrHeadroom,
    GeneratorSaturated,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub achieved_users: usize,
    pub achieved_rps: f64,
    pub total_requests: usize,
    pub total_failures: usize,
    pub failure_rate: f64,
    pub ceiling: Ceiling,
    pub ceiling_reason: String,
}

const GENERATOR_SATURATION_FAILURE_RATE: f64 = 0.02;

const SERVER_CPU_FLOOR_MEAN_PCT: f64 = 5.0;

const SERVER_CPU_FLOOR_PEAK_PCT: f64 = 10.0;

#[must_use]
pub fn summarize(rows: &[JourneyRow], achieved_users: usize, achieved_rps: f64) -> RunSummary {
    let total_requests: usize = rows.iter().map(|r| r.requests).sum();
    let total_failures: usize = rows.iter().map(|r| r.failures).sum();
    let failure_rate = if total_requests == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            total_failures as f64 / total_requests as f64
        }
    };

    let (ceiling, ceiling_reason) = if failure_rate > GENERATOR_SATURATION_FAILURE_RATE {
        (
            Ceiling::GeneratorSaturated,
            format!(
                "failure rate {:.2}% exceeds {:.0}% — the response-time samples are dominated by \
                 failed requests, so no latency attribution is admissible; suspect load-generator \
                 saturation (ephemeral ports, ulimit -n, TIME_WAIT) and re-run",
                failure_rate * 100.0,
                GENERATOR_SATURATION_FAILURE_RATE * 100.0,
            ),
        )
    } else if any_breach(rows) {
        (
            Ceiling::Server,
            "a budgeted journey's p99 breached its HTTP budget — server latency is the limiter; \
             the observed ceiling is the server under test"
                .to_string(),
        )
    } else {
        (
            Ceiling::LoadGeneratorOrHeadroom,
            "no budgeted journey breached and failures were negligible — the server sustained the \
             offered load; the ceiling is the load generator or untested headroom. Raise --users \
             to push further"
                .to_string(),
        )
    };

    RunSummary {
        achieved_users,
        achieved_rps,
        total_requests,
        total_failures,
        failure_rate,
        ceiling,
        ceiling_reason,
    }
}

pub fn correct_ceiling_with_resources(
    summary: &mut RunSummary,
    resources: Option<&ResourceReport>,
) {
    if summary.ceiling != Ceiling::Server {
        return;
    }
    match resources {
        None => {
            summary.ceiling = Ceiling::Unknown;
            summary.ceiling_reason =
                "a latency breach was observed but no server resource samples were collected \
                 (--server-pid not supplied, or fewer than two samples gathered); cannot \
                 distinguish server saturation from generator collapse — this run is \
                 inadmissible for grading (loadtest/README.md admissibility rule 3)"
                    .to_string();
        }
        Some(res)
            if res.cpu_mean_pct < SERVER_CPU_FLOOR_MEAN_PCT
                && res.cpu_peak_pct < SERVER_CPU_FLOOR_PEAK_PCT =>
        {
            summary.ceiling = Ceiling::GeneratorSaturated;
            summary.ceiling_reason = format!(
                "latency breach observed but server CPU mean {:.1}% and peak {:.1}% are both \
                 below their utilisation floors ({:.0}% mean / {:.0}% peak) — the server was \
                 idle while request failures accumulated; the bottleneck was the load generator \
                 (ephemeral-port exhaustion, ulimit -n, TIME_WAIT backpressure), not the server \
                 under test. Tune the generator (loadtest/README.md §\"Driving high \
                 concurrency\") and re-run.",
                res.cpu_mean_pct,
                res.cpu_peak_pct,
                SERVER_CPU_FLOOR_MEAN_PCT,
                SERVER_CPU_FLOOR_PEAK_PCT,
            );
        }
        Some(_) => {}
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TierMissReport {
    pub corpus_size: u64,
    pub hot_working_set_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_tier_capacity: Option<u64>,
    pub hot_request_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_cold_miss_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_p50_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_p50_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_p95_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_p95_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_p99_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_p99_ms: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_max_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_max_us: Option<u64>,
}

#[must_use]
pub fn tier_miss_report(
    rows: &[JourneyRow],
    corpus_size: u64,
    hot_working_set_size: u64,
    hot_tier_capacity: Option<u64>,
    hot_weight: usize,
    cold_weight: usize,
) -> TierMissReport {
    let find = |name: &str| rows.iter().find(|r| r.journey == name);
    let hot = find("lookup_hot");
    let cold = find("lookup_cold");

    let total_weight = hot_weight + cold_weight;
    let hot_request_fraction = if total_weight == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            hot_weight as f64 / total_weight as f64
        }
    };

    let expected_cold_miss_rate = hot_tier_capacity.map(|cap| {
        if corpus_size == 0 {
            0.0
        } else {
            #[allow(clippy::cast_precision_loss)]
            let resident = (cap as f64 / corpus_size as f64).min(1.0);
            1.0 - resident
        }
    });

    TierMissReport {
        corpus_size,
        hot_working_set_size,
        hot_tier_capacity,
        hot_request_fraction,
        expected_cold_miss_rate,
        hot_p50_ms: hot.filter(|r| r.requests > 0).map(|r| r.p50_ms),
        cold_p50_ms: cold.filter(|r| r.requests > 0).map(|r| r.p50_ms),
        hot_p95_ms: hot.filter(|r| r.requests > 0).map(|r| r.p95_ms),
        cold_p95_ms: cold.filter(|r| r.requests > 0).map(|r| r.p95_ms),
        hot_p99_ms: hot.filter(|r| r.requests > 0).map(|r| r.p99_ms),
        cold_p99_ms: cold.filter(|r| r.requests > 0).map(|r| r.p99_ms),
        hot_max_us: hot.and_then(|r| r.max_us),
        cold_max_us: cold.and_then(|r| r.max_us),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadReport {
    pub schema: u32,
    pub metadata: RunMetadata,
    pub summary: RunSummary,
    pub journeys: Vec<JourneyRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ramp_steps: Option<Vec<RampStep>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub knee_rps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soak_buckets: Option<Vec<SoakBucket>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_miss: Option<TierMissReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceReport>,
    pub pass: bool,
}

#[must_use]
pub fn percentile_ms(timing: &GooseRequestMetricTimingData, percent: f32) -> usize {
    if timing.counter == 0 {
        return 0;
    }
    #[allow(clippy::cast_precision_loss, clippy::cast_sign_loss)]
    let target = ((timing.counter as f32) * percent).round() as usize;
    let mut cumulative = 0usize;
    for (&value, &count) in &timing.times {
        cumulative += count;
        if cumulative >= target {
            return value.clamp(timing.minimum_time, timing.maximum_time);
        }
    }
    timing.maximum_time
}

#[must_use]
pub fn journey_rows(
    requests: &GooseRequestMetrics,
    latency: &HashMap<&'static str, LatencyExtremes>,
) -> Vec<JourneyRow> {
    let mut rows: Vec<JourneyRow> = requests
        .iter()
        .map(|(key, agg)| {
            let name = key.split_once(' ').map_or(key.as_str(), |(_, n)| n);
            let t = &agg.raw_data;
            let p99 = percentile_ms(t, 0.99);
            let budget: Option<Budget> = budget::budget_for(name);
            let pass = budget.map(|b| budget::passes(p99, agg.fail_count, t.counter, b));
            let extremes = latency.get(name);
            JourneyRow {
                journey: name.to_string(),
                method: agg.method.to_string(),
                requests: t.counter,
                failures: agg.fail_count,
                failure_rate: budget::failure_rate(agg.fail_count, t.counter),
                p50_ms: percentile_ms(t, 0.5),
                p95_ms: percentile_ms(t, 0.95),
                p99_ms: p99,
                p999_ms: percentile_ms(t, 0.999),
                min_us: extremes.map(|e| e.min_us),
                max_us: extremes.map(|e| e.max_us),
                spec_engine_p99_us: budget.map(|b| b.spec_engine_p99_us),
                http_budget_p99_us: budget.map(|b| b.http_p99_us),
                pass,
            }
        })
        .collect();
    rows.sort_by(|a, b| a.journey.cmp(&b.journey));
    rows
}

#[must_use]
pub fn failing_journeys(rows: &[JourneyRow]) -> Vec<String> {
    rows.iter()
        .filter(|r| r.failure_rate > budget::MAX_FAILURE_RATE)
        .map(|r| r.journey.clone())
        .collect()
}

#[must_use]
pub fn overall_pass(rows: &[JourneyRow]) -> bool {
    rows.iter().all(|r| r.pass.unwrap_or(true)) && failing_journeys(rows).is_empty()
}

#[must_use]
pub fn any_breach(rows: &[JourneyRow]) -> bool {
    rows.iter().any(|r| r.pass == Some(false))
}

#[must_use]
pub fn find_knee(steps: &[RampStep]) -> Option<f64> {
    steps.iter().find(|s| s.breached).map(|s| s.rps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use goose::goose::GooseMethod;
    use goose::metrics::GooseRequestMetricAggregate;
    use std::collections::BTreeMap;

    fn timing(samples: &[(usize, usize)]) -> GooseRequestMetricTimingData {
        let times: BTreeMap<usize, usize> = samples.iter().copied().collect();
        let counter: usize = samples.iter().map(|(_, c)| c).sum();
        let minimum_time = samples.iter().map(|(v, _)| *v).min().unwrap_or(0);
        let maximum_time = samples.iter().map(|(v, _)| *v).max().unwrap_or(0);
        let total_time: usize = samples.iter().map(|(v, c)| v * c).sum();
        GooseRequestMetricTimingData {
            times,
            minimum_time,
            maximum_time,
            total_time,
            counter,
        }
    }

    fn agg(
        name: &str,
        method: GooseMethod,
        t: GooseRequestMetricTimingData,
    ) -> (String, GooseRequestMetricAggregate) {
        let key = format!("{method} {name}");
        let success = t.counter;
        (
            key.clone(),
            GooseRequestMetricAggregate {
                path: format!("/{name}"),
                method,
                raw_data: t,
                coordinated_omission_data: None,
                status_code_counts: std::collections::HashMap::new(),
                success_count: success,
                fail_count: 0,
                load_test_hash: 0,
            },
        )
    }

    #[test]
    fn percentile_walks_the_histogram() {
        let t = timing(&[(1, 90), (2, 9), (50, 1)]);
        assert_eq!(percentile_ms(&t, 0.5), 1);
        assert_eq!(percentile_ms(&t, 0.95), 2);
        assert_eq!(percentile_ms(&t, 0.99), 2);
        assert_eq!(percentile_ms(&t, 0.999), 50);
    }

    #[test]
    fn percentile_of_empty_is_zero() {
        let t = timing(&[]);
        assert_eq!(percentile_ms(&t, 0.99), 0);
    }

    #[test]
    fn rows_map_names_to_budgets_and_verdicts() {
        let mut requests: GooseRequestMetrics = std::collections::HashMap::new();
        let (k, v) = agg("validate", GooseMethod::Post, timing(&[(1, 100)]));
        requests.insert(k, v);
        let (k, v) = agg("session_lookup", GooseMethod::Get, timing(&[(3, 100)]));
        requests.insert(k, v);
        let (k, v) = agg("revoke", GooseMethod::Post, timing(&[(9, 100)]));
        requests.insert(k, v);

        let rows = journey_rows(&requests, &HashMap::new());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].journey, "revoke");
        assert_eq!(rows[0].pass, None);
        assert_eq!(rows[1].journey, "session_lookup");
        assert_eq!(rows[1].pass, Some(false));
        assert_eq!(rows[2].journey, "validate");
        assert_eq!(rows[2].pass, Some(true));
        assert_eq!(rows[2].http_budget_p99_us, Some(1_500));

        assert!(!overall_pass(&rows));
        assert!(any_breach(&rows));
    }

    #[test]
    fn fast_but_all_failing_journey_does_not_pass() {
        let mut requests: GooseRequestMetrics = std::collections::HashMap::new();
        let (key, mut v) = agg("validate", GooseMethod::Post, timing(&[(1, 1000)]));
        v.success_count = 0;
        v.fail_count = 1000;
        requests.insert(key, v);
        let rows = journey_rows(&requests, &HashMap::new());
        assert_eq!(rows[0].failures, 1000);
        assert!((rows[0].failure_rate - 1.0).abs() < f64::EPSILON);
        assert_eq!(rows[0].pass, Some(false), "all-erroring journey must fail");
        assert!(!overall_pass(&rows));
    }

    #[test]
    fn an_all_failing_unbudgeted_journey_sinks_the_overall_verdict() {
        let rows = vec![
            row("revoke", 1_000, 1_000, None),
            row("revoke_revalidate", 1_000, 1_000, None),
            row("validate", 1_000, 0, Some(true)),
        ];
        assert_eq!(
            failing_journeys(&rows),
            vec!["revoke".to_string(), "revoke_revalidate".to_string()],
        );
        assert!(
            !overall_pass(&rows),
            "a 100%-failing journey must not pass just because it has no latency budget"
        );
        assert!(!any_breach(&rows));
    }

    #[test]
    fn an_unbudgeted_journey_inside_the_error_budget_still_passes() {
        let rows = vec![
            row("revoke", 1_000, 40, None),
            row("validate", 1_000, 0, Some(true)),
        ];
        assert!(failing_journeys(&rows).is_empty());
        assert!(overall_pass(&rows));
    }

    #[test]
    fn a_journey_with_no_requests_is_not_reported_as_failing() {
        let rows = vec![row("issuance", 0, 0, None)];
        assert!(failing_journeys(&rows).is_empty());
        assert!(overall_pass(&rows));
    }

    #[test]
    fn all_within_budget_passes_overall() {
        let mut requests: GooseRequestMetrics = std::collections::HashMap::new();
        let (k, v) = agg("validate", GooseMethod::Post, timing(&[(1, 100)]));
        requests.insert(k, v);
        let (k, v) = agg("issuance", GooseMethod::Post, timing(&[(4, 100)]));
        requests.insert(k, v);
        let rows = journey_rows(&requests, &HashMap::new());
        assert!(overall_pass(&rows));
        assert!(!any_breach(&rows));
    }

    #[test]
    fn rows_carry_submillisecond_min_max_from_the_latency_snapshot() {
        let mut requests: GooseRequestMetrics = std::collections::HashMap::new();
        let (k, v) = agg("validate", GooseMethod::Post, timing(&[(1, 100)]));
        requests.insert(k, v);

        let mut latency: HashMap<&'static str, LatencyExtremes> = HashMap::new();
        latency.insert(
            "validate",
            LatencyExtremes {
                min_us: 90,
                max_us: 1_450,
            },
        );

        let rows = journey_rows(&requests, &latency);
        assert_eq!(rows[0].journey, "validate");
        assert_eq!(rows[0].min_us, Some(90));
        assert_eq!(rows[0].max_us, Some(1_450));

        let (k, v) = agg("session_lookup", GooseMethod::Get, timing(&[(2, 10)]));
        requests.insert(k, v);
        let rows = journey_rows(&requests, &latency);
        let session = rows.iter().find(|r| r.journey == "session_lookup").unwrap();
        assert_eq!(session.min_us, None);
        assert_eq!(session.max_us, None);
    }

    fn row(journey: &str, requests: usize, failures: usize, pass: Option<bool>) -> JourneyRow {
        JourneyRow {
            journey: journey.to_string(),
            method: "POST".to_string(),
            requests,
            failures,
            failure_rate: budget::failure_rate(failures, requests),
            p50_ms: 0,
            p95_ms: 0,
            p99_ms: 0,
            p999_ms: 0,
            min_us: None,
            max_us: None,
            spec_engine_p99_us: None,
            http_budget_p99_us: None,
            pass,
        }
    }

    #[test]
    fn ceiling_is_server_when_a_budget_breaches() {
        let rows = vec![
            row("validate", 10_000, 0, Some(true)),
            row("session_lookup", 5_000, 0, Some(false)),
        ];
        let s = summarize(&rows, 10_000, 42_000.0);
        assert_eq!(s.ceiling, Ceiling::Server);
        assert_eq!(s.achieved_users, 10_000);
        assert_eq!(s.total_requests, 15_000);
    }

    #[test]
    fn ceiling_is_generator_or_headroom_when_clean() {
        let rows = vec![row("validate", 100_000, 0, Some(true))];
        let s = summarize(&rows, 10_000, 55_000.0);
        assert_eq!(s.ceiling, Ceiling::LoadGeneratorOrHeadroom);
        assert!((s.failure_rate - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn ceiling_is_generator_saturated_on_high_failures_without_breach() {
        let rows = vec![row("validate", 100_000, 5_000, Some(true))];
        let s = summarize(&rows, 10_000, 30_000.0);
        assert_eq!(s.ceiling, Ceiling::GeneratorSaturated);
        assert!(s.failure_rate > GENERATOR_SATURATION_FAILURE_RATE);
    }

    #[test]
    fn a_mostly_failing_run_is_never_attributed_to_server_latency() {
        let rows = vec![row("validate", 1_000, 1_000, Some(false))];
        let s = summarize(&rows, 600, 13.3);
        assert_eq!(
            s.ceiling,
            Ceiling::GeneratorSaturated,
            "percentiles over a 100%-failing sample are timeouts, not latency"
        );
        assert!(any_breach(&rows));
    }

    #[test]
    fn a_clean_breach_is_still_attributed_to_the_server() {
        let rows = vec![row("validate", 100_000, 1_000, Some(false))];
        let s = summarize(&rows, 500, 1_677.0);
        assert!(s.failure_rate <= GENERATOR_SATURATION_FAILURE_RATE);
        assert_eq!(s.ceiling, Ceiling::Server);
    }

    #[test]
    fn knee_is_first_breaching_step() {
        let steps = vec![
            RampStep {
                users: 10,
                rps: 100.0,
                breached: false,
                journeys: vec![],
            },
            RampStep {
                users: 20,
                rps: 200.0,
                breached: false,
                journeys: vec![],
            },
            RampStep {
                users: 30,
                rps: 280.0,
                breached: true,
                journeys: vec![],
            },
            RampStep {
                users: 40,
                rps: 300.0,
                breached: true,
                journeys: vec![],
            },
        ];
        assert_eq!(find_knee(&steps), Some(280.0));
    }

    #[test]
    fn knee_none_when_no_step_breaches() {
        let steps = vec![
            RampStep {
                users: 10,
                rps: 100.0,
                breached: false,
                journeys: vec![],
            },
            RampStep {
                users: 20,
                rps: 200.0,
                breached: false,
                journeys: vec![],
            },
        ];
        assert_eq!(find_knee(&steps), None);
    }

    #[test]
    fn report_serializes_with_schema_and_skips_empty_mode_fields() {
        let report = LoadReport {
            schema: SCHEMA_VERSION,
            metadata: RunMetadata {
                git_sha: "abc123".into(),
                timestamp_unix: 1_700_000_000,
                mode: "steady".into(),
                host: "http://127.0.0.1:8420".into(),
                seed: 1,
                dataset_shape: "realms=1".into(),
                users: 50,
                run_time: "60s".into(),
                hatch_rate: "5".into(),
            },
            summary: summarize(&[], 50, 0.0),
            journeys: vec![],
            ramp_steps: None,
            knee_rps: None,
            soak_buckets: None,
            tier_miss: None,
            resources: None,
            pass: true,
        };
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"schema\":3"));
        assert!(json.contains("\"git_sha\":\"abc123\""));
        assert!(json.contains("\"summary\""));
        assert!(json.contains("\"pass\":true"));
        assert!(!json.contains("knee_rps"));
        assert!(!json.contains("ramp_steps"));
        assert!(!json.contains("soak_buckets"));
        assert!(!json.contains("tier_miss"));
        assert!(!json.contains("resources"));
    }

    #[test]
    fn ramp_report_includes_knee() {
        let report = LoadReport {
            schema: SCHEMA_VERSION,
            metadata: RunMetadata {
                git_sha: "deadbeef".into(),
                timestamp_unix: 1,
                mode: "ramp".into(),
                host: "h".into(),
                seed: 1,
                dataset_shape: "s".into(),
                users: 10,
                run_time: "30s".into(),
                hatch_rate: "5".into(),
            },
            summary: summarize(&[], 10, 123.5),
            journeys: vec![],
            ramp_steps: Some(vec![RampStep {
                users: 10,
                rps: 123.5,
                breached: true,
                journeys: vec![],
            }]),
            knee_rps: Some(123.5),
            soak_buckets: None,
            tier_miss: None,
            resources: None,
            pass: false,
        };
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"knee_rps\":123.5"));
        assert!(json.contains("\"mode\":\"ramp\""));
    }

    #[test]
    fn tier_miss_report_splits_hot_and_cold_percentiles() {
        let mut requests: GooseRequestMetrics = std::collections::HashMap::new();
        let (k, v) = agg("lookup_hot", GooseMethod::Post, timing(&[(2, 100)]));
        requests.insert(k, v);
        let (k, v) = agg("lookup_cold", GooseMethod::Post, timing(&[(9, 100)]));
        requests.insert(k, v);

        let mut latency: HashMap<&'static str, LatencyExtremes> = HashMap::new();
        latency.insert(
            "lookup_hot",
            LatencyExtremes {
                min_us: 800,
                max_us: 2_100,
            },
        );
        latency.insert(
            "lookup_cold",
            LatencyExtremes {
                min_us: 3_000,
                max_us: 9_400,
            },
        );

        let rows = journey_rows(&requests, &latency);
        let tm = tier_miss_report(&rows, 1_000_000, 1_000, Some(100_000), 50, 50);

        assert_eq!(tm.corpus_size, 1_000_000);
        assert_eq!(tm.hot_working_set_size, 1_000);
        assert_eq!(tm.hot_tier_capacity, Some(100_000));
        assert!((tm.hot_request_fraction - 0.5).abs() < f64::EPSILON);
        assert!((tm.expected_cold_miss_rate.unwrap() - 0.9).abs() < 1e-9);
        assert_eq!(tm.hot_p50_ms, Some(2));
        assert_eq!(tm.cold_p50_ms, Some(9));
        assert_eq!(tm.hot_p95_ms, Some(2));
        assert_eq!(tm.cold_p95_ms, Some(9));
        assert_eq!(tm.hot_p99_ms, Some(2));
        assert_eq!(tm.cold_p99_ms, Some(9));
        assert_eq!(tm.hot_max_us, Some(2_100));
        assert_eq!(tm.cold_max_us, Some(9_400));
    }

    #[test]
    fn tier_miss_report_without_capacity_omits_miss_rate() {
        let rows = journey_rows(&std::collections::HashMap::new(), &HashMap::new());
        let tm = tier_miss_report(&rows, 10_000, 500, None, 30, 70);
        assert_eq!(tm.expected_cold_miss_rate, None);
        assert_eq!(tm.hot_p50_ms, None);
        assert_eq!(tm.cold_p50_ms, None);
        assert_eq!(tm.hot_p95_ms, None);
        assert_eq!(tm.cold_p95_ms, None);
        assert_eq!(tm.hot_p99_ms, None);
        assert_eq!(tm.cold_p99_ms, None);
        assert!((tm.hot_request_fraction - 0.3).abs() < f64::EPSILON);
    }

    fn resource_report(cpu_mean: f64, cpu_peak: f64) -> ResourceReport {
        ResourceReport {
            pid: 1,
            samples: 63,
            interval_ms: 1000,
            rss_peak_bytes: 1024 * 1024,
            rss_mean_bytes: 1024 * 1024,
            cpu_peak_pct: cpu_peak,
            cpu_mean_pct: cpu_mean,
        }
    }

    #[test]
    fn server_ceiling_without_resource_data_becomes_unknown() {
        let rows = vec![row("session_lookup", 1_357, 0, Some(false))];
        let mut s = summarize(&rows, 700, 30.0);
        assert_eq!(
            s.ceiling,
            Ceiling::Server,
            "pre-condition: initial attribution"
        );
        correct_ceiling_with_resources(&mut s, None);
        assert_eq!(s.ceiling, Ceiling::Unknown);
        assert!(s.ceiling_reason.contains("inadmissible"));
    }

    #[test]
    fn server_ceiling_with_zero_cpu_becomes_generator_saturated() {
        let rows = vec![row("session_lookup", 1_357, 0, Some(false))];
        let mut s = summarize(&rows, 700, 30.0);
        assert_eq!(
            s.ceiling,
            Ceiling::Server,
            "pre-condition: initial attribution"
        );
        let res = resource_report(0.0, 0.0);
        correct_ceiling_with_resources(&mut s, Some(&res));
        assert_eq!(s.ceiling, Ceiling::GeneratorSaturated);
        assert!(
            s.ceiling_reason.contains("idle"),
            "reason should mention idle server: {}",
            s.ceiling_reason
        );
    }

    #[test]
    fn server_ceiling_with_high_cpu_stays_server() {
        let rows = vec![row("validate", 10_000, 0, Some(false))];
        let mut s = summarize(&rows, 500, 1678.0);
        assert_eq!(s.ceiling, Ceiling::Server, "pre-condition");
        let res = resource_report(178.0, 292.0);
        correct_ceiling_with_resources(&mut s, Some(&res));
        assert_eq!(s.ceiling, Ceiling::Server, "high-CPU run must stay Server");
    }

    #[test]
    fn non_server_ceiling_is_not_changed_by_correction() {
        let rows = vec![row("validate", 100_000, 5_001, Some(true))];
        let mut s = summarize(&rows, 10_000, 30_000.0);
        assert_eq!(
            s.ceiling,
            Ceiling::GeneratorSaturated,
            "pre-condition: high failure without breach"
        );
        correct_ceiling_with_resources(&mut s, None);
        assert_eq!(
            s.ceiling,
            Ceiling::GeneratorSaturated,
            "correction must not mutate non-Server ceilings"
        );
    }

    #[test]
    fn cpu_just_above_floor_stays_server() {
        let rows = vec![row("validate", 1_000, 0, Some(false))];
        let mut s = summarize(&rows, 100, 10.0);
        assert_eq!(s.ceiling, Ceiling::Server, "pre-condition");
        let res = resource_report(3.0, 15.0);
        correct_ceiling_with_resources(&mut s, Some(&res));
        assert_eq!(
            s.ceiling,
            Ceiling::Server,
            "peak above floor must prevent the generator-saturated override"
        );
    }
}
