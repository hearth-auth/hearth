use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Client;

use crate::budget;
use crate::handle::SeedHandle;
use crate::latency;
use crate::load::{LoadError, LoadParams, Mode, SaturateJourney};
use crate::report::{self, JourneyRow, LoadReport, RunMetadata, SCHEMA_VERSION};
use crate::scenarios::LoadContext;

pub async fn run_saturate(
    params: &LoadParams,
    host: &str,
    ctx: Arc<LoadContext>,
    handle: &SeedHandle,
    _report_dir: &std::path::Path,
) -> Result<LoadReport, LoadError> {
    let connections = params.saturate_connections;
    let journey = params.saturate_journey;
    let run_duration = parse_duration(&params.run_time);
    let token_count = ctx.live_tokens_len();

    if connections == 0 {
        return Err(LoadError::Saturate(
            "--saturate-connections must be at least 1".to_string(),
        ));
    }

    println!(
        "hearth-loadtest saturate: host={host} connections={connections} \
         journey={} run_time={} token_pool={token_count}",
        journey.journey_name(),
        params.run_time,
    );
    if connections > token_count {
        #[allow(clippy::cast_precision_loss)]
        let reuse = connections as f64 / token_count.max(1) as f64;
        println!(
            "  note: {connections} connections × {token_count} tokens \
             ({reuse:.1}× reuse) — connections > sessions is the C4 design point"
        );
    }

    latency::reset();
    let gen_cpu_before = proc_self_jiffies();

    let total_requests = Arc::new(AtomicU64::new(0));
    let total_errors = Arc::new(AtomicU64::new(0));

    let client = Arc::new(
        Client::builder()
            .pool_max_idle_per_host(connections.min(4_096))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| LoadError::Saturate(format!("reqwest client build: {e}")))?,
    );

    let host_arc = Arc::new(host.to_string());
    let deadline = Instant::now() + run_duration;
    let run_start = Instant::now();

    let mut task_handles = Vec::with_capacity(connections);
    for _ in 0..connections {
        let reqs = Arc::clone(&total_requests);
        let errs = Arc::clone(&total_errors);
        let client = Arc::clone(&client);
        let ctx = Arc::clone(&ctx);
        let host = Arc::clone(&host_arc);

        task_handles.push(tokio::spawn(async move {
            let realm_id = ctx.realm_id().to_string();
            let cc_id = ctx.cc_client_id().to_string();
            let cc_secret = ctx.cc_client_secret().to_string();

            loop {
                if Instant::now() >= deadline {
                    break;
                }

                let token = ctx.live_token_cloned();

                let start = Instant::now();
                let ok = match journey {
                    SaturateJourney::Validate => {
                        fire_validate(&client, &host, &realm_id, &cc_id, &cc_secret, &token).await
                    }
                    SaturateJourney::Session => {
                        fire_session(&client, &host, &realm_id, &token).await
                    }
                    SaturateJourney::User => {
                        let uid = ctx.user_id_cloned();
                        fire_user(&client, &host, &realm_id, &uid, &token).await
                    }
                };
                let elapsed = start.elapsed();

                reqs.fetch_add(1, Ordering::Relaxed);
                if ok {
                    latency::record(journey.journey_name(), elapsed);
                } else {
                    errs.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    for task in task_handles {
        let _ = task.await;
    }
    let elapsed = run_start.elapsed();

    let gen_cpu_after = proc_self_jiffies();
    let gen_cpu_pct = cpu_pct(gen_cpu_before, gen_cpu_after, elapsed);

    let total_req = total_requests.load(Ordering::Relaxed);
    let total_err = total_errors.load(Ordering::Relaxed);
    #[allow(clippy::cast_precision_loss)]
    let achieved_rps = total_req as f64 / elapsed.as_secs_f64().max(0.001);

    let percentiles = latency::snapshot_percentiles();
    let extremes = latency::snapshot();
    let journey_name = journey.journey_name();
    let pct_data = percentiles.per_journey.get(journey_name);

    let p50_us = pct_data.map_or(0, |p| p.p50_us);
    let p95_us = pct_data.map_or(0, |p| p.p95_us);
    let p99_us = pct_data.map_or(0, |p| p.p99_us);
    let p100_us = pct_data.map_or(0, |p| p.p100_us);
    let ext = extremes.get(journey_name);

    #[allow(clippy::cast_possible_truncation)]
    let reqs_usize = total_req.min(usize::MAX as u64) as usize;
    #[allow(clippy::cast_possible_truncation)]
    let errs_usize = total_err.min(usize::MAX as u64) as usize;
    let fail_rate = budget::failure_rate(errs_usize, reqs_usize);
    let budget_opt = budget::budget_for(journey_name);

    let pass = budget_opt.map(|b| p99_us <= b.http_p99_us && fail_rate <= budget::MAX_FAILURE_RATE);

    let row = JourneyRow {
        journey: journey_name.to_string(),
        method: journey.http_method().to_string(),
        requests: reqs_usize,
        failures: errs_usize,
        failure_rate: fail_rate,
        #[allow(clippy::cast_possible_truncation)]
        p50_ms: (p50_us / 1_000) as usize,
        #[allow(clippy::cast_possible_truncation)]
        p95_ms: (p95_us / 1_000) as usize,
        #[allow(clippy::cast_possible_truncation)]
        p99_ms: (p99_us / 1_000) as usize,
        #[allow(clippy::cast_possible_truncation)]
        p999_ms: (p100_us / 1_000) as usize,
        min_us: ext.map(|e| e.min_us),
        max_us: ext.map(|e| e.max_us),
        spec_engine_p99_us: budget_opt.map(|b| b.spec_engine_p99_us),
        http_budget_p99_us: budget_opt.map(|b| b.http_p99_us),
        pass,
    };

    let rows = vec![row];
    let mut summary = report::summarize(&rows, connections, achieved_rps);

    if let Some(cpu) = gen_cpu_pct {
        if cpu < 30.0 && summary.ceiling == report::Ceiling::Unknown {
            summary.ceiling = report::Ceiling::Server;
            summary.ceiling_reason = format!(
                "generator CPU {cpu:.1}% < 30% with a server latency breach — \
                 generator is idle; bottleneck is server-side processing or \
                 connection accept-queue depth (HEA-1872)"
            );
        } else if cpu > 80.0 && summary.ceiling != report::Ceiling::Server {
            summary.ceiling = report::Ceiling::GeneratorSaturated;
            summary.ceiling_reason = format!(
                "generator CPU {cpu:.1}% > 80% with no server latency breach — \
                 the load generator is CPU-bound; move the driver to a dedicated \
                 host or reduce --saturate-connections (README 'Driving high \
                 concurrency')"
            );
        }
    }

    println!(
        "  done: connections={connections} rps={achieved_rps:.0} \
         p99={p99_us}µs errors={total_err}/{total_req} ceiling={:?} gen_cpu={}",
        summary.ceiling,
        gen_cpu_pct.map_or_else(|| "unavailable".to_string(), |c| format!("{c:.1}%")),
    );

    let meta = saturate_metadata(params, host, connections, handle);
    let pass_overall = report::overall_pass(&rows);

    Ok(LoadReport {
        schema: SCHEMA_VERSION,
        metadata: meta,
        summary,
        journeys: rows,
        ramp_steps: None,
        knee_rps: None,
        soak_buckets: None,
        tier_miss: None,
        resources: None,
        pass: pass_overall,
    })
}

async fn fire_validate(
    client: &Client,
    host: &str,
    realm_id: &str,
    client_id: &str,
    client_secret: &str,
    token: &str,
) -> bool {
    match validate_request(client, host, realm_id, client_id, client_secret, token)
        .send()
        .await
    {
        Err(_) => false,
        Ok(resp) => {
            let ok = resp.status().is_success();
            let body = resp.bytes().await.unwrap_or_default();
            ok && introspection_reports_active(&body)
        }
    }
}

fn introspection_reports_active(body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let Some(rest) = text.split("\"active\"").nth(1) else {
        return false;
    };
    rest.trim_start()
        .strip_prefix(':')
        .is_some_and(|v| v.trim_start().starts_with("true"))
}

fn validate_request(
    client: &Client,
    host: &str,
    realm_id: &str,
    client_id: &str,
    client_secret: &str,
    token: &str,
) -> reqwest::RequestBuilder {
    client
        .post(format!("{host}/introspect"))
        .header("X-Realm-ID", realm_id)
        .basic_auth(client_id, Some(client_secret))
        .json(&serde_json::json!({ "token": token }))
}

async fn fire_session(client: &Client, host: &str, realm_id: &str, token: &str) -> bool {
    match client
        .get(format!("{host}/userinfo"))
        .header("X-Realm-ID", realm_id)
        .bearer_auth(token)
        .send()
        .await
    {
        Err(_) => false,
        Ok(resp) => {
            let ok = resp.status().is_success();
            let _ = resp.bytes().await;
            ok
        }
    }
}

async fn fire_user(
    client: &Client,
    host: &str,
    realm_id: &str,
    user_id: &str,
    token: &str,
) -> bool {
    match client
        .get(format!("{host}/admin/users/{user_id}"))
        .header("X-Realm-ID", realm_id)
        .bearer_auth(token)
        .send()
        .await
    {
        Err(_) => false,
        Ok(resp) => {
            let ok = resp.status().is_success();
            let _ = resp.bytes().await;
            ok
        }
    }
}

fn proc_self_jiffies() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/self/stat").ok()?;
    let parts: Vec<&str> = content.split_whitespace().collect();
    let utime: u64 = parts.get(13)?.parse().ok()?;
    let stime: u64 = parts.get(14)?.parse().ok()?;
    Some(utime + stime)
}

fn cpu_pct(before: Option<u64>, after: Option<u64>, elapsed: Duration) -> Option<f64> {
    let delta = after?.checked_sub(before?)?;
    let num_cpus = std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0);
    let elapsed_secs = elapsed.as_secs_f64();
    if elapsed_secs <= 0.0 || num_cpus <= 0.0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let cpu_secs = delta as f64 / 100.0;
    Some((cpu_secs / (elapsed_secs * num_cpus)) * 100.0)
}

pub(crate) fn parse_duration(s: &str) -> Duration {
    if let Some(n) = s.strip_suffix('h').and_then(|n| n.parse::<u64>().ok()) {
        return Duration::from_secs(n * 3_600);
    }
    if let Some(n) = s.strip_suffix('m').and_then(|n| n.parse::<u64>().ok()) {
        return Duration::from_secs(n * 60);
    }
    if let Some(n) = s.strip_suffix('s').and_then(|n| n.parse::<u64>().ok()) {
        return Duration::from_secs(n);
    }
    if let Ok(n) = s.parse::<u64>() {
        return Duration::from_secs(n);
    }
    Duration::from_secs(60)
}

fn saturate_metadata(
    params: &LoadParams,
    host: &str,
    connections: usize,
    handle: &SeedHandle,
) -> RunMetadata {
    RunMetadata {
        git_sha: crate::load::git_sha(),
        timestamp_unix: crate::load::now_unix(),
        mode: Mode::Saturate.as_str().to_string(),
        host: host.to_string(),
        seed: handle.seed,
        dataset_shape: handle.dataset_shape.clone(),
        users: connections,
        run_time: params.run_time.clone(),
        hatch_rate: "instantaneous (open-loop)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::introspection_reports_active;

    #[test]
    fn an_inactive_introspection_body_is_not_a_successful_validate() {
        assert!(introspection_reports_active(
            br#"{"active":true,"sub":"s"}"#
        ));
        assert!(introspection_reports_active(
            br#"{"sub":"s", "active" : true }"#
        ));
        assert!(!introspection_reports_active(br#"{"active":false}"#));
        assert!(!introspection_reports_active(br#"{"active": false}"#));
        assert!(!introspection_reports_active(br#"{"sub":"s"}"#));
        assert!(!introspection_reports_active(b""));
        assert!(!introspection_reports_active(b"\xff\xfe not utf8"));
        assert!(!introspection_reports_active(br#"{"status":"active"}"#));
    }

    #[test]
    fn the_validate_request_authenticates_as_the_confidential_client() {
        let req = super::validate_request(
            &reqwest::Client::new(),
            "http://127.0.0.1:9",
            "realm-1",
            "cc-1",
            "cc-secret",
            "tok",
        )
        .build()
        .expect("request");
        assert_eq!(req.url().as_str(), "http://127.0.0.1:9/introspect");
        assert_eq!(
            req.headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Basic Y2MtMTpjYy1zZWNyZXQ="),
        );
        let body = req.body().and_then(reqwest::Body::as_bytes).expect("body");
        let body: serde_json::Value = serde_json::from_slice(body).expect("json");
        assert_eq!(body, serde_json::json!({ "token": "tok" }));
    }

    use super::*;

    #[test]
    fn parse_duration_handles_suffixes() {
        assert_eq!(parse_duration("60s"), Duration::from_secs(60));
        assert_eq!(parse_duration("5m"), Duration::from_secs(300));
        assert_eq!(parse_duration("2h"), Duration::from_secs(7_200));
        assert_eq!(parse_duration("120"), Duration::from_secs(120));
    }

    #[test]
    fn parse_duration_fallback_on_garbage() {
        assert_eq!(parse_duration("bogus"), Duration::from_secs(60));
        assert_eq!(parse_duration(""), Duration::from_secs(60));
    }

    #[test]
    fn saturate_journey_names_and_methods() {
        assert_eq!(SaturateJourney::Validate.journey_name(), "validate");
        assert_eq!(SaturateJourney::Session.journey_name(), "session_lookup");
        assert_eq!(SaturateJourney::User.journey_name(), "user_lookup");

        assert_eq!(SaturateJourney::Validate.http_method(), "POST");
        assert_eq!(SaturateJourney::Session.http_method(), "GET");
        assert_eq!(SaturateJourney::User.http_method(), "GET");
    }

    #[test]
    fn cpu_pct_computes_correctly() {
        let num_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0);

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let jiffies = (num_cpus * 100.0).round() as u64;
        let pct = cpu_pct(Some(0), Some(jiffies), Duration::from_secs(1));
        assert!(
            (pct.unwrap() - 100.0).abs() < 0.5,
            "expected ~100%: {pct:?}"
        );

        let zero = cpu_pct(Some(50), Some(50), Duration::from_secs(1));
        assert!(zero.unwrap().abs() < 0.1);

        assert!(cpu_pct(None, Some(100), Duration::from_secs(1)).is_none());
        assert!(cpu_pct(Some(0), None, Duration::from_secs(1)).is_none());
    }
}
