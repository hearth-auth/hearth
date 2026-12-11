use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, ValueEnum};
use goose::config::GooseConfiguration;
use goose::metrics::GooseMetrics;
use goose::prelude::*;

use crate::handle::SeedHandle;
use crate::latency::{self, LatencyExtremes};
use crate::report::{self, LoadReport, RampStep, RunMetadata, SoakBucket, SCHEMA_VERSION};
use crate::saturate;
use crate::scenarios::{self, ContextError, LoadContext, TierMissContext, Weights};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Mode {
    Steady,
    Ramp,
    Soak,
    TierMiss,
    Saturate,
}

impl Mode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Steady => "steady",
            Self::Ramp => "ramp",
            Self::Soak => "soak",
            Self::TierMiss => "tier-miss",
            Self::Saturate => "saturate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SaturateJourney {
    Validate,
    Session,
    User,
}

impl SaturateJourney {
    pub(crate) fn journey_name(self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Session => "session_lookup",
            Self::User => "user_lookup",
        }
    }

    pub(crate) fn http_method(self) -> &'static str {
        match self {
            Self::Validate => "POST",
            Self::Session | Self::User => "GET",
        }
    }
}

#[derive(Clone, Args)]
pub struct LoadParams {
    #[arg(
        long,
        env = "HEARTH_LOADTEST_SEED_OUT",
        default_value = "loadtest/reports/seed-handle.json"
    )]
    pub seed_handle: String,

    #[arg(long, env = "HEARTH_LOADTEST_TARGET_HOST")]
    pub host: Option<String>,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_ALLOW_REMOTE_TARGET",
        default_value_t = false
    )]
    pub allow_remote_target: bool,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_LATENCY_ADVISORY",
        default_value_t = false
    )]
    pub latency_advisory: bool,

    #[arg(long, env = "HEARTH_LOADTEST_MODE", value_enum, default_value_t = Mode::Steady)]
    pub mode: Mode,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_REPORT_DIR",
        default_value = "loadtest/reports"
    )]
    pub report_dir: String,

    #[arg(long, env = "HEARTH_LOADTEST_RESIDENT_CORPUS_SIZE")]
    pub resident_corpus_size: Option<u64>,

    #[arg(long, env = "HEARTH_LOADTEST_USERS", default_value_t = 50)]
    pub users: usize,

    #[arg(long, env = "HEARTH_LOADTEST_SERVER_PID")]
    pub server_pid: Option<u32>,

    #[arg(long, env = "HEARTH_LOADTEST_RUN_TIME", default_value = "60s")]
    pub run_time: String,

    #[arg(long, env = "HEARTH_LOADTEST_HATCH_RATE", default_value = "5")]
    pub hatch_rate: String,

    #[arg(long, env = "HEARTH_LOADTEST_THROTTLE", default_value_t = 0)]
    pub throttle: usize,

    #[arg(long, env = "HEARTH_LOADTEST_RAMP_START_USERS", default_value_t = 10)]
    pub ramp_start_users: usize,

    #[arg(long, env = "HEARTH_LOADTEST_RAMP_STEP_USERS", default_value_t = 10)]
    pub ramp_step_users: usize,

    #[arg(long, env = "HEARTH_LOADTEST_RAMP_STEPS", default_value_t = 8)]
    pub ramp_steps: usize,

    #[arg(long, env = "HEARTH_LOADTEST_SOAK_BUCKETS", default_value_t = 6)]
    pub soak_buckets: usize,

    #[arg(long, env = "HEARTH_LOADTEST_WEIGHT_VALIDATE", default_value_t = 70)]
    pub weight_validate: usize,

    #[arg(long, env = "HEARTH_LOADTEST_WEIGHT_SESSION", default_value_t = 12)]
    pub weight_session: usize,

    #[arg(long, env = "HEARTH_LOADTEST_WEIGHT_USER", default_value_t = 8)]
    pub weight_user: usize,

    #[arg(long, env = "HEARTH_LOADTEST_WEIGHT_ISSUANCE", default_value_t = 8)]
    pub weight_issuance: usize,

    #[arg(long, env = "HEARTH_LOADTEST_WEIGHT_REVOKE", default_value_t = 2)]
    pub weight_revoke: usize,

    #[arg(long, env = "HEARTH_LOADTEST_TIER_REALM_ID")]
    pub tier_miss_realm_id: Option<String>,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_TIER_EMAIL_DOMAIN",
        default_value = "bulk.demo"
    )]
    pub tier_miss_email_domain: String,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_TIER_CORPUS_SIZE",
        default_value_t = 1_000_000
    )]
    pub tier_miss_corpus_size: u64,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_TIER_HOT_SET_SIZE",
        default_value_t = 10_000
    )]
    pub tier_miss_hot_set_size: u64,

    #[arg(long, env = "HEARTH_LOADTEST_TIER_HOT_TIER_CAPACITY")]
    pub tier_miss_hot_tier_capacity: Option<u64>,

    #[arg(long, env = "HEARTH_LOADTEST_TIER_WEIGHT_HOT", default_value_t = 50)]
    pub tier_miss_weight_hot: usize,

    #[arg(long, env = "HEARTH_LOADTEST_TIER_WEIGHT_COLD", default_value_t = 50)]
    pub tier_miss_weight_cold: usize,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_SATURATE_CONNECTIONS",
        default_value_t = 100
    )]
    pub saturate_connections: usize,

    #[arg(
        long,
        env = "HEARTH_LOADTEST_SATURATE_JOURNEY",
        value_enum,
        default_value_t = SaturateJourney::Validate
    )]
    pub saturate_journey: SaturateJourney,
}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    Parse(serde_json::Error),
    Context(ContextError),
    Goose(GooseError),
    Report(std::io::Error),
    TierMissConfig(String),
    HostGuard(String),
    Saturate(String),
    JourneyFailures(Vec<String>),
    BudgetBreached(Vec<String>),
}

impl LoadError {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::BudgetBreached(_) => 3,
            _ => 1,
        }
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "reading seed handle: {e}"),
            Self::Parse(e) => write!(f, "parsing seed handle: {e}"),
            Self::Context(e) => write!(f, "seed corpus unusable: {e}"),
            Self::Goose(e) => write!(f, "goose: {e}"),
            Self::Report(e) => write!(f, "writing report: {e}"),
            Self::TierMissConfig(m) => write!(f, "tier-miss configuration: {m}"),
            Self::HostGuard(m) => write!(f, "host guard: {m}"),
            Self::Saturate(m) => write!(f, "saturate driver: {m}"),
            Self::JourneyFailures(names) => write!(
                f,
                "journeys exceeded the {:.0}% error budget: {} — the run measured \
                 the reject path, not the hot path; the reported latencies are \
                 not a valid measurement",
                crate::budget::MAX_FAILURE_RATE * 100.0,
                names.join(", "),
            ),
            Self::BudgetBreached(names) if names.is_empty() => write!(
                f,
                "report.json says pass=false (latency budget / saturation knee); \
                 pass --latency-advisory to treat latency as advisory"
            ),
            Self::BudgetBreached(names) => write!(
                f,
                "journeys breached their HTTP p99 budget: {} — report.json says \
                 pass=false; pass --latency-advisory to treat latency as advisory",
                names.join(", "),
            ),
        }
    }
}

impl std::error::Error for LoadError {}

impl From<GooseError> for LoadError {
    fn from(e: GooseError) -> Self {
        Self::Goose(e)
    }
}

impl LoadParams {
    #[must_use]
    pub fn weights(&self) -> Weights {
        Weights {
            validate: self.weight_validate,
            session: self.weight_session,
            user: self.weight_user,
            issuance: self.weight_issuance,
            revoke: self.weight_revoke,
        }
    }

    #[must_use]
    pub fn ramp_ladder(&self) -> Vec<usize> {
        (0..self.ramp_steps.max(1))
            .map(|i| self.ramp_start_users + i * self.ramp_step_users)
            .collect()
    }
}

pub async fn run_load(params: &LoadParams) -> Result<(), LoadError> {
    let report_dir = PathBuf::from(&params.report_dir);
    std::fs::create_dir_all(&report_dir).map_err(LoadError::Report)?;

    let sampler = params
        .server_pid
        .map(crate::resources::ResourceSampler::start);

    let mut report = if params.mode == Mode::TierMiss {
        run_tier_miss(params, &report_dir).await?
    } else {
        run_journey_modes(params, &report_dir).await?
    };

    if let Some(sampler) = sampler {
        report.resources = sampler.stop().await;
        if let Some(res) = report.resources.as_ref() {
            println!(
                "  server (pid {}): RSS peak {} / mean {}; CPU peak {:.1}% / mean {:.1}% ({} samples)",
                res.pid,
                format_mib(res.rss_peak_bytes),
                format_mib(res.rss_mean_bytes),
                res.cpu_peak_pct,
                res.cpu_mean_pct,
                res.samples,
            );
            inject_resources_into_html(&report_dir, res)?;
        }
    }

    if params.mode != Mode::Saturate {
        report::correct_ceiling_with_resources(&mut report.summary, report.resources.as_ref());
    }

    let json_path = report_dir.join("report.json");
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| LoadError::Report(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    std::fs::write(&json_path, json).map_err(LoadError::Report)?;
    println!("  report: {} (pass={})", json_path.display(), report.pass);

    run_verdict(&report, params.latency_advisory)
}

fn run_verdict(report: &LoadReport, latency_advisory: bool) -> Result<(), LoadError> {
    let failing = unhealthy_journeys(report);
    if !failing.is_empty() {
        return Err(LoadError::JourneyFailures(failing));
    }
    if !report.pass && !latency_advisory {
        return Err(LoadError::BudgetBreached(breached_journeys(report)));
    }
    Ok(())
}

fn breached_journeys(report: &LoadReport) -> Vec<String> {
    let breached = |rows: &[crate::report::JourneyRow]| -> Vec<String> {
        rows.iter()
            .filter(|r| r.pass == Some(false))
            .map(|r| r.journey.clone())
            .collect()
    };
    let mut names = breached(&report.journeys);
    if let Some(steps) = &report.ramp_steps {
        for step in steps {
            names.extend(breached(&step.journeys));
        }
    }
    if let Some(buckets) = &report.soak_buckets {
        for bucket in buckets {
            names.extend(breached(&bucket.journeys));
        }
    }
    names.sort();
    names.dedup();
    names
}

fn unhealthy_journeys(report: &LoadReport) -> Vec<String> {
    let mut names: Vec<String> = report::failing_journeys(&report.journeys);
    if let Some(steps) = &report.ramp_steps {
        for step in steps {
            names.extend(report::failing_journeys(&step.journeys));
        }
    }
    if let Some(buckets) = &report.soak_buckets {
        for bucket in buckets {
            names.extend(report::failing_journeys(&bucket.journeys));
        }
    }
    names.sort();
    names.dedup();
    names
}

fn format_mib(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MiB")
}

fn inject_resources_into_html(
    report_dir: &Path,
    res: &crate::resources::ResourceReport,
) -> Result<(), LoadError> {
    for entry in std::fs::read_dir(report_dir).map_err(LoadError::Report)? {
        let path = entry.map_err(LoadError::Report)?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("html") {
            continue;
        }
        let Ok(original) = std::fs::read_to_string(&path) else {
            continue;
        };
        let rewritten = crate::html::inject_resources_panel(&original, res);
        if rewritten != original {
            std::fs::write(&path, rewritten).map_err(LoadError::Report)?;
        }
    }
    Ok(())
}

fn guard_run_host(host: &str, allow_remote: bool) -> Result<(), LoadError> {
    match crate::params::host_is_loopback(host) {
        Ok(crate::params::HostClass::Loopback) => Ok(()),
        Ok(crate::params::HostClass::Remote(_)) if allow_remote => Ok(()),
        Ok(crate::params::HostClass::Remote(h)) => Err(LoadError::HostGuard(format!(
            "run target {h} is not loopback; a load run drives sustained traffic, so \
             remote targets require the explicit --allow-remote-target opt-in \
             (isolated lab instances only)"
        ))),
        Err(()) => Err(LoadError::HostGuard(format!(
            "run target {host} is not a valid http(s) URL"
        ))),
    }
}

async fn run_journey_modes(
    params: &LoadParams,
    report_dir: &Path,
) -> Result<LoadReport, LoadError> {
    let raw = std::fs::read_to_string(&params.seed_handle).map_err(LoadError::Io)?;
    let handle: SeedHandle = serde_json::from_str(&raw).map_err(LoadError::Parse)?;

    let host = params
        .host
        .clone()
        .unwrap_or_else(|| handle.target_host.clone());
    guard_run_host(&host, params.allow_remote_target)?;

    let context = Arc::new(LoadContext::from_handle(&handle).map_err(LoadError::Context)?);

    if params.mode != Mode::Saturate {
        scenarios::set_context(Arc::clone(&context));
    }

    let weights = params.weights();

    if params.mode != Mode::Saturate {
        println!(
            "hearth-loadtest run: mode={} host={host} run_time={} hatch_rate={} (corpus: {})",
            params.mode.as_str(),
            params.run_time,
            params.hatch_rate,
            handle.dataset_shape,
        );
        println!(
            "  weights: validate={} session={} user={} issuance={} revoke={}",
            weights.validate, weights.session, weights.user, weights.issuance, weights.revoke,
        );
    }

    match params.mode {
        Mode::Steady => run_steady(params, &host, &weights, &handle, report_dir).await,
        Mode::Ramp => run_ramp(params, &host, &weights, &handle, report_dir).await,
        Mode::Soak => run_soak(params, &host, &weights, &handle, report_dir).await,
        Mode::Saturate => saturate::run_saturate(params, &host, context, &handle, report_dir).await,
        Mode::TierMiss => unreachable!("tier-miss is handled in run_load"),
    }
}

async fn run_attack(
    params: &LoadParams,
    host: &str,
    weights: &Weights,
    users: usize,
    html: &Path,
) -> Result<(GooseMetrics, HashMap<&'static str, LatencyExtremes>), LoadError> {
    let scenario = scenarios::build_scenario(weights)?;
    let config = build_config(params, host.to_string(), users, html);
    latency::reset();
    let metrics = GooseAttack::initialize_with_config(config)?
        .register_scenario(scenario)
        .execute()
        .await?;
    let latency = latency::snapshot();
    let percentiles = latency::snapshot_percentiles();
    rewrite_html_extremes(html, &latency, &percentiles, params.resident_corpus_size)?;
    Ok((metrics, latency))
}

fn rewrite_html_extremes(
    html: &Path,
    latency: &HashMap<&'static str, LatencyExtremes>,
    percentiles: &latency::PercentileSnapshot,
    resident_corpus_size: Option<u64>,
) -> Result<(), LoadError> {
    let Ok(original) = std::fs::read_to_string(html) else {
        return Ok(());
    };
    let rewritten = crate::html::rewrite_request_extremes(&original, latency);
    let rewritten = crate::html::rewrite_response_percentiles(&rewritten, percentiles);
    let rewritten = crate::html::rewrite_users_label(&rewritten, resident_corpus_size);
    let rewritten = crate::html::prune_uninformative_panels(&rewritten);
    if rewritten != original {
        std::fs::write(html, rewritten).map_err(LoadError::Report)?;
    }
    Ok(())
}

async fn run_steady(
    params: &LoadParams,
    host: &str,
    weights: &Weights,
    handle: &SeedHandle,
    report_dir: &Path,
) -> Result<LoadReport, LoadError> {
    let (metrics, latency) = run_attack(
        params,
        host,
        weights,
        params.users,
        &report_dir.join("steady.html"),
    )
    .await?;
    let journeys = report::journey_rows(&metrics.requests, &latency);
    let pass = report::overall_pass(&journeys);
    let summary = report::summarize(&journeys, params.users, requests_per_second(&metrics));
    Ok(LoadReport {
        schema: SCHEMA_VERSION,
        metadata: metadata(params, host, Mode::Steady, handle),
        summary,
        journeys,
        ramp_steps: None,
        knee_rps: None,
        soak_buckets: None,
        tier_miss: None,
        resources: None,
        pass,
    })
}

async fn run_ramp(
    params: &LoadParams,
    host: &str,
    weights: &Weights,
    handle: &SeedHandle,
    report_dir: &Path,
) -> Result<LoadReport, LoadError> {
    let mut steps: Vec<RampStep> = Vec::new();
    for users in params.ramp_ladder() {
        let html = report_dir.join(format!("ramp-{users}u.html"));
        let (metrics, latency) = run_attack(params, host, weights, users, &html).await?;
        let journeys = report::journey_rows(&metrics.requests, &latency);
        let rps = requests_per_second(&metrics);
        let breached = report::any_breach(&journeys);
        println!("  ramp step: users={users} rps={rps:.1} breached={breached}");
        steps.push(RampStep {
            users,
            rps,
            breached,
            journeys,
        });
        if breached {
            break;
        }
    }

    let knee_rps = report::find_knee(&steps);
    let primary_step = steps.iter().find(|s| s.breached).or_else(|| steps.last());
    let primary = primary_step.map(|s| s.journeys.clone()).unwrap_or_default();
    let summary = report::summarize(
        &primary,
        primary_step.map_or(0, |s| s.users),
        primary_step.map_or(0.0, |s| s.rps),
    );
    let pass = knee_rps.is_none();
    Ok(LoadReport {
        schema: SCHEMA_VERSION,
        metadata: metadata(params, host, Mode::Ramp, handle),
        summary,
        journeys: primary,
        ramp_steps: Some(steps),
        knee_rps,
        soak_buckets: None,
        tier_miss: None,
        resources: None,
        pass,
    })
}

async fn run_soak(
    params: &LoadParams,
    host: &str,
    weights: &Weights,
    handle: &SeedHandle,
    report_dir: &Path,
) -> Result<LoadReport, LoadError> {
    let mut buckets: Vec<SoakBucket> = Vec::new();
    let mut all_pass = true;
    let mut last_rps = 0.0;
    for bucket in 0..params.soak_buckets.max(1) {
        let html = report_dir.join(format!("soak-bucket-{bucket}.html"));
        let (metrics, latency) = run_attack(params, host, weights, params.users, &html).await?;
        let journeys = report::journey_rows(&metrics.requests, &latency);
        last_rps = requests_per_second(&metrics);
        all_pass &= report::overall_pass(&journeys);
        println!(
            "  soak bucket {bucket}: validate p99={} ms",
            journeys
                .iter()
                .find(|r| r.journey == "validate")
                .map_or(0, |r| r.p99_ms)
        );
        buckets.push(SoakBucket { bucket, journeys });
    }

    let primary = buckets
        .last()
        .map(|b| b.journeys.clone())
        .unwrap_or_default();
    let summary = report::summarize(&primary, params.users, last_rps);
    Ok(LoadReport {
        schema: SCHEMA_VERSION,
        metadata: metadata(params, host, Mode::Soak, handle),
        summary,
        journeys: primary,
        ramp_steps: None,
        knee_rps: None,
        soak_buckets: Some(buckets),
        tier_miss: None,
        resources: None,
        pass: all_pass,
    })
}

struct TierMissPlan {
    realm_id: String,
    corpus_size: u64,
    hot_set_size: u64,
    hot_w: usize,
    cold_w: usize,
    host: String,
}

fn tier_miss_plan(params: &LoadParams) -> Result<TierMissPlan, LoadError> {
    let realm_id = params.tier_miss_realm_id.clone().ok_or_else(|| {
        LoadError::TierMissConfig(
            "--tier-miss-realm-id (or HEARTH_LOADTEST_TIER_REALM_ID) is required in tier-miss mode"
                .to_string(),
        )
    })?;
    let corpus_size = params.tier_miss_corpus_size;
    let hot_set_size = params.tier_miss_hot_set_size;
    if corpus_size == 0 {
        return Err(LoadError::TierMissConfig(
            "--tier-miss-corpus-size must be at least 1".to_string(),
        ));
    }
    if hot_set_size == 0 || hot_set_size > corpus_size {
        return Err(LoadError::TierMissConfig(format!(
            "--tier-miss-hot-set-size ({hot_set_size}) must be in 1..=corpus-size ({corpus_size})"
        )));
    }
    let (hot_w, cold_w) = (params.tier_miss_weight_hot, params.tier_miss_weight_cold);
    if hot_w + cold_w == 0 {
        return Err(LoadError::TierMissConfig(
            "at least one of --tier-miss-weight-hot / --tier-miss-weight-cold must be >= 1"
                .to_string(),
        ));
    }
    let host = params
        .host
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:8420".to_string());
    guard_run_host(&host, params.allow_remote_target)?;
    Ok(TierMissPlan {
        realm_id,
        corpus_size,
        hot_set_size,
        hot_w,
        cold_w,
        host,
    })
}

async fn run_tier_miss(params: &LoadParams, report_dir: &Path) -> Result<LoadReport, LoadError> {
    let plan = tier_miss_plan(params)?;
    let TierMissPlan {
        realm_id,
        corpus_size,
        hot_set_size,
        hot_w,
        cold_w,
        host,
    } = plan;

    println!(
        "hearth-loadtest tier-miss: host={host} corpus={corpus_size} hot_set={hot_set_size} \
         hot_tier_capacity={:?} weights(hot={hot_w} cold={cold_w}) run_time={} users={}",
        params.tier_miss_hot_tier_capacity, params.run_time, params.users,
    );

    let ctx = TierMissContext::new(
        realm_id,
        params.tier_miss_email_domain.clone(),
        corpus_size,
        hot_set_size,
    );
    scenarios::set_tier_context(Arc::new(ctx));

    let scenario = scenarios::build_tier_scenario(hot_w, cold_w)?;
    let html = report_dir.join("tier-miss.html");
    let config = build_config(params, host.clone(), params.users, &html);
    latency::reset();
    let metrics = GooseAttack::initialize_with_config(config)?
        .register_scenario(scenario)
        .execute()
        .await?;
    let latency = latency::snapshot();
    let percentiles = latency::snapshot_percentiles();
    rewrite_html_extremes(&html, &latency, &percentiles, Some(corpus_size))?;

    let journeys = report::journey_rows(&metrics.requests, &latency);
    let rps = requests_per_second(&metrics);
    let pass = report::overall_pass(&journeys);
    let summary = report::summarize(&journeys, params.users, rps);
    let tier_miss = report::tier_miss_report(
        &journeys,
        corpus_size,
        hot_set_size,
        params.tier_miss_hot_tier_capacity,
        hot_w,
        cold_w,
    );

    Ok(LoadReport {
        schema: SCHEMA_VERSION,
        metadata: tier_metadata(params, &host, corpus_size, hot_set_size),
        summary,
        journeys,
        ramp_steps: None,
        knee_rps: None,
        soak_buckets: None,
        tier_miss: Some(tier_miss),
        resources: None,
        pass,
    })
}

fn requests_per_second(metrics: &GooseMetrics) -> f64 {
    let total: usize = metrics.requests.values().map(|r| r.raw_data.counter).sum();
    if metrics.duration == 0 {
        0.0
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            total as f64 / metrics.duration as f64
        }
    }
}

fn compose_dataset_shape(base: &str, resident_corpus_size: Option<u64>) -> String {
    match resident_corpus_size {
        Some(n) => format!("{base} resident_corpus={n}"),
        None => base.to_string(),
    }
}

fn metadata(params: &LoadParams, host: &str, mode: Mode, handle: &SeedHandle) -> RunMetadata {
    RunMetadata {
        git_sha: git_sha(),
        timestamp_unix: now_unix(),
        mode: mode.as_str().to_string(),
        host: host.to_string(),
        seed: handle.seed,
        dataset_shape: compose_dataset_shape(&handle.dataset_shape, params.resident_corpus_size),
        users: params.users,
        run_time: params.run_time.clone(),
        hatch_rate: params.hatch_rate.clone(),
    }
}

fn tier_metadata(
    params: &LoadParams,
    host: &str,
    corpus_size: u64,
    hot_set_size: u64,
) -> RunMetadata {
    RunMetadata {
        git_sha: git_sha(),
        timestamp_unix: now_unix(),
        mode: Mode::TierMiss.as_str().to_string(),
        host: host.to_string(),
        seed: 0,
        dataset_shape: format!(
            "tier-miss corpus={corpus_size} hot_set={hot_set_size} domain={}",
            params.tier_miss_email_domain,
        ),
        users: params.users,
        run_time: params.run_time.clone(),
        hatch_rate: params.hatch_rate.clone(),
    }
}

pub(crate) fn git_sha() -> String {
    if let Ok(sha) = std::env::var("HEARTH_GIT_SHA") {
        let sha = sha.trim().to_string();
        if !sha.is_empty() {
            return sha;
        }
    }
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::field_reassign_with_default)]
fn build_config(
    params: &LoadParams,
    host: String,
    users: usize,
    html: &Path,
) -> GooseConfiguration {
    let mut config = GooseConfiguration::default();
    config.host = host;
    config.users = Some(users);
    config.run_time = params.run_time.clone();
    config.hatch_rate = Some(params.hatch_rate.clone());
    config.throttle_requests = params.throttle;
    config.report_file = vec![html.to_string_lossy().into_owned()];
    config.no_telnet = true;
    config.no_websocket = true;
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        params: LoadParams,
    }

    fn parse(args: &[&str]) -> LoadParams {
        let mut argv = vec!["hearth-loadtest"];
        argv.extend_from_slice(args);
        TestCli::parse_from(argv).params
    }

    #[test]
    fn default_weights_mirror_the_plan() {
        let p = parse(&[]);
        let w = p.weights();
        assert_eq!(w.validate, 70);
        assert_eq!(w.session, 12);
        assert_eq!(w.user, 8);
        assert_eq!(w.issuance, 8);
        assert_eq!(w.revoke, 2);
        assert!(w.validate > w.session);
        assert!(w.session > w.user);
        assert!(w.issuance >= w.user);
        assert!(w.issuance > w.revoke);
    }

    #[test]
    fn weight_flags_override_defaults() {
        let p = parse(&[
            "--weight-validate",
            "40",
            "--weight-session",
            "30",
            "--weight-user",
            "20",
            "--weight-issuance",
            "5",
            "--weight-revoke",
            "5",
        ]);
        let w = p.weights();
        assert_eq!(w.total(), 100);
        let scenario = scenarios::build_scenario(&w).expect("scenario");
        assert_eq!(scenario.transactions.len(), 5);
    }

    #[test]
    fn zero_weight_override_drops_a_journey() {
        let p = parse(&["--weight-revoke", "0", "--weight-issuance", "0"]);
        let w = p.weights();
        let scenario = scenarios::build_scenario(&w).expect("scenario");
        assert_eq!(scenario.transactions.len(), 3);
    }

    #[test]
    fn mode_defaults_to_steady_and_parses_variants() {
        assert_eq!(parse(&[]).mode, Mode::Steady);
        assert_eq!(parse(&["--mode", "ramp"]).mode, Mode::Ramp);
        assert_eq!(parse(&["--mode", "soak"]).mode, Mode::Soak);
        assert_eq!(parse(&["--mode", "tier-miss"]).mode, Mode::TierMiss);
    }

    #[test]
    fn resident_corpus_size_is_optional_and_parses() {
        assert_eq!(parse(&[]).resident_corpus_size, None);
        let p = parse(&["--resident-corpus-size", "1200000"]);
        assert_eq!(p.resident_corpus_size, Some(1_200_000));
    }

    #[test]
    fn dataset_shape_surfaces_resident_corpus_when_known() {
        let base = "realms=1 users/realm=80 sessions/realm=40";
        assert_eq!(
            compose_dataset_shape(base, Some(1_200_000)),
            "realms=1 users/realm=80 sessions/realm=40 resident_corpus=1200000"
        );
        assert_eq!(compose_dataset_shape(base, None), base);
    }

    fn tier_args() -> Vec<&'static str> {
        vec![
            "--mode",
            "tier-miss",
            "--tier-miss-realm-id",
            "11111111-1111-1111-1111-111111111111",
        ]
    }

    #[test]
    fn tier_miss_defaults_and_plan_resolve() {
        let p = parse(&tier_args());
        assert_eq!(p.tier_miss_corpus_size, 1_000_000);
        assert_eq!(p.tier_miss_hot_set_size, 10_000);
        assert_eq!(p.tier_miss_email_domain, "bulk.demo");
        let plan = tier_miss_plan(&p).expect("valid tier-miss plan");
        assert_eq!(plan.corpus_size, 1_000_000);
        assert_eq!(plan.realm_id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(plan.host, "http://127.0.0.1:8420");
    }

    #[test]
    fn tier_miss_requires_realm_id() {
        let no_realm = parse(&["--mode", "tier-miss"]);
        assert!(matches!(
            tier_miss_plan(&no_realm),
            Err(LoadError::TierMissConfig(_))
        ));
    }

    #[test]
    fn tier_miss_rejects_hot_set_larger_than_corpus() {
        let mut args = tier_args();
        args.extend_from_slice(&[
            "--tier-miss-corpus-size",
            "1000",
            "--tier-miss-hot-set-size",
            "5000",
        ]);
        let p = parse(&args);
        assert!(matches!(
            tier_miss_plan(&p),
            Err(LoadError::TierMissConfig(_))
        ));
    }

    #[test]
    fn tier_miss_rejects_all_zero_weights() {
        let mut args = tier_args();
        args.extend_from_slice(&[
            "--tier-miss-weight-hot",
            "0",
            "--tier-miss-weight-cold",
            "0",
        ]);
        let p = parse(&args);
        assert!(matches!(
            tier_miss_plan(&p),
            Err(LoadError::TierMissConfig(_))
        ));
    }

    #[test]
    fn tier_miss_hot_tier_capacity_is_optional_and_parses() {
        let p = parse(&tier_args());
        assert_eq!(p.tier_miss_hot_tier_capacity, None);
        let mut args = tier_args();
        args.extend_from_slice(&["--tier-miss-hot-tier-capacity", "100000"]);
        let p = parse(&args);
        assert_eq!(p.tier_miss_hot_tier_capacity, Some(100_000));
    }

    #[test]
    fn run_host_guard_accepts_loopback_and_rejects_remote() {
        for host in [
            "http://127.0.0.1:8420",
            "http://localhost:9999",
            "http://[::1]:8420",
            "https://127.0.0.53",
        ] {
            guard_run_host(host, false)
                .unwrap_or_else(|e| panic!("loopback host {host} must pass the guard: {e}"));
        }
        for host in [
            "http://10.0.0.5:8420",
            "https://hearth.example.com",
            "http://127.0.0.1@evil.example:8420",
        ] {
            assert!(
                matches!(guard_run_host(host, false), Err(LoadError::HostGuard(_))),
                "remote host {host} must be rejected without opt-in"
            );
            guard_run_host(host, true)
                .unwrap_or_else(|e| panic!("explicit opt-in must pass for {host}: {e}"));
        }
        for host in ["not a url", "ftp://127.0.0.1", ""] {
            assert!(
                matches!(guard_run_host(host, true), Err(LoadError::HostGuard(_))),
                "invalid target {host:?} must be rejected"
            );
        }
    }

    #[test]
    fn tier_miss_plan_enforces_loopback_guard() {
        let mut args = tier_args();
        args.extend_from_slice(&["--host", "http://10.0.0.5:8420"]);
        let p = parse(&args);
        assert!(matches!(tier_miss_plan(&p), Err(LoadError::HostGuard(_))));

        let mut args = tier_args();
        args.extend_from_slice(&["--host", "http://10.0.0.5:8420", "--allow-remote-target"]);
        let p = parse(&args);
        assert_eq!(
            tier_miss_plan(&p).expect("opt-in must pass").host,
            "http://10.0.0.5:8420"
        );
    }

    #[test]
    fn report_dir_has_a_default_and_overrides() {
        assert_eq!(parse(&[]).report_dir, "loadtest/reports");
        assert_eq!(parse(&["--report-dir", "/tmp/lt"]).report_dir, "/tmp/lt");
    }

    #[test]
    fn ramp_ladder_steps_upward() {
        let p = parse(&[
            "--ramp-start-users",
            "10",
            "--ramp-step-users",
            "20",
            "--ramp-steps",
            "4",
        ]);
        assert_eq!(p.ramp_ladder(), vec![10, 30, 50, 70]);
    }

    #[test]
    fn ramp_ladder_never_empty() {
        let p = parse(&["--ramp-steps", "0"]);
        assert_eq!(p.ramp_ladder(), vec![10]);
    }

    #[test]
    fn run_knobs_parse_into_config() {
        let p = parse(&[
            "--users",
            "100",
            "--run-time",
            "5m",
            "--hatch-rate",
            "10",
            "--throttle",
            "25",
            "--host",
            "http://127.0.0.1:9999",
        ]);
        let config = build_config(
            &p,
            "http://127.0.0.1:9999".to_string(),
            100,
            Path::new("/tmp/r.html"),
        );
        assert_eq!(config.users, Some(100));
        assert_eq!(config.run_time, "5m");
        assert_eq!(config.hatch_rate.as_deref(), Some("10"));
        assert_eq!(config.throttle_requests, 25);
        assert_eq!(config.report_file, vec!["/tmp/r.html".to_string()]);
        assert!(config.no_telnet);
        assert!(config.no_websocket);
    }

    fn gate_row(journey: &str, requests: usize, failures: usize) -> crate::report::JourneyRow {
        crate::report::JourneyRow {
            journey: journey.to_string(),
            method: "POST".to_string(),
            requests,
            failures,
            failure_rate: crate::budget::failure_rate(failures, requests),
            p50_ms: 1,
            p95_ms: 1,
            p99_ms: 1,
            p999_ms: 1,
            min_us: None,
            max_us: None,
            spec_engine_p99_us: None,
            http_budget_p99_us: None,
            pass: None,
        }
    }

    fn gate_report(
        journeys: Vec<crate::report::JourneyRow>,
        ramp_steps: Option<Vec<RampStep>>,
        soak_buckets: Option<Vec<SoakBucket>>,
    ) -> LoadReport {
        LoadReport {
            schema: SCHEMA_VERSION,
            metadata: RunMetadata {
                git_sha: "test".to_string(),
                timestamp_unix: 0,
                mode: "steady".to_string(),
                host: "http://127.0.0.1:1".to_string(),
                seed: 1,
                dataset_shape: "test".to_string(),
                users: 1,
                run_time: "1s".to_string(),
                hatch_rate: "1".to_string(),
            },
            summary: crate::report::summarize(&journeys, 1, 1.0),
            journeys,
            ramp_steps,
            knee_rps: None,
            soak_buckets,
            tier_miss: None,
            resources: None,
            pass: true,
        }
    }

    #[test]
    fn an_all_erroring_run_is_reported_as_unhealthy() {
        let report = gate_report(
            vec![gate_row("validate", 500, 500), gate_row("issuance", 500, 0)],
            None,
            None,
        );
        assert_eq!(unhealthy_journeys(&report), vec!["validate".to_string()]);
    }

    #[test]
    fn a_healthy_run_reports_no_unhealthy_journeys() {
        let report = gate_report(
            vec![gate_row("validate", 500, 4), gate_row("revoke", 100, 0)],
            None,
            None,
        );
        assert!(unhealthy_journeys(&report).is_empty());
    }

    #[test]
    fn an_earlier_ramp_step_that_ran_dry_is_still_caught() {
        let report = gate_report(
            vec![gate_row("validate", 500, 0)],
            Some(vec![
                RampStep {
                    users: 10,
                    rps: 1.0,
                    breached: false,
                    journeys: vec![gate_row("session_lookup", 500, 500)],
                },
                RampStep {
                    users: 20,
                    rps: 2.0,
                    breached: false,
                    journeys: vec![gate_row("validate", 500, 0)],
                },
            ]),
            None,
        );
        assert_eq!(
            unhealthy_journeys(&report),
            vec!["session_lookup".to_string()]
        );
    }

    #[test]
    fn a_failing_soak_bucket_is_caught_and_names_dedupe() {
        let report = gate_report(
            vec![gate_row("revoke_revalidate", 100, 100)],
            None,
            Some(vec![
                SoakBucket {
                    bucket: 0,
                    journeys: vec![gate_row("revoke_revalidate", 100, 100)],
                },
                SoakBucket {
                    bucket: 1,
                    journeys: vec![gate_row("revoke_revalidate", 100, 100)],
                },
            ]),
        );
        assert_eq!(
            unhealthy_journeys(&report),
            vec!["revoke_revalidate".to_string()],
            "the same journey failing in several buckets is named once"
        );
    }

    fn breached_row(journey: &str) -> crate::report::JourneyRow {
        crate::report::JourneyRow {
            p99_ms: 2,
            http_budget_p99_us: Some(1500),
            pass: Some(false),
            ..gate_row(journey, 500, 0)
        }
    }

    #[test]
    fn a_latency_breach_fails_the_run_by_default() {
        let mut report = gate_report(
            vec![breached_row("validate"), gate_row("issuance", 500, 0)],
            None,
            None,
        );
        report.pass = false;
        match run_verdict(&report, false) {
            Err(LoadError::BudgetBreached(names)) => {
                assert_eq!(names, vec!["validate".to_string()]);
            }
            other => panic!("expected BudgetBreached, got {other:?}"),
        }
    }

    #[test]
    fn latency_advisory_lets_a_breaching_but_healthy_run_exit_zero() {
        let mut report = gate_report(vec![breached_row("validate")], None, None);
        report.pass = false;
        assert!(
            matches!(run_verdict(&report, true), Ok(())),
            "--latency-advisory must turn a latency-only failure into a pass"
        );
    }

    #[test]
    fn latency_advisory_never_excuses_an_erroring_journey() {
        let mut report = gate_report(vec![gate_row("validate", 500, 500)], None, None);
        report.pass = false;
        match run_verdict(&report, true) {
            Err(LoadError::JourneyFailures(names)) => {
                assert_eq!(names, vec!["validate".to_string()]);
            }
            other => panic!("expected JourneyFailures, got {other:?}"),
        }
    }

    #[test]
    fn a_passing_report_passes_in_both_modes() {
        let report = gate_report(vec![gate_row("validate", 500, 0)], None, None);
        assert!(report.pass);
        assert!(matches!(run_verdict(&report, false), Ok(())));
        assert!(matches!(run_verdict(&report, true), Ok(())));
    }

    #[test]
    fn a_ramp_knee_breach_is_named_from_its_step() {
        let mut report = gate_report(
            vec![breached_row("session_lookup")],
            Some(vec![RampStep {
                users: 10,
                rps: 1.0,
                breached: true,
                journeys: vec![breached_row("session_lookup")],
            }]),
            None,
        );
        report.knee_rps = Some(1.0);
        report.pass = false;
        match run_verdict(&report, false) {
            Err(LoadError::BudgetBreached(names)) => {
                assert_eq!(names, vec!["session_lookup".to_string()]);
            }
            other => panic!("expected BudgetBreached, got {other:?}"),
        }
    }

    #[test]
    fn exit_codes_separate_a_budget_breach_from_a_broken_run() {
        assert_eq!(LoadError::BudgetBreached(vec![]).exit_code(), 3);
        assert_eq!(
            LoadError::JourneyFailures(vec!["validate".to_string()]).exit_code(),
            1
        );
        assert_eq!(LoadError::HostGuard("x".to_string()).exit_code(), 1);
    }

    #[test]
    fn latency_advisory_flag_defaults_off_and_parses() {
        assert!(!parse(&[]).latency_advisory);
        assert!(parse(&["--latency-advisory"]).latency_advisory);
    }

    #[test]
    fn latency_advisory_env_var_is_what_make_loadtest_smoke_sets() {
        std::env::set_var("HEARTH_LOADTEST_LATENCY_ADVISORY", "true");
        let on = parse(&[]).latency_advisory;
        std::env::set_var("HEARTH_LOADTEST_LATENCY_ADVISORY", "false");
        let off = parse(&[]).latency_advisory;
        std::env::remove_var("HEARTH_LOADTEST_LATENCY_ADVISORY");
        assert!(on, "HEARTH_LOADTEST_LATENCY_ADVISORY=true must enable it");
        assert!(!off, "HEARTH_LOADTEST_LATENCY_ADVISORY=false must not");
    }
}
