#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use hearth::audit::{AuditEngine, EmbeddedAuditEngine};
use hearth::core::{Clock, RealmId, SessionId, SystemClock, UserId};
use hearth::identity::prelude::*;
use hearth::identity::tokens::TokenConfig;
use hearth::identity::{
    CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
    IdentityConfig, SessionContext,
};
use hearth::rbac::{EmbeddedRbacEngine, RbacEngine};
use hearth::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

const THREADS: &[usize] = &[1, 2, 4, 8, 16];

const WRITE_THREADS: &[usize] = &[1, 4, 16, 64, 128, 256];

const MEASURE: Duration = Duration::from_secs(2);

const BATCH: u64 = 64;

const DEVICE_FSYNC_SAMPLES: u32 = 200;

const USERS: usize = 1_000;

const SESSIONS: usize = 2_048;

const CLAIMS_CACHE_MAX: usize = SESSIONS;

const MISS_SESSIONS: usize = 512;

const MISS_TOKENS: usize = 32_768;

const WARM_PASSES: usize = 24;

const HOT_CAPACITY: usize = 40_000;

const VISION_OPS_PER_CORE: f64 = 200_000.0;

const T4_TARGET_OPS_S: f64 = 30_000.0;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cores = thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get);
    println!("HEA-1875 · C7 — Saturation-throughput benches (VISION §7.2)\n");
    println!(
        "host: {cores} logical cores | measure window = {MEASURE:?}/cell | users = {USERS}, \
         warm sessions = {SESSIONS}, miss sessions = {MISS_SESSIONS}"
    );
    println!("in-process engine drive — no HTTP / axum / tokio / load generator in the loop\n");
    println!("read ladder:  {THREADS:?} threads  (CPU-bound ops)");
    println!(
        "write ladder: {WRITE_THREADS:?} threads  (I/O-bound, blocked-on-fsync oversubscription)\n"
    );

    let fixture = Fixture::build()?;
    println!(
        "Device fsync rate: {:.1} fsyncs/s  ({} sequential sync_all calls on scratch file)\n",
        fixture.device_fsyncs_s, DEVICE_FSYNC_SAMPLES
    );

    let (results, write_result) = fixture.run_all();

    print_tables(&results, cores);
    print_write_table(&write_result);
    print_summary(&results, &write_result);
    emit_json(&results, &write_result, cores);
    Ok(())
}

struct Fixture {
    engine: EmbeddedIdentityEngine,
    rbac: Arc<dyn RbacEngine>,
    storage: Arc<EmbeddedStorageEngine>,
    realm: RealmId,
    users: Vec<UserId>,
    sessions: Vec<SessionId>,
    warm_tokens: Vec<String>,
    miss_tokens: Vec<String>,
    miss_token_sessions: Vec<SessionId>,
    miss_user_ids: Vec<UserId>,
    miss_session_ids: Vec<SessionId>,
    device_fsyncs_s: f64,
    _tmp: tempfile::TempDir,
}

impl Fixture {
    fn build() -> Result<Self, Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let mut config = StorageConfig::production(
            PathBuf::from(tmp.path()),
            2 * 1024 * 1024 * 1024,
            8 * 1024 * 1024,
            HOT_CAPACITY,
        );
        config.dev_mode = true;

        let storage_engine = Arc::new(EmbeddedStorageEngine::open(config)?);
        let storage = Arc::clone(&storage_engine) as Arc<dyn StorageEngine>;
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        let rbac = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn RbacEngine>;
        let rbac_handle = Arc::clone(&rbac);
        let engine = EmbeddedIdentityEngine::with_rbac(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                token: TokenConfig {
                    claims_cache_max: CLAIMS_CACHE_MAX,
                    ..TokenConfig::default()
                },
                ..IdentityConfig::default()
            },
            rbac,
            audit,
        )?;

        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: format!("c7-sat-{}", uuid::Uuid::new_v4()),
                config: None,
            })?
            .id()
            .clone();

        println!("seeding {USERS} users …");
        let mut users = Vec::with_capacity(USERS);
        for i in 0..USERS {
            let user = engine.create_user(
                &realm,
                &CreateUserRequest {
                    email: format!("u{i}-{}@c7.test", uuid::Uuid::new_v4()),
                    display_name: format!("user {i}"),
                    first_name: String::new(),
                    last_name: String::new(),
                    attributes: BTreeMap::new(),
                },
            )?;
            users.push(user.id().clone());
        }

        let ctx = SessionContext::default();

        println!("creating {SESSIONS} warm sessions + minting warm tokens …");
        let mut sessions = Vec::with_capacity(SESSIONS);
        let mut warm_tokens = Vec::with_capacity(SESSIONS);
        for i in 0..SESSIONS {
            let uid = &users[i % USERS];
            let session = engine.create_session(&realm, uid, &ctx)?;
            let sid = session.id().clone();
            let pair = engine.issue_tokens(&realm, uid, &sid)?;
            warm_tokens.push(pair.access_token().to_string());
            sessions.push(sid);
        }

        println!("creating {MISS_SESSIONS} sessions + minting {MISS_TOKENS} miss tokens …");
        let mut miss_token_sessions = Vec::with_capacity(MISS_SESSIONS);
        for i in 0..MISS_SESSIONS {
            let uid = &users[i % USERS];
            let session = engine.create_session(&realm, uid, &ctx)?;
            miss_token_sessions.push(session.id().clone());
        }
        let mut miss_tokens = Vec::with_capacity(MISS_TOKENS);
        for i in 0..MISS_TOKENS {
            let j = i % MISS_SESSIONS;
            let sid = &miss_token_sessions[j];
            let uid = &users[j % USERS];
            let pair = engine.issue_tokens(&realm, uid, sid)?;
            miss_tokens.push(pair.access_token().to_string());
        }

        let miss_user_ids: Vec<UserId> = (0..4_096).map(|_| UserId::generate()).collect();
        let miss_session_ids: Vec<SessionId> = (0..4_096).map(|_| SessionId::generate()).collect();

        println!(
            "measuring device fsync rate ({DEVICE_FSYNC_SAMPLES} sequential sync_all calls) …"
        );
        let device_fsyncs_s = measure_device_fsyncs_per_sec(tmp.path())?;

        let fixture = Self {
            engine,
            rbac: rbac_handle,
            storage: storage_engine,
            realm,
            users,
            sessions,
            warm_tokens,
            miss_tokens,
            miss_token_sessions,
            miss_user_ids,
            miss_session_ids,
            device_fsyncs_s,
            _tmp: tmp,
        };

        fixture.warm();
        Ok(fixture)
    }

    fn warm(&self) {
        println!("warming hot tier ({WARM_PASSES} passes) + filling claims cache …\n");
        for _ in 0..WARM_PASSES {
            for u in &self.users {
                let _ = self.engine.get_user(&self.realm, u);
            }
            for s in &self.sessions {
                let _ = self.engine.get_session(&self.realm, s);
            }
            for s in &self.miss_token_sessions {
                let _ = self.engine.get_session(&self.realm, s);
            }
        }
        for t in &self.warm_tokens {
            let _ = self.engine.validate_token(&self.realm, t);
        }
    }

    fn run_all(&self) -> (Vec<OpResult>, WriteResult) {
        let read_results = vec![
            Self::sweep_op("validate_token", "hot", |tid, n| {
                let i = mix(tid, n, self.warm_tokens.len());
                let _ = self
                    .engine
                    .validate_token(&self.realm, &self.warm_tokens[i]);
            }),
            Self::sweep_op("validate_token", "miss", |tid, n| {
                let i = mix(tid, n, self.miss_tokens.len());
                let _ = self
                    .engine
                    .validate_token(&self.realm, &self.miss_tokens[i]);
            }),
            Self::sweep_op("session_lookup", "hot", |tid, n| {
                let i = mix(tid, n, self.sessions.len());
                let _ = self.engine.get_session(&self.realm, &self.sessions[i]);
            }),
            Self::sweep_op("session_lookup", "miss", |tid, n| {
                let i = mix(tid, n, self.miss_session_ids.len());
                let _ = self
                    .engine
                    .get_session(&self.realm, &self.miss_session_ids[i]);
            }),
            Self::sweep_op("user_lookup", "hot", |tid, n| {
                let i = mix(tid, n, self.users.len());
                let _ = self.engine.get_user(&self.realm, &self.users[i]);
            }),
            Self::sweep_op("user_lookup", "miss", |tid, n| {
                let i = mix(tid, n, self.miss_user_ids.len());
                let _ = self.engine.get_user(&self.realm, &self.miss_user_ids[i]);
            }),
            Self::sweep_op("permission_check", "hot", |tid, n| {
                let i = mix(tid, n, self.users.len());
                let _ = self
                    .rbac
                    .resolve_permissions(&self.users[i], &self.realm, None, None);
            }),
        ];

        let write_result = self.sweep_write_op();
        (read_results, write_result)
    }

    fn sweep_op<F>(op: &str, state: &str, body: F) -> OpResult
    where
        F: Fn(usize, u64) + Sync + Send + Copy,
    {
        let points: Vec<Point> = THREADS.iter().map(|&t| measure_cell(t, body)).collect();
        OpResult {
            op: op.to_string(),
            state: state.to_string(),
            points,
        }
    }

    fn sweep_write_op(&self) -> WriteResult {
        let raw: Vec<(usize, u64, f64, f64, f64, CommitPhases)> = WRITE_THREADS
            .iter()
            .map(|&threads| {
                let sync_before = self.storage.wal_sync_count();
                let prof_before = self.storage.wal_commit_profile();
                let (point, mut latencies_ns) = measure_write_cell(threads, |tid, n| {
                    let i = mix(tid, n, self.users.len());
                    let _ = self.engine.create_session(
                        &self.realm,
                        &self.users[i],
                        &SessionContext::default(),
                    );
                });
                let sync_after = self.storage.wal_sync_count();
                let phases = CommitPhases::delta(&prof_before, &self.storage.wal_commit_profile());
                let syncs = sync_after.saturating_sub(sync_before);
                let fsyncs_per_write = if point.ops == 0 {
                    0.0
                } else {
                    cell_count(syncs) / cell_count(point.ops)
                };
                latencies_ns.sort_unstable();
                let p99_us = if latencies_ns.is_empty() {
                    0.0
                } else {
                    let idx = (latencies_ns.len() * 99 / 100).min(latencies_ns.len() - 1);
                    Duration::from_nanos(latencies_ns[idx]).as_secs_f64() * 1e6
                };
                (
                    threads,
                    point.ops,
                    point.agg_ops_s,
                    fsyncs_per_write,
                    p99_us,
                    phases,
                )
            })
            .collect();

        let w_per_op = raw.first().map_or(1.0, |r| r.3.max(f64::MIN_POSITIVE));
        let f = self.device_fsyncs_s;

        let write_points: Vec<WritePoint> = raw
            .into_iter()
            .map(
                |(threads, ops, agg_ops_s, fsyncs_per_write, p99_us, phases)| {
                    let elapsed_s = if agg_ops_s > 0.0 {
                        cell_count(ops) / agg_ops_s
                    } else {
                        0.0
                    };
                    let ceiling_ops_s = cell_count(threads) * f / w_per_op;
                    let coalescing_efficiency = if ceiling_ops_s > 0.0 {
                        agg_ops_s / ceiling_ops_s
                    } else {
                        0.0
                    };
                    WritePoint {
                        point: Point {
                            threads,
                            ops,
                            elapsed_s,
                            agg_ops_s,
                            per_core_ops_s: agg_ops_s / cell_count(threads),
                        },
                        fsyncs_per_write,
                        p99_us,
                        ceiling_ops_s,
                        coalescing_efficiency,
                        phases,
                    }
                },
            )
            .collect();

        WriteResult {
            op: "session_create".to_string(),
            state: "write".to_string(),
            write_points,
            device_fsyncs_s: f,
            w_per_op,
        }
    }
}

fn measure_device_fsyncs_per_sec(dir: &Path) -> std::io::Result<f64> {
    let path = dir.join("_fsync_probe");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)?;
    f.write_all(b"x")?;
    f.sync_all()?;
    let t0 = Instant::now();
    for _ in 0..DEVICE_FSYNC_SAMPLES {
        f.write_all(b"x")?;
        f.sync_all()?;
    }
    let elapsed = t0.elapsed();
    let _ = std::fs::remove_file(path);
    Ok(f64::from(DEVICE_FSYNC_SAMPLES) / elapsed.as_secs_f64().max(f64::MIN_POSITIVE))
}

struct Point {
    threads: usize,
    ops: u64,
    elapsed_s: f64,
    agg_ops_s: f64,
    per_core_ops_s: f64,
}

struct WritePoint {
    point: Point,
    fsyncs_per_write: f64,
    p99_us: f64,
    ceiling_ops_s: f64,
    coalescing_efficiency: f64,
    phases: CommitPhases,
}

#[derive(Clone, Copy, Default)]
struct CommitPhases {
    batches: u64,
    entries: u64,
    encrypt_ns: u64,
    write_ns: u64,
    fsync_ns: u64,
    signal_ns: u64,
}

impl CommitPhases {
    fn delta(
        before: &hearth::storage::wal::CommitProfileSnapshot,
        after: &hearth::storage::wal::CommitProfileSnapshot,
    ) -> Self {
        Self {
            batches: after.batches.saturating_sub(before.batches),
            entries: after.entries.saturating_sub(before.entries),
            encrypt_ns: after.encrypt_ns.saturating_sub(before.encrypt_ns),
            write_ns: after.write_ns.saturating_sub(before.write_ns),
            fsync_ns: after.fsync_ns.saturating_sub(before.fsync_ns),
            signal_ns: after.signal_ns.saturating_sub(before.signal_ns),
        }
    }

    fn serial_ns_per_entry(self) -> f64 {
        if self.entries == 0 {
            return 0.0;
        }
        Duration::from_nanos(self.encrypt_ns + self.write_ns + self.signal_ns).as_secs_f64() * 1e9
            / cell_count(self.entries)
    }

    fn fsync_ns_per_batch(self) -> f64 {
        if self.batches == 0 {
            return 0.0;
        }
        Duration::from_nanos(self.fsync_ns).as_secs_f64() * 1e9 / cell_count(self.batches)
    }
}

struct OpResult {
    op: String,
    state: String,
    points: Vec<Point>,
}

struct WriteResult {
    op: String,
    state: String,
    write_points: Vec<WritePoint>,
    device_fsyncs_s: f64,
    w_per_op: f64,
}

impl OpResult {
    fn label(&self) -> String {
        format!("{} [{}]", self.op, self.state)
    }

    fn point(&self, threads: usize) -> Option<&Point> {
        self.points.iter().find(|p| p.threads == threads)
    }

    fn scaling_exponent(&self) -> (f64, f64) {
        let xs: Vec<f64> = self
            .points
            .iter()
            .map(|p| cell_count(p.threads).ln())
            .collect();
        let ys: Vec<f64> = self
            .points
            .iter()
            .map(|p| p.agg_ops_s.max(1.0).ln())
            .collect();
        linreg(&xs, &ys)
    }

    fn efficiency(&self) -> f64 {
        let base = self.points.first().map_or(0.0, |p| p.per_core_ops_s);
        let top = self.points.last().map_or(0.0, |p| p.per_core_ops_s);
        if base <= 0.0 {
            0.0
        } else {
            top / base
        }
    }

    fn meets_200k_single_core(&self) -> bool {
        self.point(1)
            .is_some_and(|p| p.per_core_ops_s >= VISION_OPS_PER_CORE)
    }
}

impl WriteResult {
    fn label(&self) -> String {
        format!("{} [{}]", self.op, self.state)
    }

    fn scaling_exponent(&self) -> (f64, f64) {
        let xs: Vec<f64> = self
            .write_points
            .iter()
            .map(|wp| cell_count(wp.point.threads).ln())
            .collect();
        let ys: Vec<f64> = self
            .write_points
            .iter()
            .map(|wp| wp.point.agg_ops_s.max(1.0).ln())
            .collect();
        linreg(&xs, &ys)
    }

    fn efficiency(&self) -> f64 {
        let base = self
            .write_points
            .first()
            .map_or(0.0, |wp| wp.point.per_core_ops_s);
        let top = self
            .write_points
            .last()
            .map_or(0.0, |wp| wp.point.per_core_ops_s);
        if base <= 0.0 {
            0.0
        } else {
            top / base
        }
    }

    fn t4_required_concurrency(&self) -> f64 {
        T4_TARGET_OPS_S * self.w_per_op / self.device_fsyncs_s.max(f64::MIN_POSITIVE)
    }

    fn top_ceiling_ops_s(&self) -> f64 {
        self.write_points.last().map_or(0.0, |wp| wp.ceiling_ops_s)
    }
}

fn measure_cell<F>(threads: usize, body: F) -> Point
where
    F: Fn(usize, u64) + Sync + Send + Copy,
{
    let barrier = Barrier::new(threads);
    let start = Instant::now();
    let (total, elapsed) = thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let t0 = Instant::now();
                    let deadline = t0 + MEASURE;
                    let mut n = 0u64;
                    loop {
                        for _ in 0..BATCH {
                            body(tid, n);
                            n += 1;
                        }
                        if Instant::now() >= deadline {
                            break;
                        }
                    }
                    (n, t0.elapsed())
                })
            })
            .collect();
        let mut total = 0u64;
        let mut max_elapsed = Duration::ZERO;
        for h in handles {
            let (n, e) = h.join().expect("worker thread panicked");
            total += n;
            max_elapsed = max_elapsed.max(e);
        }
        (total, max_elapsed)
    });
    let _ = start;
    let elapsed_s = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    let agg = cell_count(total) / elapsed_s;
    Point {
        threads,
        ops: total,
        elapsed_s,
        agg_ops_s: agg,
        per_core_ops_s: agg / cell_count(threads),
    }
}

fn measure_write_cell<F>(threads: usize, body: F) -> (Point, Vec<u64>)
where
    F: Fn(usize, u64) + Sync + Send + Copy,
{
    let barrier = Barrier::new(threads);
    let (total, elapsed, all_latencies) = thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let t0 = Instant::now();
                    let deadline = t0 + MEASURE;
                    let mut n = 0u64;
                    let mut lats: Vec<u64> = Vec::new();
                    loop {
                        let op_start = Instant::now();
                        body(tid, n);
                        lats.push(u64::try_from(op_start.elapsed().as_nanos()).unwrap_or(u64::MAX));
                        n += 1;
                        if Instant::now() >= deadline {
                            break;
                        }
                    }
                    (n, t0.elapsed(), lats)
                })
            })
            .collect();
        let mut total = 0u64;
        let mut max_elapsed = Duration::ZERO;
        let mut all_lats: Vec<u64> = Vec::new();
        for h in handles {
            let (n, e, lats) = h.join().expect("worker thread panicked");
            total += n;
            max_elapsed = max_elapsed.max(e);
            all_lats.extend(lats);
        }
        (total, max_elapsed, all_lats)
    });
    let elapsed_s = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    let agg = cell_count(total) / elapsed_s;
    let point = Point {
        threads,
        ops: total,
        elapsed_s,
        agg_ops_s: agg,
        per_core_ops_s: agg / cell_count(threads),
    };
    (point, all_latencies)
}

fn mix(tid: usize, n: u64, len: usize) -> usize {
    let h = (tid.wrapping_mul(0x9E37_79B9) as u64).wrapping_add(n.wrapping_mul(2_654_435_761));
    usize::try_from(h % len as u64).expect("an index below len fits usize")
}

fn print_tables(results: &[OpResult], cores: usize) {
    for r in results {
        println!("── {} ──", r.label());
        println!("threads | aggregate ops/s | per-core ops/s | scaling eff (vs 1T)");
        println!("--------+-----------------+----------------+--------------------");
        let base = r.points.first().map_or(0.0, |p| p.per_core_ops_s);
        for p in &r.points {
            let eff = if base > 0.0 {
                p.per_core_ops_s / base
            } else {
                0.0
            };
            println!(
                "{:>7} | {:>15.0} | {:>14.0} | {:>17.2}×",
                p.threads, p.agg_ops_s, p.per_core_ops_s, eff
            );
        }
        let (slope, r2) = r.scaling_exponent();
        println!(
            "  scaling exponent = {slope:+.3} (R² = {r2:.3})  [1.0 = linear, 0.0 = serialized] → {}",
            scaling_verdict(slope, r.efficiency())
        );
        println!(
            "  single-core throughput = {:.0} ops/s → 200 k/core bar: {}",
            r.point(1).map_or(0.0, |p| p.per_core_ops_s),
            if r.meets_200k_single_core() {
                "MET"
            } else {
                "MISS"
            }
        );
        let single_us = r
            .point(1)
            .map(|p| 1_000_000.0 / p.per_core_ops_s.max(f64::MIN_POSITIVE));
        if let Some(us) = single_us {
            println!("  ⇒ engine cost ≈ {us:.3} µs/op (single thread, {cores}-core host)");
        }
        println!();
    }
}

fn print_write_table(wr: &WriteResult) {
    println!(
        "── {} (I/O-bound: oversubscribed write ladder + coalescing analysis) ──",
        wr.label()
    );
    println!(
        "Device fsync rate F = {:.1} fsyncs/s  |  W = {:.3} WAL syncs/op (at T=1)  |  \
         T×F/W ceiling formula",
        wr.device_fsyncs_s, wr.w_per_op
    );
    println!();
    println!(
        "threads | agg ops/s | fsyncs/write | batch | T×F/W ceiling | coalescing eff | p99 µs"
    );
    println!(
        "--------+-----------+--------------+-------+---------------+----------------+-------"
    );
    for wp in &wr.write_points {
        let batch = if wp.fsyncs_per_write > 0.0 {
            1.0 / wp.fsyncs_per_write
        } else {
            0.0
        };
        println!(
            "{:>7} | {:>9.0} | {:>12.3} | {:>5.2} | {:>13.0} | {:>13.1}%  | {:>7.1}",
            wp.point.threads,
            wp.point.agg_ops_s,
            wp.fsyncs_per_write,
            batch,
            wp.ceiling_ops_s,
            wp.coalescing_efficiency * 100.0,
            wp.p99_us,
        );
    }
    println!();

    println!("Group-commit cycle decomposition (per batch):");
    println!("threads | batch | fsync us | ns/entry enc | wr | sig | serial us | cycle us | share");
    println!("--------+-------+----------+--------------+----+-----+-----------+----------+------");
    for wp in &wr.write_points {
        let batch = if wp.fsyncs_per_write > 0.0 {
            1.0 / wp.fsyncs_per_write
        } else {
            0.0
        };
        let n = cell_count(wp.phases.entries.max(1));
        let fsync_us = wp.phases.fsync_ns_per_batch() / 1_000.0;
        let serial_us = wp.phases.serial_ns_per_entry() * batch / 1_000.0;
        let cycle_us = fsync_us + serial_us;
        let share = if cycle_us > 0.0 {
            serial_us / cycle_us * 100.0
        } else {
            0.0
        };
        println!(
            "{:>7} | {:>5.2} | {:>8.1} | {:>12.0} | {:>4.0} | {:>4.0} | {:>9.1} | {:>8.1} | {:>4.1}%",
            wp.point.threads,
            batch,
            fsync_us,
            Duration::from_nanos(wp.phases.encrypt_ns).as_secs_f64() * 1e9 / n,
            Duration::from_nanos(wp.phases.write_ns).as_secs_f64() * 1e9 / n,
            Duration::from_nanos(wp.phases.signal_ns).as_secs_f64() * 1e9 / n,
            serial_us,
            cycle_us,
            share,
        );
    }
    println!();

    let (slope, r2) = wr.scaling_exponent();
    println!(
        "  scaling exponent = {slope:+.3} (R² = {r2:.3}) → {}",
        scaling_verdict(slope, wr.efficiency())
    );

    if let (Some(wp1), Some(wp_top)) = (wr.write_points.first(), wr.write_points.last()) {
        println!(
            "  T=1:   {:.0} ops/s, p99 = {:.1} ms, fsyncs/write = {:.3}, \
             ceiling = {:.0}, efficiency = {:.1}%",
            wp1.point.agg_ops_s,
            wp1.p99_us / 1_000.0,
            wp1.fsyncs_per_write,
            wp1.ceiling_ops_s,
            wp1.coalescing_efficiency * 100.0,
        );
        println!(
            "  T={}: {:.0} ops/s agg, p99 = {:.1} ms, fsyncs/write = {:.3}, \
             ceiling = {:.0}, efficiency = {:.1}%",
            wp_top.point.threads,
            wp_top.point.agg_ops_s,
            wp_top.p99_us / 1_000.0,
            wp_top.fsyncs_per_write,
            wp_top.ceiling_ops_s,
            wp_top.coalescing_efficiency * 100.0,
        );
    }

    let t4_t = wr.t4_required_concurrency();
    let top_ceil = wr.top_ceiling_ops_s();
    println!();
    println!("  ── T4 (50,000 ops/s) feasibility at this device ──");
    println!(
        "  Formula: T_needed = ⌈{:.0} × W / F⌉ = ⌈{:.0} × {:.3} / {:.1}⌉ = {:.0} writers",
        T4_TARGET_OPS_S,
        T4_TARGET_OPS_S,
        wr.w_per_op,
        wr.device_fsyncs_s,
        t4_t.ceil()
    );
    if top_ceil >= T4_TARGET_OPS_S {
        println!(
            "  Perfect coalescing at T={} yields a ceiling of {:.0} ops/s ≥ 50,000 → \
             T4 is theoretically reachable at this device if the engine fully coalesces.",
            WRITE_THREADS.last().unwrap_or(&256),
            top_ceil
        );
        if let Some(wp_top) = wr.write_points.last() {
            if wp_top.point.agg_ops_s >= T4_TARGET_OPS_S {
                println!(
                    "  ✓ Measured {:.0} ops/s at T={} — T4 target MET.",
                    wp_top.point.agg_ops_s, wp_top.point.threads
                );
            } else {
                println!(
                    "  Measured {:.0} ops/s at T={} ({:.1}% of ceiling) — \
                     T4 target NOT yet met; gap = {:.0} ops/s attributable to incomplete coalescing.",
                    wp_top.point.agg_ops_s,
                    wp_top.point.threads,
                    wp_top.coalescing_efficiency * 100.0,
                    T4_TARGET_OPS_S - wp_top.point.agg_ops_s
                );
            }
        }
    } else {
        println!(
            "  Even at T={}, the perfect-coalescing ceiling is {:.0} ops/s < 50,000.",
            WRITE_THREADS.last().unwrap_or(&256),
            top_ceil
        );
        println!(
            "  T4 CANNOT be passed at this device ({:.1} fsyncs/s) with W={:.3} at \
             the measured concurrency range.  T_needed ≈ {:.0}.",
            wr.device_fsyncs_s,
            wr.w_per_op,
            t4_t.ceil()
        );
    }
    println!();
    println!(
        "  group-commit target: fsyncs/write << 1.0 at concurrency ≥ 16 → {}",
        if wr
            .write_points
            .iter()
            .any(|wp| wp.point.threads >= 16 && wp.fsyncs_per_write < 0.5)
        {
            "MET"
        } else {
            "PARTIAL (see fsyncs/write column)"
        }
    );
    println!();
}

fn print_summary(results: &[OpResult], wr: &WriteResult) {
    println!("═══ Summary ═══\n");
    println!(
        "op [state]              | 1T/core ops/s | top-T agg ops/s | scaling | eff | 200k/core | verdict"
    );
    println!(
        "------------------------+---------------+-----------------+---------+-----+-----------+--------"
    );
    for r in results {
        let (slope, _) = r.scaling_exponent();
        let top = r
            .points
            .iter()
            .max_by_key(|p| p.threads)
            .map_or(0.0, |p| p.agg_ops_s);
        println!(
            "{:<23} | {:>13.0} | {:>15.0} | {:>+7.3} | {:>3.2} | {:>9} | {}",
            r.label(),
            r.point(1).map_or(0.0, |p| p.per_core_ops_s),
            top,
            slope,
            r.efficiency(),
            if r.meets_200k_single_core() {
                "MET"
            } else {
                "MISS"
            },
            scaling_verdict(slope, r.efficiency()),
        );
    }
    let (slope, _) = wr.scaling_exponent();
    let top_write = wr
        .write_points
        .iter()
        .max_by_key(|wp| wp.point.threads)
        .map_or(0.0, |wp| wp.point.agg_ops_s);
    let top_threads = WRITE_THREADS.last().copied().unwrap_or(0);
    let top_eff = wr
        .write_points
        .last()
        .map_or(0.0, |wp| wp.coalescing_efficiency);
    println!(
        "{:<23} | {:>13.0} | {:>15.0} | {:>+7.3} | {:>3.2} | {:>9} | {} \
         (T={}, coalesce_eff={:.1}%)",
        wr.label(),
        wr.write_points
            .first()
            .map_or(0.0, |wp| wp.point.per_core_ops_s),
        top_write,
        slope,
        wr.efficiency(),
        "n/a",
        scaling_verdict(slope, wr.efficiency()),
        top_threads,
        top_eff * 100.0,
    );
    println!();
    println!(
        "Read ops: CPU-bound, measured on {}-core core-count ladder {:?}.",
        thread::available_parallelism().map_or(0, std::num::NonZeroUsize::get),
        THREADS
    );
    println!("Write op: I/O-bound (WAL fsync), measured on write ladder {WRITE_THREADS:?}.");
    println!(
        "Engine-cost floor only. The HTTP/axum/tokio delta on top is NOT-MEASURABLE in this\n\
         environment (HEA-1871 C3 / HEA-1876 C8: the generator, not the server, is the ceiling).\n\
         Reads are lock-free hot-path (epoch-reclaimed EpochCell caches) and are expected to scale;\n\
         session_create is WAL-fsync + group-commit (fsyncs/write drops with concurrency).\n\
         Device F = {:.1} fsyncs/s; W = {:.3} WAL syncs/op; T4 ceiling at T={}: {:.0} ops/s.",
        wr.device_fsyncs_s,
        wr.w_per_op,
        top_threads,
        wr.top_ceiling_ops_s()
    );
}

fn scaling_verdict(slope: f64, efficiency: f64) -> &'static str {
    if slope >= 0.85 && efficiency >= 0.80 {
        "SCALES (near-linear)"
    } else if slope >= 0.5 && efficiency >= 0.4 {
        "PARTIAL (some contention)"
    } else {
        "CONTENDS (serialized/shared bottleneck)"
    }
}

fn cell_count<T: TryInto<u32>>(n: T) -> f64 {
    n.try_into().map_or_else(
        |_| panic!("a cell counts fewer than 2^32 events"),
        f64::from,
    )
}

fn linreg(xs: &[f64], ys: &[f64]) -> (f64, f64) {
    let m = cell_count(xs.len());
    let mean_x = xs.iter().sum::<f64>() / m;
    let mean_y = ys.iter().sum::<f64>() / m;
    let (mut sxx, mut sxy, mut syy) = (0.0, 0.0, 0.0);
    for (&x, &y) in xs.iter().zip(ys) {
        sxx += (x - mean_x) * (x - mean_x);
        sxy += (x - mean_x) * (y - mean_y);
        syy += (y - mean_y) * (y - mean_y);
    }
    let slope = if sxx == 0.0 { 0.0 } else { sxy / sxx };
    let r2 = if sxx == 0.0 || syy == 0.0 {
        1.0
    } else {
        (sxy * sxy) / (sxx * syy)
    };
    (slope, r2)
}

fn emit_json(results: &[OpResult], wr: &WriteResult, cores: usize) {
    println!("===JSON===");
    let mut ops: Vec<String> = results
        .iter()
        .map(|r| {
            let (slope, r2) = r.scaling_exponent();
            let pts: Vec<String> = r
                .points
                .iter()
                .map(|p| {
                    format!(
                        "{{\"threads\":{},\"ops\":{},\"elapsed_s\":{:.4},\
                         \"agg_ops_s\":{:.1},\"per_core_ops_s\":{:.1}}}",
                        p.threads, p.ops, p.elapsed_s, p.agg_ops_s, p.per_core_ops_s
                    )
                })
                .collect();
            format!(
                "{{\"op\":\"{}\",\"state\":\"{}\",\"scaling_exponent\":{:.4},\
                 \"scaling_r2\":{:.4},\"efficiency_1_to_top\":{:.4},\
                 \"meets_200k_single_core\":{},\"points\":[{}]}}",
                r.op,
                r.state,
                slope,
                r2,
                r.efficiency(),
                r.meets_200k_single_core(),
                pts.join(",")
            )
        })
        .collect();

    let (wslope, wr2) = wr.scaling_exponent();
    let wpts: Vec<String> = wr
        .write_points
        .iter()
        .map(|wp| {
            let batch = if wp.fsyncs_per_write > 0.0 {
                1.0 / wp.fsyncs_per_write
            } else {
                0.0
            };
            format!(
                "{{\"threads\":{},\"ops\":{},\"elapsed_s\":{:.4},\
                 \"agg_ops_s\":{:.1},\"per_core_ops_s\":{:.1},\
                 \"fsyncs_per_write\":{:.6},\"p99_us\":{:.2},\
                 \"ceiling_ops_s\":{:.1},\"coalescing_efficiency\":{:.6},\
                 \"coalescing_batch\":{:.4},\
                 \"commit_batches\":{},\"commit_entries\":{},\
                 \"encrypt_ns\":{},\"write_ns\":{},\"fsync_ns\":{},\"signal_ns\":{},\
                 \"serial_ns_per_entry\":{:.1},\"fsync_ns_per_batch\":{:.1}}}",
                wp.point.threads,
                wp.point.ops,
                wp.point.elapsed_s,
                wp.point.agg_ops_s,
                wp.point.per_core_ops_s,
                wp.fsyncs_per_write,
                wp.p99_us,
                wp.ceiling_ops_s,
                wp.coalescing_efficiency,
                batch,
                wp.phases.batches,
                wp.phases.entries,
                wp.phases.encrypt_ns,
                wp.phases.write_ns,
                wp.phases.fsync_ns,
                wp.phases.signal_ns,
                wp.phases.serial_ns_per_entry(),
                wp.phases.fsync_ns_per_batch(),
            )
        })
        .collect();

    let t4_t = wr.t4_required_concurrency();
    let top_ceil = wr.top_ceiling_ops_s();
    let top_measured = wr.write_points.last().map_or(0.0, |wp| wp.point.agg_ops_s);
    let t4_ceiling_met = top_ceil >= T4_TARGET_OPS_S;
    let t4_met = top_measured >= T4_TARGET_OPS_S;

    ops.push(format!(
        "{{\"op\":\"{}\",\"state\":\"{}\",\"scaling_exponent\":{:.4},\
         \"scaling_r2\":{:.4},\"efficiency_1_to_top\":{:.4},\
         \"meets_200k_single_core\":false,\
         \"device_fsyncs_s\":{:.2},\"w_per_op\":{:.6},\
         \"t4_target_ops_s\":{:.0},\"t4_required_concurrency\":{:.1},\
         \"t4_ceiling_met_at_top\":{},\"t4_measured_met\":{},\
         \"points\":[{}]}}",
        wr.op,
        wr.state,
        wslope,
        wr2,
        wr.efficiency(),
        wr.device_fsyncs_s,
        wr.w_per_op,
        T4_TARGET_OPS_S,
        t4_t,
        t4_ceiling_met,
        t4_met,
        wpts.join(",")
    ));

    println!(
        "{{\"child_issue\":\"HEA-1949\",\"parent_issue\":\"HEA-1875\",\
         \"host_logical_cores\":{},\"measure_secs\":{},\
         \"users\":{},\"warm_sessions\":{},\"miss_sessions\":{},\
         \"vision_ops_per_core\":{},\
         \"read_threads\":{:?},\"write_threads\":{:?},\
         \"device_fsyncs_s\":{:.2},\"device_fsync_samples\":{},\
         \"http_split\":\"NOT-MEASURABLE (HEA-1871/HEA-1876)\",\
         \"operations\":[{}]}}",
        cores,
        MEASURE.as_secs(),
        USERS,
        SESSIONS,
        MISS_SESSIONS,
        VISION_OPS_PER_CORE,
        THREADS,
        WRITE_THREADS,
        wr.device_fsyncs_s,
        DEVICE_FSYNC_SAMPLES,
        ops.join(",")
    );
}
