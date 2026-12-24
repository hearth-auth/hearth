use hearth_test_support::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hearth::audit::{AuditAction, AuditEngine, CreateAuditEvent};
use hearth::core::{Clock, FakeClock, RealmId, SystemClock, Timestamp};
use hearth::identity::audit_prune::{run_audit_pruner, PruneSchedule};
use hearth::identity::clock_guard::ClockGuard;
use hearth::identity::{CreateRealmRequest, Realm, RealmConfig, RealmQuotaConfig};

const FIRST_SWEEP_BOUND: Duration = Duration::from_secs(5 * 60);

const ROW_LIMIT: u64 = 10;

fn append_events(audit: &dyn AuditEngine, realm: &RealmId, n: u64) {
    for _ in 0..n {
        audit
            .append(&CreateAuditEvent {
                realm_id: realm.clone(),
                actor: "system".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: uuid::Uuid::new_v4().to_string(),
                metadata: None,
            })
            .expect("append");
    }
}

fn realm_with_row_limit(h: &common::TestHarness) -> Realm {
    h.identity()
        .create_realm(&CreateRealmRequest {
            name: format!("audit-schedule-{}", uuid::Uuid::new_v4()),
            config: Some(RealmConfig {
                quotas: Some(RealmQuotaConfig {
                    max_audit_rows: Some(ROW_LIMIT),
                    ..RealmQuotaConfig::default()
                }),
                ..RealmConfig::default()
            }),
        })
        .expect("create realm with a row limit")
}

async fn wait_for_trim(
    audit: &dyn AuditEngine,
    realm: &RealmId,
    bound: Duration,
) -> Option<Duration> {
    let start = tokio::time::Instant::now();
    let mut poll = tokio::time::interval(Duration::from_secs(10));
    while start.elapsed() <= bound {
        if audit.count_events(realm).expect("count") == ROW_LIMIT {
            return Some(start.elapsed());
        }
        poll.tick().await;
    }
    None
}

fn spawn_pruner(h: &common::TestHarness) -> tokio::task::JoinHandle<()> {
    spawn_pruner_with(h, Arc::new(SystemClock))
}

fn spawn_pruner_with(
    h: &common::TestHarness,
    clock: Arc<dyn Clock>,
) -> tokio::task::JoinHandle<()> {
    let guard = clock_guard(h, Arc::new(SystemClock));
    spawn_guarded_pruner(h, clock, guard)
}

fn clock_guard(h: &common::TestHarness, clock: Arc<dyn Clock>) -> Arc<ClockGuard> {
    Arc::new(ClockGuard::new(
        h.storage_arc(),
        h.identity_arc(),
        h.audit_arc(),
        clock,
    ))
}

fn spawn_guarded_pruner(
    h: &common::TestHarness,
    clock: Arc<dyn Clock>,
    guard: Arc<ClockGuard>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_audit_pruner(
        h.audit_arc(),
        h.identity_arc(),
        h.storage_arc(),
        clock,
        guard,
        PruneSchedule::default(),
    ))
}

#[tokio::test(start_paused = true)]
async fn the_first_prune_runs_soon_after_startup() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_row_limit(&h);
    append_events(h.audit(), realm.id(), ROW_LIMIT + 5);

    let pruner = spawn_pruner(&h);
    let waited = wait_for_trim(h.audit(), realm.id(), FIRST_SWEEP_BOUND).await;
    pruner.abort();

    assert!(
        waited.is_some(),
        "no prune in the first {FIRST_SWEEP_BOUND:?} after startup: the realm still holds {} \
         events, the row limit is {ROW_LIMIT}",
        h.audit().count_events(realm.id()).expect("count")
    );
}

#[tokio::test(start_paused = true)]
async fn the_prune_repeats_daily() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_row_limit(&h);
    append_events(h.audit(), realm.id(), ROW_LIMIT + 5);

    let pruner = spawn_pruner(&h);
    let day = Duration::from_secs(24 * 60 * 60);
    assert!(
        wait_for_trim(h.audit(), realm.id(), day + FIRST_SWEEP_BOUND)
            .await
            .is_some(),
        "the first sweep did not run"
    );

    append_events(h.audit(), realm.id(), 5);
    let waited = wait_for_trim(h.audit(), realm.id(), day + Duration::from_secs(60)).await;
    pruner.abort();

    let waited = waited.expect("no second sweep within a day of the first");
    assert!(
        waited > day.saturating_sub(FIRST_SWEEP_BOUND),
        "the second sweep ran {waited:?} after the first, not about a day"
    );
}

#[derive(Debug, Default)]
struct PanicsOnce(AtomicBool);

impl Clock for PanicsOnce {
    fn now(&self) -> Timestamp {
        assert!(
            self.0.swap(true, Ordering::Relaxed),
            "simulated panic in the first sweep"
        );
        SystemClock.now()
    }
}

#[tokio::test(start_paused = true)]
async fn a_panic_in_one_sweep_does_not_stop_the_next_one() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_row_limit(&h);
    append_events(h.audit(), realm.id(), ROW_LIMIT + 5);

    let pruner = spawn_pruner_with(&h, Arc::new(PanicsOnce::default()));
    let two_sweeps = Duration::from_secs(24 * 60 * 60) + 2 * FIRST_SWEEP_BOUND;
    let waited = wait_for_trim(h.audit(), realm.id(), two_sweeps).await;
    pruner.abort();

    assert!(waited.is_some(), "the sweep after the panic did not run");
}

#[tokio::test(start_paused = true)]
async fn a_start_with_a_clock_far_ahead_prunes_nothing_for_a_day() {
    let h = common::TestHarness::in_process().await.expect("setup");
    let realm = realm_with_row_limit(&h);
    append_events(h.audit(), realm.id(), ROW_LIMIT + 5);
    assert!(clock_guard(&h, Arc::new(SystemClock)).may_delete_by_age());

    let in_100_days = SystemClock.now().add_micros(100 * 86_400 * 1_000_000);
    let ahead: Arc<dyn Clock> = Arc::new(FakeClock::new(in_100_days));
    let pruner = spawn_guarded_pruner(&h, Arc::clone(&ahead), clock_guard(&h, ahead));
    let left = || h.audit().count_events(realm.id()).expect("count");
    let mut poll = tokio::time::interval(Duration::from_secs(60 * 60));
    for hour in 0..24 {
        poll.tick().await;
        assert!(left() >= ROW_LIMIT + 5, "pruned after {hour} hours");
    }
    let hour = Duration::from_secs(60 * 60);
    let start = tokio::time::Instant::now();
    while left() > 0 && start.elapsed() < 3 * hour {
        poll.tick().await;
    }
    pruner.abort();
    assert_eq!(left(), 0, "the prune goes on after the day");
}
