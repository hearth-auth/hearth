use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use super::user_create_gate::{user_create_gate, UserCreateGateError, UserCreatePermit};
use crate::core::RealmId;

#[derive(Debug, Clone, Copy)]
pub struct KdfGateConfig {
    pub max_in_flight: usize,
    pub max_queue_wait: Duration,
    pub retry_after: Duration,
}

impl Default for KdfGateConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            max_in_flight: cores,
            max_queue_wait: Duration::from_millis(250),
            retry_after: Duration::from_secs(1),
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum KdfGateError {
    Overloaded { retry_after: Duration },
    Join(tokio::task::JoinError),
}

impl std::fmt::Display for KdfGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overloaded { .. } => f.write_str("KDF admission gate overloaded — shed"),
            Self::Join(e) => write!(f, "KDF blocking task failed: {e}"),
        }
    }
}

impl std::error::Error for KdfGateError {}

impl From<UserCreateGateError> for KdfGateError {
    fn from(error: UserCreateGateError) -> Self {
        match error {
            UserCreateGateError::Overloaded { retry_after } => Self::Overloaded { retry_after },
            UserCreateGateError::Join(e) => Self::Join(e),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    Shared,
    Admin,
}

#[derive(Clone)]
pub struct KdfGate {
    semaphore: Arc<Semaphore>,
    max_queue_wait: Duration,
    retry_after: Duration,
    permits: usize,
    pool: Pool,
}

impl KdfGate {
    #[must_use]
    pub fn new(config: KdfGateConfig) -> Self {
        let gate = Self::build(config, Pool::Shared);
        crate::metrics::metrics()
            .kdf_permits
            .set(crate::metrics::gauge_value(gate.permits));
        gate
    }

    #[must_use]
    pub fn new_admin(config: KdfGateConfig) -> Self {
        let gate = Self::build(config, Pool::Admin);
        crate::metrics::metrics()
            .kdf_admin_permits
            .set(crate::metrics::gauge_value(gate.permits));
        gate
    }

    fn build(config: KdfGateConfig, pool: Pool) -> Self {
        let permits = config.max_in_flight.max(1);
        Self {
            semaphore: Arc::new(Semaphore::new(permits)),
            max_queue_wait: config.max_queue_wait,
            retry_after: config.retry_after,
            permits,
            pool,
        }
    }

    #[must_use]
    pub fn permits(&self) -> usize {
        self.permits
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub async fn admit(&self) -> Result<KdfPermit, KdfGateError> {
        let permit = self.acquire().await?;
        Ok(KdfPermit {
            _in_flight: InFlight::enter(self.in_flight_gauge(), permit),
            compute_start: Instant::now(),
        })
    }

    pub async fn admitted<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let permit = self.admit().await?;
        Ok(self.scoped(permit, None, work).await)
    }

    pub async fn admitted_to_create<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let permit = self.admit().await?;
        let create = user_create_gate().try_admit()?;
        Ok(self.scoped(permit, Some(create), work).await)
    }

    async fn scoped<T>(
        &self,
        kdf: KdfPermit,
        create: Option<UserCreatePermit>,
        work: impl std::future::Future<Output = T>,
    ) -> T {
        let shared = Arc::new(SharedPermit {
            creates: create.is_some(),
            held: Mutex::new(Some((kdf, create))),
            gate: self.clone(),
        });
        OF_REQUEST.scope(shared, work).await
    }

    pub async fn run<F, T>(&self, f: F) -> Result<T, KdfGateError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let metrics = crate::metrics::metrics();
        let permit = self.acquire().await?;

        let in_flight = InFlight::enter(self.in_flight_gauge(), permit);
        let compute_start = Instant::now();
        let result = tokio::task::spawn_blocking(move || {
            let _in_flight = in_flight;
            let _admitted = Admitted::enter();
            f()
        })
        .await;
        metrics
            .kdf_compute_seconds
            .observe(compute_start.elapsed().as_secs_f64());

        result.map_err(KdfGateError::Join)
    }

    pub fn try_run_inline<F, T>(&self, f: F) -> Result<T, KdfGateError>
    where
        F: FnOnce() -> T,
    {
        if ADMITTED.get() {
            return Ok(f());
        }
        let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() else {
            return Err(self.shed());
        };
        crate::metrics::metrics()
            .kdf_queue_wait_seconds
            .observe(0.0);
        let _in_flight = InFlight::enter(self.in_flight_gauge(), permit);
        let compute_start = Instant::now();
        let out = {
            let _admitted = Admitted::enter();
            f()
        };
        crate::metrics::metrics()
            .kdf_compute_seconds
            .observe(compute_start.elapsed().as_secs_f64());
        Ok(out)
    }

    async fn acquire(&self) -> Result<tokio::sync::OwnedSemaphorePermit, KdfGateError> {
        let wait_start = Instant::now();
        let Ok(Ok(permit)) = tokio::time::timeout(
            self.max_queue_wait,
            Arc::clone(&self.semaphore).acquire_owned(),
        )
        .await
        else {
            return Err(self.shed());
        };
        crate::metrics::metrics()
            .kdf_queue_wait_seconds
            .observe(wait_start.elapsed().as_secs_f64());
        Ok(permit)
    }

    fn shed(&self) -> KdfGateError {
        let metrics = crate::metrics::metrics();
        match self.pool {
            Pool::Shared => metrics.kdf_shed_total.inc(),
            Pool::Admin => metrics.kdf_admin_shed_total.inc(),
        }
        KdfGateError::Overloaded {
            retry_after: self.retry_after,
        }
    }

    fn in_flight_gauge(&self) -> &'static prometheus::Gauge {
        let metrics = crate::metrics::metrics();
        match self.pool {
            Pool::Shared => &metrics.kdf_in_flight,
            Pool::Admin => &metrics.kdf_admin_in_flight,
        }
    }
}

struct InFlight {
    gauge: &'static prometheus::Gauge,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl InFlight {
    fn enter(gauge: &'static prometheus::Gauge, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        gauge.inc();
        Self {
            gauge,
            _permit: permit,
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.gauge.dec();
    }
}

pub struct KdfPermit {
    _in_flight: InFlight,
    compute_start: Instant,
}

const MAX_WAITING: usize = 64;

static WAITING: Mutex<BTreeSet<(uuid::Uuid, String)>> = Mutex::new(BTreeSet::new());

struct Waiting((uuid::Uuid, String));

impl Waiting {
    fn enter(realm: &RealmId, account: &str) -> Option<Self> {
        let account = (*realm.as_uuid(), account.to_string());
        let mut waiting = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
        (waiting.len() < MAX_WAITING && waiting.insert(account.clone())).then(|| Self(account))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

tokio::task_local! {
    static OF_REQUEST: Arc<SharedPermit>;
    static OF_ENGINE_CALL: Arc<SharedPermit>;
}

pub(super) struct SharedPermit {
    creates: bool,
    held: Mutex<Option<(KdfPermit, Option<UserCreatePermit>)>>,
    gate: KdfGate,
}

impl SharedPermit {
    fn set(&self, held: Option<(KdfPermit, Option<UserCreatePermit>)>) {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner) = held;
    }
}

pub(super) fn shared_permit() -> Option<Arc<SharedPermit>> {
    OF_REQUEST.try_with(Arc::clone).ok()
}

pub(super) fn with_shared_permit<T>(
    permit: Option<Arc<SharedPermit>>,
    engine_call: impl FnOnce() -> T,
) -> T {
    match permit {
        Some(permit) => OF_ENGINE_CALL.sync_scope(permit, engine_call),
        None => engine_call(),
    }
}

pub(super) fn without_permit<T>(
    realm: &RealmId,
    account: &str,
    work: impl FnOnce() -> T,
) -> Result<T, KdfGateError> {
    let Ok(shared) = OF_ENGINE_CALL.try_with(Arc::clone) else {
        return Ok(work());
    };
    let gate = &shared.gate;
    let Some(_waiting) = Waiting::enter(realm, account) else {
        return Err(gate.shed());
    };
    shared.set(None);
    let out = work();
    let next = Arc::clone(&gate.semaphore).acquire_owned();
    let Ok(permit) = tokio::runtime::Handle::current().block_on(next) else {
        return Err(gate.shed());
    };
    let kdf = KdfPermit {
        _in_flight: InFlight::enter(gate.in_flight_gauge(), permit),
        compute_start: Instant::now(),
    };
    let create = if shared.creates {
        Some(user_create_gate().try_admit()?)
    } else {
        None
    };
    shared.set(Some((kdf, create)));
    Ok(out)
}

impl Drop for KdfPermit {
    fn drop(&mut self) {
        crate::metrics::metrics()
            .kdf_compute_seconds
            .observe(self.compute_start.elapsed().as_secs_f64());
    }
}

thread_local! {
    static ADMITTED: Cell<bool> = const { Cell::new(false) };
}

struct Admitted(bool);

impl Admitted {
    fn enter() -> Self {
        Self(ADMITTED.replace(true))
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        ADMITTED.set(self.0);
    }
}

static GATE: OnceLock<KdfGate> = OnceLock::new();

pub fn init_gate(config: KdfGateConfig) -> bool {
    GATE.set(KdfGate::new(config)).is_ok()
}

pub fn gate() -> &'static KdfGate {
    GATE.get_or_init(|| KdfGate::new(KdfGateConfig::default()))
}

pub const DEFAULT_ADMIN_MAX_IN_FLIGHT: usize = 2;

pub const DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS: u64 = 2_500;

fn admin_default_config() -> KdfGateConfig {
    KdfGateConfig {
        max_in_flight: DEFAULT_ADMIN_MAX_IN_FLIGHT,
        max_queue_wait: Duration::from_millis(DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS),
        ..KdfGateConfig::default()
    }
}

static ADMIN_GATE: OnceLock<KdfGate> = OnceLock::new();

pub fn init_admin_gate(config: KdfGateConfig) -> bool {
    ADMIN_GATE.set(KdfGate::new_admin(config)).is_ok()
}

pub fn admin_gate() -> &'static KdfGate {
    ADMIN_GATE.get_or_init(|| KdfGate::new_admin(admin_default_config()))
}

pub fn gate_for_realm(realm_id: &crate::core::RealmId) -> &'static KdfGate {
    if realm_id.as_uuid().is_nil() {
        admin_gate()
    } else {
        gate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_admitted_permit_holds_its_slot_until_dropped() {
        let gate = KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(10),
            retry_after: Duration::from_secs(2),
        });
        let permit = gate.admit().await.expect("a free permit is admitted");
        assert_eq!(gate.available_permits(), 0);
        match gate.admit().await {
            Err(KdfGateError::Overloaded { retry_after }) => {
                assert_eq!(retry_after, Duration::from_secs(2));
            }
            Err(other) => panic!("expected a shed, got {other}"),
            Ok(_) => panic!("a second permit was admitted past the bound"),
        }
        drop(permit);
        assert_eq!(gate.available_permits(), 1);
        assert!(gate.admit().await.is_ok_and(|_| true));
    }

    #[tokio::test]
    async fn admitted_work_runs_under_a_permit_and_is_shed_past_the_bound() {
        let gate = KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(10),
            retry_after: Duration::from_secs(2),
        });
        let held = gate
            .admitted(async { gate.available_permits() })
            .await
            .expect("a free permit is admitted");
        assert_eq!(held, 0);
        assert_eq!(gate.available_permits(), 1);
        let _permit = gate.admit().await.expect("the permit came back");
        let mut ran = false;
        let shed = gate.admitted(async { ran = true }).await;
        assert!(matches!(shed, Err(KdfGateError::Overloaded { .. })));
        assert!(!ran);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn offered_concurrency_past_bound_is_shed_not_queued() {
        let gate = Arc::new(KdfGate::new(KdfGateConfig {
            max_in_flight: 2,
            max_queue_wait: Duration::from_millis(20),
            retry_after: Duration::from_secs(3),
        }));

        let mut holders = Vec::new();
        for _ in 0..2 {
            let g = gate.clone();
            holders.push(tokio::spawn(async move {
                g.run(|| std::thread::sleep(Duration::from_millis(300)))
                    .await
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            gate.available_permits(),
            0,
            "both permits should be held by the saturating ops"
        );

        let probe_start = Instant::now();
        let outcome = gate.run(|| 42_u32).await;
        let elapsed = probe_start.elapsed();

        assert!(
            matches!(outcome, Err(KdfGateError::Overloaded { retry_after }) if retry_after == Duration::from_secs(3)),
            "past-bound op must shed with Overloaded + Retry-After, got {outcome:?}"
        );
        assert!(
            elapsed < Duration::from_millis(250),
            "shed must be fast (bounded by max_queue_wait), took {elapsed:?}"
        );

        for h in holders {
            assert!(h.await.expect("task joins").is_ok());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admitted_op_runs_and_releases_permit() {
        let gate = KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(500),
            retry_after: Duration::from_secs(1),
        });

        let first = gate.run(|| 7_u32 * 6).await.expect("admitted");
        assert_eq!(first, 42);
        assert_eq!(
            gate.available_permits(),
            1,
            "permit must be returned after the op completes"
        );
        assert_eq!(gate.run(|| 1_u32 + 1).await.expect("admitted"), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn try_run_inline_sheds_at_once_when_no_permit_is_free() {
        let gate = Arc::new(KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_secs(30),
            retry_after: Duration::from_secs(4),
        }));
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let g = gate.clone();
            tokio::spawn(async move {
                g.run(move || {
                    let _ = held_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(30));
                })
                .await
            })
        };
        held_rx.await.expect("holder admitted");

        let started = Instant::now();
        let mut ran = false;
        let outcome = gate.try_run_inline(|| ran = true);
        assert!(
            matches!(outcome, Err(KdfGateError::Overloaded { retry_after }) if retry_after == Duration::from_secs(4)),
            "no free permit must shed, got {outcome:?}"
        );
        assert!(!ran, "a shed op must not run");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the synchronous path must not wait out the 30 s queue budget"
        );

        release_tx.send(()).expect("release");
        assert!(holder.await.expect("joins").is_ok());
        assert_eq!(gate.try_run_inline(|| 9_u8).expect("admitted"), 9);
        assert_eq!(gate.available_permits(), 1, "the inline permit is returned");
    }

    #[test]
    fn a_panicking_inline_op_releases_its_permit_and_gauge() {
        let gate = KdfGate::new_admin(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(10),
            retry_after: Duration::from_secs(1),
        });
        let before = crate::metrics::metrics().kdf_admin_in_flight.get();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = gate.try_run_inline(|| panic!("argon2 blew up"));
        }));
        assert!(panicked.is_err(), "the op's panic propagates");
        assert_eq!(gate.available_permits(), 1, "permit returned after a panic");
        assert_eq!(
            crate::metrics::metrics().kdf_admin_in_flight.get(),
            before,
            "in-flight gauge restored after a panic"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_run_holds_its_permit_until_the_op_ends() {
        let gate = Arc::new(KdfGate::new_admin(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(10),
            retry_after: Duration::from_secs(1),
        }));
        let before = crate::metrics::metrics().kdf_admin_in_flight.get();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let caller = {
            let g = gate.clone();
            tokio::spawn(async move {
                g.run(move || {
                    let _ = held_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(30));
                    let _ = done_tx.send(());
                })
                .await
            })
        };
        held_rx.await.expect("admitted");
        caller.abort();
        let _ = caller.await;
        assert_eq!(
            gate.available_permits(),
            0,
            "the op still runs, so its permit is still held"
        );
        release_tx.send(()).expect("release");
        done_rx.await.expect("op finished");
        let permit = tokio::time::timeout(Duration::from_secs(5), gate.semaphore.acquire())
            .await
            .expect("permit released once the op ended")
            .expect("open");
        drop(permit);
        assert_eq!(
            crate::metrics::metrics().kdf_admin_in_flight.get(),
            before,
            "in-flight gauge restored after a cancelled caller"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_permits_is_clamped_to_one() {
        let gate = KdfGate::new(KdfGateConfig {
            max_in_flight: 0,
            max_queue_wait: Duration::from_millis(500),
            retry_after: Duration::from_secs(1),
        });
        assert_eq!(gate.permits(), 1);
        assert_eq!(gate.run(|| 5_u32).await.expect("admitted"), 5);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admin_gate_is_isolated_from_saturated_shared_gate() {
        let shared = Arc::new(KdfGate::new(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(20),
            retry_after: Duration::from_secs(1),
        }));
        let admin = KdfGate::new_admin(KdfGateConfig {
            max_in_flight: 2,
            max_queue_wait: Duration::from_millis(20),
            retry_after: Duration::from_secs(1),
        });

        let holder = {
            let g = shared.clone();
            tokio::spawn(async move {
                g.run(|| std::thread::sleep(Duration::from_millis(300)))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            shared.available_permits(),
            0,
            "shared gate should be fully saturated"
        );
        assert!(
            matches!(
                shared.run(|| 0_u32).await,
                Err(KdfGateError::Overloaded { .. })
            ),
            "a second shared-gate op must shed while the flood holds the permit"
        );

        assert_eq!(admin.available_permits(), 2);
        assert_eq!(admin.run(|| 42_u32).await.expect("admin admitted"), 42);
        assert_eq!(
            admin.available_permits(),
            2,
            "admin permit returned after the op"
        );

        assert!(holder.await.expect("holder joins").is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_default_config_is_small_and_nonzero() {
        let cfg = admin_default_config();
        let admin = KdfGate::new_admin(cfg);
        assert_eq!(admin.permits(), DEFAULT_ADMIN_MAX_IN_FLIGHT);
        assert!(admin.permits() >= 1);
        assert_eq!(
            cfg.max_queue_wait,
            Duration::from_millis(DEFAULT_ADMIN_MAX_QUEUE_WAIT_MS)
        );
        assert!(cfg.max_queue_wait > KdfGateConfig::default().max_queue_wait);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admin_shed_increments_admin_counter_not_shared() {
        let metrics = crate::metrics::metrics();
        let shared_before = metrics.kdf_shed_total.get();
        let admin_before = metrics.kdf_admin_shed_total.get();
        let admin_in_flight_before = metrics.kdf_admin_in_flight.get();

        let admin = Arc::new(KdfGate::new_admin(KdfGateConfig {
            max_in_flight: 1,
            max_queue_wait: Duration::from_millis(20),
            retry_after: Duration::from_secs(1),
        }));

        let holder = {
            let g = admin.clone();
            tokio::spawn(async move {
                g.run(|| std::thread::sleep(Duration::from_millis(300)))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            admin.available_permits(),
            0,
            "admin gate should be saturated by the holder"
        );

        assert!(
            matches!(
                admin.run(|| 0_u32).await,
                Err(KdfGateError::Overloaded { .. })
            ),
            "the offered admin op must shed while the permit is held"
        );

        assert_eq!(
            metrics.kdf_admin_shed_total.get() - admin_before,
            1.0,
            "admin shed must increment hearth_kdf_admin_shed_total"
        );
        assert_eq!(
            metrics.kdf_shed_total.get(),
            shared_before,
            "admin shed must NOT touch the shared hearth_kdf_shed_total"
        );

        assert!(holder.await.expect("holder joins").is_ok());
        assert_eq!(
            metrics.kdf_admin_in_flight.get(),
            admin_in_flight_before,
            "admin in-flight gauge must settle back after the op completes"
        );
    }
}
