use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::user_create_gate::{user_create_gate, UserCreateGateError, UserCreatePermit};
use super::IdentityError;
use crate::core::{LockUnpoisoned, RealmId};

mod slots;
mod workers;

pub use slots::KdfClass;
use slots::{Slot, Slots};
use workers::Workers;

#[derive(Debug, Clone, Copy)]
pub struct KdfGateConfig {
    pub max_in_flight: usize,
    pub max_queue_wait: Duration,
    pub trusted_max_queue_wait: Duration,
    pub retry_after: Duration,
    pub pressure_window: Duration,
    pub nice: u8,
}

pub const DEFAULT_TRUSTED_MAX_QUEUE_WAIT_MS: u64 = 2_500;

pub const DEFAULT_PRESSURE_WINDOW_SECS: u64 = 10;

pub const DEFAULT_KDF_NICE: u8 = 10;

pub const MAX_KDF_NICE: u8 = 19;

pub const MAX_KDF_IN_FLIGHT: usize = 1_024;

impl Default for KdfGateConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            max_in_flight: cores,
            max_queue_wait: Duration::from_millis(250),
            trusted_max_queue_wait: Duration::from_millis(DEFAULT_TRUSTED_MAX_QUEUE_WAIT_MS),
            retry_after: Duration::from_secs(1),
            pressure_window: Duration::from_secs(DEFAULT_PRESSURE_WINDOW_SECS),
            nice: DEFAULT_KDF_NICE,
        }
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum KdfGateError {
    Overloaded { retry_after: Duration },
    Join(&'static str),
}

impl std::fmt::Display for KdfGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overloaded { .. } => f.write_str("KDF admission gate overloaded — shed"),
            Self::Join(what) => write!(f, "{what} did not finish"),
        }
    }
}

impl std::error::Error for KdfGateError {}

impl From<UserCreateGateError> for KdfGateError {
    fn from(error: UserCreateGateError) -> Self {
        match error {
            UserCreateGateError::Overloaded { retry_after } => Self::Overloaded { retry_after },
            UserCreateGateError::Join(e) => {
                tracing::error!(error = %e, "user creation did not finish");
                Self::Join("user creation")
            }
        }
    }
}

impl From<KdfGateError> for IdentityError {
    fn from(error: KdfGateError) -> Self {
        match error {
            KdfGateError::Overloaded { retry_after } => Self::KdfOverloaded { retry_after },
            KdfGateError::Join(_) => Self::Internal {
                reason: error.to_string(),
            },
        }
    }
}

const NOT_FINISHED: KdfGateError = KdfGateError::Join("password hashing");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pool {
    Shared,
    Admin,
}

#[derive(Clone)]
pub struct KdfGate {
    slots: Arc<Slots>,
    workers: Arc<Workers>,
    config: KdfGateConfig,
    pool: Pool,
    pressure: Arc<Pressure>,
}

impl KdfGate {
    #[must_use]
    pub fn new(config: KdfGateConfig) -> Self {
        let gate = Self::build(config, Pool::Shared);
        crate::metrics::metrics()
            .kdf_permits
            .set(crate::metrics::gauge_value(gate.permits()));
        gate
    }

    #[must_use]
    pub fn new_admin(config: KdfGateConfig) -> Self {
        let gate = Self::build(config, Pool::Admin);
        crate::metrics::metrics()
            .kdf_admin_permits
            .set(crate::metrics::gauge_value(gate.permits()));
        gate
    }

    fn build(config: KdfGateConfig, pool: Pool) -> Self {
        let max_in_flight = config.max_in_flight.max(1);
        let metrics = crate::metrics::metrics();
        let (in_flight, threads) = match pool {
            Pool::Shared => (&metrics.kdf_in_flight, "hearth-kdf"),
            Pool::Admin => (&metrics.kdf_admin_in_flight, "hearth-kdf-admin"),
        };
        Self {
            slots: Slots::new(max_in_flight, in_flight),
            workers: Workers::start(max_in_flight, threads, config.nice),
            config: KdfGateConfig {
                max_in_flight,
                ..config
            },
            pool,
            pressure: Arc::new(Pressure::new(config.pressure_window)),
        }
    }

    #[must_use]
    pub fn permits(&self) -> usize {
        self.config.max_in_flight
    }

    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.slots.free()
    }

    #[must_use]
    pub fn under_pressure(&self) -> bool {
        self.pressure.is_on(Instant::now())
    }

    #[must_use]
    pub fn pressure_window(&self) -> Duration {
        self.config.pressure_window
    }

    pub async fn admit(&self) -> Result<KdfPermit, KdfGateError> {
        let slot = self.acquire(KdfClass::Untrusted).await?;
        Ok(KdfPermit { _slot: slot })
    }

    pub async fn admitted<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let class = KdfClass::Untrusted;
        let slot = self.acquire(class).await?;
        Ok(self.scoped(class, (slot, None), 0, work).await)
    }

    pub async fn admitted_as_one<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let class = KdfClass::Untrusted;
        let slot = self.acquire(class).await?;
        Ok(self.scoped(class, (slot, None), 1, work).await)
    }

    pub async fn admitted_to_sign_in<T>(
        &self,
        class: KdfClass,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let slot = self.acquire(class).await.inspect_err(|_| {
            if class == KdfClass::Untrusted {
                self.pressure.starts(Instant::now());
            }
        })?;
        Ok(self.scoped(class, (slot, None), 0, work).await)
    }

    pub async fn admitted_to_create<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, KdfGateError> {
        let class = KdfClass::Untrusted;
        let slot = self.acquire(class).await?;
        let create = user_create_gate().try_admit()?;
        Ok(self.scoped(class, (slot, Some(create)), 0, work).await)
    }

    async fn scoped<T>(
        &self,
        class: KdfClass,
        (slot, create): (Slot, Option<UserCreatePermit>),
        groups: usize,
        work: impl std::future::Future<Output = T>,
    ) -> T {
        let shared = Arc::new(SharedPermit {
            class,
            creates: create.is_some(),
            held: Mutex::new(Held {
                slot: Some(slot),
                create,
                groups,
            }),
            gate: self.clone(),
        });
        OF_REQUEST.scope(shared, work).await
    }

    pub async fn run<F, T>(&self, work: F) -> Result<T, KdfGateError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let slot = self.acquire(KdfClass::Untrusted).await?;
        let (sender, answer) = tokio::sync::oneshot::channel();
        self.workers.submit(timed(work), move |done| {
            drop(slot);
            drop(sender.send(done.map_err(|_| NOT_FINISHED)));
        });
        answer.await.unwrap_or(Err(NOT_FINISHED))
    }

    pub fn try_run<F, T>(&self, work: F) -> Result<T, KdfGateError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        if workers::on_worker() {
            return Ok(work());
        }
        let Some(slot) = self.slots.try_take() else {
            return Err(self.refused());
        };
        crate::metrics::metrics()
            .kdf_queue_wait_seconds
            .observe(0.0);
        self.on_a_worker(&slot, work)
    }

    fn on_a_worker<F, T>(&self, _held: &Slot, work: F) -> Result<T, KdfGateError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (sender, answer) = mpsc::channel();
        self.workers
            .submit(timed(work), move |done| drop(sender.send(done)));
        match answer.recv() {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            Err(_) => Err(NOT_FINISHED),
        }
    }

    async fn acquire(&self, class: KdfClass) -> Result<Slot, KdfGateError> {
        let wait_start = Instant::now();
        let limit = match class {
            KdfClass::Trusted => self.config.trusted_max_queue_wait,
            KdfClass::Untrusted => self.config.max_queue_wait,
        };
        let turn = self.slots.wait_as_task(class);
        let Ok(Ok(slot)) = tokio::time::timeout(limit, turn).await else {
            return Err(self.refused());
        };
        self.admitted_after(class, wait_start);
        Ok(slot)
    }

    fn acquire_again(&self, class: KdfClass) -> Result<Slot, KdfGateError> {
        let wait_start = Instant::now();
        let turn = self.slots.wait_as_thread(class);
        let Ok(slot) = turn.recv_timeout(MAX_WAIT_TO_GO_ON) else {
            return Err(self.refused());
        };
        self.admitted_after(class, wait_start);
        Ok(slot)
    }

    fn admitted_after(&self, class: KdfClass, wait_start: Instant) {
        let metrics = crate::metrics::metrics();
        metrics
            .kdf_queue_wait_seconds
            .observe(wait_start.elapsed().as_secs_f64());
        if class == KdfClass::Trusted && self.pool == Pool::Shared {
            metrics.kdf_trusted_admitted_total.inc();
        }
    }

    fn refused(&self) -> KdfGateError {
        let metrics = crate::metrics::metrics();
        match self.pool {
            Pool::Shared => metrics.kdf_shed_total.inc(),
            Pool::Admin => metrics.kdf_admin_shed_total.inc(),
        }
        KdfGateError::Overloaded {
            retry_after: self.config.retry_after,
        }
    }
}

fn timed<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
    || {
        let _timer = crate::metrics::metrics().kdf_compute_seconds.start_timer();
        work()
    }
}

struct Pressure {
    window: Duration,
    started: Instant,
    last_shed_micros: AtomicU64,
}

impl Pressure {
    fn new(window: Duration) -> Self {
        Self {
            window,
            started: Instant::now(),
            last_shed_micros: AtomicU64::new(0),
        }
    }

    fn micros(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.started).as_micros();
        u64::try_from(elapsed).unwrap_or(u64::MAX).saturating_add(1)
    }

    fn starts(&self, now: Instant) {
        self.last_shed_micros
            .fetch_max(self.micros(now), Ordering::Relaxed);
    }

    fn is_on(&self, now: Instant) -> bool {
        let last = self.last_shed_micros.load(Ordering::Relaxed);
        last > 0 && Duration::from_micros(self.micros(now).saturating_sub(last)) < self.window
    }
}

pub struct KdfPermit {
    _slot: Slot,
}

const MAX_WAITING: usize = 64;

const MAX_WAIT_TO_GO_ON: Duration = Duration::from_secs(10);

static WAITING: Mutex<BTreeSet<(uuid::Uuid, String)>> = Mutex::new(BTreeSet::new());

struct Waiting((uuid::Uuid, String));

impl Waiting {
    fn enter(realm: &RealmId, account: &str) -> Option<Self> {
        let account = (*realm.as_uuid(), account.to_string());
        let mut waiting = WAITING.lock_unpoisoned();
        (waiting.len() < MAX_WAITING && waiting.insert(account.clone())).then(|| Self(account))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.lock_unpoisoned().remove(&self.0);
    }
}

tokio::task_local! {
    static OF_REQUEST: Arc<SharedPermit>;
    static OF_ENGINE_CALL: Arc<SharedPermit>;
}

pub(super) struct SharedPermit {
    class: KdfClass,
    creates: bool,
    held: Mutex<Held>,
    gate: KdfGate,
}

#[derive(Default)]
struct Held {
    slot: Option<Slot>,
    create: Option<UserCreatePermit>,
    groups: usize,
}

impl SharedPermit {
    fn of_a_call(gate: &KdfGate) -> Self {
        Self {
            class: KdfClass::Untrusted,
            creates: false,
            held: Mutex::new(Held::default()),
            gate: gate.clone(),
        }
    }

    fn compute<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, KdfGateError> {
        let held = self.held.lock_unpoisoned().slot.take();
        let slot = match held {
            Some(slot) => slot,
            None => self.gate.acquire_again(self.class)?,
        };
        let out = self.gate.on_a_worker(&slot, work);
        let mut held = self.held.lock_unpoisoned();
        if held.groups > 0 {
            held.slot = Some(slot);
        } else {
            drop(held);
            drop(slot);
        }
        out
    }

    fn release(&self) {
        let slot = self.held.lock_unpoisoned().slot.take();
        drop(slot);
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

fn permit_of_this_call() -> Option<Arc<SharedPermit>> {
    OF_ENGINE_CALL.try_with(Arc::clone).ok()
}

pub(crate) async fn admitted_for_hashing<T>(
    realm: &RealmId,
    call: impl std::future::Future<Output = Result<T, IdentityError>>,
) -> Result<T, IdentityError> {
    if shared_permit().is_some() {
        return call.await;
    }
    gate_for_realm(realm).admitted(call).await?
}

pub(super) fn compute<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, KdfGateError> {
    match (permit_of_this_call(), GATE.get()) {
        (Some(permit), _) => permit.compute(work),
        (None, Some(gate)) if !workers::on_worker() => SharedPermit::of_a_call(gate).compute(work),
        (None, _) => Ok(work()),
    }
}

struct Group(Arc<SharedPermit>);

impl Drop for Group {
    fn drop(&mut self) {
        let mut held = self.0.held.lock_unpoisoned();
        held.groups -= 1;
        let done = (held.groups == 0).then(|| held.slot.take());
        drop(held);
        drop(done);
    }
}

pub(super) fn under_one_permit<T>(hashes: impl FnOnce() -> T) -> T {
    let _group = permit_of_this_call().map(|permit| {
        permit.held.lock_unpoisoned().groups += 1;
        Group(permit)
    });
    hashes()
}

pub(super) fn with_a_permit<T>(gate: &KdfGate, call: impl FnOnce() -> T) -> T {
    if permit_of_this_call().is_some() || workers::on_worker() {
        return call();
    }
    with_shared_permit(Some(Arc::new(SharedPermit::of_a_call(gate))), call)
}

pub(super) fn without_permit<T>(
    realm: &RealmId,
    account: &str,
    work: impl FnOnce() -> T,
) -> Result<T, KdfGateError> {
    let Some(shared) = permit_of_this_call() else {
        return Ok(work());
    };
    let Some(_waiting) = Waiting::enter(realm, account) else {
        return Err(shared.gate.refused());
    };
    shared.release();
    let create = shared.held.lock_unpoisoned().create.take();
    drop(create);
    let out = work();
    let slot = shared.gate.acquire_again(shared.class)?;
    shared.held.lock_unpoisoned().slot = Some(slot);
    if shared.creates {
        let create = user_create_gate().try_admit()?;
        shared.held.lock_unpoisoned().create = Some(create);
    }
    Ok(out)
}

static GATE: OnceLock<KdfGate> = OnceLock::new();

pub fn init_gate(config: KdfGateConfig) -> bool {
    let mut first = false;
    GATE.get_or_init(|| {
        first = true;
        shared_gate(config)
    });
    first
}

pub fn gate() -> &'static KdfGate {
    GATE.get_or_init(|| shared_gate(KdfGateConfig::default()))
}

fn shared_gate(config: KdfGateConfig) -> KdfGate {
    let gate = KdfGate::new(config);
    let pressure = Arc::clone(&gate.pressure);
    crate::metrics::metrics().export_kdf_pressure(move || pressure.is_on(Instant::now()));
    gate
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

pub fn gate_for_realm(realm_id: &RealmId) -> &'static KdfGate {
    if realm_id.as_uuid().is_nil() {
        admin_gate()
    } else {
        gate()
    }
}

#[cfg(test)]
mod tests;
