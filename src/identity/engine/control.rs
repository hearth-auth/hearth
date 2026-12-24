use crate::core::LockUnpoisoned;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{JoinHandle, Thread};
use std::time::{Duration, Instant};

pub(super) use super::sharded_cache::ClaimsCache;
use super::sharded_cache::ShardedEpochMap;
use crate::core::{Clock, EpochCell, RealmId, SessionId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::{Realm, RealmStatus, Session, SessionLimits};
use crate::storage::StorageEngine;

const RELOAD_SETTLE: Duration = Duration::from_millis(5);

const RELOAD_MIN_SPACING: Duration = Duration::from_millis(200);

const RETRY_MIN: Duration = Duration::from_millis(100);

const RETRY_MAX: Duration = Duration::from_secs(5);

const LOCAL_BUMP_HOLD_MAX: Duration = Duration::from_millis(100);

pub(super) const MAX_PARKED_LOCAL_EPOCHS: usize = 1024;

const IDLE_RECHECK: Duration = Duration::from_secs(1);

pub(super) type SessionCache = EpochCell<HashMap<(RealmId, SessionId), Arc<Session>>>;

pub(super) enum ControlOp {
    RevokeJti { key: String, exp: i64 },
    ForgetJti { key: String },
    BlockJkt(String),
    UnblockJkt(String),
    SetRealmStatus(RealmId, RealmStatus),
    ForgetRealmStatus(RealmId),
    SetSessionLimits(RealmId, SessionLimits),
}

#[derive(Clone)]
pub(super) struct ControlCaches {
    pub(super) realm_status: Arc<EpochCell<HashMap<RealmId, RealmStatus>>>,
    pub(super) session_limits: Arc<EpochCell<HashMap<RealmId, SessionLimits>>>,
    pub(super) revoked_jti: Arc<ShardedEpochMap<String, i64>>,
    pub(super) blocked_jkt: Arc<ShardedEpochMap<String, ()>>,
    pub(super) sessions: Arc<SessionCache>,
    pub(super) session_gen: Arc<AtomicU64>,
    pub(super) claims: Arc<ClaimsCache>,
    pub(super) claims_gen: Arc<AtomicU64>,
}

impl ControlCaches {
    pub(super) fn new(claims_cache_max: usize) -> Self {
        Self {
            realm_status: Arc::new(EpochCell::from_pointee(HashMap::new())),
            session_limits: Arc::new(EpochCell::from_pointee(HashMap::new())),
            revoked_jti: Arc::new(ShardedEpochMap::new()),
            blocked_jkt: Arc::new(ShardedEpochMap::new()),
            sessions: Arc::new(EpochCell::from_pointee(HashMap::new())),
            session_gen: Arc::new(AtomicU64::new(0)),
            claims: Arc::new(ClaimsCache::new(claims_cache_max)),
            claims_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(super) fn flush_sessions(&self) {
        self.session_gen.fetch_add(1, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        self.sessions.store(Arc::new(HashMap::new()));
    }

    pub(super) fn flush_claims(&self) {
        self.claims_gen.fetch_add(1, Ordering::AcqRel);
        self.claims.clear();
    }
}

#[derive(Default)]
struct Journal {
    recording: bool,
    ops: Vec<ControlOp>,
    local_epochs: BTreeSet<u64>,
}

struct Scan {
    epoch: u64,
    realm_status: HashMap<RealmId, RealmStatus>,
    session_limits: HashMap<RealmId, SessionLimits>,
    revoked_jti: HashMap<String, i64>,
    blocked_jkt: HashSet<String>,
}

pub(super) struct ControlPlane {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    caches: ControlCaches,
    applied: AtomicU64,
    target: AtomicU64,
    force: AtomicBool,
    reset: AtomicBool,
    shutdown: AtomicBool,
    local_bumps: std::sync::atomic::AtomicUsize,
    parked_overflow_reported: AtomicBool,
    owed_bumps: AtomicU64,
    election_bump_due: AtomicBool,
    journal: Mutex<Journal>,
    reload_exclusive: Mutex<()>,
    worker: OnceLock<Thread>,
    bump_worker: OnceLock<Thread>,
    runtime: Option<tokio::runtime::Handle>,
    #[cfg(test)]
    scan_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    wakes: AtomicU64,
}

struct ElectionBumpGuard<'a> {
    flag: &'a AtomicBool,
    armed: bool,
}

impl ElectionBumpGuard<'_> {
    fn settle(mut self) {
        self.armed = false;
    }
}

impl Drop for ElectionBumpGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock_unpoisoned()
}

fn is_read_fence(err: &IdentityError) -> bool {
    use crate::storage::{ClusterUnavailableCause as Cause, StorageError};
    let IdentityError::Storage(source) = err else {
        return false;
    };
    matches!(
        source.downcast_ref::<StorageError>(),
        Some(StorageError::ClusterUnavailable {
            cause: Cause::NotInContact | Cause::ReplicationLag | Cause::InstallingSnapshot,
            ..
        })
    )
}

impl ControlPlane {
    pub(super) fn new(
        storage: Arc<dyn StorageEngine>,
        clock: Arc<dyn Clock>,
        caches: ControlCaches,
    ) -> Arc<Self> {
        Arc::new(Self {
            storage,
            clock,
            caches,
            applied: AtomicU64::new(0),
            target: AtomicU64::new(0),
            force: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            local_bumps: std::sync::atomic::AtomicUsize::new(0),
            parked_overflow_reported: AtomicBool::new(false),
            owed_bumps: AtomicU64::new(0),
            election_bump_due: AtomicBool::new(false),
            journal: Mutex::new(Journal::default()),
            reload_exclusive: Mutex::new(()),
            worker: OnceLock::new(),
            bump_worker: OnceLock::new(),
            runtime: tokio::runtime::Handle::try_current().ok(),
            #[cfg(test)]
            scan_hook: Mutex::new(None),
            #[cfg(test)]
            wakes: AtomicU64::new(0),
        })
    }

    pub(super) fn start(self: &Arc<Self>) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::with_capacity(2);
        let plane = Arc::clone(self);
        match std::thread::Builder::new()
            .name("hearth-control-reload".to_string())
            .spawn(move || plane.run())
        {
            Ok(handle) => {
                let _ = self.worker.set(handle.thread().clone());
                handles.push(handle);
            }
            Err(err) => tracing::error!(
                error = %err,
                "could not start the control-cache reloader; controls asserted on other \
                 nodes will bind here only after a restart"
            ),
        }
        let plane = Arc::clone(self);
        match std::thread::Builder::new()
            .name("hearth-control-bump".to_string())
            .spawn(move || plane.run_bumps())
        {
            Ok(handle) => {
                let _ = self.bump_worker.set(handle.thread().clone());
                handles.push(handle);
            }
            Err(err) => tracing::error!(
                error = %err,
                "could not start the control-epoch bump thread; a failed control-epoch bump \
                 will not be retried"
            ),
        }
        handles
    }

    pub(super) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.wake();
        self.wake_bumps();
    }

    pub(super) fn applied_epoch(&self) -> u64 {
        self.applied.load(Ordering::Acquire)
    }

    pub(super) fn signal(&self, persisted: u64) {
        if persisted <= self.applied.load(Ordering::Acquire) {
            return;
        }
        if self.target.fetch_max(persisted, Ordering::AcqRel) < persisted {
            self.wake();
        }
    }

    pub(super) fn begin_local_bump(&self) -> LocalBump<'_> {
        self.local_bumps.fetch_add(1, Ordering::AcqRel);
        LocalBump { plane: self }
    }

    pub(super) fn owe_bump(&self) {
        self.owed_bumps.fetch_add(1, Ordering::AcqRel);
        owed_gauge_add(1);
        self.wake_bumps();
    }

    pub(super) fn on_leadership_acquired(&self) {
        self.election_bump_due.store(true, Ordering::Release);
        self.wake_bumps();
    }

    pub(super) fn owed_bumps(&self) -> u64 {
        self.owed_bumps.load(Ordering::Acquire)
    }

    fn pay_owed_bumps(&self) -> Result<(), crate::storage::StorageError> {
        let owed = self.owed_bumps.load(Ordering::Acquire);
        let election = self.election_bump_due.swap(false, Ordering::AcqRel);
        if owed == 0 && !election {
            return Ok(());
        }
        let election_guard = ElectionBumpGuard {
            flag: &self.election_bump_due,
            armed: election,
        };
        let in_flight = (!election).then(|| self.begin_local_bump());
        let _ending = crate::storage::ending_access();
        match self
            .storage
            .increment_u64(&keys::system_realm_id(), &keys::encode_control_epoch())
        {
            Ok(next) => {
                self.settle_owed(owed);
                if election {
                    tracing::info!(
                        paid = owed,
                        epoch = next,
                        "control epoch bumped on becoming the Raft leader; every node reloads \
                         its control caches"
                    );
                } else {
                    self.apply(None, Some(next));
                    tracing::info!(
                        paid = owed,
                        epoch = next,
                        "control epoch bump made up; other nodes now reload for the controls \
                         it was owed for"
                    );
                }
                drop(in_flight);
                election_guard.settle();
                Ok(())
            }
            Err(err) if crate::cluster::is_not_leader(&err) => {
                self.settle_owed(owed);
                if owed > 0 {
                    tracing::info!(
                        dropped = owed,
                        "owed control epoch bumps dropped: this node is no longer the Raft \
                         leader, and the new leader's election bump makes every node reload"
                    );
                }
                election_guard.settle();
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn settle_owed(&self, paid: u64) {
        if paid > 0 {
            self.owed_bumps.fetch_sub(paid, Ordering::AcqRel);
            owed_gauge_sub(paid);
        }
    }

    fn bump_due(&self) -> bool {
        self.owed_bumps() > 0 || self.election_bump_due.load(Ordering::Acquire)
    }

    pub(super) fn request_full_reload(&self) {
        self.force.store(true, Ordering::Release);
        self.wake();
    }

    fn wake(&self) {
        #[cfg(test)]
        self.wakes.fetch_add(1, Ordering::Relaxed);
        if let Some(worker) = self.worker.get() {
            worker.unpark();
        }
    }

    fn wake_bumps(&self) {
        if let Some(worker) = self.bump_worker.get() {
            worker.unpark();
        }
    }

    pub(super) fn apply(&self, op: Option<ControlOp>, epoch: Option<u64>) {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let mut journal = lock(&self.journal);
        if let Some(op) = op {
            self.apply_to_caches(&op, now_secs);
            if journal.recording {
                journal.ops.push(op);
            }
        }
        if let Some(epoch) = epoch {
            self.record_local_epoch(&mut journal, epoch);
        }
    }

    fn apply_to_caches(&self, op: &ControlOp, now_secs: i64) {
        match op {
            ControlOp::RevokeJti { key, exp } => {
                self.caches
                    .revoked_jti
                    .insert_retaining(key, *exp, |_, &e| e == i64::MAX || now_secs < e);
            }
            ControlOp::ForgetJti { key } => self.caches.revoked_jti.remove(key.as_str()),
            ControlOp::BlockJkt(jkt) => self.caches.blocked_jkt.insert(jkt, ()),
            ControlOp::UnblockJkt(jkt) => self.caches.blocked_jkt.remove(jkt.as_str()),
            ControlOp::SetRealmStatus(realm, status) => {
                self.caches.realm_status.rcu(|current| {
                    let mut next = HashMap::clone(current);
                    next.insert(realm.clone(), *status);
                    next
                });
            }
            ControlOp::ForgetRealmStatus(realm) => {
                self.caches.realm_status.rcu(|current| {
                    let mut next = HashMap::clone(current);
                    next.remove(realm);
                    next
                });
                self.caches.session_limits.rcu(|current| {
                    let mut next = HashMap::clone(current);
                    next.remove(realm);
                    next
                });
            }
            ControlOp::SetSessionLimits(realm, limits) => {
                self.caches.session_limits.rcu(|current| {
                    let mut next = HashMap::clone(current);
                    next.insert(realm.clone(), *limits);
                    next
                });
            }
        }
    }

    fn record_local_epoch(&self, journal: &mut Journal, epoch: u64) {
        let applied = self.applied.load(Ordering::Acquire);
        if epoch <= applied {
            return;
        }
        journal.local_epochs.insert(epoch);
        self.advance_applied(journal, applied);
        if journal.local_epochs.len() > MAX_PARKED_LOCAL_EPOCHS {
            journal.local_epochs.clear();
            if !self.parked_overflow_reported.swap(true, Ordering::Relaxed) {
                tracing::error!(
                    bound = MAX_PARKED_LOCAL_EPOCHS,
                    "control epochs asserted on other nodes are not being reloaded here; \
                     is the control-cache reloader running?"
                );
            }
        }
    }

    fn advance_applied(&self, journal: &mut Journal, floor: u64) {
        let mut applied = self.applied.load(Ordering::Acquire).max(floor);
        journal.local_epochs.retain(|&e| e > applied);
        while journal.local_epochs.remove(&(applied + 1)) {
            applied += 1;
        }
        self.applied.store(applied, Ordering::Release);
    }

    pub(super) fn reload(&self) -> Result<(), IdentityError> {
        self.reload_inner(self.storage.as_ref(), false)
    }

    pub(super) fn reload_after_reset(
        &self,
        store: &dyn StorageEngine,
    ) -> Result<(), IdentityError> {
        let outcome = self.reload_inner(store, true);
        if outcome.is_err() {
            self.reset.store(true, Ordering::Release);
            self.request_full_reload();
        }
        outcome
    }

    fn reload_inner(&self, storage: &dyn StorageEngine, reset: bool) -> Result<(), IdentityError> {
        let _exclusive = lock(&self.reload_exclusive);
        let scan = self.scan_recording(storage)?;
        let mut revoked = self.caches.revoked_jti.prepare(scan.revoked_jti);
        let mut blocked = self
            .caches
            .blocked_jkt
            .prepare(scan.blocked_jkt.into_iter().map(|jkt| (jkt, ())));
        let mut statuses = scan.realm_status;
        let mut session_limits = scan.session_limits;
        {
            let mut journal = lock(&self.journal);
            for op in journal.ops.drain(..) {
                match op {
                    ControlOp::RevokeJti { key, exp } => {
                        self.caches
                            .revoked_jti
                            .prepared_insert(&mut revoked, key, exp);
                    }
                    ControlOp::ForgetJti { key } => {
                        self.caches
                            .revoked_jti
                            .prepared_remove(&mut revoked, key.as_str());
                    }
                    ControlOp::BlockJkt(jkt) => {
                        self.caches
                            .blocked_jkt
                            .prepared_insert(&mut blocked, jkt, ());
                    }
                    ControlOp::UnblockJkt(jkt) => {
                        self.caches
                            .blocked_jkt
                            .prepared_remove(&mut blocked, jkt.as_str());
                    }
                    ControlOp::SetRealmStatus(realm, status) => {
                        statuses.insert(realm, status);
                    }
                    ControlOp::ForgetRealmStatus(realm) => {
                        statuses.remove(&realm);
                        session_limits.remove(&realm);
                    }
                    ControlOp::SetSessionLimits(realm, limits) => {
                        session_limits.insert(realm, limits);
                    }
                }
            }
            journal.recording = false;
            self.caches.revoked_jti.install(revoked);
            self.caches.blocked_jkt.install(blocked);
            self.caches.realm_status.store(Arc::new(statuses));
            self.caches.session_limits.store(Arc::new(session_limits));
            if reset {
                journal.local_epochs.clear();
                self.applied.store(scan.epoch, Ordering::Release);
                self.target.store(scan.epoch, Ordering::Release);
            } else {
                self.advance_applied(&mut journal, scan.epoch);
            }
        }
        if reset {
            match Self::read_persisted_epoch(storage) {
                Ok(persisted) => self.signal(persisted),
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "could not re-read the control epoch after a reset; queued another reset \
                         reload"
                    );
                    self.reset.store(true, Ordering::Release);
                    self.request_full_reload();
                }
            }
        }
        self.caches.flush_sessions();
        self.caches.flush_claims();
        Ok(())
    }

    fn scan_recording(&self, storage: &dyn StorageEngine) -> Result<Scan, IdentityError> {
        let epoch = Self::read_persisted_epoch(storage)?;
        {
            let mut journal = lock(&self.journal);
            journal.recording = true;
            journal.ops.clear();
        }
        let scanned = self.scan(storage, epoch);
        #[cfg(test)]
        {
            let hook = lock(&self.scan_hook).clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        if scanned.is_err() {
            let mut journal = lock(&self.journal);
            journal.recording = false;
            journal.ops.clear();
        }
        scanned
    }

    fn scan(&self, storage: &dyn StorageEngine, epoch: u64) -> Result<Scan, IdentityError> {
        let realms = Self::scan_realms(storage)?;
        let mut realm_status = HashMap::new();
        let mut session_limits = HashMap::new();
        for realm in &realms {
            session_limits.insert(realm.id().clone(), SessionLimits::of(realm.config()));
            if !keys::is_system_realm(realm.id()) {
                realm_status.insert(realm.id().clone(), realm.status());
            }
        }
        let mut realm_ids: Vec<RealmId> = vec![keys::system_realm_id()];
        realm_ids.extend(
            realms
                .iter()
                .map(|realm| realm.id().clone())
                .filter(|id| !keys::is_system_realm(id)),
        );
        Ok(Scan {
            epoch,
            realm_status,
            session_limits,
            revoked_jti: self.scan_revoked_jtis(storage, &realm_ids)?,
            blocked_jkt: Self::scan_blocked_jkts(storage, &realm_ids)?,
        })
    }

    fn read_persisted_epoch(storage: &dyn StorageEngine) -> Result<u64, IdentityError> {
        let raw = storage
            .get(&keys::system_realm_id(), &keys::encode_control_epoch())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        crate::storage::decode_u64_counter(raw.as_deref())
            .map_err(|e| IdentityError::Storage(Box::new(e)))
    }

    pub(super) fn scan_realms(storage: &dyn StorageEngine) -> Result<Vec<Realm>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        entries
            .iter()
            .map(|entry| {
                serde_json::from_slice::<Realm>(&entry.value).map_err(|e| {
                    tracing::error!(
                        key = ?entry.key,
                        err = %e,
                        "realm deserialization failed while loading the control caches"
                    );
                    IdentityError::Internal {
                        reason: format!("realm status cache population failed: {e}"),
                    }
                })
            })
            .collect()
    }

    fn scan_revoked_jtis(
        &self,
        storage: &dyn StorageEngine,
        realms: &[RealmId],
    ) -> Result<HashMap<String, i64>, IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let prefix = keys::revoked_jti_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let mut map = HashMap::new();
        for realm in realms {
            let entries = storage
                .scan(realm, &prefix, &end)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?;
            for entry in entries {
                let exp = decode_revoked_jti_expiry(&entry.value);
                if exp != i64::MAX && now_secs >= exp {
                    continue;
                }
                let jti = String::from_utf8_lossy(entry.key.get(prefix.len()..).unwrap_or(&[]));
                map.insert(revoked_jti_cache_key(realm, &jti), exp);
            }
        }
        Ok(map)
    }

    fn scan_blocked_jkts(
        storage: &dyn StorageEngine,
        realms: &[RealmId],
    ) -> Result<HashSet<String>, IdentityError> {
        let prefix = keys::blocked_dpop_jkt_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let mut set = HashSet::new();
        for realm in realms {
            let entries = storage
                .scan(realm, &prefix, &end)
                .map_err(|e| IdentityError::Storage(Box::new(e)))?;
            for entry in entries {
                let jkt = entry.key.get(prefix.len()..).unwrap_or(&[]);
                set.insert(String::from_utf8_lossy(jkt).into_owned());
            }
        }
        Ok(set)
    }

    fn reload_wanted(&self) -> bool {
        self.force.load(Ordering::Acquire)
            || self.target.load(Ordering::Acquire) > self.applied.load(Ordering::Acquire)
    }

    fn pause_until(&self, deadline: Instant) -> bool {
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            std::thread::park_timeout(deadline - now);
        }
    }

    fn hold_for_local_bumps(&self) -> bool {
        let deadline = Instant::now() + LOCAL_BUMP_HOLD_MAX;
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return false;
            }
            if self.local_bumps.load(Ordering::Acquire) == 0 {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            std::thread::park_timeout(deadline - now);
        }
    }

    fn run_bumps(self: Arc<Self>) {
        let _runtime = self.runtime.as_ref().map(tokio::runtime::Handle::enter);
        let mut backoff = RETRY_MIN;
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return;
            }
            if !self.bump_due() {
                std::thread::park_timeout(IDLE_RECHECK);
                continue;
            }
            let outcome =
                catch_unwind(AssertUnwindSafe(|| self.pay_owed_bumps())).unwrap_or_else(|_| {
                    Err(crate::storage::StorageError::Io(std::io::Error::other(
                        "control epoch bump panicked",
                    )))
                });
            match outcome {
                Ok(()) => backoff = RETRY_MIN,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        owed = self.owed_bumps(),
                        retry_in_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                        "could not make up an owed control epoch bump; other nodes do not yet \
                         enforce the controls it is owed for"
                    );
                    if !self.pause_until(Instant::now() + backoff) {
                        return;
                    }
                    backoff = (backoff * 2).min(RETRY_MAX);
                }
            }
        }
    }

    fn run(self: Arc<Self>) {
        let _runtime = self.runtime.as_ref().map(tokio::runtime::Handle::enter);
        let mut last_start: Option<Instant> = None;
        let mut backoff = RETRY_MIN;
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                return;
            }
            if !self.reload_wanted() {
                std::thread::park_timeout(IDLE_RECHECK);
                continue;
            }
            let mut not_before = Instant::now() + RELOAD_SETTLE;
            if let Some(started) = last_start {
                not_before = not_before.max(started + RELOAD_MIN_SPACING);
            }
            if !self.pause_until(not_before) {
                return;
            }
            if !self.hold_for_local_bumps() {
                return;
            }
            if !self.reload_wanted() {
                continue;
            }
            let forced = self.force.swap(false, Ordering::AcqRel);
            let reset = forced && self.reset.swap(false, Ordering::AcqRel);
            last_start = Some(Instant::now());
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                self.reload_inner(self.storage.as_ref(), reset)
            }))
            .unwrap_or_else(|_| {
                Err(IdentityError::Internal {
                    reason: "control-cache reload panicked".to_string(),
                })
            });
            match outcome {
                Ok(()) => {
                    backoff = RETRY_MIN;
                    tracing::debug!(
                        epoch = self.applied_epoch(),
                        "control caches reloaded after a control was asserted elsewhere"
                    );
                }
                Err(err) => {
                    if forced {
                        if reset {
                            self.reset.store(true, Ordering::Release);
                        }
                        self.force.store(true, Ordering::Release);
                    }
                    if is_read_fence(&err) {
                        tracing::debug!(
                            error = %err,
                            "control-cache reload refused by the read gate; retrying"
                        );
                        backoff = RETRY_MIN;
                    } else {
                        tracing::warn!(
                            error = %err,
                            retry_in_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                            "control-cache reload failed; controls asserted on other nodes are \
                             not yet enforced here"
                        );
                    }
                    if !self.pause_until(Instant::now() + backoff) {
                        return;
                    }
                    if !is_read_fence(&err) {
                        backoff = (backoff * 2).min(RETRY_MAX);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn lock_writers_for_test(&self) -> MutexGuard<'_, impl Sized> {
        lock(&self.journal)
    }

    #[cfg(test)]
    pub(super) fn parked_local_epochs_for_test(&self) -> usize {
        lock(&self.journal).local_epochs.len()
    }

    #[cfg(test)]
    pub(super) fn reset_reload_queued_for_test(&self) -> bool {
        self.reset.load(Ordering::Acquire) && self.force.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn wakes_for_test(&self) -> u64 {
        self.wakes.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn lock_reload_for_test(&self) -> MutexGuard<'_, impl Sized> {
        lock(&self.reload_exclusive)
    }

    #[cfg(test)]
    pub(super) fn set_scan_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.scan_hook) = hook;
    }
}

pub(super) fn decode_revoked_jti_expiry(value: &[u8]) -> i64 {
    <[u8; 8]>::try_from(value).map_or(i64::MAX, i64::from_le_bytes)
}

pub(super) fn revoked_jti_cache_key(realm: &RealmId, jti: &str) -> String {
    format!("{}:{}", realm.as_uuid(), jti)
}

fn owed_gauge_add(n: u64) {
    crate::metrics::metrics()
        .control_epoch_bumps_owed
        .add(crate::metrics::gauge_value(n));
}

fn owed_gauge_sub(n: u64) {
    crate::metrics::metrics()
        .control_epoch_bumps_owed
        .sub(crate::metrics::gauge_value(n));
}

impl Drop for ControlPlane {
    fn drop(&mut self) {
        owed_gauge_sub(*self.owed_bumps.get_mut());
    }
}

pub(super) struct LocalBump<'a> {
    plane: &'a ControlPlane,
}

impl Drop for LocalBump<'_> {
    fn drop(&mut self) {
        if self.plane.local_bumps.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.plane.wake();
        }
    }
}
