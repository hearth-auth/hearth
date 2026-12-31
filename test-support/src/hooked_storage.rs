use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hearth::core::RealmId;
use hearth::storage::{
    ClusterUnavailableCause, LeaderChain, Precondition, RetryClass, RowWrite, ScanEntry,
    StorageDurabilityHandle, StorageEngine, StorageError,
};

type LeaderCall = dyn Fn(&RealmId, &[u8]) -> Result<LeaderChain, StorageError> + Send + Sync;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Moment {
    AfterRead,
    AfterScan,
    BeforeWrite,
    AfterWrite,
}

struct Hook {
    moment: Moment,
    prefix: Vec<u8>,
    act: Box<dyn FnOnce() + Send>,
}

pub struct HookedStorage {
    inner: Arc<dyn StorageEngine>,
    hook: Mutex<Option<Hook>>,
    lose_answer: Mutex<Option<Vec<u8>>>,
    outage: Mutex<std::ops::Range<usize>>,
    refuse_writes: Mutex<Vec<Vec<u8>>>,
    refuse_read: Mutex<Option<(usize, Vec<u8>)>>,
    cut_off_from: Mutex<Option<CutOff>>,
    node_local_puts: AtomicUsize,
    write_window: Mutex<Duration>,
    reads_fenced: AtomicBool,
    leader: Mutex<Option<Arc<LeaderCall>>>,
    counted_scans: Mutex<(Vec<u8>, usize)>,
}

struct CutOff {
    prefix: Vec<u8>,
    outcome: RetryClass,
}

impl HookedStorage {
    #[must_use]
    pub fn new(inner: Arc<dyn StorageEngine>) -> Self {
        Self {
            inner,
            hook: Mutex::new(None),
            lose_answer: Mutex::new(None),
            outage: Mutex::new(0..0),
            refuse_writes: Mutex::new(Vec::new()),
            refuse_read: Mutex::new(None),
            cut_off_from: Mutex::new(None),
            node_local_puts: AtomicUsize::new(0),
            write_window: Mutex::new(Duration::ZERO),
            reads_fenced: AtomicBool::new(false),
            leader: Mutex::new(None),
            counted_scans: Mutex::new((Vec::new(), 0)),
        }
    }

    pub fn set_write_window(&self, window: Duration) {
        *self.write_window.lock().expect("write_window") = window;
    }

    pub fn fence_reads(&self, fenced: bool) {
        self.reads_fenced.store(fenced, Ordering::SeqCst);
    }

    pub fn chain_through(
        &self,
        leader: impl Fn(&RealmId, &[u8]) -> Result<LeaderChain, StorageError> + Send + Sync + 'static,
    ) {
        *self.leader.lock().expect("leader") = Some(Arc::new(leader));
    }

    pub fn count_scans_of(&self, prefix: &str) {
        *self.counted_scans.lock().expect("counted_scans") = (prefix.as_bytes().to_vec(), 0);
    }

    #[must_use]
    pub fn counted_scans(&self) -> usize {
        self.counted_scans.lock().expect("counted_scans").1
    }

    pub fn after_next_read(&self, prefix: &str, act: impl FnOnce() + Send + 'static) {
        self.arm(Moment::AfterRead, prefix, act);
    }

    pub fn after_next_scan(&self, prefix: &str, act: impl FnOnce() + Send + 'static) {
        self.arm(Moment::AfterScan, prefix, act);
    }

    pub fn before_next_write(&self, prefix: &str, act: impl FnOnce() + Send + 'static) {
        self.arm(Moment::BeforeWrite, prefix, act);
    }

    pub fn after_next_write(&self, prefix: &str, act: impl FnOnce() + Send + 'static) {
        self.arm(Moment::AfterWrite, prefix, act);
    }

    pub fn lose_answer_of_next_write(&self, prefix: &str) {
        *self.lose_answer.lock().expect("lose_answer") = Some(prefix.as_bytes().to_vec());
    }

    pub fn refuse_writes(&self, numbers: std::ops::Range<usize>) {
        *self.outage.lock().expect("outage") = numbers;
    }

    #[must_use]
    pub fn end_outage(&self) -> bool {
        let left = std::mem::take(&mut *self.outage.lock().expect("outage"));
        left.start == 0
    }

    fn write_or_refuse(&self) -> Result<(), StorageError> {
        let mut outage = self.outage.lock().expect("outage");
        let refused = outage.start == 0 && outage.end > 0;
        outage.start = outage.start.saturating_sub(1);
        outage.end = outage.end.saturating_sub(1);
        if refused {
            return Err(StorageError::Io(std::io::Error::other(
                "test: this write is refused",
            )));
        }
        Ok(())
    }

    pub fn refuse_next_write(&self, prefix: &str) {
        self.refuse_writes
            .lock()
            .expect("refuse_writes")
            .push(prefix.as_bytes().to_vec());
    }

    pub fn cut_off_writes_of(&self, prefix: &str, outcome: RetryClass) {
        *self.cut_off_from.lock().expect("cut_off_from") = Some(CutOff {
            prefix: prefix.as_bytes().to_vec(),
            outcome,
        });
    }

    pub fn reconnect(&self) {
        *self.cut_off_from.lock().expect("cut_off_from") = None;
    }

    #[must_use]
    pub fn node_local_puts(&self) -> usize {
        self.node_local_puts.load(Ordering::SeqCst)
    }

    fn reach_the_cluster<'k>(
        &self,
        mut keys: impl Iterator<Item = &'k [u8]>,
    ) -> Result<(), StorageError> {
        let cut_off = self.cut_off_from.lock().expect("cut_off_from");
        let Some(cut_off) = cut_off
            .as_ref()
            .filter(|cut_off| keys.any(|key| key.starts_with(&cut_off.prefix)))
        else {
            return Ok(());
        };
        let reason = "test: this node is cut off".to_string();
        Err(match cut_off.outcome {
            RetryClass::Unavailable => StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NoLeader,
                reason,
            },
            RetryClass::OutcomeUnknown => StorageError::ClusterWriteOutcomeUnknown { reason },
            _ => StorageError::DiskFull,
        })
    }

    pub fn refuse_read(&self, after: usize, prefix: &str) {
        let refusal = (after, prefix.as_bytes().to_vec());
        *self.refuse_read.lock().expect("refuse_read") = Some(refusal);
    }

    pub fn forget_refused_read(&self) -> bool {
        self.refuse_read
            .lock()
            .expect("refuse_read")
            .take()
            .is_some()
    }

    fn read_or_refuse(&self, key: &[u8]) -> Result<(), StorageError> {
        let mut refusal = self.refuse_read.lock().expect("refuse_read");
        match refusal
            .as_mut()
            .filter(|(_, prefix)| key.starts_with(prefix))
        {
            None => return Ok(()),
            Some((after, _)) if *after > 0 => {
                *after -= 1;
                return Ok(());
            }
            Some(_) => {}
        }
        *refusal = None;
        Err(StorageError::Io(std::io::Error::other(
            "test: the read was refused",
        )))
    }

    fn before_write<'k>(
        &self,
        keys: &(impl Iterator<Item = &'k [u8]> + Clone),
    ) -> Result<(), StorageError> {
        self.reach_the_cluster(keys.clone())?;
        self.before_write_here(keys)
    }

    fn before_write_here<'k>(
        &self,
        keys: &(impl Iterator<Item = &'k [u8]> + Clone),
    ) -> Result<(), StorageError> {
        for key in keys.clone() {
            self.run_hook(Moment::BeforeWrite, key);
        }
        let mut refusals = self.refuse_writes.lock().expect("refuse_writes");
        let refused = refusals
            .iter()
            .position(|prefix| keys.clone().any(|key| key.starts_with(prefix)));
        let Some(refused) = refused else {
            return Ok(());
        };
        refusals.remove(refused);
        Err(StorageError::Io(std::io::Error::other(
            "test: the write was refused",
        )))
    }

    fn arm(&self, moment: Moment, prefix: &str, act: impl FnOnce() + Send + 'static) {
        *self.hook.lock().expect("hook") = Some(Hook {
            moment,
            prefix: prefix.as_bytes().to_vec(),
            act: Box::new(act),
        });
    }

    fn run_hook(&self, moment: Moment, key: &[u8]) {
        let hook = self
            .hook
            .lock()
            .expect("hook")
            .take_if(|hook| hook.moment == moment && key.starts_with(&hook.prefix));
        if let Some(hook) = hook {
            (hook.act)();
        }
    }

    pub fn assert_hook_ran(&self) {
        assert!(
            self.hook.lock().expect("hook").is_none()
                && self.refuse_writes.lock().expect("refuse_writes").is_empty(),
            "the test never reached the read or write it waits for"
        );
    }
}

impl StorageEngine for HookedStorage {
    fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_or_refuse(key)?;
        let value = self.inner.get(realm_id, key);
        self.run_hook(Moment::AfterRead, key);
        value
    }

    fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.write_or_refuse()?;
        self.before_write(&std::iter::once(key))?;
        let done = self.inner.put(realm_id, key, value);
        if done.is_ok() {
            self.run_hook(Moment::AfterWrite, key);
        }
        done
    }

    fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.write_or_refuse()?;
        self.before_write(&std::iter::once(key))?;
        let done = self.inner.delete(realm_id, key);
        if done.is_ok() {
            self.run_hook(Moment::AfterWrite, key);
        }
        done
    }

    fn serves_reads(&self) -> Result<(), StorageError> {
        if self.reads_fenced.load(Ordering::SeqCst) {
            return Err(StorageError::ClusterUnavailable {
                cause: ClusterUnavailableCause::NotInContact,
                reason: "test: the reads are fenced".to_string(),
            });
        }
        Ok(())
    }

    fn write_window(&self) -> Duration {
        *self.write_window.lock().expect("write_window")
    }

    fn chain_on_leader(
        &self,
        realm_id: &RealmId,
        event: &[u8],
        _rows: RowWrite<'_>,
    ) -> Result<LeaderChain, StorageError> {
        let leader = self.leader.lock().expect("leader").clone();
        leader.map_or(Ok(LeaderChain::NoCluster), |leader| leader(realm_id, event))
    }

    fn put_node_local(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StorageError> {
        self.node_local_puts.fetch_add(1, Ordering::SeqCst);
        self.before_write_here(&std::iter::once(key))?;
        self.inner.put_node_local(realm_id, key, value)?;
        let mut lost = self.lose_answer.lock().expect("lose_answer");
        if lost.take_if(|prefix| key.starts_with(prefix)).is_some() {
            return Err(StorageError::Io(std::io::Error::other(
                "test: the answer of the write was lost",
            )));
        }
        Ok(())
    }

    fn delete_node_local(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
        self.inner.delete_node_local(realm_id, key)
    }

    fn scan(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<ScanEntry>, StorageError> {
        let mut counted = self.counted_scans.lock().expect("counted_scans");
        counted.1 += usize::from(!counted.0.is_empty() && start.starts_with(&counted.0));
        drop(counted);
        self.read_or_refuse(start)?;
        let rows = self.inner.scan(realm_id, start, end);
        self.run_hook(Moment::AfterScan, start);
        rows
    }

    fn put_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        self.write_or_refuse()?;
        self.before_write(&entries.iter().map(|(key, _)| key.as_slice()))?;
        let done = self.inner.put_batch(realm_id, entries);
        if done.is_ok() {
            for key in entries.iter().map(|(key, _)| key) {
                self.run_hook(Moment::AfterWrite, key);
            }
        }
        done
    }

    fn enqueue_batch(
        &self,
        realm_id: &RealmId,
        entries: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<StorageDurabilityHandle, StorageError> {
        self.write_or_refuse()?;
        self.before_write(&entries.iter().map(|(key, _)| key.as_slice()))?;
        let done = self.inner.enqueue_batch(realm_id, entries);
        if done.is_ok() {
            for key in entries.iter().map(|(key, _)| key) {
                self.run_hook(Moment::AfterWrite, key);
            }
        }
        done
    }

    fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
        self.inner.await_batch_durable(handle)
    }

    fn await_writes_so_far(&self) -> Result<(), StorageError> {
        self.inner.await_writes_so_far()
    }

    fn write_batch(
        &self,
        realm_id: &RealmId,
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        self.write_or_refuse()?;
        let keys = puts.iter().map(|(key, _)| key).chain(deletes);
        self.before_write(&keys.map(Vec::as_slice))?;
        let done = self.inner.write_batch(realm_id, puts, deletes);
        if done.is_ok() {
            for key in puts.iter().map(|(key, _)| key).chain(deletes) {
                self.run_hook(Moment::AfterWrite, key);
            }
        }
        done
    }

    fn enqueue_write_batch_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<Option<StorageDurabilityHandle>, StorageError> {
        self.write_or_refuse()?;
        let keys = puts.iter().map(|(key, _)| key).chain(deletes);
        self.before_write(&keys.map(Vec::as_slice))?;
        let written = self
            .inner
            .enqueue_write_batch_if(realm_id, conditions, puts, deletes);
        let lost = self
            .lose_answer
            .lock()
            .expect("lose_answer")
            .take_if(|prefix| puts.iter().any(|(key, _)| key.starts_with(prefix)));
        if lost.is_some() {
            return Err(StorageError::Io(std::io::Error::other(
                "test: the answer was lost",
            )));
        }
        if matches!(written, Ok(Some(_))) {
            for key in puts.iter().map(|(key, _)| key).chain(deletes) {
                self.run_hook(Moment::AfterWrite, key);
            }
        }
        written
    }

    fn put_if_absent(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, StorageError> {
        self.before_write(&std::iter::once(key))?;
        let done = self.inner.put_if_absent(realm_id, key, value);
        if done.is_ok() {
            self.run_hook(Moment::AfterWrite, key);
        }
        done
    }

    fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
        self.inner.increment_u64(realm_id, key)
    }

    fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
        self.inner.list_realms()
    }

    fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
        self.inner.begin_snapshot_restore(snapshot_id)
    }

    fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
        self.inner.complete_snapshot_restore()
    }
}
