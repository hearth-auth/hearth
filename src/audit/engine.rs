use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SecureRandom as _;
use zeroize::Zeroizing;

use crate::codec;
use crate::core::{AuditEventId, Clock, LockUnpoisoned, RealmId, Timestamp};
use crate::storage::{RowWrite, ScanEntry, StorageEngine};

use super::error::AuditError;
use super::keys;
use super::types::{AuditAction, AuditEvent, AuditQuery, AuditRetentionConfig, CreateAuditEvent};
use super::AuditEngine;

mod append;
mod chain_order;
mod import_stream;
mod owed;
mod together;

use append::NewEvent;
use import_stream::ImportChunk;

const GENESIS_HASH: &str = "genesis";

const NOT_CHAINED_YET: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredAuditEvent {
    id: AuditEventId,
    realm_id: RealmId,
    actor: String,
    action: AuditAction,
    resource_type: String,
    resource_id: String,
    timestamp: Timestamp,
    metadata_json: Option<Vec<u8>>,
    integrity_hash: [u8; 32],
}

impl StoredAuditEvent {
    fn from_event(event: &AuditEvent) -> Result<Self, AuditError> {
        let hash_bytes: [u8; 32] = hex_decode(&event.integrity_hash)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| AuditError::Serialization {
                reason: "integrity_hash must be 64-char lowercase hex (HMAC-SHA256)".into(),
            })?;

        let metadata_json = event
            .metadata
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;

        Ok(Self {
            id: event.id.clone(),
            realm_id: event.realm_id.clone(),
            actor: event.actor.clone(),
            action: event.action.clone(),
            resource_type: event.resource_type.clone(),
            resource_id: event.resource_id.clone(),
            timestamp: event.timestamp,
            metadata_json,
            integrity_hash: hash_bytes,
        })
    }

    fn into_event(self) -> Result<AuditEvent, AuditError> {
        let metadata = self
            .metadata_json
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;

        Ok(AuditEvent {
            id: self.id,
            realm_id: self.realm_id,
            actor: self.actor,
            action: self.action,
            resource_type: self.resource_type,
            resource_id: self.resource_id,
            timestamp: self.timestamp,
            metadata,
            integrity_hash: hex_encode(&self.integrity_hash),
        })
    }
}

fn encode_event(event: &AuditEvent) -> Result<Vec<u8>, AuditError> {
    let record = StoredAuditEvent::from_event(event)?;
    codec::encode(&record).map_err(|e| AuditError::Serialization { reason: e })
}

fn decode_event(bytes: &[u8]) -> Result<AuditEvent, AuditError> {
    let record: StoredAuditEvent =
        codec::decode(bytes).map_err(|e| AuditError::Serialization { reason: e })?;
    record.into_event()
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ChainHead {
    anchor: String,
    last_hash: String,
    seq: u64,
    count: u64,
    mac: String,
}

pub(crate) const IMPORT_CHUNK: usize = 512;

const PRUNE_BATCH: usize = 500;

const PRUNE_PAUSE: Duration = Duration::from_millis(1);

type RealmLocks = Mutex<HashMap<RealmId, Arc<Mutex<()>>>>;

pub struct EmbeddedAuditEngine {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    chain_locks: Mutex<HashMap<RealmId, Arc<Mutex<Option<ChainHead>>>>>,
    chain_queues: Mutex<HashMap<RealmId, Arc<together::ChainQueue>>>,
    peer_writers: tokio::sync::Semaphore,
    import_locks: RealmLocks,
    check_locks: RealmLocks,
    kek: Option<[u8; 32]>,
    hmac_key_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    known_realms_only: bool,
    system_retention_days: Option<u32>,
    owed: owed::OwedRows,
}

fn lock_off_worker(
    lock: &Mutex<Option<ChainHead>>,
) -> std::sync::MutexGuard<'_, Option<ChainHead>> {
    let wait = || lock.lock_or_reset(|cached| *cached = None);
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

impl EmbeddedAuditEngine {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            storage,
            clock,
            chain_locks: Mutex::new(HashMap::new()),
            chain_queues: Mutex::new(HashMap::new()),
            peer_writers: tokio::sync::Semaphore::new(together::PEER_WRITERS),
            import_locks: Mutex::new(HashMap::new()),
            check_locks: Mutex::new(HashMap::new()),
            kek: None,
            hmac_key_cache: Mutex::new(HashMap::new()),
            known_realms_only: false,
            system_retention_days: None,
            owed: owed::OwedRows::default(),
        }
    }

    #[must_use]
    pub fn with_kek(mut self, kek: Option<[u8; 32]>) -> Self {
        self.kek = kek;
        self
    }

    #[must_use]
    pub fn with_known_realms_only(mut self) -> Self {
        self.known_realms_only = true;
        self
    }

    #[must_use]
    pub fn with_system_retention_days(mut self, days: Option<u32>) -> Self {
        self.system_retention_days = days;
        self
    }

    fn realm_is_stored(&self, realm_id: &RealmId) -> Result<bool, AuditError> {
        let key = crate::core::encode_realm_id(realm_id);
        Ok(self.storage.get(&RealmId::system(), &key)?.is_some())
    }

    fn takes_events_of(&self, realm_id: &RealmId) -> Result<bool, AuditError> {
        Ok(!self.known_realms_only
            || *realm_id == RealmId::system()
            || self.realm_is_stored(realm_id)?)
    }

    fn realm_is_known(&self, realm_id: &RealmId) -> Result<bool, AuditError> {
        let system = RealmId::system();
        if *realm_id == system || self.chain_locks.lock_unpoisoned().contains_key(realm_id) {
            return Ok(true);
        }
        self.realm_is_stored(realm_id)
    }

    fn get_realm_hmac_key(&self, realm_id: &RealmId) -> Result<[u8; 32], AuditError> {
        if let Some(key) = self.peek_realm_hmac_key(realm_id)? {
            return Ok(key);
        }
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key).map_err(|_| AuditError::Serialization {
            reason: "failed to generate audit HMAC key".into(),
        })?;
        let wrapped = crate::storage::kek::wrap_key(&key, self.kek.as_ref()).map_err(|e| {
            AuditError::Serialization {
                reason: format!("audit HMAC key wrap failed: {e}"),
            }
        })?;
        self.storage
            .put_if_absent(realm_id, &keys::audit_hmac_key(), &wrapped)?;
        self.peek_realm_hmac_key(realm_id)?
            .ok_or_else(AuditError::chain_busy)
    }

    fn peek_realm_hmac_key(&self, realm_id: &RealmId) -> Result<Option<[u8; 32]>, AuditError> {
        {
            let cache = self.hmac_key_cache.lock_unpoisoned();
            if let Some(k) = cache.get(realm_id) {
                return Ok(Some(*k));
            }
        }
        let Some(raw) = self.storage.get(realm_id, &keys::audit_hmac_key())? else {
            return Ok(None);
        };
        let plaintext =
            crate::storage::kek::unwrap_key_strict(&raw, self.kek.as_ref()).map_err(|e| {
                AuditError::Serialization {
                    reason: format!("audit HMAC key unwrap failed: {e}"),
                }
            })?;
        let key_bytes =
            <[u8; 32]>::try_from(plaintext.as_slice()).map_err(|_| AuditError::Serialization {
                reason: format!(
                    "audit HMAC key has wrong length: {} (expected 32)",
                    plaintext.len()
                ),
            })?;
        let mut cache = self.hmac_key_cache.lock_unpoisoned();
        cache.insert(realm_id.clone(), key_bytes);
        Ok(Some(key_bytes))
    }

    fn anchor_realm() -> RealmId {
        RealmId::new(uuid::Uuid::nil())
    }

    fn chain_was_established(&self, realm_id: &RealmId) -> Result<bool, AuditError> {
        Ok(self
            .storage
            .get(&Self::anchor_realm(), &keys::chain_anchor_key(realm_id))?
            .is_some())
    }

    fn record_chain_anchor(storage: &dyn StorageEngine, realm_id: &RealmId) {
        let anchor_realm = Self::anchor_realm();
        let key = keys::chain_anchor_key(realm_id);
        match storage.get(&anchor_realm, &key) {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(e) = storage.put(&anchor_realm, &key, b"1") {
                    tracing::warn!(
                        realm_id = %realm_id,
                        error = %e,
                        "failed to record the audit-chain anchor; an erased log for this \
                         realm would not be distinguishable from one that never existed"
                    );
                }
            }
            Err(e) => {
                tracing::warn!(realm_id = %realm_id, error = %e, "audit-chain anchor read failed");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn holds_realm_state(&self, realm_id: &RealmId) -> bool {
        let lock = self.chain_locks.lock_unpoisoned().contains_key(realm_id);
        let key = self.hmac_key_cache.lock_unpoisoned().contains_key(realm_id);
        lock || key
    }

    fn realm_chain_lock(&self, realm_id: &RealmId) -> Arc<Mutex<Option<ChainHead>>> {
        let mut map = self.chain_locks.lock_unpoisoned();
        if let Some(lock) = map.get(realm_id) {
            Arc::clone(lock)
        } else {
            let lock = Arc::new(Mutex::new(None));
            map.insert(realm_id.clone(), Arc::clone(&lock));
            lock
        }
    }

    fn realm_lock(locks: &RealmLocks, realm_id: &RealmId) -> Arc<Mutex<()>> {
        let mut map = locks.lock_unpoisoned();
        map.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(
            map.entry(realm_id.clone())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    pub(crate) fn compute_hmac_hash(
        hmac_key_bytes: &[u8],
        prev_hash: &str,
        event: &AuditEvent,
    ) -> String {
        let hashable = serde_json::json!({
            "id": event.id,
            "realm_id": event.realm_id,
            "actor": event.actor,
            "action": event.action,
            "resource_type": event.resource_type,
            "resource_id": event.resource_id,
            "timestamp": event.timestamp,
            "metadata": event.metadata,
        });

        let event_bytes = hashable.to_string();
        let mut data = Vec::with_capacity(prev_hash.len() + event_bytes.len());
        data.extend_from_slice(prev_hash.as_bytes());
        data.extend_from_slice(event_bytes.as_bytes());

        let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key_bytes);
        let tag = hmac::sign(&key, &data);
        hex_encode(tag.as_ref())
    }

    fn compute_head_mac(
        hmac_key: &[u8],
        anchor: &str,
        last_hash: &str,
        seq: u64,
        count: u64,
    ) -> String {
        let input = Self::head_mac_input(anchor, last_hash, seq, count);
        let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
        let tag = hmac::sign(&key, input.as_bytes());
        hex_encode(tag.as_ref())
    }

    fn head_mac_input(anchor: &str, last_hash: &str, seq: u64, count: u64) -> String {
        format!("{anchor}|{last_hash}|{seq}|{count}")
    }

    fn signed_head(
        hmac_key: &[u8],
        anchor: String,
        last_hash: String,
        seq: u64,
        count: u64,
    ) -> ChainHead {
        let mac = Self::compute_head_mac(hmac_key, &anchor, &last_hash, seq, count);
        ChainHead {
            anchor,
            last_hash,
            seq,
            count,
            mac,
        }
    }

    fn head_bytes(head: &ChainHead) -> Result<Vec<u8>, AuditError> {
        serde_json::to_vec(head).map_err(|e| AuditError::Serialization {
            reason: e.to_string(),
        })
    }

    fn load_head(
        &self,
        realm_id: &RealmId,
        hmac_key: &[u8],
    ) -> Result<Option<ChainHead>, AuditError> {
        self.storage
            .get(realm_id, &keys::chain_head_key())?
            .map(|bytes| Self::read_head(&bytes, hmac_key))
            .transpose()
    }

    fn read_head(bytes: &[u8], hmac_key: &[u8]) -> Result<ChainHead, AuditError> {
        let head: ChainHead =
            serde_json::from_slice(bytes).map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;
        let input = Self::head_mac_input(&head.anchor, &head.last_hash, head.seq, head.count);
        let stored_tag = hex_decode(&head.mac).ok_or_else(|| AuditError::IntegrityViolation {
            reason: "audit chain head MAC is not valid hex".to_string(),
        })?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
        if hmac::verify(&key, input.as_bytes(), &stored_tag).is_err() {
            return Err(AuditError::IntegrityViolation {
                reason: "audit chain head MAC mismatch".to_string(),
            });
        }
        Ok(head)
    }

    fn load_or_init_head(
        &self,
        realm_id: &RealmId,
        hmac_key: &[u8],
    ) -> Result<ChainHead, AuditError> {
        match self.load_head(realm_id, hmac_key)? {
            Some(head) => Ok(head),
            None => self.head_without_row(realm_id, hmac_key),
        }
    }

    fn head_without_row(
        &self,
        realm_id: &RealmId,
        hmac_key: &[u8],
    ) -> Result<ChainHead, AuditError> {
        let (last_hash, seq, count) = self.head_of_stored_events(realm_id)?;
        let anchor = GENESIS_HASH.to_string();
        Ok(Self::signed_head(hmac_key, anchor, last_hash, seq, count))
    }

    fn held_event_ids(
        &self,
        realm_id: &RealmId,
    ) -> Result<std::collections::HashSet<AuditEventId>, AuditError> {
        let prefix = keys::event_scan_prefix();
        let mut known = std::collections::HashSet::new();
        let mut failure = None;
        self.storage.visit_entries(
            realm_id,
            &prefix,
            &keys::prefix_end(&prefix),
            &mut |_, value| match decode_event(value) {
                Ok(event) => {
                    known.insert(event.id);
                    ControlFlow::Continue(())
                }
                Err(e) => {
                    failure = Some(e);
                    ControlFlow::Break(())
                }
            },
        )?;
        failure.map_or(Ok(known), Err)
    }

    fn plan_prune<'a, I>(
        hmac_key: &[u8],
        head: &ChainHead,
        entries: I,
    ) -> Result<(ChainHead, Vec<Vec<u8>>, u64), AuditError>
    where
        I: Iterator<Item = &'a crate::storage::ScanEntry>,
    {
        let mut delete_keys: Vec<Vec<u8>> = Vec::new();
        let mut anchor = head.anchor.clone();
        let mut deleted: u64 = 0;

        for entry in entries {
            let event = decode_event(&entry.value)?;
            let actor_key = keys::encode_actor_index(&event.actor, event.timestamp, &event.id);
            let action_key =
                keys::encode_action_index(event.action.as_str(), event.timestamp, &event.id);
            delete_keys.push(entry.key.clone());
            delete_keys.push(actor_key);
            delete_keys.push(action_key);
            anchor = event.integrity_hash;
            deleted += 1;
        }

        let new_count = head.count.saturating_sub(deleted);
        let last_hash = if new_count == 0 {
            anchor.clone()
        } else {
            head.last_hash.clone()
        };
        let new_head = Self::signed_head(hmac_key, anchor, last_hash, head.seq, new_count);
        Ok((new_head, delete_keys, deleted))
    }
}

const RECENT_WINDOWS_MICROS: [i64; 5] = [
    3_600_000_000,
    86_400_000_000,
    7 * 86_400_000_000,
    30 * 86_400_000_000,
    365 * 86_400_000_000,
];

const INDEX_CHUNK_FIRST: usize = 16;

const INDEX_CHUNK_MAX: usize = 1024;

enum EventSource {
    Primary,
    ActorIndex(Vec<u8>),
    ActionIndex(Vec<u8>),
}

impl EventSource {
    fn for_query(query: &AuditQuery) -> Self {
        if let Some(actor) = &query.actor {
            Self::ActorIndex(keys::actor_scan_prefix(actor))
        } else if let Some(action) = &query.action {
            Self::ActionIndex(keys::action_scan_prefix(action.as_str()))
        } else {
            Self::Primary
        }
    }

    fn bounds(&self, lower: Option<Timestamp>, upper: Option<Timestamp>) -> (Vec<u8>, Vec<u8>) {
        let prefix = match self {
            Self::Primary => keys::event_scan_prefix(),
            Self::ActorIndex(p) | Self::ActionIndex(p) => p.clone(),
        };
        let start = lower.map_or_else(|| prefix.clone(), |ts| keys::time_bound(&prefix, ts));
        let end = upper.map_or_else(
            || keys::prefix_end(&prefix),
            |ts| keys::time_bound(&prefix, ts),
        );
        (start, end)
    }
}

impl AuditEngine for EmbeddedAuditEngine {
    fn read_view(&self, storage: Arc<dyn StorageEngine>) -> Option<Arc<dyn AuditEngine>> {
        Some(Arc::new(self.over(storage)))
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        if key != keys::chain_head_key() {
            return;
        }
        let map = self.chain_locks.lock_unpoisoned();
        let Some(lock) = map.get(realm_id).map(Arc::clone) else {
            return;
        };
        drop(map);
        if let Some(mut cached) = lock.try_lock_unpoisoned() {
            *cached = None;
        }
        drop(lock);
    }

    fn on_replicated_snapshot(&self) {
        let map = self.chain_locks.lock_unpoisoned();
        let locks: Vec<Arc<Mutex<Option<ChainHead>>>> = map.values().map(Arc::clone).collect();
        drop(map);
        for lock in locks {
            if let Some(mut cached) = lock.try_lock_unpoisoned() {
                *cached = None;
            }
        }
    }

    fn forget_realm(&self, realm_id: &RealmId) {
        self.chain_locks.lock_unpoisoned().remove(realm_id);
        let forgotten = self.hmac_key_cache.lock_unpoisoned().remove(realm_id);
        if let Some(mut key) = forgotten {
            zeroize::Zeroize::zeroize(&mut key);
        }
    }

    fn append(&self, request: &CreateAuditEvent) -> Result<AuditEvent, AuditError> {
        self.append_new(&NewEvent::of(request))
    }

    fn append_after_change(
        &self,
        request: &CreateAuditEvent,
    ) -> Result<super::Recorded, AuditError> {
        self.append_or_owe(request)
    }

    fn pay_owed(
        &self,
        stopping: &dyn Fn() -> bool,
        paid: &mut dyn FnMut(&AuditEvent),
    ) -> Result<super::OwedPayment, AuditError> {
        self.pay_owed_rows(stopping, paid)
    }

    fn with_pending_append(
        &self,
        request: &CreateAuditEvent,
        rows: RowWrite<'_>,
    ) -> Result<super::AuditPendingWrite, AuditError> {
        self.pending_new(&NewEvent::of(request), rows)
    }

    fn export_chain_material(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<super::AuditChainMaterial>, AuditError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let Some(key) = self.peek_realm_hmac_key(realm_id)? else {
            return Ok(None);
        };
        let anchor = self
            .load_head(realm_id, &key)?
            .map_or_else(|| GENESIS_HASH.to_string(), |h| h.anchor);
        Ok(Some(super::AuditChainMaterial {
            chain_key_b64: STANDARD.encode(key),
            anchor,
        }))
    }

    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        events: &mut dyn Iterator<Item = AuditEvent>,
    ) -> Result<super::AuditImportOutcome, AuditError> {
        let mut pending: Option<Vec<AuditEvent>> =
            Some((&mut *events).take(IMPORT_CHUNK).collect());
        if pending.as_ref().is_some_and(Vec::is_empty) {
            return Ok(super::AuditImportOutcome::default());
        }
        let import_lock = Self::realm_lock(&self.import_locks, realm_id);
        let _import = import_lock.lock_unpoisoned();
        let known = self.held_event_ids(realm_id)?;
        let mut outcome = super::AuditImportOutcome::default();
        let mut our_seq = None;
        loop {
            let mut events: Vec<AuditEvent> = match pending.take() {
                Some(first) => first,
                None => (&mut *events).take(IMPORT_CHUNK).collect(),
            };
            let read = events.len();
            if read == 0 {
                break;
            }
            events.retain(|event| !known.contains(&event.id));
            outcome.duplicates += (read - events.len()) as u64;
            if events.is_empty() {
                continue;
            }
            for event in &mut events {
                event.integrity_hash = NOT_CHAINED_YET.to_string();
            }
            let chunk = ImportChunk {
                events,
                restamp: outcome.restamped,
                our_seq,
            };
            let written = self.import_chunk(realm_id, &chunk)?;
            outcome.restamped = written.restamped;
            outcome.imported += chunk.events.len() as u64;
            if our_seq.replace(written.seq).is_none() {
                Self::record_chain_anchor(self.storage.as_ref(), realm_id);
            }
        }
        Ok(outcome)
    }

    fn query(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, AuditError> {
        if let (Some(start), Some(end)) = (query.start_time, query.end_time) {
            if start > end {
                return Err(AuditError::InvalidQuery {
                    reason: "start_time must not be greater than end_time".to_string(),
                });
            }
        }

        let source = EventSource::for_query(query);
        let limit = query.limit.unwrap_or(usize::MAX);
        let mut events = Vec::new();
        if limit == 0 {
            return Ok(events);
        }
        self.visit_matching_ascending(
            query,
            &source,
            query.start_time,
            query.end_time,
            &mut |event| {
                events.push(event);
                if events.len() >= limit {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )?;
        Ok(events)
    }

    fn export_events(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, AuditEvent>,
    ) -> Result<(), AuditError> {
        self.export_by_number(realm_id, visit)
    }

    fn recent(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>, AuditError> {
        if let (Some(start), Some(end)) = (query.start_time, query.end_time) {
            if start > end {
                return Err(AuditError::InvalidQuery {
                    reason: "start_time must not be greater than end_time".to_string(),
                });
            }
        }
        let limit = query.limit.unwrap_or(usize::MAX);
        let mut newest_first: Vec<AuditEvent> = Vec::new();
        if limit == 0 {
            return Ok(newest_first);
        }
        let source = EventSource::for_query(query);
        let top = query.end_time.unwrap_or_else(|| self.clock.now());
        let floor = query.start_time;
        let mut upper = query.end_time;
        for window in RECENT_WINDOWS_MICROS.iter().map(Some).chain([None]) {
            let lower =
                window.map(|width| Timestamp::from_micros(top.as_micros().saturating_sub(*width)));
            let (lower, last) = match (lower, floor) {
                (Some(l), Some(f)) if l <= f => (Some(f), true),
                (None, f) => (f, true),
                (l, _) => (l, false),
            };
            let need = limit - newest_first.len();
            let found = self.newest_in(query, &source, lower, upper, need)?;
            newest_first.extend(found);
            if newest_first.len() >= limit || last {
                break;
            }
            upper = lower;
        }
        Ok(newest_first)
    }

    fn verify_integrity(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<bool, AuditError> {
        let intact = self.chain_is_intact(realm_id, start, end)?;
        if !intact {
            crate::metrics::metrics()
                .audit_integrity_failures_total
                .inc();
        }
        Ok(intact)
    }

    fn get_retention_config(&self, realm_id: &RealmId) -> Result<AuditRetentionConfig, AuditError> {
        let key = keys::retention_config_key();
        let mut config = match self.storage.get(realm_id, &key)? {
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| AuditError::Serialization {
                    reason: e.to_string(),
                })?
            }
            None => AuditRetentionConfig::default(),
        };
        if let Some(days) = self
            .system_retention_days
            .filter(|_| *realm_id == RealmId::system())
        {
            config.retention_days = days;
        }
        Ok(config)
    }

    fn set_retention_config(
        &self,
        realm_id: &RealmId,
        config: &AuditRetentionConfig,
    ) -> Result<(), AuditError> {
        let key = keys::retention_config_key();
        let value = serde_json::to_vec(config).map_err(|e| AuditError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage.put(realm_id, &key, &value)?;
        Ok(())
    }

    fn prune_before(&self, realm_id: &RealmId, cutoff: Timestamp) -> Result<u64, AuditError> {
        self.prune_older_than(realm_id, cutoff)
    }

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, AuditError> {
        Ok(self
            .storage
            .count_prefix(realm_id, &keys::event_scan_prefix(), 0)?)
    }

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, AuditError> {
        self.prune_lowest(realm_id, n)
    }
}

impl EmbeddedAuditEngine {
    fn append_new(&self, new: &NewEvent) -> Result<AuditEvent, AuditError> {
        let _ending = new
            .request
            .action
            .is_a_removal()
            .then(crate::storage::ending_access);
        self.settle(self.pending_new(new, RowWrite::default())?)
    }

    fn pending_new(
        &self,
        new: &NewEvent,
        rows: RowWrite<'_>,
    ) -> Result<super::AuditPendingWrite, AuditError> {
        if self.known_realms_only && !self.realm_is_known(&new.request.realm_id)? {
            return Err(AuditError::UnknownRealm);
        }
        self.append_in_cluster(new, rows)
    }

    fn event_matches_metadata_filters(event: &AuditEvent, query: &AuditQuery) -> bool {
        let field = |name: &str| event.metadata.as_ref().and_then(|m| m.get(name));
        let text = |name: &str| field(name).and_then(serde_json::Value::as_str);
        let names_the_agent = |asked: &str| {
            let chain = field("delegation_chain").and_then(serde_json::Value::as_array);
            let members = chain.into_iter().flatten().filter_map(|m| m.as_str());
            [event.actor.as_str(), event.resource_id.as_str()]
                .into_iter()
                .chain(
                    ["agent_id", "actor", "actor_sub"]
                        .into_iter()
                        .filter_map(text),
                )
                .chain(members)
                .any(|named| bare_agent_id(named) == bare_agent_id(asked))
        };
        query.agent_id.as_deref().is_none_or(names_the_agent)
            && query
                .tool
                .as_deref()
                .is_none_or(|t| text("tool") == Some(t))
    }

    fn event_matches(event: &AuditEvent, query: &AuditQuery, source: &EventSource) -> bool {
        if query
            .start_time
            .is_some_and(|start| event.timestamp < start)
        {
            return false;
        }
        if query.end_time.is_some_and(|end| event.timestamp >= end) {
            return false;
        }
        if matches!(source, EventSource::ActorIndex(_))
            && query.action.as_ref().is_some_and(|a| *a != event.action)
        {
            return false;
        }
        Self::event_matches_metadata_filters(event, query)
    }

    fn visit_matching_ascending(
        &self,
        query: &AuditQuery,
        source: &EventSource,
        lower: Option<Timestamp>,
        upper: Option<Timestamp>,
        visit: &mut dyn FnMut(AuditEvent) -> ControlFlow<()>,
    ) -> Result<(), AuditError> {
        let (mut start, end) = source.bounds(lower, upper);
        if start > end {
            return Ok(());
        }
        let realm_id = &query.realm_id;
        if matches!(source, EventSource::Primary) {
            let mut failure = None;
            self.storage
                .visit_entries(
                    realm_id,
                    &start,
                    &end,
                    &mut |_key, value| match decode_event(value) {
                        Ok(event) if Self::event_matches(&event, query, source) => visit(event),
                        Ok(_) => ControlFlow::Continue(()),
                        Err(e) => {
                            failure = Some(e);
                            ControlFlow::Break(())
                        }
                    },
                )?;
            return failure.map_or(Ok(()), Err);
        }
        let mut chunk_size = INDEX_CHUNK_FIRST;
        loop {
            let chunk =
                Self::index_chunk(self.storage.as_ref(), realm_id, &start, &end, chunk_size)?;
            for entry in &chunk {
                let Some(value) = self.storage.get(realm_id, &entry.value)? else {
                    continue;
                };
                let event = decode_event(&value)?;
                if Self::event_matches(&event, query, source) && visit(event).is_break() {
                    return Ok(());
                }
            }
            let Some(last) = chunk.last() else {
                return Ok(());
            };
            if chunk.len() < chunk_size {
                return Ok(());
            }
            start.clone_from(&last.key);
            start.push(0);
            chunk_size = (chunk_size * 2).min(INDEX_CHUNK_MAX);
        }
    }

    fn index_chunk(
        storage: &dyn StorageEngine,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        size: usize,
    ) -> Result<Vec<ScanEntry>, AuditError> {
        let mut chunk = Vec::new();
        storage.visit_entries(realm_id, start, end, &mut |key, value| {
            chunk.push(ScanEntry {
                key: key.to_vec(),
                value: value.to_vec(),
            });
            if chunk.len() >= size {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })?;
        Ok(chunk)
    }

    fn newest_in(
        &self,
        query: &AuditQuery,
        source: &EventSource,
        lower: Option<Timestamp>,
        upper: Option<Timestamp>,
        need: usize,
    ) -> Result<Vec<AuditEvent>, AuditError> {
        let (start, end) = source.bounds(lower, upper);
        if start > end || need == 0 {
            return Ok(Vec::new());
        }
        let realm_id = &query.realm_id;
        if matches!(source, EventSource::Primary) {
            let mut tail: std::collections::VecDeque<AuditEvent> =
                std::collections::VecDeque::new();
            self.visit_matching_ascending(query, source, lower, upper, &mut |event| {
                if tail.len() == need {
                    tail.pop_front();
                }
                tail.push_back(event);
                ControlFlow::Continue(())
            })?;
            return Ok(tail.into_iter().rev().collect());
        }
        let mut event_keys = Vec::new();
        self.storage
            .visit_entries(realm_id, &start, &end, &mut |_key, value| {
                event_keys.push(value.to_vec());
                ControlFlow::Continue(())
            })?;
        let mut found = Vec::new();
        for event_key in event_keys.iter().rev() {
            let Some(value) = self.storage.get(realm_id, event_key)? else {
                continue;
            };
            let event = decode_event(&value)?;
            if Self::event_matches(&event, query, source) {
                found.push(event);
                if found.len() >= need {
                    break;
                }
            }
        }
        Ok(found)
    }

    pub fn encode_for_test(event: &AuditEvent) -> Result<Vec<u8>, AuditError> {
        encode_event(event)
    }

    pub fn decode_for_test(bytes: &[u8]) -> Result<AuditEvent, AuditError> {
        decode_event(bytes)
    }
}

fn integrity_tag_matches(stored: &str, expected: &str) -> bool {
    crate::core::ct_eq_secret_str(stored, expected)
}

const RESTORE_MARKER: &str = "backup_restore";

fn restore_marked_metadata(
    metadata: Option<&serde_json::Value>,
    original_timestamp: Timestamp,
) -> serde_json::Value {
    let marker = serde_json::json!({ "original_timestamp": original_timestamp });
    match metadata {
        Some(serde_json::Value::Object(map)) => {
            let mut map = map.clone();
            map.insert(RESTORE_MARKER.to_string(), marker);
            serde_json::Value::Object(map)
        }
        None | Some(serde_json::Value::Null) => serde_json::json!({ RESTORE_MARKER: marker }),
        Some(other) => serde_json::json!({ RESTORE_MARKER: marker, "original_metadata": other }),
    }
}

pub fn first_broken_link(events: &[AuditEvent], key: &[u8], anchor: &str) -> Option<usize> {
    let mut verifier = ChainVerifier::new(key, anchor);
    events.iter().position(|event| !verifier.check(event))
}

pub struct ChainVerifier {
    key: Zeroizing<Vec<u8>>,
    prev: String,
}

impl ChainVerifier {
    pub fn new(key: &[u8], anchor: &str) -> Self {
        Self {
            key: Zeroizing::new(key.to_vec()),
            prev: anchor.to_string(),
        }
    }

    pub(super) fn go_on_after(&mut self, event: &AuditEvent) {
        self.prev.clone_from(&event.integrity_hash);
    }

    pub fn check(&mut self, event: &AuditEvent) -> bool {
        if !integrity_tag_matches(
            &event.integrity_hash,
            &EmbeddedAuditEngine::compute_hmac_hash(&self.key, &self.prev, event),
        ) {
            return false;
        }
        self.prev.clone_from(&event.integrity_hash);
        true
    }
}

fn bare_agent_id(named: &str) -> &str {
    let named = named.strip_prefix("agent:").unwrap_or(named);
    let bare = ["agt_", "client_"]
        .iter()
        .find_map(|p| named.strip_prefix(p));
    bare.unwrap_or(named)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = u8::try_from(char::from(bytes[i]).to_digit(16)?).ok()?;
        let lo = u8::try_from(char::from(bytes[i + 1]).to_digit(16)?).ok()?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod panic_tests;

#[cfg(test)]
mod property_tests;

#[cfg(test)]
mod import_concurrency_tests;

#[cfg(test)]
mod chain_order_tests;

#[cfg(test)]
mod prune_lock_tests;
#[cfg(test)]
mod shared_store_tests;

#[cfg(test)]
mod bounded_read_tests;

#[cfg(test)]
mod write_limit_tests;
