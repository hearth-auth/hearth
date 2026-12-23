use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use ring::hmac;
use ring::rand::SecureRandom as _;
use zeroize::Zeroizing;

use crate::codec;
use crate::core::{AuditEventId, Clock, RealmId, Timestamp};
use crate::storage::{ScanEntry, StorageEngine};

use super::error::AuditError;
use super::keys;
use super::types::{AuditAction, AuditEvent, AuditQuery, AuditRetentionConfig, CreateAuditEvent};
use super::AuditEngine;

mod import_stream;

use import_stream::{ImportRun, WrittenChunk};

const GENESIS_HASH: &str = "genesis";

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
    #[serde(skip)]
    newest: Option<Timestamp>,
    #[serde(skip)]
    clock_is_behind: bool,
}

pub(crate) const IMPORT_CHUNK: usize = 512;

const PRUNE_BATCH: usize = 10_000;

pub struct EmbeddedAuditEngine {
    storage: Arc<dyn StorageEngine>,
    clock: Arc<dyn Clock>,
    chain_locks: Mutex<HashMap<RealmId, Arc<Mutex<Option<ChainHead>>>>>,
    import_locks: Mutex<HashMap<RealmId, Arc<Mutex<()>>>>,
    kek: Option<[u8; 32]>,
    hmac_key_cache: Mutex<HashMap<RealmId, [u8; 32]>>,
    known_realms_only: bool,
}

impl EmbeddedAuditEngine {
    pub fn new(storage: Arc<dyn StorageEngine>, clock: Arc<dyn Clock>) -> Self {
        Self {
            storage,
            clock,
            chain_locks: Mutex::new(HashMap::new()),
            import_locks: Mutex::new(HashMap::new()),
            kek: None,
            hmac_key_cache: Mutex::new(HashMap::new()),
            known_realms_only: false,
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

    fn realm_is_known(&self, realm_id: &RealmId) -> Result<bool, AuditError> {
        let system = RealmId::system();
        if *realm_id == system
            || self
                .chain_locks
                .lock()
                .expect("chain_locks mutex poisoned")
                .contains_key(realm_id)
        {
            return Ok(true);
        }
        Ok(self
            .storage
            .get(&system, &crate::core::encode_realm_id(realm_id))?
            .is_some())
    }

    fn get_realm_hmac_key(&self, realm_id: &RealmId) -> Result<[u8; 32], AuditError> {
        {
            let cache = self.hmac_key_cache.lock().expect("hmac_key_cache poisoned");
            if let Some(k) = cache.get(realm_id) {
                return Ok(*k);
            }
        }

        let storage_key = keys::audit_hmac_key();
        let key_bytes: [u8; 32] = if let Some(raw) = self.storage.get(realm_id, &storage_key)? {
            let plaintext = crate::storage::kek::unwrap_key_strict(&raw, self.kek.as_ref())
                .map_err(|e| AuditError::Serialization {
                    reason: format!("audit HMAC key unwrap failed: {e}"),
                })?;
            if plaintext.len() != 32 {
                return Err(AuditError::Serialization {
                    reason: format!(
                        "audit HMAC key has wrong length: {} (expected 32)",
                        plaintext.len()
                    ),
                });
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&plaintext);
            arr
        } else {
            let rng = ring::rand::SystemRandom::new();
            let mut key = [0u8; 32];
            rng.fill(&mut key).map_err(|_| AuditError::Serialization {
                reason: "failed to generate audit HMAC key".into(),
            })?;
            let wrapped = crate::storage::kek::wrap_key(&key, self.kek.as_ref()).map_err(|e| {
                AuditError::Serialization {
                    reason: format!("audit HMAC key wrap failed: {e}"),
                }
            })?;
            self.storage.put(realm_id, &storage_key, &wrapped)?;
            key
        };

        let mut cache = self.hmac_key_cache.lock().expect("hmac_key_cache poisoned");
        cache.insert(realm_id.clone(), key_bytes);
        Ok(key_bytes)
    }

    fn peek_realm_hmac_key(&self, realm_id: &RealmId) -> Result<Option<[u8; 32]>, AuditError> {
        {
            let cache = self.hmac_key_cache.lock().expect("hmac_key_cache poisoned");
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
        let mut cache = self.hmac_key_cache.lock().expect("hmac_key_cache poisoned");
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
        let lock = self
            .chain_locks
            .lock()
            .expect("chain_locks mutex poisoned")
            .contains_key(realm_id);
        let key = self
            .hmac_key_cache
            .lock()
            .expect("hmac_key_cache poisoned")
            .contains_key(realm_id);
        lock || key
    }

    fn realm_chain_lock(&self, realm_id: &RealmId) -> Arc<Mutex<Option<ChainHead>>> {
        let mut map = self.chain_locks.lock().expect("chain_locks mutex poisoned");
        if let Some(lock) = map.get(realm_id) {
            Arc::clone(lock)
        } else {
            let lock = Arc::new(Mutex::new(None));
            map.insert(realm_id.clone(), Arc::clone(&lock));
            lock
        }
    }

    fn realm_import_lock(&self, realm_id: &RealmId) -> Arc<Mutex<()>> {
        let mut map = self
            .import_locks
            .lock()
            .expect("import_locks mutex poisoned");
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
            newest: None,
            clock_is_behind: false,
        }
    }

    fn next_event_time(
        &self,
        realm_id: &RealmId,
        head: &mut ChainHead,
    ) -> Result<Timestamp, AuditError> {
        let now = self.clock.now();
        let newest = match head.newest {
            Some(newest) => newest,
            None => self.newest_from(realm_id, now)?.unwrap_or(now),
        };
        let behind = now < newest;
        if behind && !head.clock_is_behind {
            tracing::warn!(
                realm = %realm_id,
                clock_micros = now.as_micros(),
                newest_event_micros = newest.as_micros(),
                "the clock is behind the newest audit event; new events carry the time of \
                 that event until the clock passes it"
            );
        }
        head.clock_is_behind = behind;
        let timestamp = now.max(newest);
        head.newest = Some(timestamp);
        Ok(timestamp)
    }

    fn newest_from(
        &self,
        realm_id: &RealmId,
        from: Timestamp,
    ) -> Result<Option<Timestamp>, AuditError> {
        let end = keys::prefix_end(&keys::event_scan_prefix());
        let later = self
            .storage
            .scan_keys(realm_id, &keys::event_scan_start(from), &end)?;
        let Some(key) = later.last() else {
            return Ok(None);
        };
        match self.storage.get(realm_id, key)? {
            Some(value) => Ok(Some(decode_event(&value)?.timestamp)),
            None => Ok(None),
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
        let key = keys::chain_head_key();
        match self.storage.get(realm_id, &key)? {
            Some(bytes) => {
                let head: ChainHead =
                    serde_json::from_slice(&bytes).map_err(|e| AuditError::Serialization {
                        reason: e.to_string(),
                    })?;
                let input =
                    Self::head_mac_input(&head.anchor, &head.last_hash, head.seq, head.count);
                let stored_tag =
                    hex_decode(&head.mac).ok_or_else(|| AuditError::IntegrityViolation {
                        reason: "audit chain head MAC is not valid hex".to_string(),
                    })?;
                let key = hmac::Key::new(hmac::HMAC_SHA256, hmac_key);
                if hmac::verify(&key, input.as_bytes(), &stored_tag).is_err() {
                    return Err(AuditError::IntegrityViolation {
                        reason: "audit chain head MAC mismatch".to_string(),
                    });
                }
                Ok(Some(head))
            }
            None => Ok(None),
        }
    }

    fn chain_holds(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<bool, AuditError> {
        let scan_start = match start {
            Some(ts) => keys::event_scan_start(ts),
            None => keys::event_scan_prefix(),
        };
        let scan_end = match end {
            Some(ts) => keys::event_scan_end(ts),
            None => keys::prefix_end(&keys::event_scan_prefix()),
        };

        let entries = self.storage.scan(realm_id, &scan_start, &scan_end)?;

        let Some(hmac_key) = self.peek_realm_hmac_key(realm_id)? else {
            if entries.is_empty() && !self.chain_was_established(realm_id)? {
                return Ok(true);
            }
            return Ok(false);
        };

        let head = match self.load_head(realm_id, &hmac_key) {
            Ok(h) => h,
            Err(AuditError::IntegrityViolation { .. }) => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        if head.is_none() && (!entries.is_empty() || self.chain_was_established(realm_id)?) {
            return Ok(false);
        }

        let full_range = start.is_none() && end.is_none();

        let mut prev_hash = if start.is_none() {
            head.as_ref()
                .map_or_else(|| GENESIS_HASH.to_string(), |h| h.anchor.clone())
        } else {
            let all_start = keys::event_scan_prefix();
            let all_entries = self.storage.scan(realm_id, &all_start, &scan_start)?;
            if let Some(last) = all_entries.last() {
                if let Ok(ev) = decode_event(&last.value) {
                    ev.integrity_hash
                } else {
                    return Ok(false);
                }
            } else {
                GENESIS_HASH.to_string()
            }
        };

        let mut count: u64 = 0;
        for entry in entries {
            let Ok(event) = decode_event(&entry.value) else {
                return Ok(false);
            };

            let expected_hash = Self::compute_hmac_hash(&hmac_key, &prev_hash, &event);
            if !integrity_tag_matches(&event.integrity_hash, &expected_hash) {
                return Ok(false);
            }
            prev_hash = event.integrity_hash;
            count += 1;
        }

        if full_range {
            if let Some(head) = head {
                if count != head.count || !integrity_tag_matches(&prev_hash, &head.last_hash) {
                    return Ok(false);
                }
            }
        }

        Ok(true)
    }

    fn load_or_init_head(
        &self,
        realm_id: &RealmId,
        hmac_key: &[u8],
    ) -> Result<ChainHead, AuditError> {
        if let Some(head) = self.load_head(realm_id, hmac_key)? {
            return Ok(head);
        }

        let prefix = keys::event_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self.storage.scan(realm_id, &prefix, &end)?;
        let count = entries.len() as u64;
        let last_hash = if let Some(last) = entries.last() {
            decode_event(&last.value)?.integrity_hash
        } else {
            GENESIS_HASH.to_string()
        };
        Ok(Self::signed_head(
            hmac_key,
            GENESIS_HASH.to_string(),
            last_hash,
            count,
            count,
        ))
    }

    fn held_event_ids(
        &self,
        realm_id: &RealmId,
    ) -> Result<(std::collections::HashSet<AuditEventId>, Option<Timestamp>), AuditError> {
        let prefix = keys::event_scan_prefix();
        let mut known = std::collections::HashSet::new();
        let mut newest: Option<Timestamp> = None;
        let mut failure = None;
        self.storage.visit_entries(
            realm_id,
            &prefix,
            &keys::prefix_end(&prefix),
            &mut |_, value| match decode_event(value) {
                Ok(event) => {
                    newest = newest.max(Some(event.timestamp));
                    known.insert(event.id);
                    ControlFlow::Continue(())
                }
                Err(e) => {
                    failure = Some(e);
                    ControlFlow::Break(())
                }
            },
        )?;
        failure.map_or(Ok((known, newest)), Err)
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
        let new_head = ChainHead {
            newest: head.newest,
            clock_is_behind: head.clock_is_behind,
            ..Self::signed_head(hmac_key, anchor, last_hash, head.seq, new_count)
        };
        Ok((new_head, delete_keys, deleted))
    }

    fn prune_batch(&self, realm_id: &RealmId, end: &[u8], max: usize) -> Result<u64, AuditError> {
        let chain_lock = self.realm_chain_lock(realm_id);
        let mut cached = chain_lock.lock().expect("realm chain lock poisoned");

        let mut entries: Vec<ScanEntry> = Vec::new();
        self.storage.visit_entries(
            realm_id,
            &keys::event_scan_prefix(),
            end,
            &mut |key, value| {
                entries.push(ScanEntry {
                    key: key.to_vec(),
                    value: value.to_vec(),
                });
                if entries.len() < max {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            },
        )?;
        if entries.is_empty() {
            return Ok(0);
        }

        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        let head = match cached.as_ref() {
            Some(h) => h.clone(),
            None => self.load_or_init_head(realm_id, &hmac_key)?,
        };

        let (new_head, delete_keys, deleted) = Self::plan_prune(&hmac_key, &head, entries.iter())?;
        let head_value = Self::head_bytes(&new_head)?;

        let handle = self.storage.enqueue_write_batch(
            realm_id,
            &[(keys::chain_head_key(), head_value)],
            &delete_keys,
        )?;
        *cached = Some(new_head);
        drop(cached);

        if let Err(e) = self.storage.await_batch_durable(handle) {
            *chain_lock.lock().expect("realm chain lock poisoned") = None;
            return Err(AuditError::from(e));
        }
        Ok(deleted)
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
        Some(Arc::new(Self {
            kek: self.kek,
            known_realms_only: self.known_realms_only,
            ..Self::new(storage, Arc::clone(&self.clock))
        }))
    }

    fn on_replicated_row(&self, realm_id: &RealmId, key: &[u8]) {
        if key != keys::chain_head_key() {
            return;
        }
        let Ok(map) = self.chain_locks.lock() else {
            return;
        };
        let Some(lock) = map.get(realm_id).map(Arc::clone) else {
            return;
        };
        drop(map);
        if let Ok(mut cached) = lock.try_lock() {
            *cached = None;
        }
        drop(lock);
    }

    fn on_replicated_snapshot(&self) {
        let Ok(map) = self.chain_locks.lock() else {
            return;
        };
        let locks: Vec<Arc<Mutex<Option<ChainHead>>>> = map.values().map(Arc::clone).collect();
        drop(map);
        for lock in locks {
            if let Ok(mut cached) = lock.try_lock() {
                *cached = None;
            }
        }
    }

    fn forget_realm(&self, realm_id: &RealmId) {
        if let Ok(mut map) = self.chain_locks.lock() {
            map.remove(realm_id);
        }
        if let Ok(mut cache) = self.hmac_key_cache.lock() {
            if let Some(mut key) = cache.remove(realm_id) {
                zeroize::Zeroize::zeroize(&mut key);
            }
        }
    }

    fn append(&self, request: &CreateAuditEvent) -> Result<AuditEvent, AuditError> {
        let storage = Arc::clone(&self.storage);
        let realm_id = request.realm_id.clone();
        let pending = self.with_pending_append(
            request,
            Box::new(move |audit_kvs| storage.enqueue_audit_batch(&realm_id, audit_kvs)),
        )?;

        let durable_result = self.storage.await_batch_durable(pending.handle);
        if durable_result.is_err() {
            (pending.on_failure)();
        } else {
            (pending.on_success)();
        }
        durable_result?;

        Ok(pending.event)
    }

    fn with_pending_append(
        &self,
        request: &CreateAuditEvent,
        enqueue_fn: super::AuditEnqueueFn<'_>,
    ) -> Result<super::AuditPendingWrite, AuditError> {
        if self.known_realms_only && !self.realm_is_known(&request.realm_id)? {
            return Err(AuditError::UnknownRealm);
        }

        let chain_lock = self.realm_chain_lock(&request.realm_id);
        let chain_lock_for_rollback = Arc::clone(&chain_lock);

        let (event, durable_handle) = {
            let mut cached = chain_lock.lock().expect("realm chain lock poisoned");

            let hmac_key = self.get_realm_hmac_key(&request.realm_id)?;

            let mut head = match cached.as_ref() {
                Some(h) => h.clone(),
                None => self.load_or_init_head(&request.realm_id, &hmac_key)?,
            };
            let prev_hash = head.last_hash.clone();
            let seq = head.seq + 1;

            let event_id = AuditEventId::generate();
            let timestamp = self.next_event_time(&request.realm_id, &mut head)?;

            let mut event = AuditEvent {
                id: event_id,
                realm_id: request.realm_id.clone(),
                actor: request.actor.clone(),
                action: request.action.clone(),
                resource_type: request.resource_type.clone(),
                resource_id: request.resource_id.clone(),
                timestamp,
                metadata: request
                    .metadata
                    .clone()
                    .map(crate::audit::AuditMetadata::into_json),
                integrity_hash: String::new(),
            };

            event.integrity_hash = Self::compute_hmac_hash(&hmac_key, &prev_hash, &event);

            let value = encode_event(&event)?;

            let primary_key = keys::encode_event_key(timestamp, seq, &event.id);
            let actor_key = keys::encode_actor_index(&request.actor, timestamp, &event.id);
            let action_key =
                keys::encode_action_index(request.action.as_str(), timestamp, &event.id);

            let new_head = ChainHead {
                newest: head.newest,
                clock_is_behind: head.clock_is_behind,
                ..Self::signed_head(
                    &hmac_key,
                    head.anchor.clone(),
                    event.integrity_hash.clone(),
                    seq,
                    head.count + 1,
                )
            };
            let head_value = Self::head_bytes(&new_head)?;

            *cached = Some(new_head);

            let audit_kvs = [
                (primary_key.clone(), value),
                (actor_key, primary_key.clone()),
                (action_key, primary_key),
                (keys::chain_head_key(), head_value),
            ];

            let durable_handle = match enqueue_fn(&audit_kvs) {
                Ok(h) => h,
                Err(e) => {
                    *cached = None;
                    return Err(AuditError::from(e));
                }
            };

            (event, durable_handle)
        };

        let on_failure: Box<dyn FnOnce() + Send> = Box::new(move || {
            let mut c = chain_lock_for_rollback
                .lock()
                .expect("realm chain lock poisoned");
            *c = None;
        });

        let anchor_storage = Arc::clone(&self.storage);
        let anchor_realm_id = request.realm_id.clone();
        let on_success: Box<dyn FnOnce() + Send> = Box::new(move || {
            Self::record_chain_anchor(anchor_storage.as_ref(), &anchor_realm_id);
        });

        Ok(super::AuditPendingWrite {
            event,
            handle: durable_handle,
            on_failure,
            on_success,
        })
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
        plan: &super::AuditImportPlan,
        events: &mut dyn Iterator<Item = AuditEvent>,
    ) -> Result<super::AuditImportOutcome, AuditError> {
        let mut pending: Option<Vec<AuditEvent>> =
            Some((&mut *events).take(IMPORT_CHUNK).collect());
        if pending.as_ref().is_some_and(Vec::is_empty) {
            return Ok(super::AuditImportOutcome::default());
        }
        let import_lock = self.realm_import_lock(realm_id);
        let _import = import_lock.lock().expect("realm import lock poisoned");
        let hmac_key = self.get_realm_hmac_key(realm_id)?;

        let (known, newest) = self.held_event_ids(realm_id)?;

        let now = self.clock.now();
        let chain_lock = self.realm_chain_lock(realm_id);
        let mut run = ImportRun {
            engine: self,
            realm_id,
            hmac_key: &hmac_key,
            known: &known,
            chain_lock: &chain_lock,
            now,
            restamp: !plan.ascending() || plan.newest().is_some_and(|n| n > now),
            stamp: newest.map_or(now, |n| n.max(now)),
            last_written: None,
            newest_written: None,
            our_seq: None,
            batch: Vec::with_capacity(IMPORT_CHUNK * 3 + 1),
            outcome: super::AuditImportOutcome::default(),
        };
        let mut anchored = false;
        loop {
            let chunk = if let Some(chunk) = pending.take() {
                chunk
            } else {
                let chunk: Vec<AuditEvent> = (&mut *events).take(IMPORT_CHUNK).collect();
                if chunk.is_empty() {
                    break;
                }
                chunk
            };
            let Some(WrittenChunk {
                head,
                written,
                handle,
            }) = run.write_chunk(&chunk)?
            else {
                continue;
            };
            if let Err(e) = self.storage.await_batch_durable(handle) {
                *chain_lock.lock().expect("realm chain lock poisoned") = None;
                return Err(AuditError::from(e));
            }
            run.our_seq = Some(head.seq);
            run.outcome.imported += written;
            if !anchored {
                Self::record_chain_anchor(self.storage.as_ref(), realm_id);
                anchored = true;
            }
        }
        run.outcome.restamped = run.restamp;
        Ok(run.outcome)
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
        let query = AuditQuery::for_realm(realm_id.clone());
        let source = EventSource::for_query(&query);
        self.visit_matching_ascending(&query, &source, None, None, visit)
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
        if self.chain_holds(realm_id, start, end)? {
            return Ok(true);
        }
        let chain_lock = self.realm_chain_lock(realm_id);
        let _no_write_overlaps = chain_lock.lock().expect("realm chain lock poisoned");
        let holds = self.chain_holds(realm_id, start, end)?;
        if !holds {
            crate::metrics::metrics()
                .audit_integrity_failures_total
                .inc();
        }
        Ok(holds)
    }

    fn get_retention_config(&self, realm_id: &RealmId) -> Result<AuditRetentionConfig, AuditError> {
        let key = keys::retention_config_key();
        match self.storage.get(realm_id, &key)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            }),
            None => Ok(AuditRetentionConfig::default()),
        }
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
        let end = keys::event_scan_end(cutoff);
        let mut deleted: u64 = 0;
        loop {
            let batch = self.prune_batch(realm_id, &end, PRUNE_BATCH)?;
            deleted += batch;
            if batch < PRUNE_BATCH as u64 {
                return Ok(deleted);
            }
        }
    }

    fn count_events(&self, realm_id: &RealmId) -> Result<u64, AuditError> {
        Ok(self
            .storage
            .count_prefix(realm_id, &keys::event_scan_prefix(), 0)?)
    }

    fn prune_oldest(&self, realm_id: &RealmId, n: u64) -> Result<u64, AuditError> {
        let end = keys::prefix_end(&keys::event_scan_prefix());
        let mut deleted: u64 = 0;
        while deleted < n {
            let want = usize::try_from(n - deleted).map_or(PRUNE_BATCH, |r| r.min(PRUNE_BATCH));
            let batch = self.prune_batch(realm_id, &end, want)?;
            deleted += batch;
            if batch < want as u64 {
                break;
            }
        }
        Ok(deleted)
    }
}

impl EmbeddedAuditEngine {
    fn event_matches_metadata_filters(event: &AuditEvent, query: &AuditQuery) -> bool {
        if let Some(ref agent_id) = query.agent_id {
            let found = event
                .metadata
                .as_ref()
                .and_then(|m| m.get("agent_id"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == agent_id);
            if !found {
                return false;
            }
        }
        if let Some(ref tool) = query.tool {
            let found = event
                .metadata
                .as_ref()
                .and_then(|m| m.get("tool"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == tool);
            if !found {
                return false;
            }
        }
        true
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
mod property_tests;

#[cfg(test)]
mod import_concurrency_tests;

#[cfg(test)]
mod prune_lock_tests;

#[cfg(test)]
mod chain_order_tests;

#[cfg(test)]
mod bounded_read_tests;

#[cfg(test)]
mod write_limit_tests;
