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
            .map(|m| serde_json::to_vec(m))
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
        let system = crate::identity::keys::system_realm_id();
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
            .get(&system, &crate::identity::keys::encode_realm_id(realm_id))?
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
        let key_bytes: [u8; 32] = match self.storage.get(realm_id, &storage_key)? {
            Some(raw) => {
                let plaintext =
                    crate::identity::key_encryption::unwrap_key_strict(&raw, self.kek.as_ref())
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
            }
            None => {
                let rng = ring::rand::SystemRandom::new();
                let mut key = [0u8; 32];
                rng.fill(&mut key).map_err(|_| AuditError::Serialization {
                    reason: "failed to generate audit HMAC key".into(),
                })?;
                let wrapped = crate::identity::key_encryption::wrap_key(&key, self.kek.as_ref())
                    .map_err(|e| AuditError::Serialization {
                        reason: format!("audit HMAC key wrap failed: {e}"),
                    })?;
                self.storage.put(realm_id, &storage_key, &wrapped)?;
                key
            }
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
        let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, self.kek.as_ref())
            .map_err(|e| AuditError::Serialization {
                reason: format!("audit HMAC key unwrap failed: {e}"),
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
        &self,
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

        let (new_head, delete_keys, deleted) = self.plan_prune(&hmac_key, &head, entries.iter())?;
        let head_value = Self::head_bytes(&new_head)?;

        self.storage.write_batch(
            realm_id,
            &[(keys::chain_head_key(), head_value)],
            &delete_keys,
        )?;

        *cached = Some(new_head);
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

            let head = match cached.as_ref() {
                Some(h) => h.clone(),
                None => self.load_or_init_head(&request.realm_id, &hmac_key)?,
            };
            let prev_hash = head.last_hash.clone();
            let seq = head.seq + 1;

            let event_id = AuditEventId::generate();
            let timestamp = self.clock.now();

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

            let new_head = Self::signed_head(
                &hmac_key,
                head.anchor.clone(),
                event.integrity_hash.clone(),
                seq,
                head.count + 1,
            );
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

    #[allow(clippy::too_many_lines)]
    fn import_event_stream(
        &self,
        realm_id: &RealmId,
        plan: &super::AuditImportPlan,
        events: &mut dyn Iterator<Item = AuditEvent>,
    ) -> Result<super::AuditImportOutcome, AuditError> {
        let mut outcome = super::AuditImportOutcome::default();
        let mut pending: Option<Vec<AuditEvent>> =
            Some((&mut *events).take(IMPORT_CHUNK).collect());
        if pending.as_ref().is_some_and(Vec::is_empty) {
            return Ok(outcome);
        }
        let import_lock = self.realm_import_lock(realm_id);
        let _import = import_lock.lock().expect("realm import lock poisoned");
        let hmac_key = self.get_realm_hmac_key(realm_id)?;

        let (known, newest) = self.held_event_ids(realm_id)?;

        let now = self.clock.now();
        let mut restamp = !plan.ascending() || plan.newest().is_some_and(|n| n > now);
        let mut stamp = newest.map_or(now, |n| n.max(now));
        let mut last_written: Option<Timestamp> = None;
        let mut newest_written: Option<Timestamp> = None;

        let chain_lock = self.realm_chain_lock(realm_id);
        let mut batch: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(IMPORT_CHUNK * 3 + 1);
        let mut our_seq: Option<u64> = None;
        let mut anchored = false;
        loop {
            let chunk = match pending.take() {
                Some(chunk) => chunk,
                None => {
                    let chunk: Vec<AuditEvent> = (&mut *events).take(IMPORT_CHUNK).collect();
                    if chunk.is_empty() {
                        break;
                    }
                    chunk
                }
            };
            let (head, written, handle) = {
                let mut cached = chain_lock.lock().expect("realm chain lock poisoned");
                let mut head = match cached.as_ref() {
                    Some(h) => h.clone(),
                    None => self.load_or_init_head(realm_id, &hmac_key)?,
                };
                let interleaved = match our_seq {
                    None => head.count > 0,
                    Some(seq) => head.seq != seq,
                };
                if interleaved {
                    restamp = true;
                    stamp = stamp.max(self.clock.now());
                }
                let mut written = 0u64;
                for source in &chunk {
                    if known.contains(&source.id) {
                        outcome.duplicates += 1;
                        continue;
                    }
                    if !restamp
                        && (source.timestamp > now
                            || last_written.is_some_and(|last| source.timestamp < last))
                    {
                        tracing::warn!(
                            realm = %realm_id,
                            "audit import: the events do not match their plan; stamping the \
                             rest with the import time"
                        );
                        restamp = true;
                        stamp = stamp.max(newest_written.unwrap_or(stamp));
                    }
                    let timestamp = if restamp { stamp } else { source.timestamp };
                    last_written = Some(timestamp);
                    newest_written = newest_written.max(Some(timestamp));
                    let mut event = AuditEvent {
                        id: source.id.clone(),
                        realm_id: realm_id.clone(),
                        actor: source.actor.clone(),
                        action: source.action.clone(),
                        resource_type: source.resource_type.clone(),
                        resource_id: source.resource_id.clone(),
                        timestamp,
                        metadata: Some(restore_marked_metadata(
                            source.metadata.as_ref(),
                            source.timestamp,
                        )),
                        integrity_hash: String::new(),
                    };
                    event.integrity_hash =
                        Self::compute_hmac_hash(&hmac_key, &head.last_hash, &event);
                    let seq = head.seq + 1;
                    let primary_key = keys::encode_event_key(event.timestamp, seq, &event.id);
                    batch.push((primary_key.clone(), encode_event(&event)?));
                    batch.push((
                        keys::encode_actor_index(&event.actor, event.timestamp, &event.id),
                        primary_key.clone(),
                    ));
                    batch.push((
                        keys::encode_action_index(
                            event.action.as_str(),
                            event.timestamp,
                            &event.id,
                        ),
                        primary_key,
                    ));
                    head = Self::signed_head(
                        &hmac_key,
                        head.anchor.clone(),
                        event.integrity_hash,
                        seq,
                        head.count + 1,
                    );
                    written += 1;
                }
                if written == 0 {
                    continue;
                }
                batch.push((keys::chain_head_key(), Self::head_bytes(&head)?));
                let enqueued = self.storage.enqueue_batch(realm_id, &batch);
                batch.clear();
                let handle = match enqueued {
                    Ok(h) => h,
                    Err(e) => {
                        *cached = None;
                        return Err(AuditError::from(e));
                    }
                };
                *cached = Some(head.clone());
                (head, written, handle)
            };
            if let Err(e) = self.storage.await_batch_durable(handle) {
                *chain_lock.lock().expect("realm chain lock poisoned") = None;
                return Err(AuditError::from(e));
            }
            our_seq = Some(head.seq);
            outcome.imported += written;
            if !anchored {
                Self::record_chain_anchor(self.storage.as_ref(), realm_id);
                anchored = true;
            }
        }
        outcome.restamped = restamp;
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
        let mut upper = top;
        for window in RECENT_WINDOWS_MICROS.iter().map(Some).chain([None]) {
            let lower =
                window.map(|width| Timestamp::from_micros(top.as_micros().saturating_sub(*width)));
            let (lower, last) = match (lower, floor) {
                (Some(l), Some(f)) if l <= f => (Some(f), true),
                (None, f) => (f, true),
                (l, _) => (l, false),
            };
            let need = limit - newest_first.len();
            let found = self.newest_in(query, &source, lower, Some(upper), need)?;
            newest_first.extend(found);
            if newest_first.len() >= limit || last {
                break;
            }
            if let Some(l) = lower {
                upper = l;
            }
        }
        Ok(newest_first)
    }

    fn verify_integrity(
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
            crate::metrics::metrics()
                .audit_integrity_failures_total
                .inc();
            return Ok(false);
        };

        let head = match self.load_head(realm_id, &hmac_key) {
            Ok(h) => h,
            Err(AuditError::IntegrityViolation { .. }) => {
                crate::metrics::metrics()
                    .audit_integrity_failures_total
                    .inc();
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        if head.is_none() && (!entries.is_empty() || self.chain_was_established(realm_id)?) {
            crate::metrics::metrics()
                .audit_integrity_failures_total
                .inc();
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
                match decode_event(&last.value) {
                    Ok(ev) => ev.integrity_hash,
                    Err(_) => {
                        crate::metrics::metrics()
                            .audit_integrity_failures_total
                            .inc();
                        return Ok(false);
                    }
                }
            } else {
                GENESIS_HASH.to_string()
            }
        };

        let mut count: u64 = 0;
        for entry in entries {
            let event = match decode_event(&entry.value) {
                Ok(ev) => ev,
                Err(_) => {
                    crate::metrics::metrics()
                        .audit_integrity_failures_total
                        .inc();
                    return Ok(false);
                }
            };

            let expected_hash = Self::compute_hmac_hash(&hmac_key, &prev_hash, &event);
            if !integrity_tag_matches(&event.integrity_hash, &expected_hash) {
                crate::metrics::metrics()
                    .audit_integrity_failures_total
                    .inc();
                return Ok(false);
            }
            prev_hash = event.integrity_hash;
            count += 1;
        }

        if full_range {
            if let Some(head) = head {
                if count != head.count || !integrity_tag_matches(&prev_hash, &head.last_hash) {
                    crate::metrics::metrics()
                        .audit_integrity_failures_total
                        .inc();
                    return Ok(false);
                }
            }
        }

        Ok(true)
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
                .map(|s| s == agent_id)
                .unwrap_or(false);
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
                .map(|s| s == tool)
                .unwrap_or(false);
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
            start = last.key.clone();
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
mod tests {
    use super::*;
    use crate::core::{FakeClock, RealmId, Timestamp};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};
    use std::sync::Arc;

    fn fixture_event(realm_id: RealmId) -> AuditEvent {
        AuditEvent {
            id: AuditEventId::generate(),
            realm_id,
            actor: "user_123".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "user_456".to_string(),
            timestamp: Timestamp::from_micros(1_700_000_000_000_000),
            metadata: None,
            integrity_hash: String::new(),
        }
    }

    #[test]
    fn integrity_tag_match_is_accepted() {
        let tag = EmbeddedAuditEngine::compute_hmac_hash(
            b"k",
            "anchor",
            &fixture_event(RealmId::generate()),
        );
        let stored = tag.clone();
        assert!(integrity_tag_matches(&stored, &tag));
    }

    #[test]
    fn integrity_tag_same_length_mismatch_is_rejected() {
        let tag = "a".repeat(64);
        let forged = format!("{}b", "a".repeat(63));
        assert!(!integrity_tag_matches(&forged, &tag));
    }

    #[test]
    fn integrity_tag_different_length_is_rejected() {
        let tag = "a".repeat(64);
        assert!(!integrity_tag_matches(&"a".repeat(63), &tag));
        assert!(!integrity_tag_matches(&"a".repeat(65), &tag));
        assert!(!integrity_tag_matches("", &tag));
    }

    #[test]
    fn first_broken_link_flags_a_substituted_tag_of_any_length() {
        let key = b"chain-key";
        let realm = RealmId::generate();
        let mut events = Vec::new();
        let mut prev = "anchor".to_string();
        for _ in 0..3 {
            let mut e = fixture_event(realm.clone());
            e.integrity_hash = EmbeddedAuditEngine::compute_hmac_hash(key, &prev, &e);
            prev.clone_from(&e.integrity_hash);
            events.push(e);
        }
        assert_eq!(first_broken_link(&events, key, "anchor"), None);

        let real = events[1].integrity_hash.clone();
        let flipped_last = if real.ends_with('0') { '1' } else { '0' };
        let same_len = format!("{}{flipped_last}", &real[..real.len() - 1]);
        for forged in [
            same_len,
            real[..real.len() - 1].to_string(),
            format!("{real}0"),
        ] {
            let mut tampered = events.clone();
            tampered[1].integrity_hash = forged;
            assert_eq!(first_broken_link(&tampered, key, "anchor"), Some(1));
        }
    }

    fn setup() -> (EmbeddedAuditEngine, RealmId) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

        let engine =
            EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock as Arc<dyn Clock>);
        let realm_id = RealmId::generate();
        (engine, realm_id)
    }

    fn known_realms_engine() -> (
        tempfile::TempDir,
        EmbeddedAuditEngine,
        Arc<EmbeddedStorageEngine>,
    ) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            clock as Arc<dyn Clock>,
        )
        .with_known_realms_only();
        (temp_dir, engine, storage)
    }

    fn event_for(realm_id: &RealmId) -> CreateAuditEvent {
        CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "anonymous".to_string(),
            action: AuditAction::AbuseDetected,
            resource_type: "credential".to_string(),
            resource_id: "unknown".to_string(),
            metadata: None,
        }
    }

    #[test]
    fn known_realms_only_refuses_an_event_for_an_unknown_realm() {
        let (_dir, engine, storage) = known_realms_engine();
        let unknown = RealmId::generate();

        let err = engine
            .append(&event_for(&unknown))
            .expect_err("an event for an unknown realm must be refused");

        assert!(matches!(err, AuditError::UnknownRealm), "got {err}");
        assert!(
            engine
                .chain_locks
                .lock()
                .expect("chain_locks poisoned")
                .is_empty(),
            "no chain lock may be created for an unknown realm"
        );
        assert!(
            engine
                .hmac_key_cache
                .lock()
                .expect("hmac_key_cache poisoned")
                .is_empty(),
            "no HMAC key may be cached for an unknown realm"
        );
        assert!(
            storage
                .get(&unknown, &keys::audit_hmac_key())
                .expect("storage get")
                .is_none(),
            "no HMAC key may be stored for an unknown realm"
        );
    }

    #[test]
    fn known_realms_only_appends_for_a_stored_realm_and_the_system_realm() {
        let (_dir, engine, storage) = known_realms_engine();
        let system = crate::identity::keys::system_realm_id();
        let realm = RealmId::generate();
        storage
            .put(
                &system,
                &crate::identity::keys::encode_realm_id(&realm),
                b"realm record",
            )
            .expect("store realm record");

        engine
            .append(&event_for(&realm))
            .expect("an event for a stored realm is appended");
        engine
            .append(&event_for(&system))
            .expect("an event for the system realm is appended");
        assert_eq!(
            engine
                .query(&AuditQuery::for_realm(realm.clone()))
                .expect("query")
                .len(),
            1,
            "the stored realm's event must be readable"
        );
    }

    fn setup_with_clock() -> (EmbeddedAuditEngine, RealmId, Arc<FakeClock>) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));

        let engine = EmbeddedAuditEngine::new(
            storage as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();
        (engine, realm_id, clock)
    }

    fn two_engines_over_one_store() -> (
        EmbeddedAuditEngine,
        EmbeddedAuditEngine,
        RealmId,
        tempfile::TempDir,
    ) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let a = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let b =
            EmbeddedAuditEngine::new(storage as Arc<dyn StorageEngine>, clock as Arc<dyn Clock>);
        (a, b, RealmId::generate(), temp_dir)
    }

    fn append_n(engine: &EmbeddedAuditEngine, realm_id: &RealmId, n: usize) {
        for _ in 0..n {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: "system".to_string(),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: uuid::Uuid::new_v4().to_string(),
                    metadata: None,
                })
                .expect("append");
        }
    }

    #[test]
    fn a_replicated_chain_head_invalidates_this_node_s_cached_head() {
        let (a, b, realm_id, _dir) = two_engines_over_one_store();

        append_n(&a, &realm_id, 2);
        append_n(&b, &realm_id, 5);

        a.on_replicated_row(&realm_id, &keys::chain_head_key());

        append_n(&a, &realm_id, 1);

        assert!(
            a.verify_integrity(&realm_id, None, None)
                .expect("verify_integrity"),
            "the chain does not verify: the event A appended after regaining leadership \
             chained off a ChainHead five events stale, forking the HMAC chain and \
             re-using sequence numbers that were already taken (task 26.47)"
        );
        assert_eq!(
            a.count_events(&realm_id).expect("count_events"),
            8,
            "every appended event must survive exactly once"
        );
    }

    #[test]
    fn a_snapshot_install_drops_every_cached_chain_head() {
        let (a, b, realm_id, _dir) = two_engines_over_one_store();

        append_n(&a, &realm_id, 2);
        append_n(&b, &realm_id, 5);

        a.on_replicated_snapshot();
        append_n(&a, &realm_id, 1);

        assert!(
            a.verify_integrity(&realm_id, None, None)
                .expect("verify_integrity"),
            "a cached ChainHead survived a snapshot install (task 26.47)"
        );
    }

    #[test]
    fn append_event_returns_correct_fields() {
        let (engine, realm_id) = setup();

        let request = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user_abc".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "user_xyz".to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(
                &serde_json::json!({"ip": "10.0.0.1"}),
            )),
        };

        let event = engine.append(&request).expect("append");

        assert_eq!(event.realm_id, realm_id);
        assert_eq!(event.actor, "user_abc");
        assert_eq!(event.action, AuditAction::UserCreated);
        assert_eq!(event.resource_type, "user");
        assert_eq!(event.resource_id, "user_xyz");
        assert_eq!(event.timestamp, Timestamp::from_micros(1_000_000));
        assert!(event.metadata.is_some(), "metadata should be preserved");
        assert!(
            !event.integrity_hash.is_empty(),
            "integrity hash must be set"
        );
        assert_ne!(*event.id.as_uuid(), uuid::Uuid::nil());
    }

    #[test]
    fn append_multiple_events_returns_ordered_by_time() {
        let (engine, realm_id, clock) = setup_with_clock();

        let r1 = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user_a".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            metadata: None,
        };
        let e1 = engine.append(&r1).expect("append 1");

        clock.advance(1_000_000);

        let r2 = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user_b".to_string(),
            action: AuditAction::SessionCreated,
            resource_type: "session".to_string(),
            resource_id: "s1".to_string(),
            metadata: None,
        };
        let e2 = engine.append(&r2).expect("append 2");

        assert!(e2.timestamp > e1.timestamp, "second event should be later");
    }

    #[test]
    fn events_are_persistent_and_immutable() {
        let (engine, realm_id) = setup();

        let request = CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "admin".to_string(),
            action: AuditAction::RealmCreated,
            resource_type: "realm".to_string(),
            resource_id: "t1".to_string(),
            metadata: None,
        };
        let event = engine.append(&request).expect("append");

        let query = AuditQuery {
            realm_id: realm_id.clone(),
            ..AuditQuery::for_realm(realm_id.clone())
        };
        let events = engine.query(&query).expect("query");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, event.id);
    }

    #[test]
    fn query_by_time_range() {
        let (engine, realm_id, clock) = setup_with_clock();

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "a".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(2_000_000);

        let e2 = engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "b".to_string(),
                action: AuditAction::SessionCreated,
                resource_type: "session".to_string(),
                resource_id: "s1".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(2_000_000);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "c".to_string(),
                action: AuditAction::TokenIssued,
                resource_type: "token".to_string(),
                resource_id: "t1".to_string(),
                metadata: None,
            })
            .expect("append");

        let query = AuditQuery {
            realm_id: realm_id.clone(),
            start_time: Some(Timestamp::from_micros(2_000_000)),
            end_time: Some(Timestamp::from_micros(4_000_000)),
            ..AuditQuery::for_realm(realm_id.clone())
        };
        let results = engine.query(&query).expect("query");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id, e2.id);
    }

    #[test]
    fn query_by_actor() {
        let (engine, realm_id, clock) = setup_with_clock();

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "alice".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(1_000_000);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "bob".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u2".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(1_000_000);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "alice".to_string(),
                action: AuditAction::SessionCreated,
                resource_type: "session".to_string(),
                resource_id: "s1".to_string(),
                metadata: None,
            })
            .expect("append");

        let query = AuditQuery {
            realm_id: realm_id.clone(),
            actor: Some("alice".to_string()),
            ..AuditQuery::for_realm(realm_id.clone())
        };
        let results = engine.query(&query).expect("query");
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|e| e.actor == "alice"));
    }

    #[test]
    fn query_by_action_type() {
        let (engine, realm_id, clock) = setup_with_clock();

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "a".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(1_000_000);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "b".to_string(),
                action: AuditAction::SessionCreated,
                resource_type: "session".to_string(),
                resource_id: "s1".to_string(),
                metadata: None,
            })
            .expect("append");

        clock.advance(1_000_000);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "c".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u2".to_string(),
                metadata: None,
            })
            .expect("append");

        let query = AuditQuery {
            realm_id: realm_id.clone(),
            action: Some(AuditAction::UserCreated),
            ..AuditQuery::for_realm(realm_id.clone())
        };
        let results = engine.query(&query).expect("query");
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|e| e.action == AuditAction::UserCreated));
    }

    #[test]
    fn query_with_limit() {
        let (engine, realm_id, clock) = setup_with_clock();

        for i in 0..5 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: "a".to_string(),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        let query = AuditQuery {
            realm_id: realm_id.clone(),
            limit: Some(3),
            ..AuditQuery::for_realm(realm_id.clone())
        };
        let results = engine.query(&query).expect("query");
        assert_eq!(results.len(), 3);
    }

    #[test]
    fn events_scoped_to_realm() {
        let (engine, realm_a) = setup();
        let realm_b = RealmId::generate();

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_a.clone(),
                actor: "a".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append to A");

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_b.clone(),
                actor: "b".to_string(),
                action: AuditAction::SessionCreated,
                resource_type: "session".to_string(),
                resource_id: "s1".to_string(),
                metadata: None,
            })
            .expect("append to B");

        let results_a = engine
            .query(&AuditQuery::for_realm(realm_a.clone()))
            .expect("query A");
        assert_eq!(results_a.len(), 1);
        assert_eq!(results_a[0].realm_id, realm_a);
        assert_eq!(results_a[0].actor, "a");

        let results_b = engine
            .query(&AuditQuery::for_realm(realm_b.clone()))
            .expect("query B");
        assert_eq!(results_b.len(), 1);
        assert_eq!(results_b[0].realm_id, realm_b);
        assert_eq!(results_b[0].actor, "b");
    }

    #[test]
    fn integrity_hash_chain_is_valid() {
        let (engine, realm_id, clock) = setup_with_clock();

        for i in 0..5 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(valid, "hash chain should be valid");
    }

    #[test]
    fn different_events_produce_different_hashes() {
        let (engine, realm_id, clock) = setup_with_clock();

        let e1 = engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "alice".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u1".to_string(),
                metadata: None,
            })
            .expect("append 1");

        clock.advance(1_000_000);

        let e2 = engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "bob".to_string(),
                action: AuditAction::SessionCreated,
                resource_type: "session".to_string(),
                resource_id: "s1".to_string(),
                metadata: None,
            })
            .expect("append 2");

        assert_ne!(
            e1.integrity_hash, e2.integrity_hash,
            "different events should have different hashes"
        );
    }

    #[test]
    fn hash_chain_survives_restart() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let realm_id = RealmId::generate();

        {
            let config = StorageConfig::dev(temp_dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
            let engine = EmbeddedAuditEngine::new(
                Arc::clone(&storage) as Arc<dyn StorageEngine>,
                Arc::clone(&clock) as Arc<dyn Clock>,
            );

            for i in 0..3_u32 {
                engine
                    .append(&CreateAuditEvent {
                        realm_id: realm_id.clone(),
                        actor: format!("actor_{i}"),
                        action: AuditAction::UserCreated,
                        resource_type: "user".to_string(),
                        resource_id: format!("u{i}"),
                        metadata: None,
                    })
                    .expect("append before restart");
                clock.advance(1_000_000);
            }
        }

        let config2 = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage2 = Arc::new(EmbeddedStorageEngine::open(config2).expect("storage2"));
        let engine2 = EmbeddedAuditEngine::new(
            Arc::clone(&storage2) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        for i in 3..6_u32 {
            engine2
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append after restart");
            clock.advance(1_000_000);
        }

        let valid = engine2
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(valid, "hash chain must survive a server restart");
    }

    #[test]
    fn same_microsecond_burst_verifies_clean() {
        let (engine, realm_id) = setup();

        for i in 0..40_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
        }

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(
            valid,
            "same-microsecond burst must verify cleanly (deterministic order)"
        );

        let q1 = engine
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query 1");
        assert_eq!(q1.len(), 40);
    }

    #[test]
    fn chain_verifies_after_retention_prune() {
        let (engine, realm_id, clock) = setup_with_clock();

        let mut timestamps = Vec::new();
        for i in 0..6_u32 {
            let e = engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            timestamps.push(e.timestamp);
            clock.advance(1_000_000);
        }

        let cutoff = Timestamp::from_micros(timestamps[3].as_micros());
        let pruned = engine.prune_before(&realm_id, cutoff).expect("prune");
        assert_eq!(pruned, 3, "three oldest events should be pruned");

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(valid, "chain must re-anchor and verify after a prune");

        let remaining = engine
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query");
        assert_eq!(remaining.len(), 3);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "post_prune".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: "u_new".to_string(),
                metadata: None,
            })
            .expect("append after prune");
        let valid_after = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(valid_after, "chain must stay valid appending after a prune");
    }

    #[test]
    fn tail_truncation_detected_against_persisted_head() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..5_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));

        let prefix = keys::event_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = storage.scan(&realm_id, &prefix, &end).expect("scan");
        let newest_key = entries.last().expect("at least one event").key.clone();
        storage
            .delete(&realm_id, &newest_key)
            .expect("delete newest event");

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(!valid, "tail truncation must be detected against the head");
    }

    #[test]
    fn deleting_the_chain_head_with_the_events_is_detected() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..5_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));

        let prefix = b"audit:".to_vec();
        let end = keys::prefix_end(&prefix);
        for entry in storage.scan(&realm_id, &prefix, &end).expect("scan") {
            storage.delete(&realm_id, &entry.key).expect("delete");
        }

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(!valid, "a fully erased audit log must not verify clean");
    }

    #[test]
    fn deleting_only_the_chain_head_is_detected() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..3_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        storage
            .delete(&realm_id, &keys::chain_head_key())
            .expect("delete head");

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(!valid, "a missing chain head must not verify clean");
    }

    #[test]
    fn a_realm_with_no_audit_events_verifies_clean() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );

        let valid = engine
            .verify_integrity(&RealmId::generate(), None, None)
            .expect("verify");
        assert!(
            valid,
            "a realm with no audit chain has nothing to contradict"
        );
    }

    #[test]
    fn forged_chain_head_is_rejected() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..3_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        let forged = serde_json::json!({
            "anchor": GENESIS_HASH,
            "last_hash": "deadbeef",
            "seq": 99_u64,
            "count": 99_u64,
            "mac": "00",
        });
        let forged_bytes = serde_json::to_vec(&forged).expect("serialize forged head");
        storage
            .put(&realm_id, &keys::chain_head_key(), &forged_bytes)
            .expect("overwrite head");

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(!valid, "a head with an invalid MAC must be rejected");
    }

    #[test]
    fn tampered_event_value_detected_by_hash_chain() {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();

        for i in 0..3_u32 {
            engine
                .append(&CreateAuditEvent {
                    realm_id: realm_id.clone(),
                    actor: format!("actor_{i}"),
                    action: AuditAction::UserCreated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u{i}"),
                    metadata: None,
                })
                .expect("append");
            clock.advance(1_000_000);
        }

        assert!(
            engine
                .verify_integrity(&realm_id, None, None)
                .expect("verify"),
            "baseline chain must be valid"
        );

        let prefix = keys::event_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = storage.scan(&realm_id, &prefix, &end).expect("scan");
        let first_key = entries.first().expect("at least one event").key.clone();

        let original_bytes = storage
            .get(&realm_id, &first_key)
            .expect("get")
            .expect("event exists");

        let mut event: AuditEvent = decode_event(&original_bytes).expect("deserialize event");
        event.actor = "attacker".to_string();
        let tampered_bytes = encode_event(&event).expect("serialize tampered event");

        storage
            .put(&realm_id, &first_key, &tampered_bytes)
            .expect("overwrite event");

        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(
            !valid,
            "tampered event value must be detected by the hash chain"
        );
    }

    #[test]
    fn genesis_hash_for_empty_realm() {
        let (engine, realm_id) = setup();

        let event = engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "a".to_string(),
                action: AuditAction::RealmCreated,
                resource_type: "realm".to_string(),
                resource_id: "t1".to_string(),
                metadata: None,
            })
            .expect("append");

        assert_ne!(event.integrity_hash, "");
        let valid = engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify");
        assert!(valid);
    }

    const ENGINE_KEK: [u8; 32] = [0x11; 32];
    const OTHER_KEK: [u8; 32] = [0x22; 32];

    fn kek_engine(storage: &Arc<EmbeddedStorageEngine>) -> EmbeddedAuditEngine {
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        EmbeddedAuditEngine::new(
            Arc::clone(storage) as Arc<dyn StorageEngine>,
            clock as Arc<dyn Clock>,
        )
        .with_kek(Some(ENGINE_KEK))
    }

    fn kek_storage() -> (tempfile::TempDir, Arc<EmbeddedStorageEngine>, RealmId) {
        let temp_dir = tempfile::tempdir().expect("temp dir");
        let config = StorageConfig::dev(temp_dir.path().to_path_buf());
        let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
        (temp_dir, storage, RealmId::generate())
    }

    fn plant_chain_key(storage: &Arc<EmbeddedStorageEngine>, realm_id: &RealmId, bytes: &[u8]) {
        storage
            .put(realm_id, &keys::audit_hmac_key(), bytes)
            .expect("plant chain key");
    }

    #[test]
    fn append_path_refuses_an_unenveloped_chain_key() {
        let (_dir, storage, realm_id) = kek_storage();
        plant_chain_key(&storage, &realm_id, &[0xAB; 32]);

        let err = kek_engine(&storage)
            .get_realm_hmac_key(&realm_id)
            .expect_err("an unenveloped chain key must be refused under a configured KEK");
        assert!(
            matches!(err, AuditError::Serialization { .. }),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn verify_path_refuses_an_unenveloped_chain_key() {
        let (_dir, storage, realm_id) = kek_storage();
        plant_chain_key(&storage, &realm_id, &[0xAB; 32]);

        let err = kek_engine(&storage)
            .peek_realm_hmac_key(&realm_id)
            .expect_err("an unenveloped chain key must be refused under a configured KEK");
        assert!(
            matches!(err, AuditError::Serialization { .. }),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn both_paths_refuse_a_chain_key_wrapped_under_another_kek() {
        let (_dir, storage, realm_id) = kek_storage();
        let foreign = crate::identity::key_encryption::wrap_key(&[0xCD; 32], Some(&OTHER_KEK))
            .expect("wrap under the other KEK");
        plant_chain_key(&storage, &realm_id, &foreign);

        let engine = kek_engine(&storage);
        engine
            .get_realm_hmac_key(&realm_id)
            .expect_err("append path must refuse a foreign-KEK chain key");
        engine
            .peek_realm_hmac_key(&realm_id)
            .expect_err("verify path must refuse a foreign-KEK chain key");
    }

    #[test]
    fn public_audit_surface_refuses_a_substituted_chain_key() {
        let (_dir, storage, realm_id) = kek_storage();
        plant_chain_key(&storage, &realm_id, &[0xAB; 32]);
        let engine = kek_engine(&storage);

        engine
            .append(&CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: "a".to_string(),
                action: AuditAction::RealmCreated,
                resource_type: "realm".to_string(),
                resource_id: "t1".to_string(),
                metadata: None,
            })
            .expect_err("append must refuse a substituted chain key");
        engine
            .verify_integrity(&realm_id, None, None)
            .expect_err("verify_integrity must refuse a substituted chain key");
    }

    #[test]
    fn a_properly_enveloped_chain_key_still_loads() {
        let (_dir, storage, realm_id) = kek_storage();
        let engine = kek_engine(&storage);

        let minted = engine.get_realm_hmac_key(&realm_id).expect("mint");
        let stored = storage
            .get(&realm_id, &keys::audit_hmac_key())
            .expect("get")
            .expect("chain key persisted");
        assert!(
            crate::identity::key_encryption::is_enveloped(&stored),
            "a KEK-configured engine must persist the chain key enveloped"
        );

        let fresh = kek_engine(&storage);
        assert_eq!(fresh.get_realm_hmac_key(&realm_id).expect("reload"), minted);
        assert_eq!(
            kek_engine(&storage)
                .peek_realm_hmac_key(&realm_id)
                .expect("peek")
                .expect("chain key present"),
            minted
        );

        let (_dir2, storage2, realm2) = kek_storage();
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let plain = EmbeddedAuditEngine::new(
            Arc::clone(&storage2) as Arc<dyn StorageEngine>,
            clock as Arc<dyn Clock>,
        );
        plant_chain_key(&storage2, &realm2, &[0xAB; 32]);
        assert_eq!(
            plain.get_realm_hmac_key(&realm2).expect("no-KEK load"),
            [0xAB; 32]
        );
    }

    fn archived_events(realm_id: &RealmId, from: i64, n: i64) -> Vec<AuditEvent> {
        (0..n)
            .map(|i| AuditEvent {
                id: AuditEventId::generate(),
                realm_id: realm_id.clone(),
                actor: "archived".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                timestamp: Timestamp::from_micros(from + i),
                metadata: Some(serde_json::json!({ "n": i })),
                integrity_hash: "source-chain-hash".to_string(),
            })
            .collect()
    }

    fn all_events(engine: &EmbeddedAuditEngine, realm_id: &RealmId) -> Vec<AuditEvent> {
        engine
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query")
    }

    #[test]
    fn importing_older_events_into_a_live_chain_keeps_it_verifiable() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(5_000_000));
        append_n(&engine, &realm_id, 3);
        clock.set(Timestamp::from_micros(6_000_000));

        let archived = archived_events(&realm_id, 1_000, 4);
        let outcome = engine.import_events(&realm_id, &archived).expect("import");
        assert_eq!(outcome.imported, 4);
        assert!(outcome.restamped, "a live chain gets re-stamped events");
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));

        let events = all_events(&engine, &realm_id);
        assert_eq!(events.len(), 7);
        let imported: Vec<&AuditEvent> = events.iter().filter(|e| e.actor == "archived").collect();
        assert_eq!(imported.len(), 4);
        for (i, event) in imported.iter().enumerate() {
            let meta = event.metadata.as_ref().expect("metadata");
            assert_eq!(meta["n"], serde_json::json!(i), "original metadata kept");
            assert_eq!(
                meta[RESTORE_MARKER]["original_timestamp"],
                serde_json::json!(archived[i].timestamp),
                "the marker records the original time"
            );
            assert_eq!(event.timestamp, Timestamp::from_micros(6_000_000));
            assert_eq!(event.id, archived[i].id, "the event id is kept");
        }

        append_n(&engine, &realm_id, 1);
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn importing_into_an_empty_chain_keeps_original_timestamps() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(9_000_000));
        let archived = archived_events(&realm_id, 1_000, 3);
        let outcome = engine.import_events(&realm_id, &archived).expect("import");
        assert!(!outcome.restamped);
        let events = all_events(&engine, &realm_id);
        let times: Vec<Timestamp> = events.iter().map(|e| e.timestamp).collect();
        let want: Vec<Timestamp> = archived.iter().map(|e| e.timestamp).collect();
        assert_eq!(times, want);
        append_n(&engine, &realm_id, 2);
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn a_streamed_import_takes_the_events_one_chunk_at_a_time() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(9_000_000));
        let n = i64::try_from(2 * IMPORT_CHUNK + 7).expect("small");
        let archived = archived_events(&realm_id, 1_000, n);
        let plan = crate::audit::AuditImportPlan::of(&archived);
        let mut taken = 0usize;
        let mut stream = archived.iter().cloned().inspect(|_| taken += 1);
        let outcome = engine
            .import_event_stream(&realm_id, &plan, &mut stream)
            .expect("import");
        assert_eq!(
            taken,
            archived.len(),
            "every event is taken from the stream"
        );
        assert_eq!(outcome.imported, archived.len() as u64);
        assert!(!outcome.restamped);
        let times: Vec<Timestamp> = all_events(&engine, &realm_id)
            .iter()
            .map(|e| e.timestamp)
            .collect();
        let want: Vec<Timestamp> = archived.iter().map(|e| e.timestamp).collect();
        assert_eq!(times, want);
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn a_stream_that_breaks_its_plan_keeps_the_chain_in_order() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(9_000_000));
        let n = i64::try_from(IMPORT_CHUNK + 3).expect("small");
        let mut archived = archived_events(&realm_id, 1_000, n);
        let plan = crate::audit::AuditImportPlan::of(&archived);
        archived.swap(IMPORT_CHUNK, IMPORT_CHUNK + 1);
        let outcome = engine
            .import_event_stream(&realm_id, &plan, &mut archived.iter().cloned())
            .expect("import");
        assert_eq!(outcome.imported, archived.len() as u64);
        assert!(outcome.restamped, "the rest of the run is re-stamped");
        let events = all_events(&engine, &realm_id);
        assert_eq!(events.len(), archived.len());
        assert!(
            events.windows(2).all(|w| w[0].timestamp <= w[1].timestamp),
            "storage order stays time order"
        );
        let ids: Vec<_> = events.iter().map(|e| e.id.clone()).collect();
        let want: Vec<_> = archived.iter().map(|e| e.id.clone()).collect();
        assert_eq!(ids, want, "chain order is the stream order");
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn the_import_plan_sees_the_order_and_the_newest_time() {
        let realm_id = RealmId::generate();
        let events = archived_events(&realm_id, 1_000, 3);
        let plan = crate::audit::AuditImportPlan::of(&events);
        assert!(plan.ascending());
        assert_eq!(plan.newest(), Some(Timestamp::from_micros(1_002)));
        let mut reversed = events.clone();
        reversed.reverse();
        let plan = crate::audit::AuditImportPlan::of(&reversed);
        assert!(!plan.ascending());
        assert_eq!(plan.newest(), Some(Timestamp::from_micros(1_002)));
        assert_eq!(crate::audit::AuditImportPlan::of(&[]).newest(), None);
    }

    #[test]
    fn the_chain_verifier_stops_at_the_first_broken_link() {
        let (engine, realm_id, _clock) = setup_with_clock();
        append_n(&engine, &realm_id, 4);
        let events = all_events(&engine, &realm_id);
        let material = engine
            .export_chain_material(&realm_id)
            .expect("material")
            .expect("a chain");
        use base64::Engine as _;
        let key = base64::engine::general_purpose::STANDARD
            .decode(&material.chain_key_b64)
            .expect("key");
        let mut verifier = ChainVerifier::new(&key, &material.anchor);
        assert!(events.iter().all(|e| verifier.check(e)), "an intact chain");

        let mut tampered = events.clone();
        tampered[2].actor = "forged".to_string();
        let mut verifier = ChainVerifier::new(&key, &material.anchor);
        let first_bad = tampered.iter().position(|e| !verifier.check(e));
        assert_eq!(first_bad, Some(2));
        assert_eq!(
            first_broken_link(&tampered, &key, &material.anchor),
            Some(2)
        );
    }

    #[test]
    fn re_importing_the_same_events_adds_no_duplicate() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(5_000_000));
        append_n(&engine, &realm_id, 2);
        let archived = archived_events(&realm_id, 1_000, 3);
        engine
            .import_events(&realm_id, &archived)
            .expect("first import");
        let again = engine
            .import_events(&realm_id, &archived)
            .expect("second import");
        assert_eq!(again.imported, 0);
        assert_eq!(again.duplicates, 3);
        assert_eq!(all_events(&engine, &realm_id).len(), 5);
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn finished_imports_do_not_keep_one_import_lock_per_realm() {
        let (engine, _, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(5_000_000));
        for _ in 0..3 {
            let realm_id = RealmId::generate();
            engine
                .import_events(&realm_id, &archived_events(&realm_id, 1_000, 1))
                .expect("import");
        }

        let locks = engine
            .import_locks
            .lock()
            .expect("import_locks mutex poisoned")
            .len();
        assert!(
            locks <= 1,
            "three finished imports left {locks} import locks; at most the last may stay"
        );
    }

    #[test]
    fn a_tampered_imported_event_is_detected() {
        let (engine, realm_id, clock) = setup_with_clock();
        clock.set(Timestamp::from_micros(5_000_000));
        append_n(&engine, &realm_id, 2);
        engine
            .import_events(&realm_id, &archived_events(&realm_id, 1_000, 3))
            .expect("import");
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));

        let prefix = keys::event_scan_prefix();
        let entries = engine
            .storage
            .scan(&realm_id, &prefix, &keys::prefix_end(&prefix))
            .expect("scan");
        let (key, mut event) = entries
            .iter()
            .map(|e| (e.key.clone(), decode_event(&e.value).expect("decode")))
            .find(|(_, e)| e.actor == "archived")
            .expect("an imported event");
        event.actor = "forged".to_string();
        engine
            .storage
            .put(&realm_id, &key, &encode_event(&event).expect("encode"))
            .expect("tamper");
        assert!(
            !engine
                .verify_integrity(&realm_id, None, None)
                .expect("verify"),
            "an edited imported event must fail verification"
        );
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use crate::core::{Clock, FakeClock, RealmId, Timestamp};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};
    use proptest::prelude::*;
    use std::sync::Arc;

    fn arb_action() -> impl Strategy<Value = AuditAction> {
        prop_oneof![
            Just(AuditAction::UserCreated),
            Just(AuditAction::UserUpdated),
            Just(AuditAction::UserDeleted),
            Just(AuditAction::CredentialSet),
            Just(AuditAction::CredentialChanged),
            Just(AuditAction::CredentialVerified),
            Just(AuditAction::SessionCreated),
            Just(AuditAction::SessionRevoked),
            Just(AuditAction::TokenIssued),
            Just(AuditAction::TokenRefreshed),
            Just(AuditAction::RealmCreated),
            Just(AuditAction::RealmUpdated),
            Just(AuditAction::RealmDeleted),
            Just(AuditAction::ClientRegistered),
            Just(AuditAction::AuthorizationCodeIssued),
            Just(AuditAction::AuthorizationCodeExchanged),
            Just(AuditAction::TupleWritten),
            Just(AuditAction::TupleDeleted),
            Just(AuditAction::Cleanup),
        ]
    }

    #[allow(dead_code)]
    fn arb_create_event(realm_id: RealmId) -> impl Strategy<Value = CreateAuditEvent> {
        ("[a-z]{3,8}", arb_action(), "[a-z]{3,8}", "[a-z0-9_]{3,12}").prop_map(
            move |(actor, action, resource_type, resource_id)| CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor,
                action,
                resource_type,
                resource_id,
                metadata: None,
            },
        )
    }

    proptest! {
        #[test]
        fn event_count_matches_mutation_count(
            count in 1_usize..50,
        ) {
            let temp_dir = tempfile::tempdir().expect("temp dir");
            let config = StorageConfig::dev(temp_dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let engine = EmbeddedAuditEngine::new(
                storage as Arc<dyn StorageEngine>,
                Arc::clone(&clock) as Arc<dyn Clock>,
            );
            let realm_id = RealmId::generate();

            for i in 0..count {
                engine
                    .append(&CreateAuditEvent {
                        realm_id: realm_id.clone(),
                        actor: format!("actor_{i}"),
                        action: AuditAction::UserCreated,
                        resource_type: "user".to_string(),
                        resource_id: format!("u{i}"),
                        metadata: None,
                    })
                    .expect("append");
                clock.advance(1_000_000);
            }

            let events = engine
                .query(&AuditQuery::for_realm(realm_id))
                .expect("query");
            prop_assert_eq!(events.len(), count);
        }
    }

    proptest! {
        #[test]
        fn events_strictly_ordered_by_timestamp(
            actions in prop::collection::vec(arb_action(), 2..30),
        ) {
            let temp_dir = tempfile::tempdir().expect("temp dir");
            let config = StorageConfig::dev(temp_dir.path().to_path_buf());
            let storage = Arc::new(EmbeddedStorageEngine::open(config).expect("storage"));
            let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
            let engine = EmbeddedAuditEngine::new(
                storage as Arc<dyn StorageEngine>,
                Arc::clone(&clock) as Arc<dyn Clock>,
            );
            let realm_id = RealmId::generate();

            for (i, action) in actions.iter().enumerate() {
                engine
                    .append(&CreateAuditEvent {
                        realm_id: realm_id.clone(),
                        actor: format!("actor_{i}"),
                        action: action.clone(),
                        resource_type: "resource".to_string(),
                        resource_id: format!("r{i}"),
                        metadata: None,
                    })
                    .expect("append");
                clock.advance(1_000);
            }

            let events = engine
                .query(&AuditQuery::for_realm(realm_id))
                .expect("query");

            for i in 1..events.len() {
                prop_assert!(
                    events[i].timestamp > events[i - 1].timestamp,
                    "event {} ({:?}) should have timestamp > event {} ({:?})",
                    i, events[i].timestamp,
                    i - 1, events[i - 1].timestamp,
                );
            }
        }
    }
}

#[cfg(test)]
mod import_concurrency_tests {
    use super::*;
    use crate::core::{FakeClock, RealmId, Timestamp};
    use crate::storage::{
        EmbeddedStorageEngine, ScanEntry, StorageConfig, StorageDurabilityHandle, StorageError,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::Duration;

    struct ParkingStorage {
        inner: Arc<dyn StorageEngine>,
        armed: AtomicBool,
        parked: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<Option<mpsc::Receiver<()>>>,
        enqueues_before_failure: Mutex<Option<usize>>,
    }

    impl StorageEngine for ParkingStorage {
        fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(realm_id, key)
        }

        fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.inner.put(realm_id, key, value)
        }

        fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.inner.delete(realm_id, key)
        }

        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            self.inner.scan(realm_id, start, end)
        }

        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), StorageError> {
            self.inner.put_batch(realm_id, entries)
        }

        fn enqueue_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<StorageDurabilityHandle, StorageError> {
            {
                let mut budget = self.enqueues_before_failure.lock().expect("budget");
                match budget.as_mut() {
                    Some(0) => {
                        return Err(StorageError::Io(std::io::Error::other(
                            "injected enqueue failure",
                        )))
                    }
                    Some(n) => *n -= 1,
                    None => {}
                }
            }
            self.inner.enqueue_batch(realm_id, entries)
        }

        fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
            if self.armed.swap(false, Ordering::SeqCst) {
                if let Some(parked) = self.parked.lock().expect("parked").take() {
                    let _ = parked.send(());
                }
                if let Some(release) = self.release.lock().expect("release").take() {
                    let _ = release.recv_timeout(Duration::from_secs(30));
                }
            }
            self.inner.await_batch_durable(handle)
        }

        fn put_if_absent(
            &self,
            realm_id: &RealmId,
            key: &[u8],
            value: &[u8],
        ) -> Result<bool, StorageError> {
            self.inner.put_if_absent(realm_id, key, value)
        }

        fn increment_u64(&self, realm_id: &RealmId, key: &[u8]) -> Result<u64, StorageError> {
            self.inner.increment_u64(realm_id, key)
        }

        fn write_batch(
            &self,
            realm_id: &RealmId,
            puts: &[(Vec<u8>, Vec<u8>)],
            deletes: &[Vec<u8>],
        ) -> Result<(), StorageError> {
            self.inner.write_batch(realm_id, puts, deletes)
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

    fn archived(realm_id: &RealmId, from: i64, n: usize) -> Vec<AuditEvent> {
        (0..n)
            .map(|i| AuditEvent {
                id: AuditEventId::generate(),
                realm_id: realm_id.clone(),
                actor: "archived".to_string(),
                action: AuditAction::UserCreated,
                resource_type: "user".to_string(),
                resource_id: format!("u{i}"),
                timestamp: Timestamp::from_micros(from + i as i64),
                metadata: None,
                integrity_hash: "source-chain-hash".to_string(),
            })
            .collect()
    }

    fn live_event(realm_id: &RealmId) -> CreateAuditEvent {
        CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "live".to_string(),
            action: AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "live".to_string(),
            metadata: None,
        }
    }

    fn live_write_during_import(prime_live_chain: bool) {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let (parked_tx, parked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let storage = Arc::new(ParkingStorage {
            inner,
            armed: AtomicBool::new(false),
            parked: Mutex::new(Some(parked_tx)),
            release: Mutex::new(Some(release_rx)),
            enqueues_before_failure: Mutex::new(None),
        });
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000)));
        let engine = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        ));
        let realm_id = RealmId::generate();
        if prime_live_chain {
            engine.append(&live_event(&realm_id)).expect("prime");
        }
        let events = archived(&realm_id, 1_000, IMPORT_CHUNK * 2 + 7);

        storage.armed.store(true, Ordering::SeqCst);
        let importer = {
            let engine = Arc::clone(&engine);
            let realm_id = realm_id.clone();
            let events = events.clone();
            std::thread::spawn(move || engine.import_events(&realm_id, &events))
        };
        parked_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the import reaches its first chunk's fsync");

        let (done_tx, done_rx) = mpsc::channel();
        {
            let engine = Arc::clone(&engine);
            let realm_id = realm_id.clone();
            std::thread::spawn(move || {
                let _ = done_tx.send(engine.append(&live_event(&realm_id)).map(|_| ()));
            });
        }
        let live = done_rx.recv_timeout(Duration::from_secs(10));
        let _ = release_tx.send(());
        let live = live.expect("a live audit write completes while an import is in progress");
        live.expect("the live append succeeds");

        let outcome = importer
            .join()
            .expect("importer thread")
            .expect("the import completes");
        assert_eq!(outcome.imported, events.len() as u64);
        assert_eq!(outcome.duplicates, 0);
        assert!(
            engine
                .verify_integrity(&realm_id, None, None)
                .expect("verify"),
            "prime {prime_live_chain}: the chain verifies with a live write between chunks"
        );
        let stored = engine
            .query(&AuditQuery::for_realm(realm_id.clone()))
            .expect("query");
        assert_eq!(
            stored.len(),
            events.len() + 1 + usize::from(prime_live_chain),
            "every imported event and every live write is stored"
        );

        engine.append(&live_event(&realm_id)).expect("after");
        let again = engine.import_events(&realm_id, &events).expect("re-import");
        assert_eq!((again.imported, again.duplicates), (0, events.len() as u64));
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn a_failed_later_chunk_still_records_the_chain_anchor() {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let storage = Arc::new(ParkingStorage {
            inner,
            armed: AtomicBool::new(false),
            parked: Mutex::new(None),
            release: Mutex::new(None),
            enqueues_before_failure: Mutex::new(Some(1)),
        });
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();
        assert!(
            !engine.chain_was_established(&realm_id).expect("anchor"),
            "precondition: no chain yet"
        );
        let events = archived(&realm_id, 1_000, IMPORT_CHUNK + 3);
        engine
            .import_events(&realm_id, &events)
            .expect_err("the second chunk fails");
        *storage.enqueues_before_failure.lock().expect("budget") = None;
        assert_eq!(
            engine
                .query(&AuditQuery::for_realm(realm_id.clone()))
                .expect("query")
                .len(),
            IMPORT_CHUNK,
            "precondition: the first chunk is durable"
        );
        assert!(
            engine.chain_was_established(&realm_id).expect("anchor"),
            "the anchor records the chain the first chunk started"
        );
        assert!(engine
            .verify_integrity(&realm_id, None, None)
            .expect("verify"));
    }

    #[test]
    fn a_live_audit_write_is_not_blocked_by_an_import_into_a_live_chain() {
        live_write_during_import(true);
    }

    #[test]
    fn a_live_audit_write_is_not_blocked_by_an_import_into_an_empty_chain() {
        live_write_during_import(false);
    }
}

#[cfg(test)]
mod bounded_read_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::core::FakeClock;
    use crate::storage::{EmbeddedStorageEngine, EntryVisitor, StorageConfig, StorageError};

    const HOUR: i64 = 3_600_000_000;
    const DAY: i64 = 24 * HOUR;

    struct EntryCountingStorage {
        inner: Arc<dyn StorageEngine>,
        entries_read: AtomicUsize,
    }

    impl EntryCountingStorage {
        fn add(&self, n: usize) {
            self.entries_read.fetch_add(n, Ordering::SeqCst);
        }
        fn take(&self) -> usize {
            self.entries_read.swap(0, Ordering::SeqCst)
        }
    }

    impl StorageEngine for EntryCountingStorage {
        fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.add(1);
            self.inner.get(realm_id, key)
        }
        fn get_uncached(
            &self,
            realm_id: &RealmId,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, StorageError> {
            self.add(1);
            self.inner.get_uncached(realm_id, key)
        }
        fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.inner.put(realm_id, key, value)
        }
        fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.inner.delete(realm_id, key)
        }
        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            let entries = self.inner.scan(realm_id, start, end)?;
            self.add(entries.len());
            Ok(entries)
        }
        fn scan_keys(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<Vec<u8>>, StorageError> {
            let keys = self.inner.scan_keys(realm_id, start, end)?;
            self.add(keys.len());
            Ok(keys)
        }
        fn visit_keys(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
            visit: &mut dyn FnMut(&[u8]) -> ControlFlow<()>,
        ) -> Result<(), StorageError> {
            self.inner.visit_keys(realm_id, start, end, &mut |key| {
                self.add(1);
                visit(key)
            })
        }
        fn visit_entries(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
            visit: &mut EntryVisitor<'_>,
        ) -> Result<(), StorageError> {
            self.inner
                .visit_entries(realm_id, start, end, &mut |key, value| {
                    self.add(1);
                    visit(key, value)
                })
        }
        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), StorageError> {
            self.inner.put_batch(realm_id, entries)
        }
        fn write_batch(
            &self,
            realm_id: &RealmId,
            puts: &[(Vec<u8>, Vec<u8>)],
            deletes: &[Vec<u8>],
        ) -> Result<(), StorageError> {
            self.inner.write_batch(realm_id, puts, deletes)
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

    struct Fixture {
        engine: EmbeddedAuditEngine,
        storage: Arc<EntryCountingStorage>,
        clock: Arc<FakeClock>,
        realm: RealmId,
        _dir: tempfile::TempDir,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let storage = Arc::new(EntryCountingStorage {
            inner,
            entries_read: AtomicUsize::new(0),
        });
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000)));
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        Fixture {
            engine,
            storage,
            clock,
            realm: RealmId::generate(),
            _dir: dir,
        }
    }

    impl Fixture {
        fn append_at(&self, at: i64, actor: &str, action: AuditAction) -> Timestamp {
            self.clock.set(Timestamp::from_micros(at));
            self.engine
                .append(&CreateAuditEvent {
                    realm_id: self.realm.clone(),
                    actor: actor.to_string(),
                    action,
                    resource_type: "user".to_string(),
                    resource_id: format!("u-{at}"),
                    metadata: None,
                })
                .expect("append")
                .timestamp
        }

        fn thirty_busy_days(&self) -> Vec<Timestamp> {
            let start = 400 * DAY;
            let mut stamps = Vec::new();
            for i in 0..(30 * 24 * 4) {
                let (actor, action) = if i % 2 == 0 {
                    ("alice", AuditAction::UserCreated)
                } else {
                    ("bob", AuditAction::UserUpdated)
                };
                stamps.push(self.append_at(start + i * (HOUR / 4), actor, action));
            }
            let last = stamps.last().expect("events").as_micros();
            self.clock.set(Timestamp::from_micros(last + 1));
            self.storage.take();
            stamps
        }

        fn query(&self) -> AuditQuery {
            AuditQuery::for_realm(self.realm.clone())
        }
    }

    fn newest_first(stamps: &[Timestamp], n: usize) -> Vec<Timestamp> {
        stamps.iter().rev().take(n).copied().collect()
    }

    fn stamps_of(events: &[AuditEvent]) -> Vec<Timestamp> {
        events.iter().map(|e| e.timestamp).collect()
    }

    #[test]
    fn recent_returns_the_newest_page_and_reads_only_one_day() {
        let f = fixture();
        let stamps = f.thirty_busy_days();

        let events = f
            .engine
            .recent(&AuditQuery {
                limit: Some(50),
                ..f.query()
            })
            .expect("recent");
        let read = f.storage.take();

        assert_eq!(stamps_of(&events), newest_first(&stamps, 50));
        assert!(
            read <= 120,
            "one page of 50 read {read} entries of a 2,880-event log"
        );
    }

    #[test]
    fn recent_by_actor_reads_only_recent_index_entries() {
        let f = fixture();
        let stamps = f.thirty_busy_days();
        let alice: Vec<Timestamp> = stamps.iter().step_by(2).copied().collect();

        let events = f
            .engine
            .recent(&AuditQuery {
                actor: Some("alice".to_string()),
                limit: Some(20),
                ..f.query()
            })
            .expect("recent");
        let read = f.storage.take();

        assert_eq!(stamps_of(&events), newest_first(&alice, 20));
        assert!(events.iter().all(|e| e.actor == "alice"));
        assert!(read <= 120, "an actor page of 20 read {read} entries");
    }

    #[test]
    fn recent_by_action_reads_only_recent_index_entries() {
        let f = fixture();
        let stamps = f.thirty_busy_days();
        let updates: Vec<Timestamp> = stamps.iter().skip(1).step_by(2).copied().collect();

        let events = f
            .engine
            .recent(&AuditQuery {
                action: Some(AuditAction::UserUpdated),
                limit: Some(20),
                ..f.query()
            })
            .expect("recent");
        let read = f.storage.take();

        assert_eq!(stamps_of(&events), newest_first(&updates, 20));
        assert!(read <= 120, "an action page of 20 read {read} entries");
    }

    #[test]
    fn recent_keeps_to_the_start_and_end_bounds() {
        let f = fixture();
        let stamps: Vec<Timestamp> = (1..=10)
            .map(|h| f.append_at(h * HOUR, "alice", AuditAction::UserCreated))
            .collect();
        f.clock.set(Timestamp::from_micros(20 * HOUR));

        let events = f
            .engine
            .recent(&AuditQuery {
                start_time: Some(stamps[2]),
                end_time: Some(stamps[7]),
                limit: Some(100),
                ..f.query()
            })
            .expect("recent");

        let expected: Vec<Timestamp> = stamps[2..7].iter().rev().copied().collect();
        assert_eq!(stamps_of(&events), expected);
    }

    #[test]
    fn recent_in_a_quiet_realm_reaches_events_older_than_a_year() {
        let f = fixture();
        let stamps: Vec<Timestamp> = (0..3)
            .map(|i| f.append_at(DAY + i * HOUR, "alice", AuditAction::UserCreated))
            .collect();
        f.clock.set(Timestamp::from_micros(800 * DAY));

        let events = f
            .engine
            .recent(&AuditQuery {
                limit: Some(50),
                ..f.query()
            })
            .expect("recent");

        assert_eq!(stamps_of(&events), newest_first(&stamps, 3));
    }

    #[test]
    fn recent_fills_a_page_across_window_edges_without_repeats() {
        let f = fixture();
        let now = 1_000 * DAY;
        let ages = [600 * DAY, 200 * DAY, 20 * DAY, 3 * DAY, 12 * HOUR, HOUR / 2];
        let stamps: Vec<Timestamp> = ages
            .iter()
            .map(|age| f.append_at(now - age, "alice", AuditAction::UserCreated))
            .collect();
        f.clock.set(Timestamp::from_micros(now));

        let events = f
            .engine
            .recent(&AuditQuery {
                limit: Some(50),
                ..f.query()
            })
            .expect("recent");

        assert_eq!(stamps_of(&events), newest_first(&stamps, 6));
    }

    #[test]
    fn an_actor_and_an_action_filter_both_apply() {
        let f = fixture();
        f.append_at(HOUR, "alice", AuditAction::UserCreated);
        let wanted = f.append_at(2 * HOUR, "alice", AuditAction::UserUpdated);
        f.append_at(3 * HOUR, "bob", AuditAction::UserUpdated);
        f.clock.set(Timestamp::from_micros(4 * HOUR));
        let query = AuditQuery {
            actor: Some("alice".to_string()),
            action: Some(AuditAction::UserUpdated),
            ..f.query()
        };

        let forward = f.engine.query(&query).expect("query");
        let newest = f.engine.recent(&query).expect("recent");

        assert_eq!(stamps_of(&forward), [wanted]);
        assert_eq!(stamps_of(&newest), [wanted]);
    }

    #[test]
    fn a_metadata_filter_applies_before_the_limit() {
        let f = fixture();
        for i in 0..6 {
            f.clock.set(Timestamp::from_micros((i + 1) * HOUR));
            f.engine
                .append(&CreateAuditEvent {
                    realm_id: f.realm.clone(),
                    actor: "alice".to_string(),
                    action: AuditAction::UserUpdated,
                    resource_type: "user".to_string(),
                    resource_id: format!("u-{i}"),
                    metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                        "tool": if i % 3 == 0 { "deploy" } else { "other" }
                    }))),
                })
                .expect("append");
        }
        f.clock.set(Timestamp::from_micros(10 * HOUR));
        let query = AuditQuery {
            actor: Some("alice".to_string()),
            tool: Some("deploy".to_string()),
            limit: Some(2),
            ..f.query()
        };

        let forward = f.engine.query(&query).expect("query");
        let newest = f.engine.recent(&query).expect("recent");

        let ids = |events: &[AuditEvent]| -> Vec<String> {
            events.iter().map(|e| e.resource_id.clone()).collect()
        };
        assert_eq!(ids(&forward), ["u-0", "u-3"]);
        assert_eq!(ids(&newest), ["u-3", "u-0"]);
    }

    #[test]
    fn query_from_a_start_time_reads_only_up_to_its_limit() {
        let f = fixture();
        let stamps = f.thirty_busy_days();

        let events = f
            .engine
            .query(&AuditQuery {
                start_time: Some(stamps[100]),
                limit: Some(10),
                ..f.query()
            })
            .expect("query");
        let read = f.storage.take();

        assert_eq!(stamps_of(&events), stamps[100..110].to_vec());
        assert!(
            read <= 20,
            "a page of 10 from a start time read {read} entries"
        );
    }

    #[test]
    fn query_by_actor_from_a_start_time_reads_only_up_to_its_limit() {
        let f = fixture();
        let stamps = f.thirty_busy_days();
        let alice: Vec<Timestamp> = stamps.iter().step_by(2).copied().collect();

        let events = f
            .engine
            .query(&AuditQuery {
                start_time: Some(alice[100]),
                actor: Some("alice".to_string()),
                limit: Some(10),
                ..f.query()
            })
            .expect("query");
        let read = f.storage.take();

        assert_eq!(stamps_of(&events), alice[100..110].to_vec());
        assert!(read <= 30, "an actor page of 10 read {read} entries");
    }
}

#[cfg(test)]
mod write_limit_tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::*;
    use crate::core::FakeClock;
    use crate::storage::{
        ClusterUnavailableCause, EmbeddedStorageEngine, StorageConfig, StorageDurabilityHandle,
        StorageError,
    };

    struct LimitFullStorage {
        inner: Arc<dyn StorageEngine>,
        full: AtomicBool,
    }

    impl LimitFullStorage {
        fn check(&self) -> Result<(), StorageError> {
            if self.full.load(Ordering::SeqCst) {
                Err(refused())
            } else {
                Ok(())
            }
        }
    }

    fn refused() -> StorageError {
        StorageError::ClusterUnavailable {
            cause: ClusterUnavailableCause::WriteLimit,
            reason: "write limit full".to_string(),
        }
    }

    impl StorageEngine for LimitFullStorage {
        fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(realm_id, key)
        }
        fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.check()?;
            self.inner.put(realm_id, key, value)
        }
        fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.check()?;
            self.inner.delete(realm_id, key)
        }
        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            self.inner.scan(realm_id, start, end)
        }
        fn put_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<(), StorageError> {
            self.check()?;
            self.inner.put_batch(realm_id, entries)
        }
        fn enqueue_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<StorageDurabilityHandle, StorageError> {
            self.check()?;
            self.inner.enqueue_batch(realm_id, entries)
        }
        fn enqueue_audit_batch(
            &self,
            realm_id: &RealmId,
            entries: &[(Vec<u8>, Vec<u8>)],
        ) -> Result<StorageDurabilityHandle, StorageError> {
            self.inner.enqueue_batch(realm_id, entries)
        }
        fn await_batch_durable(&self, handle: StorageDurabilityHandle) -> Result<(), StorageError> {
            self.inner.await_batch_durable(handle)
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

    #[test]
    fn an_append_uses_the_audit_batch_that_the_write_limit_admits() {
        let dir = tempfile::tempdir().expect("temp dir");
        let inner = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                .expect("storage"),
        ) as Arc<dyn StorageEngine>;
        let storage = Arc::new(LimitFullStorage {
            inner,
            full: AtomicBool::new(false),
        });
        let engine = EmbeddedAuditEngine::new(
            Arc::clone(&storage) as Arc<dyn StorageEngine>,
            Arc::new(FakeClock::new(Timestamp::from_micros(9_000_000))) as Arc<dyn Clock>,
        );
        let realm_id = RealmId::generate();
        let refresh = |session: &str| CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: "user:u-1".to_string(),
            action: AuditAction::TokenRefreshed,
            resource_type: "session".to_string(),
            resource_id: session.to_string(),
            metadata: None,
        };
        engine.append(&refresh("s-0")).expect("first event");
        storage.full.store(true, Ordering::SeqCst);

        let appended = engine.append(&refresh("s-1"));

        let event = appended.expect("an audit append must not be refused at the write limit");
        assert_eq!(event.resource_id, "s-1");
        assert_eq!(engine.count_events(&realm_id).expect("count"), 2);
    }
}
