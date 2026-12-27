use std::borrow::Cow;
use std::sync::Arc;

use crate::audit::error::AuditError;
use crate::audit::keys::{self, EventAddress};
use crate::audit::types::{AuditAction, AuditEvent, CreateAuditEvent};
use crate::audit::{AuditMetadata, AuditPendingWrite};
use crate::cluster::{AuditChainWriter, AuditedWrite, ChainedAnswer, ChainedWrite, InTime};
use crate::codec;
use crate::core::{AuditEventId, LockUnpoisoned, RealmId, Timestamp};
use crate::storage::{
    InTimeWrite, LeaderChain, Precondition, RowWrite, StorageDurabilityHandle,
    StorageDurabilityHandleKind,
};

use super::import_stream::{ImportChunk, ImportedChunk};
use super::owed::OwedEvent;
use super::together::writer_stopped;
use super::{
    decode_event, encode_event, lock_off_worker, ChainHead, EmbeddedAuditEngine, StoredAuditEvent,
};

pub(super) const MAX_HEAD_CHANGES: usize = 32;

pub(super) type Row = (Vec<u8>, Vec<u8>);

#[derive(Clone)]
pub(super) struct NewEvent {
    pub(super) id: AuditEventId,
    pub(super) request: CreateAuditEvent,
}

impl NewEvent {
    pub(super) fn of(request: &CreateAuditEvent) -> Self {
        Self {
            id: AuditEventId::generate(),
            request: crate::audit::acting::attribute(request.clone()),
        }
    }
}

pub(super) struct Staged {
    pub(super) event: AuditEvent,
    pub(super) head: ChainHead,
    pub(super) event_rows: [Row; 3],
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum LeaderWork<'a> {
    Event(ForwardedEvent),
    Prune(Cow<'a, [EventAddress]>),
    Import(Cow<'a, ImportChunk>),
    Owed(Cow<'a, OwedEvent>),
}

pub(super) fn encode<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, AuditError> {
    codec::encode(value).map_err(|reason| AuditError::Serialization { reason })
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AuditError> {
    codec::decode(bytes).map_err(|reason| AuditError::Serialization { reason })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct ForwardedEvent {
    id: AuditEventId,
    actor: String,
    action: AuditAction,
    resource_type: String,
    resource_id: String,
    metadata_json: Option<Vec<u8>>,
}

impl ForwardedEvent {
    pub(super) fn of(event: &NewEvent) -> Result<Self, AuditError> {
        let request = &event.request;
        let metadata_json = request
            .metadata
            .clone()
            .map(|m| serde_json::to_vec(&m.into_json()))
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(Self {
            id: event.id.clone(),
            actor: request.actor.clone(),
            action: request.action.clone(),
            resource_type: request.resource_type.clone(),
            resource_id: request.resource_id.clone(),
            metadata_json,
        })
    }

    pub(super) fn bytes(&self) -> usize {
        2 * (self.actor.len() + self.action.as_str().len())
            + self.resource_type.len()
            + self.resource_id.len()
            + self.metadata_json.as_ref().map_or(0, Vec::len)
    }

    pub(super) fn into_event(self, realm_id: RealmId) -> Result<NewEvent, AuditError> {
        let metadata = self
            .metadata_json
            .map(|json| serde_json::from_slice::<serde_json::Value>(&json))
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(NewEvent {
            id: self.id,
            request: CreateAuditEvent {
                realm_id,
                actor: self.actor,
                action: self.action,
                resource_type: self.resource_type,
                resource_id: self.resource_id,
                metadata: metadata.as_ref().map(AuditMetadata::of),
            },
        })
    }
}

impl AuditChainWriter for EmbeddedAuditEngine {
    fn write(self: Arc<Self>, write: AuditedWrite, in_time: InTime) -> ChainedWrite {
        Box::pin(async move {
            match self.work_as_leader(write, in_time).await {
                Ok(answer) => Ok(ChainedAnswer::Written(answer)),
                Err(AuditError::WriteRefused) => Ok(ChainedAnswer::ConditionUnmet),
                Err(AuditError::TooLate) => Ok(ChainedAnswer::TooLate),
                Err(e) => Err(e.into_storage()),
            }
        })
    }
}

impl EmbeddedAuditEngine {
    async fn work_as_leader(
        self: Arc<Self>,
        write: AuditedWrite,
        in_time: InTime,
    ) -> Result<Vec<u8>, AuditError> {
        let realm = write.realm.clone();
        match decode(&write.event)? {
            LeaderWork::Event(event) => {
                let event = event.into_event(realm)?;
                let written = self.append_together_async(event, write, in_time);
                encode_event(&written.await?)
            }
            LeaderWork::Prune(events) => {
                self.in_a_peer_thread(in_time, move |engine| {
                    engine.prune_batch_here(&realm, &events)
                })
                .await
            }
            LeaderWork::Import(chunk) => {
                self.in_a_peer_thread(in_time, move |engine| {
                    engine.import_chunk_here(&realm, &chunk)
                })
                .await
            }
            LeaderWork::Owed(owed) => {
                let owed = owed.into_owned();
                self.in_a_peer_thread(in_time, move |engine| {
                    let written = engine.write_owed_here(&realm, owed)?;
                    written
                        .as_ref()
                        .map(StoredAuditEvent::from_event)
                        .transpose()
                })
                .await
            }
        }
    }

    async fn in_a_peer_thread<T: serde::Serialize>(
        self: Arc<Self>,
        in_time: InTime,
        work: impl FnOnce(&Self) -> Result<T, AuditError> + Send + 'static,
    ) -> Result<Vec<u8>, AuditError> {
        let _one_of_few = self.peer_writers.acquire().await;
        let engine = Arc::clone(&self);
        tokio::task::spawn_blocking(move || {
            if in_time() {
                encode(&work(&engine)?)
            } else {
                Err(AuditError::TooLate)
            }
        })
        .await
        .unwrap_or_else(|_| Err(AuditError::from(writer_stopped())))
    }

    pub(super) fn on_leader<T: serde::de::DeserializeOwned>(
        &self,
        realm_id: &RealmId,
        work: &LeaderWork<'_>,
    ) -> Result<Option<T>, AuditError> {
        let answer = self
            .storage
            .chain_on_leader(realm_id, &encode(work)?, RowWrite::default())?;
        match answer {
            LeaderChain::NoCluster | LeaderChain::ThisNode => Ok(None),
            LeaderChain::Written(answer) => decode(&answer).map(Some),
            LeaderChain::ConditionUnmet => Err(AuditError::WriteRefused),
        }
    }

    pub(super) fn prune_batch(
        &self,
        realm_id: &RealmId,
        batch: &[EventAddress],
    ) -> Result<u64, AuditError> {
        match self.on_leader(realm_id, &LeaderWork::Prune(Cow::Borrowed(batch)))? {
            Some(deleted) => Ok(deleted),
            None => self.prune_batch_here(realm_id, batch),
        }
    }

    pub(super) fn import_chunk(
        &self,
        realm_id: &RealmId,
        chunk: &ImportChunk,
    ) -> Result<ImportedChunk, AuditError> {
        match self.on_leader(realm_id, &LeaderWork::Import(Cow::Borrowed(chunk)))? {
            Some(imported) => Ok(imported),
            None => self.import_chunk_here(realm_id, chunk),
        }
    }

    pub(super) fn append_in_cluster(
        &self,
        new: &NewEvent,
        rows: RowWrite<'_>,
    ) -> Result<AuditPendingWrite, AuditError> {
        let encoded = encode(&LeaderWork::Event(ForwardedEvent::of(new)?))?;
        let on_leader = self
            .storage
            .chain_on_leader(&new.request.realm_id, &encoded, rows)?;
        let event = match on_leader {
            LeaderChain::NoCluster => return self.append_here(new, rows, None),
            LeaderChain::ThisNode => self.append_together(new, rows)?,
            LeaderChain::Written(event) => decode_event(&event)?,
            LeaderChain::ConditionUnmet => return Err(AuditError::WriteRefused),
        };
        Ok(AuditPendingWrite {
            event,
            handle: StorageDurabilityHandle(StorageDurabilityHandleKind::Immediate),
            on_failure: Box::new(|| ()),
            on_success: Box::new(|| ()),
        })
    }

    pub(super) fn settle(&self, pending: AuditPendingWrite) -> Result<AuditEvent, AuditError> {
        let durable = self.storage.await_batch_durable(pending.handle);
        if durable.is_err() {
            (pending.on_failure)();
        } else {
            (pending.on_success)();
        }
        durable?;
        Ok(pending.event)
    }

    pub(super) fn append_here(
        &self,
        new: &NewEvent,
        rows: RowWrite<'_>,
        in_time: Option<&InTime>,
    ) -> Result<AuditPendingWrite, AuditError> {
        let chain_lock = self.realm_chain_lock(&new.request.realm_id);
        let (event, handle) = {
            let mut cached = lock_off_worker(&chain_lock);
            self.append_to_head(new, rows, in_time, &mut cached)?
        };

        let anchor_storage = Arc::clone(&self.storage);
        let anchor_realm_id = new.request.realm_id.clone();
        Ok(AuditPendingWrite {
            event,
            handle,
            on_failure: Box::new(move || {
                *chain_lock.lock_unpoisoned() = None;
            }),
            on_success: Box::new(move || {
                Self::record_chain_anchor(anchor_storage.as_ref(), &anchor_realm_id);
            }),
        })
    }

    fn append_to_head(
        &self,
        new: &NewEvent,
        rows: RowWrite<'_>,
        in_time: Option<&InTime>,
        cached: &mut Option<ChainHead>,
    ) -> Result<(AuditEvent, StorageDurabilityHandle), AuditError> {
        let realm_id = &new.request.realm_id;
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        let (mut head, mut unchanged) = self.head_to_extend(realm_id, &hmac_key, cached.take())?;
        for _ in 0..MAX_HEAD_CHANGES {
            let staged = self.stage(new, &hmac_key, &head)?;
            let head_row = (keys::chain_head_key(), Self::head_bytes(&staged.head)?);
            let own_rows = [staged.event_rows.as_slice(), &[head_row]].concat();
            let enqueued = if rows.is_empty() && in_time.is_none() {
                self.storage
                    .enqueue_audit_batch(realm_id, &unchanged, &own_rows)?
            } else {
                let conditions = [rows.conditions, std::slice::from_ref(&unchanged)].concat();
                let puts = [rows.puts, &own_rows].concat();
                let rows = RowWrite {
                    conditions: &conditions,
                    puts: &puts,
                    deletes: rows.deletes,
                };
                self.enqueue_in_time(realm_id, rows, in_time)?
            };
            if let Some(handle) = enqueued {
                *cached = Some(staged.head);
                return Ok((staged.event, handle));
            }
            let (now, stored) = self.head_to_extend(realm_id, &hmac_key, None)?;
            if stored == unchanged {
                return Err(AuditError::WriteRefused);
            }
            (head, unchanged) = (now, stored);
        }
        Err(AuditError::chain_busy())
    }

    pub(super) fn enqueue_in_time(
        &self,
        realm_id: &RealmId,
        rows: RowWrite<'_>,
        in_time: Option<&InTime>,
    ) -> Result<Option<StorageDurabilityHandle>, AuditError> {
        let Some(in_time) = in_time else {
            let RowWrite {
                conditions,
                puts,
                deletes,
            } = rows;
            let enqueued = self
                .storage
                .enqueue_write_batch_if(realm_id, conditions, puts, deletes)?;
            return Ok(enqueued);
        };
        match self
            .storage
            .write_batch_in_time(realm_id, rows, &**in_time)?
        {
            InTimeWrite::Written => Ok(Some(StorageDurabilityHandle(
                StorageDurabilityHandleKind::Immediate,
            ))),
            InTimeWrite::ConditionUnmet => Ok(None),
            InTimeWrite::TooLate => Err(AuditError::TooLate),
        }
    }

    pub(super) fn head_to_extend(
        &self,
        realm_id: &RealmId,
        hmac_key: &[u8],
        cached: Option<ChainHead>,
    ) -> Result<(ChainHead, Precondition), AuditError> {
        let key = keys::chain_head_key();
        if let Some(head) = cached {
            let stored = Self::head_bytes(&head)?;
            return Ok((head, Precondition::unchanged(key, stored)));
        }
        let expected = self.storage.get(realm_id, &key)?;
        let head = match &expected {
            Some(bytes) => Self::read_head(bytes, hmac_key)?,
            None => self.head_without_row(realm_id, hmac_key)?,
        };
        Ok((head, Precondition { key, expected }))
    }

    pub(super) fn stage(
        &self,
        new: &NewEvent,
        hmac_key: &[u8],
        head: &ChainHead,
    ) -> Result<Staged, AuditError> {
        let request = &new.request;
        let seq = head.seq + 1;
        let timestamp = self.clock.now().max(Timestamp::from_micros(0));
        let mut event = AuditEvent {
            id: new.id.clone(),
            realm_id: request.realm_id.clone(),
            actor: request.actor.clone(),
            action: request.action.clone(),
            resource_type: request.resource_type.clone(),
            resource_id: request.resource_id.clone(),
            timestamp,
            metadata: request.metadata.clone().map(AuditMetadata::into_json),
            integrity_hash: String::new(),
        };
        event.integrity_hash = Self::compute_hmac_hash(hmac_key, &head.last_hash, &event);

        let new_head = Self::signed_head(
            hmac_key,
            head.anchor.clone(),
            event.integrity_hash.clone(),
            seq,
            head.count + 1,
        );
        let primary_key = keys::encode_event_key(timestamp, seq, &event.id);
        let actor_key = keys::encode_actor_index(&event.actor, timestamp, &event.id);
        let action_key = keys::encode_action_index(event.action.as_str(), timestamp, &event.id);
        let event_rows = [
            (primary_key.clone(), encode_event(&event)?),
            (actor_key, primary_key.clone()),
            (action_key, primary_key),
        ];
        Ok(Staged {
            event,
            head: new_head,
            event_rows,
        })
    }
}
