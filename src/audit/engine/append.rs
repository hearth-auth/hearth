use std::sync::Arc;

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::{AuditAction, AuditEvent, CreateAuditEvent};
use crate::audit::{AuditMetadata, AuditPendingWrite};
use crate::cluster::{AuditChainWriter, AuditedWrite, ChainedWrite};
use crate::codec;
use crate::core::{AuditEventId, RealmId, Timestamp};
use crate::storage::{
    LeaderChain, Precondition, StorageDurabilityHandle, StorageDurabilityHandleKind,
};

use super::{decode_event, encode_event, ChainHead, EmbeddedAuditEngine};

pub(super) const MAX_HEAD_CHANGES: usize = 32;

pub(super) type Row = (Vec<u8>, Vec<u8>);

pub(super) struct Staged {
    pub(super) event: AuditEvent,
    pub(super) head: ChainHead,
    pub(super) event_rows: [Row; 3],
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct ForwardedEvent {
    actor: String,
    action: AuditAction,
    resource_type: String,
    resource_id: String,
    metadata_json: Option<Vec<u8>>,
}

impl ForwardedEvent {
    pub(super) fn encode(request: &CreateAuditEvent) -> Result<Vec<u8>, AuditError> {
        let metadata_json = request
            .metadata
            .clone()
            .map(|m| serde_json::to_vec(&m.into_json()))
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;
        codec::encode(&Self {
            actor: request.actor.clone(),
            action: request.action.clone(),
            resource_type: request.resource_type.clone(),
            resource_id: request.resource_id.clone(),
            metadata_json,
        })
        .map_err(|reason| AuditError::Serialization { reason })
    }

    fn decode(bytes: &[u8], realm_id: RealmId) -> Result<CreateAuditEvent, AuditError> {
        let event: Self =
            codec::decode(bytes).map_err(|reason| AuditError::Serialization { reason })?;
        let metadata = event
            .metadata_json
            .map(|json| serde_json::from_slice::<serde_json::Value>(&json))
            .transpose()
            .map_err(|e| AuditError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(CreateAuditEvent {
            realm_id,
            actor: event.actor,
            action: event.action,
            resource_type: event.resource_type,
            resource_id: event.resource_id,
            metadata: metadata.as_ref().map(AuditMetadata::of),
        })
    }
}

impl AuditChainWriter for EmbeddedAuditEngine {
    fn write(self: Arc<Self>, write: AuditedWrite) -> ChainedWrite {
        Box::pin(async move {
            let written = match ForwardedEvent::decode(&write.event, write.realm) {
                Ok(request) => {
                    self.append_together_async(request, write.conditions, write.rows)
                        .await
                }
                Err(e) => Err(e),
            };
            match written.and_then(|event| encode_event(&event)) {
                Ok(event) => Ok(Some(event)),
                Err(AuditError::WriteRefused) => Ok(None),
                Err(e) => Err(e.into_storage()),
            }
        })
    }
}

impl EmbeddedAuditEngine {
    pub(super) fn append_in_cluster(
        &self,
        request: &CreateAuditEvent,
        conditions: &[Precondition],
        rows: &[Row],
    ) -> Result<AuditPendingWrite, AuditError> {
        let encoded = ForwardedEvent::encode(request)?;
        let on_leader =
            self.storage
                .chain_on_leader(&request.realm_id, &encoded, conditions, rows)?;
        let event = match on_leader {
            LeaderChain::NoCluster => return self.append_here(request, conditions, rows),
            LeaderChain::ThisNode => self.append_together(request, conditions, rows)?,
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
        request: &CreateAuditEvent,
        conditions: &[Precondition],
        rows: &[Row],
    ) -> Result<AuditPendingWrite, AuditError> {
        let chain_lock = self.realm_chain_lock(&request.realm_id);
        let (event, handle) = {
            let mut cached = chain_lock.lock().expect("realm chain lock poisoned");
            self.append_to_head(request, conditions, rows, &mut cached)?
        };

        let anchor_storage = Arc::clone(&self.storage);
        let anchor_realm_id = request.realm_id.clone();
        Ok(AuditPendingWrite {
            event,
            handle,
            on_failure: Box::new(move || {
                *chain_lock.lock().expect("realm chain lock poisoned") = None;
            }),
            on_success: Box::new(move || {
                Self::record_chain_anchor(anchor_storage.as_ref(), &anchor_realm_id);
            }),
        })
    }

    fn append_to_head(
        &self,
        request: &CreateAuditEvent,
        conditions: &[Precondition],
        rows: &[Row],
        cached: &mut Option<ChainHead>,
    ) -> Result<(AuditEvent, StorageDurabilityHandle), AuditError> {
        let realm_id = &request.realm_id;
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        let (mut head, mut unchanged) = self.head_to_extend(realm_id, &hmac_key, cached.take())?;
        for _ in 0..MAX_HEAD_CHANGES {
            let staged = self.stage(request, &hmac_key, &head)?;
            let head_row = (keys::chain_head_key(), Self::head_bytes(&staged.head)?);
            let own_rows = [staged.event_rows.as_slice(), &[head_row]].concat();
            let enqueued = if rows.is_empty() && conditions.is_empty() {
                self.storage
                    .enqueue_audit_batch(realm_id, &unchanged, &own_rows)?
            } else {
                let conditions = [conditions, std::slice::from_ref(&unchanged)].concat();
                let rows = [rows, &own_rows].concat();
                self.storage
                    .enqueue_write_batch_if(realm_id, &conditions, &rows, &[])?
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
        request: &CreateAuditEvent,
        hmac_key: &[u8],
        head: &ChainHead,
    ) -> Result<Staged, AuditError> {
        let seq = head.seq + 1;
        let timestamp = self.clock.now().max(Timestamp::from_micros(0));
        let mut event = AuditEvent {
            id: AuditEventId::generate(),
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
