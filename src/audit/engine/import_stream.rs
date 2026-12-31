use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::AuditEvent;
use crate::core::{LockUnpoisoned, RealmId, Timestamp};

use super::append::{Row, MAX_HEAD_CHANGES};
use super::{encode_event, held_events, lock_off_worker, ChainHead, EmbeddedAuditEngine};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct ImportChunk {
    #[serde(with = "stored_events")]
    pub(super) events: Vec<AuditEvent>,
    pub(super) restamp: bool,
    pub(super) our_seq: Option<u64>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct ImportedChunk {
    pub(super) seq: u64,
    pub(super) restamped: bool,
}

mod stored_events {
    use serde::{de, ser, Deserialize, Deserializer, Serializer};

    use super::super::StoredAuditEvent;
    use super::AuditEvent;

    pub(super) fn serialize<S: Serializer>(
        events: &[AuditEvent],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let stored = events.iter().map(StoredAuditEvent::from_event);
        let stored: Vec<_> = stored
            .collect::<Result<_, _>>()
            .map_err(ser::Error::custom)?;
        serializer.collect_seq(stored)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<AuditEvent>, D::Error> {
        let stored = Vec::<StoredAuditEvent>::deserialize(deserializer)?;
        let events = stored.into_iter().map(StoredAuditEvent::into_event);
        events.collect::<Result<_, _>>().map_err(de::Error::custom)
    }
}

impl EmbeddedAuditEngine {
    pub(super) fn import_chunk_here(
        &self,
        realm_id: &RealmId,
        chunk: &ImportChunk,
    ) -> Result<ImportedChunk, AuditError> {
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        let chain_lock = self.realm_chain_lock(realm_id);
        let mut cached = lock_off_worker(&chain_lock);
        let mut restamped = chunk.restamp;
        for _ in 0..MAX_HEAD_CHANGES {
            let (mut head, unchanged) = self.head_to_extend(realm_id, &hmac_key, cached.take())?;
            restamped |= match chunk.our_seq {
                None => head.count > 0,
                Some(seq) => head.seq != seq,
            };
            let import_time = restamped.then(|| self.clock.now());
            let mut rows = Vec::with_capacity(chunk.events.len() * 4 + 1);
            for source in &chunk.events {
                let timestamp = import_time.unwrap_or(source.timestamp);
                let event = imported_event(source, realm_id, timestamp);
                head = stage_event(event, &hmac_key, &head, &mut rows)?;
            }
            rows.push((keys::chain_head_key(), Self::head_bytes(&head)?));
            let enqueued =
                self.storage
                    .enqueue_write_batch_if(realm_id, &[unchanged], &rows, &[])?;
            let Some(handle) = enqueued else { continue };
            let seq = head.seq;
            *cached = Some(head);
            drop(cached);

            if let Err(e) = self.storage.await_batch_durable(handle) {
                *chain_lock.lock_unpoisoned() = None;
                return Err(AuditError::from(e));
            }
            return Ok(ImportedChunk { seq, restamped });
        }
        Err(AuditError::chain_busy())
    }
}

fn stage_event(
    mut event: AuditEvent,
    hmac_key: &[u8],
    head: &ChainHead,
    rows: &mut Vec<Row>,
) -> Result<ChainHead, AuditError> {
    event.integrity_hash =
        EmbeddedAuditEngine::compute_hmac_hash(hmac_key, &head.last_hash, &event);
    let seq = head.seq + 1;
    let primary_key = keys::encode_event_key(event.timestamp, seq, &event.id);
    rows.push((primary_key.clone(), encode_event(&event)?));
    rows.push((
        keys::encode_actor_index(&event.actor, event.timestamp, &event.id),
        primary_key.clone(),
    ));
    rows.push((
        keys::encode_action_index(event.action.as_str(), event.timestamp, &event.id),
        primary_key,
    ));
    if let Some(row) = held_events::restored_row(&event) {
        rows.push((row, Vec::new()));
    }
    Ok(EmbeddedAuditEngine::signed_head(
        hmac_key,
        head.anchor.clone(),
        event.integrity_hash,
        seq,
        head.count + 1,
    ))
}

fn imported_event(source: &AuditEvent, realm_id: &RealmId, timestamp: Timestamp) -> AuditEvent {
    AuditEvent {
        id: source.id.clone(),
        realm_id: realm_id.clone(),
        actor: source.actor.clone(),
        action: source.action.clone(),
        resource_type: source.resource_type.clone(),
        resource_id: source.resource_id.clone(),
        timestamp,
        metadata: Some(held_events::restore_marked_metadata(
            source.metadata.as_ref(),
            source.timestamp,
        )),
        integrity_hash: String::new(),
    }
}
