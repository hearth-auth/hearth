use std::collections::HashSet;
use std::sync::Mutex;

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::AuditEvent;
use crate::audit::AuditImportOutcome;
use crate::core::{AuditEventId, RealmId, Timestamp};
use crate::storage::StorageDurabilityHandle;

use super::append::MAX_HEAD_CHANGES;
use super::{encode_event, restore_marked_metadata, ChainHead, EmbeddedAuditEngine};

pub(super) struct ImportRun<'a> {
    pub(super) engine: &'a EmbeddedAuditEngine,
    pub(super) realm_id: &'a RealmId,
    pub(super) hmac_key: &'a [u8],
    pub(super) known: &'a HashSet<AuditEventId>,
    pub(super) chain_lock: &'a Mutex<Option<ChainHead>>,
    pub(super) restamp: bool,
    pub(super) our_seq: Option<u64>,
    pub(super) batch: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) outcome: AuditImportOutcome,
}

pub(super) struct WrittenChunk {
    pub(super) head: ChainHead,
    pub(super) written: u64,
    pub(super) handle: StorageDurabilityHandle,
}

impl ImportRun<'_> {
    pub(super) fn write_chunk(
        &mut self,
        chunk: &[AuditEvent],
    ) -> Result<Option<WrittenChunk>, AuditError> {
        let chain_lock = self.chain_lock;
        let mut cached = chain_lock.lock().expect("realm chain lock poisoned");
        let new: Vec<&AuditEvent> = chunk
            .iter()
            .filter(|event| !self.known.contains(&event.id))
            .collect();
        self.outcome.duplicates += (chunk.len() - new.len()) as u64;
        if new.is_empty() {
            return Ok(None);
        }
        for _ in 0..MAX_HEAD_CHANGES {
            let (mut head, unchanged) =
                self.engine
                    .head_to_extend(self.realm_id, self.hmac_key, cached.take())?;
            self.restamp |= match self.our_seq {
                None => head.count > 0,
                Some(seq) => head.seq != seq,
            };
            let import_time = self.restamp.then(|| self.engine.clock.now());
            self.batch.clear();
            for source in &new {
                let timestamp = import_time.unwrap_or(source.timestamp);
                head = self.stage_event(imported_event(source, self.realm_id, timestamp), &head)?;
            }
            self.batch.push((
                keys::chain_head_key(),
                EmbeddedAuditEngine::head_bytes(&head)?,
            ));
            let enqueued = self.engine.storage.enqueue_write_batch_if(
                self.realm_id,
                &[unchanged],
                &self.batch,
                &[],
            )?;
            if let Some(handle) = enqueued {
                *cached = Some(head.clone());
                return Ok(Some(WrittenChunk {
                    head,
                    written: new.len() as u64,
                    handle,
                }));
            }
        }
        Err(AuditError::chain_busy())
    }

    fn stage_event(
        &mut self,
        mut event: AuditEvent,
        head: &ChainHead,
    ) -> Result<ChainHead, AuditError> {
        event.integrity_hash =
            EmbeddedAuditEngine::compute_hmac_hash(self.hmac_key, &head.last_hash, &event);
        let seq = head.seq + 1;
        let primary_key = keys::encode_event_key(event.timestamp, seq, &event.id);
        self.batch
            .push((primary_key.clone(), encode_event(&event)?));
        self.batch.push((
            keys::encode_actor_index(&event.actor, event.timestamp, &event.id),
            primary_key.clone(),
        ));
        self.batch.push((
            keys::encode_action_index(event.action.as_str(), event.timestamp, &event.id),
            primary_key,
        ));
        Ok(EmbeddedAuditEngine::signed_head(
            self.hmac_key,
            head.anchor.clone(),
            event.integrity_hash,
            seq,
            head.count + 1,
        ))
    }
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
        metadata: Some(restore_marked_metadata(
            source.metadata.as_ref(),
            source.timestamp,
        )),
        integrity_hash: String::new(),
    }
}
