use std::collections::HashSet;
use std::sync::Mutex;

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::AuditEvent;
use crate::audit::AuditImportOutcome;
use crate::core::{AuditEventId, RealmId, Timestamp};
use crate::storage::StorageDurabilityHandle;

use super::{encode_event, restore_marked_metadata, ChainHead, EmbeddedAuditEngine};

pub(super) struct ImportRun<'a> {
    pub(super) engine: &'a EmbeddedAuditEngine,
    pub(super) realm_id: &'a RealmId,
    pub(super) hmac_key: &'a [u8],
    pub(super) known: &'a HashSet<AuditEventId>,
    pub(super) chain_lock: &'a Mutex<Option<ChainHead>>,
    pub(super) now: Timestamp,
    pub(super) restamp: bool,
    pub(super) stamp: Timestamp,
    pub(super) last_written: Option<Timestamp>,
    pub(super) newest_written: Option<Timestamp>,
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
        let mut head = match cached.as_ref() {
            Some(h) => h.clone(),
            None => self
                .engine
                .load_or_init_head(self.realm_id, self.hmac_key)?,
        };
        let interleaved = match self.our_seq {
            None => head.count > 0,
            Some(seq) => head.seq != seq,
        };
        if interleaved {
            self.restamp = true;
            self.stamp = self
                .stamp
                .max(self.engine.next_event_time(self.realm_id, &mut head)?);
        }
        let mut written = 0u64;
        for source in chunk {
            if self.known.contains(&source.id) {
                self.outcome.duplicates += 1;
                continue;
            }
            let timestamp = self.next_timestamp(source);
            head = self.stage_event(imported_event(source, self.realm_id, timestamp), &head)?;
            written += 1;
        }
        if written == 0 {
            return Ok(None);
        }
        self.batch.push((
            keys::chain_head_key(),
            EmbeddedAuditEngine::head_bytes(&head)?,
        ));
        let enqueued = self
            .engine
            .storage
            .enqueue_batch(self.realm_id, &self.batch);
        self.batch.clear();
        let handle = match enqueued {
            Ok(h) => h,
            Err(e) => {
                *cached = None;
                return Err(AuditError::from(e));
            }
        };
        *cached = Some(head.clone());
        Ok(Some(WrittenChunk {
            head,
            written,
            handle,
        }))
    }

    fn next_timestamp(&mut self, source: &AuditEvent) -> Timestamp {
        if !self.restamp
            && (source.timestamp > self.now
                || self
                    .last_written
                    .is_some_and(|last| source.timestamp < last))
        {
            tracing::warn!(
                realm = %self.realm_id,
                "audit import: the events do not match their plan; stamping the \
                 rest with the import time"
            );
            self.restamp = true;
            self.stamp = self.stamp.max(self.newest_written.unwrap_or(self.stamp));
        }
        let timestamp = if self.restamp {
            self.stamp
        } else {
            source.timestamp
        };
        self.last_written = Some(timestamp);
        self.newest_written = self.newest_written.max(Some(timestamp));
        timestamp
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
        Ok(ChainHead {
            newest: Some(event.timestamp),
            clock_is_behind: head.clock_is_behind,
            ..EmbeddedAuditEngine::signed_head(
                self.hmac_key,
                head.anchor.clone(),
                event.integrity_hash,
                seq,
                head.count + 1,
            )
        })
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
