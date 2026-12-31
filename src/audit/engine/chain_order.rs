use std::cmp::Ordering;
use std::ops::ControlFlow;
use std::sync::Arc;

use super::append::MAX_HEAD_CHANGES;
use super::{
    decode_event, lock_off_worker, ChainHead, ChainVerifier, EmbeddedAuditEngine, GENESIS_HASH,
    PRUNE_BATCH, PRUNE_PAUSE,
};
use crate::audit::error::AuditError;
use crate::audit::keys::{self, EventAddress};
use crate::audit::types::AuditEvent;
use crate::core::{ExportVisitor, LockUnpoisoned, RealmId, Timestamp};
use crate::storage::{ScanEntry, StorageEngine, StorageError};

impl EmbeddedAuditEngine {
    fn visit_addresses(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        visit: &mut dyn FnMut(EventAddress),
    ) -> Result<(), AuditError> {
        let mut unreadable = false;
        self.storage
            .visit_entries(realm_id, start, end, &mut |key, _| {
                match keys::decode_event_key(key) {
                    Some(address) => visit(address),
                    None => unreadable = true,
                }
                ControlFlow::Continue(())
            })?;
        if unreadable {
            return Err(AuditError::Serialization {
                reason: "an audit event has an unreadable key".to_string(),
            });
        }
        Ok(())
    }

    fn all_addresses(
        &self,
        realm_id: &RealmId,
        visit: &mut dyn FnMut(EventAddress),
    ) -> Result<(), AuditError> {
        let prefix = keys::event_scan_prefix();
        self.visit_addresses(realm_id, &prefix, &keys::prefix_end(&prefix), visit)
    }

    pub(super) fn visit_by_number(
        &self,
        realm_id: &RealmId,
        visit: &mut dyn FnMut(EventAddress, &[u8]) -> ControlFlow<()>,
    ) -> Result<(), AuditError> {
        let mut last = 0;
        let mut time_order = true;
        self.all_addresses(realm_id, &mut |event| {
            time_order &= event.number > last;
            last = event.number;
        })?;
        if time_order {
            let prefix = keys::event_scan_prefix();
            self.storage.visit_entries(
                realm_id,
                &prefix,
                &keys::prefix_end(&prefix),
                &mut |key, value| match keys::decode_event_key(key) {
                    Some(address) => visit(address, value),
                    None => ControlFlow::Continue(()),
                },
            )?;
            return Ok(());
        }
        let mut events = Vec::new();
        self.all_addresses(realm_id, &mut |event| events.push(event))?;
        events.sort_unstable();
        for event in events {
            if let Some(value) = self.storage.get(realm_id, &event.key())? {
                if visit(event, &value).is_break() {
                    break;
                }
            }
        }
        Ok(())
    }

    pub(super) fn export_by_number(
        &self,
        realm_id: &RealmId,
        visit: &mut ExportVisitor<'_, AuditEvent>,
    ) -> Result<(), AuditError> {
        let mut failure = None;
        self.visit_by_number(realm_id, &mut |_, value| match decode_event(value) {
            Ok(event) => visit(event),
            Err(e) => {
                failure = Some(e);
                ControlFlow::Break(())
            }
        })?;
        failure.map_or(Ok(()), Err)
    }

    pub(super) fn chain_break(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<Option<String>, AuditError> {
        let check_lock = Self::realm_lock(&self.check_locks, realm_id);
        let _one_check_at_a_time = check_lock.lock_unpoisoned();
        if self.first_break(realm_id, start, end)?.is_none() {
            return Ok(None);
        }
        let Some(place) = self.first_break(realm_id, start, end)? else {
            return Ok(None);
        };
        let Some(snapshot) = self.storage.read_snapshot()? else {
            return Ok(Some(place));
        };
        self.over(snapshot).first_break(realm_id, start, end)
    }

    pub(super) fn over(&self, storage: Arc<dyn StorageEngine>) -> Self {
        Self {
            kek: self.kek,
            known_realms_only: self.known_realms_only,
            ..Self::new(storage, Arc::clone(&self.clock))
        }
    }

    fn first_break(
        &self,
        realm_id: &RealmId,
        start: Option<Timestamp>,
        end: Option<Timestamp>,
    ) -> Result<Option<String>, AuditError> {
        let key = self.peek_realm_hmac_key(realm_id)?;
        let head = match &key {
            Some(key) => match self.load_head(realm_id, key) {
                Err(e @ AuditError::IntegrityViolation { .. }) => return Ok(Some(e.to_string())),
                head => head?,
            },
            None => None,
        };
        let (Some(key), Some(head)) = (key, head) else {
            let holds_events =
                self.storage
                    .count_prefix(realm_id, &keys::event_scan_prefix(), 1)?
                    > 0;
            let missing = holds_events || self.chain_was_established(realm_id)?;
            return Ok(missing.then(|| "the head or the key of the chain is missing".to_string()));
        };

        let whole = start.is_none() && end.is_none();
        let mut verifier = ChainVerifier::new(&key, &head.anchor);
        let mut number = head.seq.saturating_sub(head.count);
        let mut newest = head.seq;
        let mut wrong = None;
        let walk = self.visit_by_number(realm_id, &mut |address, value| {
            if address.number > head.seq {
                newest = newest.max(address.number);
                return ControlFlow::Continue(());
            }
            number += 1;
            let linked = address.number == number
                && decode_event(value).is_ok_and(|event| {
                    let checked = start.is_none_or(|from| address.time >= from)
                        && end.is_none_or(|to| address.time < to);
                    if checked {
                        event.timestamp == address.time
                            && *event.id.as_uuid() == address.id
                            && verifier.check(&event)
                    } else {
                        verifier.prev = event.integrity_hash;
                        true
                    }
                });
            if linked {
                return ControlFlow::Continue(());
            }
            wrong = Some(match address.number.cmp(&number) {
                Ordering::Equal => format!(
                    "event {} (number {number}, time {}) was changed, or does not follow the \
                     event before it",
                    address.id,
                    address.time.as_micros()
                ),
                Ordering::Less => format!(
                    "event {} has the number {}, and number {number} comes next",
                    address.id, address.number
                ),
                Ordering::Greater => {
                    format!("event number {number} is missing or not in its place")
                }
            });
            ControlFlow::Break(())
        });
        match walk {
            Err(e @ AuditError::Serialization { .. }) => return Ok(Some(e.to_string())),
            walk => walk?,
        }
        if wrong.is_some() {
            return Ok(wrong);
        }
        let recorded_meanwhile = newest == head.seq
            || self
                .load_head(realm_id, &key)?
                .is_some_and(|head| head.seq >= newest);
        if !recorded_meanwhile {
            return Ok(Some(format!(
                "the log holds event number {newest}, but its head ends at number {}",
                head.seq
            )));
        }
        let complete = !whole
            || (number == head.seq
                && super::integrity_tag_matches(&verifier.prev, &head.last_hash));
        Ok((!complete).then(|| {
            format!(
                "the newest events are missing or changed: the log ends at number {number}, its \
                 head at number {}",
                head.seq
            )
        }))
    }

    pub(super) fn prune_older_than(
        &self,
        realm_id: &RealmId,
        cutoff: Timestamp,
    ) -> Result<u64, AuditError> {
        let Some(head) = self.head_before_listing(realm_id)? else {
            return Ok(0);
        };
        let prefix = keys::event_scan_prefix();
        let old_end = keys::event_scan_end(cutoff);
        let after_now = self.clock.now().add_micros(1).max(cutoff);
        let mut events = Vec::new();
        let mut list = |event: EventAddress| {
            if event.number <= head.seq {
                events.push(event);
            }
        };
        self.visit_addresses(realm_id, &prefix, &old_end, &mut list)?;
        self.visit_addresses(
            realm_id,
            &keys::event_scan_start(after_now),
            &keys::prefix_end(&prefix),
            &mut list,
        )?;
        events.sort_unstable();
        let first = head.seq.saturating_sub(head.count) + 1;
        if !events
            .iter()
            .map(|event| event.number)
            .eq((first..).take(events.len()))
        {
            let mut kept = u64::MAX;
            self.visit_addresses(
                realm_id,
                &old_end,
                &keys::event_scan_start(after_now),
                &mut |event| kept = kept.min(event.number),
            )?;
            events.truncate(events.partition_point(|event| event.number < kept));
        }
        let last_old = events.iter().rposition(|event| event.time < cutoff);
        events.truncate(last_old.map_or(0, |last| last + 1));
        self.prune_events(realm_id, &events)
    }

    pub(super) fn prune_lowest(&self, realm_id: &RealmId, n: u64) -> Result<u64, AuditError> {
        let Some(head) = self.head_before_listing(realm_id)? else {
            return Ok(0);
        };
        let mut events = Vec::new();
        self.all_addresses(realm_id, &mut |event| {
            if event.number <= head.seq {
                events.push(event);
            }
        })?;
        events.sort_unstable();
        events.truncate(usize::try_from(n).unwrap_or(usize::MAX));
        self.prune_events(realm_id, &events)
    }

    fn head_before_listing(&self, realm_id: &RealmId) -> Result<Option<ChainHead>, AuditError> {
        let prefix = keys::event_scan_prefix();
        if self.storage.count_prefix(realm_id, &prefix, 1)? == 0 {
            return Ok(None);
        }
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        self.load_or_init_head(realm_id, &hmac_key).map(Some)
    }

    fn prune_events(&self, realm_id: &RealmId, events: &[EventAddress]) -> Result<u64, AuditError> {
        let mut deleted = 0;
        for (i, batch) in events.chunks(PRUNE_BATCH).enumerate() {
            if i > 0 {
                std::thread::sleep(PRUNE_PAUSE);
            }
            deleted += self.prune_batch(realm_id, batch)?;
        }
        Ok(deleted)
    }

    pub(super) fn prune_batch_here(
        &self,
        realm_id: &RealmId,
        batch: &[EventAddress],
    ) -> Result<u64, AuditError> {
        if self.storage.is_a_quarter_of_the_disk_reserve_used() {
            return Err(AuditError::from(StorageError::DiskFull));
        }
        let _ending = crate::storage::ending_access();
        let chain_lock = self.realm_chain_lock(realm_id);
        let mut cached = lock_off_worker(&chain_lock);
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        for _ in 0..MAX_HEAD_CHANGES {
            let (head, unchanged) = self.head_to_extend(realm_id, &hmac_key, cached.take())?;
            let mut entries = Vec::with_capacity(batch.len());
            for event in batch {
                let key = event.key();
                if let Some(value) = self.storage.get(realm_id, &key)? {
                    entries.push(ScanEntry { key, value });
                }
            }
            if entries.is_empty() {
                return Ok(0);
            }
            let (new_head, delete_keys, deleted) =
                Self::plan_prune(&hmac_key, &head, entries.iter())?;
            let head_row = (keys::chain_head_key(), Self::head_bytes(&new_head)?);
            let Some(handle) = self.storage.enqueue_write_batch_if(
                realm_id,
                &[unchanged],
                &[head_row],
                &delete_keys,
            )?
            else {
                continue;
            };
            *cached = Some(new_head);
            drop(cached);

            if let Err(e) = self.storage.await_batch_durable(handle) {
                *chain_lock.lock_unpoisoned() = None;
                return Err(AuditError::from(e));
            }
            return Ok(deleted);
        }
        Err(AuditError::chain_busy())
    }

    pub(super) fn head_of_stored_events(
        &self,
        realm_id: &RealmId,
    ) -> Result<(String, u64, u64), AuditError> {
        let mut last: Option<EventAddress> = None;
        let mut count = 0;
        self.all_addresses(realm_id, &mut |event| {
            count += 1;
            last = last.max(Some(event));
        })?;
        let Some(last) = last else {
            return Ok((GENESIS_HASH.to_string(), 0, 0));
        };
        let value = self.storage.get(realm_id, &last.key())?;
        let hash = match value {
            Some(value) => decode_event(&value)?.integrity_hash,
            None => GENESIS_HASH.to_string(),
        };
        Ok((hash, last.number, count))
    }
}
