use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::{AuditEvent, CreateAuditEvent};
use crate::audit::{AuditMetadata, OwedPayment, Recorded};
use crate::core::{AuditEventId, LockUnpoisoned, RealmId, Timestamp, OWED_AUDIT_KEY_PREFIX};
use crate::storage::{RetryClass, ScanEntry, StorageError, VainWait, WriteTrace};

use super::append::{decode, encode, ForwardedEvent, LeaderWork, NewEvent, MAX_HEAD_CHANGES};
use super::{decode_event, lock_off_worker, EmbeddedAuditEngine, StoredAuditEvent};

const MAX_OWED_ROWS: usize = 10_000;

const CLOCK_MARGIN_MICROS: i64 = 60 * 60 * 1_000_000;

const LONG_WAIT: Duration = Duration::from_secs(1);

const SECONDS_FROM_STAMP_TO_COMMIT: i64 = 5;

#[derive(Default)]
pub(super) struct OwedRows(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    since: HashMap<Vec<u8>, Instant>,
    all_known: bool,
}

impl OwedRows {
    fn add(&self, key: &[u8]) -> bool {
        let mut kept = self.0.lock_unpoisoned();
        let room = kept.since.len() < MAX_OWED_ROWS;
        if room {
            kept.since.insert(key.to_vec(), Instant::now());
        }
        room
    }

    fn remove(&self, key: &[u8]) {
        self.0.lock_unpoisoned().since.remove(key);
    }

    fn look_again(&self) {
        self.0.lock_unpoisoned().all_known = false;
    }

    fn start_look(&self) -> bool {
        let mut kept = self.0.lock_unpoisoned();
        let needed = !(kept.all_known && kept.since.is_empty());
        kept.all_known = true;
        needed
    }

    fn found(&self, rows: Vec<ScanEntry>) -> Vec<FoundRow> {
        let mut kept = self.0.lock_unpoisoned();
        let now = Instant::now();
        let found = rows.into_iter().map(|row| {
            let known_since = kept.since.get(&row.key).copied();
            FoundRow {
                since: *kept.since.entry(row.key.clone()).or_insert(now),
                is_new: known_since.is_none(),
                row,
            }
        });
        found.collect()
    }
}

struct FoundRow {
    row: ScanEntry,
    since: Instant,
    is_new: bool,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct OwedEvent {
    event: ForwardedEvent,
    changed_at: Timestamp,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct OwedRow {
    realm: RealmId,
    owed: OwedEvent,
    first_write_may_land_for: Duration,
}

struct Window<'a> {
    actor: &'a str,
    since: Timestamp,
    id: &'a AuditEventId,
}

#[derive(serde::Serialize)]
struct ChangedAt {
    changed_at_micros: i64,
}

impl EmbeddedAuditEngine {
    pub(super) fn append_or_owe(&self, request: &CreateAuditEvent) -> Result<Recorded, AuditError> {
        let changed_at = self.clock.now();
        let new = NewEvent::of(request);
        let vain_wait = WriteTrace::recent_vain_wait();
        let was_sent = vain_wait.is_none();
        let may_send_later = vain_wait.as_ref().is_some_and(|w| !w.was_last_attempt);
        let mut error = match vain_wait {
            Some(wait) => AuditError::from(wait.ended_with),
            None => match self.try_once(&new, false) {
                Ok(event) => return Ok(Recorded::Written(event)),
                Err(error) => error,
            },
        };
        if helped_by_waiting(&error).is_none() {
            return Err(error);
        }
        let may_land_for = if was_sent {
            self.storage.write_window()
        } else {
            Duration::ZERO
        };
        let Err(not_kept) = self.owe(&new, changed_at, may_land_for) else {
            return Ok(Recorded::Owed(error));
        };
        if may_send_later {
            match self.try_once(&new, true) {
                Ok(event) => return Ok(Recorded::Written(event)),
                Err(last) => error = last,
            }
        }
        tracing::error!(
            realm_id = %request.realm_id,
            action = %request.action,
            resource_type = %request.resource_type,
            resource_id = %request.resource_id,
            error = %not_kept,
            "the audit event of a change could not be kept on this node to be written later"
        );
        Err(error)
    }

    fn try_once(&self, new: &NewEvent, was_last_attempt: bool) -> Result<AuditEvent, AuditError> {
        let started = Instant::now();
        self.append_new(new).inspect_err(|error| {
            if let Some(error) = helped_by_waiting(error) {
                if started.elapsed() >= LONG_WAIT {
                    WriteTrace::note_vain_wait(VainWait {
                        ended_with: error.copy(),
                        was_last_attempt,
                    });
                }
            }
        })
    }

    fn owe(
        &self,
        new: &NewEvent,
        changed_at: Timestamp,
        first_write_may_land_for: Duration,
    ) -> Result<(), AuditError> {
        let row = encode(&OwedRow {
            realm: new.request.realm_id.clone(),
            owed: OwedEvent {
                event: ForwardedEvent::of(new)?,
                changed_at,
            },
            first_write_may_land_for,
        })?;
        let key = keys::owed_event_key(changed_at, &new.id);
        if !self.owed.add(&key) {
            return Err(AuditError::from(StorageError::Io(std::io::Error::other(
                format!("this node already keeps {MAX_OWED_ROWS} events that are not written"),
            ))));
        }
        let kept = self.storage.put_node_local(&RealmId::system(), &key, &row);
        if kept.is_err() {
            self.owed.remove(&key);
            self.owed.look_again();
        }
        Ok(kept?)
    }

    pub(super) fn pay_owed_rows(
        &self,
        stopping: &dyn Fn() -> bool,
        paid: &mut dyn FnMut(&AuditEvent),
    ) -> Result<OwedPayment, AuditError> {
        let mut payment = OwedPayment::default();
        if !self.owed.start_look() {
            return Ok(payment);
        }
        let system = RealmId::system();
        let end = keys::prefix_end(OWED_AUDIT_KEY_PREFIX);
        let rows = self
            .storage
            .scan(&system, OWED_AUDIT_KEY_PREFIX, &end)
            .inspect_err(|_| self.owed.look_again())?;
        let rows = self.owed.found(rows);
        payment.left = rows.len();
        for FoundRow { row, since, is_new } in rows {
            if stopping() || self.storage.serves_reads().is_err() {
                break;
            }
            let owed: OwedRow = match decode(&row.value) {
                Ok(owed) => owed,
                Err(e) => {
                    if is_new {
                        tracing::error!(
                            error = %e,
                            key = %String::from_utf8_lossy(&row.key),
                            "this node keeps an audit event that it cannot read; the event is \
                             missing from the audit log and its row stays on the node"
                        );
                    }
                    continue;
                }
            };
            if since.elapsed() < owed.first_write_may_land_for {
                continue;
            }
            let written = catch_unwind(AssertUnwindSafe(|| self.pay(owed)));
            let written = written.unwrap_or_else(|_| {
                Err(AuditError::from(StorageError::Io(std::io::Error::other(
                    "the write of the event panicked",
                ))))
            });
            let removed = written.and_then(|event| {
                self.storage.delete_node_local(&system, &row.key)?;
                Ok(event)
            });
            match removed {
                Ok(event) => {
                    self.owed.remove(&row.key);
                    payment.left -= 1;
                    if let Some(event) = event {
                        payment.paid += 1;
                        paid(&event);
                    }
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    "an audit event that this node keeps is still not written; it stays on the \
                     node and is tried again"
                ),
            }
        }
        Ok(payment)
    }

    fn pay(&self, row: OwedRow) -> Result<Option<AuditEvent>, AuditError> {
        let OwedRow { realm, owed, .. } = row;
        let on_leader: Option<Option<StoredAuditEvent>> =
            self.on_leader(&realm, &LeaderWork::Owed(Cow::Borrowed(&owed)))?;
        let written = match on_leader {
            Some(answer) => answer.map(StoredAuditEvent::into_event).transpose()?,
            None => self.write_owed_here(&realm, owed)?,
        };
        if written.is_none() {
            tracing::info!(realm_id = %realm, "dropped a late audit event of a deleted realm");
        }
        Ok(written)
    }

    pub(super) fn write_owed_here(
        &self,
        realm: &RealmId,
        owed: OwedEvent,
    ) -> Result<Option<AuditEvent>, AuditError> {
        let OwedEvent { event, changed_at } = owed;
        let mut new = event.into_event(realm.clone())?;
        let _ending = new
            .request
            .action
            .is_a_removal()
            .then(crate::storage::ending_access);
        let changed_at_micros = changed_at.as_micros();
        let late = ChangedAt { changed_at_micros };
        new.request.metadata = Some(match new.request.metadata.take() {
            Some(metadata) => metadata.with(&late),
            None => AuditMetadata::of(&late),
        });
        if !self.takes_events_of(realm)? {
            return Ok(None);
        }
        let since = changed_at.sub_micros(CLOCK_MARGIN_MICROS);
        let whole = Window {
            actor: &new.request.actor,
            since,
            id: &new.id,
        };
        let hmac_key = self.get_realm_hmac_key(realm)?;
        let looked_up_to = self.head_to_extend(realm, &hmac_key, None)?.0.seq;
        let stamped_from = self
            .clock
            .now()
            .sub_micros(SECONDS_FROM_STAMP_TO_COMMIT * 1_000_000);
        if let Some(event) = self.written_in(realm, &whole)? {
            return Ok(Some(event));
        }
        let chain_lock = self.realm_chain_lock(realm);
        let mut cached = lock_off_worker(&chain_lock);
        *cached = None;
        for _ in 0..MAX_HEAD_CHANGES {
            if !self.takes_events_of(realm)? {
                return Ok(None);
            }
            let hmac_key = self.get_realm_hmac_key(realm)?;
            let (head, unchanged) = self.head_to_extend(realm, &hmac_key, None)?;
            let newer = (looked_up_to, head.seq);
            if !self.is_absent_from(realm, newer, stamped_from, &new.id)? {
                if let Some(event) = self.written_in(realm, &whole)? {
                    return Ok(Some(event));
                }
            }
            let staged = self.stage(&new, &hmac_key, &head)?;
            let head_row = (keys::chain_head_key(), Self::head_bytes(&staged.head)?);
            let rows = [staged.event_rows.as_slice(), &[head_row]].concat();
            let enqueued = self.storage.enqueue_audit_batch(realm, &unchanged, &rows)?;
            if let Some(handle) = enqueued {
                self.storage.await_batch_durable(handle)?;
                *cached = Some(staged.head);
                Self::record_chain_anchor(self.storage.as_ref(), realm);
                return Ok(Some(staged.event));
            }
        }
        Err(AuditError::chain_busy())
    }

    fn is_absent_from(
        &self,
        realm: &RealmId,
        (after, up_to): (u64, u64),
        since: Timestamp,
        id: &AuditEventId,
    ) -> Result<bool, AuditError> {
        let mut others = 0;
        let mut absent = true;
        let (start, end) = (
            keys::event_scan_start(since),
            keys::prefix_end(&keys::event_scan_prefix()),
        );
        self.storage.visit_keys(realm, &start, &end, &mut |key| {
            let newer = keys::decode_event_key(key).filter(|event| event.number > after);
            if let Some(event) = newer {
                absent &= event.id != *id.as_uuid();
                others += 1;
            }
            ControlFlow::Continue(())
        })?;
        Ok(absent && up_to.checked_sub(after) == Some(others))
    }

    fn written_in(
        &self,
        realm: &RealmId,
        window: &Window<'_>,
    ) -> Result<Option<AuditEvent>, AuditError> {
        let Window { actor, since, id } = *window;
        let by_actor = keys::actor_scan_prefix(actor);
        let (start, end) = (
            keys::time_bound(&by_actor, since),
            keys::prefix_end(&by_actor),
        );
        let mut found = None;
        self.storage.visit_keys(realm, &start, &end, &mut |key| {
            if key.ends_with(id.as_uuid().as_bytes()) {
                found = Some(key.to_vec());
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })?;
        let Some(index) = found else { return Ok(None) };
        let Some(address) = self.storage.get(realm, &index)? else {
            return Ok(None);
        };
        let event = self.storage.get(realm, &address)?;
        event.as_deref().map(decode_event).transpose()
    }
}

fn helped_by_waiting(error: &AuditError) -> Option<&StorageError> {
    let AuditError::Storage(e) = error else {
        return None;
    };
    e.downcast_ref::<StorageError>().filter(|e| {
        matches!(
            e.retry_class(),
            Some(RetryClass::Unavailable | RetryClass::OutcomeUnknown)
        )
    })
}
