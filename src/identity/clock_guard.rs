use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;
use tracing::warn;

use crate::audit::{AuditEngine, AuditQuery};
use crate::core::{Clock, LockUnpoisoned as _, RealmId, Timestamp};
use crate::identity::audit_prune::{FIRST_SWEEP_DELAY, SWEEP_INTERVAL};
use crate::identity::realm_rounds::visit_realms;
use crate::identity::{keys, IdentityEngine, IdentityError};
use crate::storage::StorageEngine;

const LARGEST_STEP_MICROS: i64 = 24 * 60 * 60 * 1_000_000;
const REMEMBER_EVERY_MICROS: u64 = 60 * 60 * 1_000_000;

pub const PAUSE: Duration = SWEEP_INTERVAL.saturating_sub(FIRST_SWEEP_DELAY);

#[derive(Default)]
struct Seen {
    last: Option<(Timestamp, Instant)>,
    stored: Option<Timestamp>,
    paused_since: Option<Instant>,
}

pub struct ClockGuard {
    storage: Arc<dyn StorageEngine>,
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    clock: Arc<dyn Clock>,
    started: Timestamp,
    seen: Mutex<Seen>,
}

impl ClockGuard {
    pub fn new(
        storage: Arc<dyn StorageEngine>,
        identity: Arc<dyn IdentityEngine>,
        audit: Arc<dyn AuditEngine>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let started = clock.now();
        Self {
            storage,
            identity,
            audit,
            clock,
            started,
            seen: Mutex::default(),
        }
    }

    pub fn may_delete_by_age(&self) -> bool {
        if !self.storage.accepts_writes() {
            return true;
        }
        let mut seen = self.seen.lock_unpoisoned();
        let (now, tick) = (self.clock.now(), Instant::now());
        let expected = match seen.last {
            Some((time, at)) => Some(after(time, tick.duration_since(at))),
            None => match self.newest_known_time() {
                Ok(known) => known,
                Err(e) => {
                    warn!(error = %e, "cleanup: the last known time could not be read");
                    return false;
                }
            },
        };
        let jumped = expected.filter(|known| {
            now.as_micros().saturating_sub(known.as_micros()) > LARGEST_STEP_MICROS
        });
        if let Some(known) = jumped {
            if seen.paused_since.is_none() {
                warn!(
                    clock = %rfc3339(now),
                    newest_known_time = %rfc3339(known),
                    "the clock is more than a day ahead of the newest time in the store: nothing \
                     is deleted by age for a day. If the server was switched off since then, all \
                     is well. If not, correct the clock of this host (NTP) now"
                );
            }
            let since = *seen.paused_since.get_or_insert(tick);
            if tick.duration_since(since) < PAUSE {
                return false;
            }
        }
        seen.paused_since = None;
        seen.last = Some((now, tick));
        self.remember(now, &mut seen.stored);
        true
    }

    fn newest_known_time(&self) -> Result<Option<Timestamp>, IdentityError> {
        let stored = self
            .storage
            .get(&RealmId::system(), &keys::cleanup_time_key())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        if let Some(bytes) = stored.and_then(|bytes| bytes.try_into().ok()) {
            return Ok(Some(Timestamp::from_micros(i64::from_le_bytes(bytes))));
        }
        let mut newest = None;
        let mut failure = None;
        visit_realms(self.identity.as_ref(), &mut |realm| {
            let mut query = AuditQuery::for_realm(realm.id().clone());
            query.end_time = Some(self.started);
            query.limit = Some(1);
            match self.audit.recent(&query) {
                Ok(events) => newest = newest.max(events.first().map(|event| event.timestamp)),
                Err(e) => failure = Some(e),
            }
        })?;
        match failure {
            Some(e) => Err(IdentityError::Internal {
                reason: format!("audit log: {e}"),
            }),
            None => Ok(newest),
        }
    }

    fn remember(&self, now: Timestamp, stored: &mut Option<Timestamp>) {
        let fresh =
            |at: &Timestamp| now.as_micros().abs_diff(at.as_micros()) < REMEMBER_EVERY_MICROS;
        if stored.as_ref().is_some_and(fresh) {
            return;
        }
        let _ending = crate::storage::ending_access();
        let row = now.as_micros().to_le_bytes();
        match self
            .storage
            .put(&RealmId::system(), &keys::cleanup_time_key(), &row)
        {
            Ok(()) => *stored = Some(now),
            Err(e) => warn!(error = %e, "cleanup: the time could not be stored"),
        }
    }
}

fn rfc3339(at: Timestamp) -> String {
    time::OffsetDateTime::from_unix_timestamp(at.as_secs())
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| format!("{} s", at.as_secs()))
}

fn after(time: Timestamp, passed: Duration) -> Timestamp {
    time.add_micros(i64::try_from(passed.as_micros()).unwrap_or(i64::MAX))
}
