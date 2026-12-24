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

pub const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);

pub const PAUSE: Duration = SWEEP_INTERVAL.saturating_sub(FIRST_SWEEP_DELAY);

#[derive(Default)]
struct Seen {
    last: Option<(Timestamp, Instant)>,
    stored: Option<Timestamp>,
    pause: Option<(Duration, Instant)>,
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
        let known = match seen.last {
            Some((time, at)) => Ok((Some(after(time, tick.duration_since(at))), Duration::ZERO)),
            None => self.stored_time(),
        };
        let (expected, paused_before) = match known {
            Ok(known) => known,
            Err(e) => {
                warn!(error = %e, "cleanup: the last known time could not be read");
                return false;
            }
        };
        let jumped = expected.filter(|known| {
            now.as_micros().saturating_sub(known.as_micros()) > LARGEST_STEP_MICROS
        });
        if let Some(known) = jumped {
            let paused = match seen.pause {
                Some((lasted, at)) => lasted.saturating_add(tick.duration_since(at)),
                None => {
                    warn!(
                        clock = %rfc3339(now),
                        newest_known_time = %rfc3339(known),
                        "the clock is more than a day ahead of the newest time in the store: \
                         nothing is deleted by age until the server has run for a day. If it was \
                         switched off since then, all is well. If not, correct the clock of this \
                         host (NTP) now"
                    );
                    paused_before
                }
            };
            if paused < PAUSE {
                seen.pause = Some((paused, tick));
                seen.stored = None;
                self.store(known, paused);
                return false;
            }
        }
        seen.pause = None;
        seen.last = Some((now, tick));
        let fresh =
            |at: &Timestamp| now.as_micros().abs_diff(at.as_micros()) < REMEMBER_EVERY_MICROS;
        if !seen.stored.as_ref().is_some_and(fresh) && self.store(now, Duration::ZERO) {
            seen.stored = Some(now);
        }
        true
    }

    fn stored_time(&self) -> Result<(Option<Timestamp>, Duration), IdentityError> {
        let stored = self
            .storage
            .get(&RealmId::system(), &keys::cleanup_time_key())
            .map_err(|e| IdentityError::Storage(Box::new(e)))?;
        if let Some((time, paused)) = stored.as_deref().and_then(decode) {
            return Ok((Some(time), paused));
        }
        Ok((self.newest_event_before_the_start()?, Duration::ZERO))
    }

    fn newest_event_before_the_start(&self) -> Result<Option<Timestamp>, IdentityError> {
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

    fn store(&self, time: Timestamp, paused: Duration) -> bool {
        let _ending = crate::storage::ending_access();
        let paused = i64::try_from(paused.as_micros()).unwrap_or(i64::MAX);
        let row = [time.as_micros().to_le_bytes(), paused.to_le_bytes()].concat();
        let written = self
            .storage
            .put(&RealmId::system(), &keys::cleanup_time_key(), &row);
        if let Err(e) = &written {
            warn!(error = %e, "cleanup: the time could not be stored");
        }
        written.is_ok()
    }
}

fn decode(row: &[u8]) -> Option<(Timestamp, Duration)> {
    let (time, paused) = row.split_first_chunk::<8>()?;
    let paused = i64::from_le_bytes(paused.try_into().ok()?);
    Some((
        Timestamp::from_micros(i64::from_le_bytes(*time)),
        Duration::from_micros(u64::try_from(paused).ok()?),
    ))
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
