use crate::core::{LockUnpoisoned, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::{NewestMagicLink, MAGIC_LINK_EXPIRY_MICROS};
use crate::identity::prelude::*;

use super::{AttemptTracker, EmbeddedIdentityEngine, RateTrackerBlob};

impl EmbeddedIdentityEngine {
    pub(super) fn magic_link_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::magic_link_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    pub(super) fn magic_link_tracker_key_hashed(realm_id: &RealmId, email_hash: &str) -> String {
        format!("magic:{}:{email_hash}", realm_id.as_uuid())
    }

    pub(super) fn check_magic_link_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let key = Self::magic_link_tracker_key(realm_id, email);
        let trackers = self.magic_link_rate_trackers.lock_unpoisoned();
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::MAGIC_LINK_MAX_REQUESTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::MAGIC_LINK_RATE_WINDOW_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub(super) fn record_magic_link_request(&self, realm_id: &RealmId, email: &str) {
        let key = Self::magic_link_tracker_key(realm_id, email);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self.magic_link_rate_trackers.lock_unpoisoned();
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.count_failure(
                Self::MAGIC_LINK_MAX_REQUESTS,
                Self::MAGIC_LINK_RATE_WINDOW_MICROS,
                now,
            );
            tracker.failed_count
        };
        let wal_key = keys::encode_magic_link_rl_tracker(email);
        let blob = RateTrackerBlob {
            failed_count: u64::from(new_count),
            last_failure_micros: now,
            recent_micros: Vec::new(),
        };
        if let Ok(bytes) = serde_json::to_vec(&blob) {
            if let Err(e) = self.storage.put_node_local(realm_id, &wal_key, &bytes) {
                tracing::warn!(error = %e, "failed to persist rate-limit tracker");
            }
        }
    }

    pub(super) fn magic_link_expiry_micros(
        &self,
        realm_id: &RealmId,
    ) -> Result<i64, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .and_then(|r| r.config().magic_link_ttl_micros)
            .unwrap_or(MAGIC_LINK_EXPIRY_MICROS))
    }

    pub(super) fn magic_link_is_overtaken(
        &self,
        realm_id: &RealmId,
        email: &str,
        token_hash: &str,
    ) -> Result<bool, IdentityError> {
        let Some(bytes) = self
            .storage
            .get(realm_id, &keys::encode_newest_magic_link(email))
            .map_err(Self::storage_err)?
        else {
            return Ok(false);
        };
        let newest: NewestMagicLink =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(newest.token_hash != token_hash)
    }
}
