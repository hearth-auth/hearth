use crate::core::{LockUnpoisoned, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::{
    self, MagicLinkPurpose, NewestMagicLink, PasswordLinkPurpose, StoredMagicLink,
    MAGIC_LINK_EXPIRY_MICROS,
};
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

    pub(super) fn issue_magic_link(
        &self,
        realm_id: &RealmId,
        normalized_email: &str,
        user_id: Option<&UserId>,
        purpose: MagicLinkPurpose,
        return_to: Option<&str>,
    ) -> Result<String, IdentityError> {
        let (access_generation, link_mark) = match user_id {
            Some(user_id) => (
                self.access_generation(realm_id, user_id)?,
                self.link_mark(realm_id, user_id)?,
            ),
            None => (uuid::Uuid::nil(), None),
        };
        let token = magic_link::generate_magic_link_token()?;
        let token_hash = Self::sha256_hex(token.as_str().as_bytes());
        let now = self.clock.now().as_micros();
        let expires_at_micros =
            now.saturating_add(self.magic_link_expiry_micros(realm_id, purpose)?);
        let stored = StoredMagicLink {
            email: normalized_email.to_string(),
            user_id: user_id.map(|id| id.as_uuid().to_string()),
            created_at_micros: now,
            expires_at_micros: Some(expires_at_micros),
            used: false,
            access_generation,
            link_mark,
            return_to: return_to.map(str::to_string),
            purpose,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_magic_link_token(&token_hash);
        let newest = serde_json::to_vec(&NewestMagicLink {
            token_hash,
            expires_at_micros,
        })
        .map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .write_batch(
                realm_id,
                &[
                    (key, stored_bytes),
                    (keys::encode_newest_magic_link(normalized_email), newest),
                ],
                &[],
            )
            .map_err(Self::storage_err)?;
        Ok(token.as_str().to_string())
    }

    pub(super) fn realm_admits_magic_link(
        &self,
        realm_id: &RealmId,
        purpose: MagicLinkPurpose,
    ) -> Result<bool, IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        Ok(match purpose {
            MagicLinkPurpose::SignIn => realm.config().allows_auth_method("magic_link"),
            MagicLinkPurpose::FirstSignIn => realm.config().first_sign_in_is_by_mail(),
        })
    }

    pub(super) fn magic_link_expiry_micros(
        &self,
        realm_id: &RealmId,
        purpose: MagicLinkPurpose,
    ) -> Result<i64, IdentityError> {
        if purpose == MagicLinkPurpose::FirstSignIn {
            return self.password_link_ttl_micros(realm_id, PasswordLinkPurpose::Setup);
        }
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
