use crate::audit::AuditAction;
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::credentials::CleartextPassword;
use crate::identity::error::IdentityError;
use crate::identity::magic_link::{
    self, PasswordLinkPurpose, StoredPasswordReset, PASSWORD_RESET_EXPIRY_MICROS,
    SET_PASSWORD_EXPIRY_MICROS,
};
use crate::identity::prelude::*;
use crate::identity::{keys, validation};

use super::{AttemptTracker, EmbeddedIdentityEngine, PasswordResetWatermark, RateTrackerBlob};

impl EmbeddedIdentityEngine {
    pub(super) fn set_password_reset_watermark(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        at_micros: i64,
    ) -> Result<(), IdentityError> {
        loop {
            let seen =
                self.row_as_seen(realm_id, keys::encode_password_reset_watermark(user_id))?;
            let Some(row) = Self::later_reset_watermark(seen.expected.as_deref(), at_micros)?
            else {
                return Ok(());
            };
            let rows = [(seen.key.clone(), row)];
            if self.write_if(realm_id, &[seen], &rows, &[])? {
                return Ok(());
            }
        }
    }

    pub(super) fn later_reset_watermark(
        current: Option<&[u8]>,
        at_micros: i64,
    ) -> Result<Option<Vec<u8>>, IdentityError> {
        if at_micros <= Self::reset_watermark_of(current)? {
            return Ok(None);
        }
        serde_json::to_vec(&PasswordResetWatermark { at_micros })
            .map(Some)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
    }

    fn reset_watermark_of(row: Option<&[u8]>) -> Result<i64, IdentityError> {
        let Some(bytes) = row else {
            return Ok(0);
        };
        let watermark: PasswordResetWatermark =
            serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        Ok(watermark.at_micros)
    }

    pub(super) fn password_reset_watermark(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<i64, IdentityError> {
        let key = keys::encode_password_reset_watermark(user_id);
        let row = self.row_as_seen(realm_id, key)?;
        Self::reset_watermark_of(row.expected.as_deref())
    }

    pub(super) fn password_reset_tracker_key(realm_id: &RealmId, email: &str) -> String {
        Self::password_reset_tracker_key_hashed(realm_id, &keys::hash_rate_limit_email(email))
    }

    pub(super) fn password_reset_tracker_key_hashed(
        realm_id: &RealmId,
        email_hash: &str,
    ) -> String {
        format!("reset:{}:{email_hash}", realm_id.as_uuid())
    }

    pub(super) fn check_password_reset_rate_limit(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(), IdentityError> {
        let key = Self::password_reset_tracker_key(realm_id, email);
        let trackers = self
            .password_reset_rate_trackers
            .lock()
            .expect("password reset tracker lock");
        if let Some(tracker) = trackers.get(&key) {
            if tracker.failed_count >= Self::PASSWORD_RESET_MAX_REQUESTS {
                let now = self.clock.now().as_micros();
                let elapsed = now - tracker.last_failure_micros;
                if elapsed < Self::PASSWORD_RESET_RATE_WINDOW_MICROS {
                    return Err(IdentityError::RateLimited);
                }
            }
        }
        Ok(())
    }

    pub(super) fn record_password_reset_request(&self, realm_id: &RealmId, email: &str) {
        let key = Self::password_reset_tracker_key(realm_id, email);
        let now = self.clock.now().as_micros();
        let new_count = {
            let mut trackers = self
                .password_reset_rate_trackers
                .lock()
                .expect("password reset tracker lock");
            let tracker = trackers.entry(key).or_insert(AttemptTracker {
                failed_count: 0,
                last_failure_micros: now,
            });
            tracker.count_failure(
                Self::PASSWORD_RESET_MAX_REQUESTS,
                Self::PASSWORD_RESET_RATE_WINDOW_MICROS,
                now,
            );
            tracker.failed_count
        };
        let wal_key = keys::encode_password_reset_rl_tracker(email);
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

    pub(super) fn issue_password_link(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        normalized_email: &str,
        purpose: PasswordLinkPurpose,
    ) -> Result<String, IdentityError> {
        let token = magic_link::generate_magic_link_token()?;
        let token_hash = Self::sha256_hex(token.as_str().as_bytes());

        let now = self.clock.now().as_micros();
        self.set_password_reset_watermark(realm_id, user_id, now)?;
        let stored = StoredPasswordReset {
            email: normalized_email.to_string(),
            user_id: user_id.as_uuid().to_string(),
            created_at_micros: now,
            used: false,
            purpose,
            link_mark: self.link_mark(realm_id, user_id)?,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_password_reset_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_password_reset_request(realm_id, normalized_email);
        Ok(token.as_str().to_string())
    }

    pub(super) fn password_link_ttl_micros(
        &self,
        realm_id: &RealmId,
        purpose: PasswordLinkPurpose,
    ) -> i64 {
        let realm = self.get_realm(realm_id).ok().flatten();
        let config = realm.as_ref().map(crate::identity::Realm::config);
        match purpose {
            PasswordLinkPurpose::Reset => config
                .and_then(|c| c.password_reset_token_ttl_micros)
                .unwrap_or(PASSWORD_RESET_EXPIRY_MICROS),
            PasswordLinkPurpose::Setup => config
                .and_then(|c| c.set_password_token_ttl_micros)
                .unwrap_or(SET_PASSWORD_EXPIRY_MICROS),
        }
    }

    pub(super) fn password_link_is_live(
        &self,
        realm_id: &RealmId,
        stored: &StoredPasswordReset,
    ) -> Result<bool, IdentityError> {
        if stored.used {
            return Ok(false);
        }
        let Ok(uuid) = uuid::Uuid::parse_str(&stored.user_id) else {
            return Ok(false);
        };
        let user_id = UserId::new(uuid);
        if stored.created_at_micros < self.password_reset_watermark(realm_id, &user_id)?
            || self.link_mark(realm_id, &user_id)? != stored.link_mark
        {
            return Ok(false);
        }
        let Some(user) = self.get_user(realm_id, &user_id)? else {
            return Ok(false);
        };
        if !user.email().eq_ignore_ascii_case(&stored.email) {
            return Ok(false);
        }
        let age = self.clock.now().as_micros() - stored.created_at_micros;
        Ok(age <= self.password_link_ttl_micros(realm_id, stored.purpose))
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn issue_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError> {
        self.require_active_realm(realm_id)?;
        let normalized = validation::validate_email(email)?;

        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let Some(user) = self.get_user_by_email(realm_id, &normalized)? else {
            self.record_password_reset_request(realm_id, &normalized);
            return Ok(None);
        };

        let token =
            self.issue_password_link(realm_id, user.id(), &normalized, PasswordLinkPurpose::Reset)?;

        Ok(Some(token))
    }

    pub(super) fn issue_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<crate::identity::PasswordEmail, IdentityError> {
        use crate::identity::{PasswordEmail, PasswordEmailKind};

        self.require_active_realm(realm_id)?;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.check_allowed_auth_method(realm_id, "password")?;
        let normalized = validation::validate_email(user.email())?;
        self.check_password_reset_rate_limit(realm_id, &normalized)?;

        let has_password = self
            .storage
            .get(realm_id, &keys::encode_credential_key(user_id))
            .map_err(Self::storage_err)?
            .is_some();
        let (kind, purpose) = if has_password {
            (PasswordEmailKind::Reset, PasswordLinkPurpose::Reset)
        } else {
            (PasswordEmailKind::Setup, PasswordLinkPurpose::Setup)
        };
        let token = self.issue_password_link(realm_id, user_id, &normalized, purpose)?;
        self.record_password_email(realm_id, user_id, kind);
        Ok(PasswordEmail {
            kind,
            email: user.email().to_string(),
            token,
        })
    }

    fn record_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        kind: crate::identity::PasswordEmailKind,
    ) {
        use crate::audit::{Actor, AuditAction, AuditMetadata, CreateAuditEvent};

        #[derive(serde::Serialize)]
        struct Fields {
            kind: &'static str,
        }
        let kind = match kind {
            crate::identity::PasswordEmailKind::Setup => "setup",
            crate::identity::PasswordEmailKind::Reset => "reset",
        };
        crate::audit::record::record(
            self.audit.as_ref(),
            &CreateAuditEvent {
                realm_id: realm_id.clone(),
                actor: Actor::System.label(),
                action: AuditAction::PasswordEmailRequested,
                resource_type: "user".to_string(),
                resource_id: user_id.as_uuid().to_string(),
                metadata: Some(AuditMetadata::of(&Fields { kind })),
            },
        );
    }

    pub(super) fn peek_password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<crate::identity::PasswordEmailKind>, IdentityError> {
        use crate::identity::PasswordEmailKind;

        let key = keys::encode_password_reset_token(&Self::sha256_hex(token.as_bytes()));
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if !self.password_link_is_live(realm_id, &stored)? {
            return Ok(None);
        }
        Ok(Some(match stored.purpose {
            PasswordLinkPurpose::Reset => PasswordEmailKind::Reset,
            PasswordLinkPurpose::Setup => PasswordEmailKind::Setup,
        }))
    }

    fn check_password_link_usable(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored: &StoredPasswordReset,
        key: &[u8],
    ) -> Result<Timestamp, IdentityError> {
        if stored.created_at_micros < self.password_reset_watermark(realm_id, user_id)?
            || self.link_mark(realm_id, user_id)? != stored.link_mark
        {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let current_email = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?
            .email()
            .to_string();
        if !current_email.eq_ignore_ascii_case(&stored.email) {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let expiry_micros = self.password_link_ttl_micros(realm_id, stored.purpose);
        if self.clock.now().as_micros() - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::PasswordResetTokenInvalid);
        }
        Ok(Timestamp::from_micros(
            stored.created_at_micros.saturating_add(expiry_micros),
        ))
    }

    pub(super) fn redeem_password_link(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        self.require_active_realm(realm_id)?;
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_password_reset_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.lock().expect("token_redemption_lock poisoned");

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::PasswordResetTokenInvalid)?;

        let mut stored: StoredPasswordReset =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::PasswordResetTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);
        let mut claimed = false;
        loop {
            let seen = self.password_rows(realm_id, &user_id)?;
            let expires_at = self.check_password_link_usable(realm_id, &user_id, &stored, &key)?;
            let history_depth = self.vet_new_password(realm_id, &user_id, new_password)?;
            if !claimed
                && !self.claim_single_use(
                    realm_id,
                    &keys::encode_consumed_password_reset(&token_hash),
                    expires_at,
                )?
            {
                return Err(IdentityError::PasswordResetTokenInvalid);
            }
            claimed = true;
            if self.store_vetted_password(realm_id, &user_id, new_password, history_depth, seen)? {
                break;
            }
        }

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        {
            let mut offset = 0u64;
            let batch = crate::core::MAX_PAGE_LIMIT;
            loop {
                let page = self.list_sessions_by_user(
                    realm_id,
                    &user_id,
                    &crate::core::PageRequest::new(offset, batch),
                )?;
                let n = page.items.len() as u64;
                for session in &page.items {
                    if let Err(e) = self.revoke_session(realm_id, session.id()) {
                        tracing::warn!(
                            session_id = %session.id(),
                            error = %e,
                            "reset_password: failed to revoke session"
                        );
                    }
                }
                if n == 0 || offset + n >= page.total {
                    break;
                }
                offset += n;
            }
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user_id)
    }
}
