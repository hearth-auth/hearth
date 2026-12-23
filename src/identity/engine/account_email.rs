use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SecureRandom;

use crate::audit::{Actor, AuditAction};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::credentials::CleartextPassword;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::{self, MagicLinkResponse, MagicLinkSignIn, StoredMagicLink};
use crate::identity::prelude::*;
use crate::identity::types::{
    RegisterUserRequest, RegisterUserResponse, User, UserStatus, VerificationOrigin,
};
use crate::identity::validation;
use crate::storage::Precondition;

use super::access_cut::RowChange;
use super::failed_sign_ins::{Account, Step};
use super::federation::VERIFIED_ELSEWHERE;
use super::unproven_sign_in::ProviderSubject;
use super::EmbeddedIdentityEngine;

pub(super) const EMAIL_VERIFY_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

pub(super) const EMAIL_RESERVED_MICROS: i64 = 90 * 24 * 60 * 60 * 1_000_000;

pub(super) const EMAIL_CHANGE_TOKEN_EXPIRY_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailVerification {
    pub(super) user_id: String,
    pub(super) created_at_micros: i64,
    pub(super) used: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) provider: Option<ProviderSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) link_mark: Option<uuid::Uuid>,
}

impl StoredEmailVerification {
    fn check_address(&self, user: &User) -> Result<(), IdentityError> {
        if self
            .email
            .as_deref()
            .is_some_and(|sent| sent != user.email())
        {
            return Err(IdentityError::VerificationTokenInvalid);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailReservation {
    pub(super) reserved_at_micros: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredEmailChangeToken {
    pub(super) user_id: String,
    pub(super) new_email: String,
    pub(super) old_email: String,
    pub(super) created_at_micros: i64,
    #[serde(default)]
    pub(super) access_generation: uuid::Uuid,
}

const PROVIDER_VERIFIED: &str = "address_verified_through_provider";

impl EmbeddedIdentityEngine {
    pub(super) fn store_verification_token(
        &self,
        realm_id: &RealmId,
        user: &User,
        provider: Option<ProviderSubject>,
    ) -> Result<String, IdentityError> {
        let rng = ring::rand::SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate verification token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(bytes);

        let token_hash = Self::sha256_hex(token.as_bytes());
        let stored = StoredEmailVerification {
            user_id: user.id().as_uuid().to_string(),
            created_at_micros: self.clock.now().as_micros(),
            used: false,
            provider,
            email: Some(user.email().to_string()),
            link_mark: self.link_mark(realm_id, user.id())?,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_verify_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        Ok(token)
    }

    fn activate_verified_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored: &StoredEmailVerification,
        origin: VerificationOrigin,
    ) -> Result<(), IdentityError> {
        let provider = stored.provider.as_ref();
        let elsewhere = origin == VerificationOrigin::Elsewhere;
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;
        stored.check_address(&user)?;
        if provider.is_none() && elsewhere && user.status() == UserStatus::PendingVerification {
            self.drop_federated_links_on_verification(realm_id, user_id)?;
        }
        let activate = |user: &mut User| {
            stored.check_address(user)?;
            let waits = user.status() == UserStatus::PendingVerification;
            if waits {
                user.set_status(UserStatus::Active);
            }
            if waits || !user.email_verified() {
                user.set_email_verified(true);
                user.set_updated_at(self.clock.now());
            }
            Ok(())
        };
        self.modify_user_and(realm_id, user_id, activate, |before, _| {
            let mark = self.row_as_seen(realm_id, keys::encode_link_mark(user_id))?;
            if Self::parse_link_mark(mark.expected.as_deref())? != stored.link_mark {
                return Err(IdentityError::VerificationTokenInvalid);
            }
            if provider.is_none()
                || before.email_verified()
                || before.status() == UserStatus::Active
            {
                return Ok(RowChange {
                    conditions: vec![mark],
                    ..RowChange::default()
                });
            }
            let (keep, reason) = if elsewhere {
                (None, VERIFIED_ELSEWHERE)
            } else {
                (provider, PROVIDER_VERIFIED)
            };
            let mut rows =
                self.sign_in_removal_rows(realm_id, user_id, keep, reason, Actor::System)?;
            rows.conditions.push(mark);
            Ok(rows)
        })?
        .ok_or(IdentityError::VerificationTokenInvalid)?;
        self.record_removed_sign_in(realm_id, user_id)
    }
}

impl AccountFlowEngine for EmbeddedIdentityEngine {
    fn request_magic_link(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<MagicLinkResponse, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.check_allowed_auth_method(realm_id, "magic_link")?;

        let normalized = validation::validate_email(email)?;

        self.check_magic_link_rate_limit(realm_id, &normalized)?;

        let user = self.get_user_by_email(realm_id, &normalized)?;
        let (access_generation, link_mark) = match &user {
            Some(user) => (
                self.access_generation(realm_id, user.id())?,
                self.link_mark(realm_id, user.id())?,
            ),
            None => (uuid::Uuid::nil(), None),
        };
        let user_id = user.map(|user| user.id().as_uuid().to_string());

        let ml_prefix = keys::magic_link_token_scan_prefix();
        let ml_end = crate::storage::prefix_scan_end(&ml_prefix);
        let now_micros = self.clock.now().as_micros();
        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        if let Ok(entries) = self.storage.scan(realm_id, &ml_prefix, &ml_end) {
            for entry in entries {
                if let Ok(mut prior) = serde_json::from_slice::<StoredMagicLink>(&entry.value) {
                    let age = now_micros - prior.created_at_micros;
                    if !prior.used && prior.email == normalized && age < expiry_micros {
                        prior.used = true;
                        if let Ok(val) = serde_json::to_vec(&prior) {
                            let _ = self.storage.put(realm_id, &entry.key, &val);
                        }
                    }
                }
            }
        }

        let token = magic_link::generate_magic_link_token()?;

        let token_hash = Self::sha256_hex(token.as_str().as_bytes());

        let now = self.clock.now().as_micros();
        let stored = StoredMagicLink {
            email: normalized.clone(),
            user_id,
            created_at_micros: now,
            used: false,
            access_generation,
            link_mark,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_magic_link_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_magic_link_request(realm_id, &normalized);

        Ok(MagicLinkResponse::new(token.as_str().to_string()))
    }

    fn redeem_magic_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<MagicLinkSignIn, IdentityError> {
        let mut named = None;
        self.redeem_link_of(realm_id, token, &mut named)
            .inspect_err(|e| {
                let account = named.as_ref().map_or(Account::Unknown, Account::Claimed);
                self.audit_if_refused(realm_id, account, Step::First("email_link"), e);
            })
    }

    fn register_user(
        &self,
        realm_id: &RealmId,
        request: &RegisterUserRequest,
    ) -> Result<RegisterUserResponse, IdentityError> {
        self.register_user_account(realm_id, request)
    }

    fn request_password_reset(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<String>, IdentityError> {
        self.issue_password_reset(realm_id, email)
    }

    fn reset_password_with_token(
        &self,
        realm_id: &RealmId,
        token: &str,
        new_password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        self.redeem_password_link(realm_id, token, new_password)
    }

    fn request_password_email(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<crate::identity::PasswordEmail, IdentityError> {
        self.issue_password_email(realm_id, user_id)
    }

    fn password_link_kind(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<Option<crate::identity::PasswordEmailKind>, IdentityError> {
        self.peek_password_link_kind(realm_id, token)
    }

    fn admit_provider_mail(
        &self,
        realm_id: &RealmId,
        email: &str,
        vouched: bool,
    ) -> Result<(), IdentityError> {
        let email = validation::validate_email(email)?;
        let counted = if vouched {
            format!("vouched|{email}")
        } else {
            email
        };
        self.check_registration_rate_limit(realm_id, &counted, None)?;
        self.record_registration_attempt(realm_id, &counted, None);
        Ok(())
    }

    fn issue_email_verification_token(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<String, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        self.store_verification_token(realm_id, &user, None)
    }

    fn issue_provider_verification_token(
        &self,
        realm_id: &RealmId,
        user: &User,
        identity: &crate::identity::federation::ExternalIdentity,
    ) -> Result<String, IdentityError> {
        if identity.vouches_for(user.email()) {
            self.end_earlier_links(realm_id, user.id())?;
        }
        let provider = ProviderSubject {
            idp_id: identity.idp_id.clone(),
            external_sub: identity.external_sub.clone(),
        };
        self.store_verification_token(realm_id, user, Some(provider))
    }

    fn verify_email_token_from(
        &self,
        realm_id: &RealmId,
        token: &str,
        origin: VerificationOrigin,
    ) -> Result<UserId, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_verify_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.hold();

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;

        let stored: StoredEmailVerification =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        if stored.used {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_VERIFY_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::VerificationTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);
        if self.link_mark(realm_id, &user_id)? != stored.link_mark {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_verify(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_VERIFY_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::VerificationTokenInvalid);
        }

        self.activate_verified_user(realm_id, &user_id, &stored, origin)?;

        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;

        Ok(user_id)
    }

    fn initiate_email_change(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        new_email: &str,
    ) -> Result<String, IdentityError> {
        let normalized = crate::identity::validation::validate_email(new_email)?;

        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        let old_email = user.email().to_string();
        self.not_managed_by_scim(realm_id, user_id)?;
        let access_generation = self.access_generation(realm_id, user_id)?;

        if normalized == old_email {
            return Err(IdentityError::InvalidInput {
                reason: "new email is the same as the current email".to_string(),
            });
        }

        let new_email_key = keys::encode_user_email(&normalized);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let reserved_key = keys::encode_email_reserved(&normalized);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reserved_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(r) = serde_json::from_slice::<StoredEmailReservation>(&bytes) {
                let now = self.clock.now().as_micros();
                if now - r.reserved_at_micros < EMAIL_RESERVED_MICROS {
                    return Err(IdentityError::EmailReserved);
                }
                let _ = self.storage.delete(realm_id, &reserved_key);
            }
        }

        let rng = ring::rand::SystemRandom::new();
        let mut buf = [0u8; 32];
        rng.fill(&mut buf)
            .map_err(|_| IdentityError::SigningError {
                reason: "failed to generate email change token".to_string(),
            })?;
        let token = URL_SAFE_NO_PAD.encode(buf);
        let token_hash = Self::sha256_hex(token.as_bytes());

        let stored = StoredEmailChangeToken {
            user_id: user_id.as_uuid().to_string(),
            new_email: normalized.clone(),
            old_email,
            created_at_micros: self.clock.now().as_micros(),
            access_generation,
        };
        let stored_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = keys::encode_email_change_token(&token_hash);
        self.storage
            .put(realm_id, &key, &stored_bytes)
            .map_err(Self::storage_err)?;

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeInitiated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(token)
    }

    fn confirm_email_change(&self, realm_id: &RealmId, token: &str) -> Result<User, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_email_change_token(&token_hash);

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;

        let stored: StoredEmailChangeToken =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;

        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > EMAIL_CHANGE_TOKEN_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let user_id = UserId::new(uuid);

        let new_email_key = keys::encode_user_email(&stored.new_email);
        if self
            .storage
            .get(realm_id, &new_email_key)
            .map_err(Self::storage_err)?
            .is_some()
        {
            return Err(IdentityError::DuplicateEmail);
        }

        let user = self
            .get_user(realm_id, &user_id)?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;
        self.not_managed_by_scim(realm_id, &user_id)?;
        if user.email() != stored.old_email {
            let _ = self.storage.delete(realm_id, &key);
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_email_change(&token_hash),
            Timestamp::from_micros(
                stored
                    .created_at_micros
                    .saturating_add(EMAIL_CHANGE_TOKEN_EXPIRY_MICROS),
            ),
        )? {
            return Err(IdentityError::EmailChangeTokenInvalid);
        }

        let (_, user) = self
            .modify_user_and(
                realm_id,
                &user_id,
                |user| {
                    if user.email() != stored.old_email {
                        return Err(IdentityError::EmailChangeTokenInvalid);
                    }
                    user.set_email(stored.new_email.clone());
                    user.set_email_verified(true);
                    user.set_updated_at(self.clock.now());
                    Ok(())
                },
                |_, _| {
                    let (generation, rows) = self.access_generation_rows(realm_id, &user_id)?;
                    if generation != stored.access_generation {
                        return Err(IdentityError::EmailChangeTokenInvalid);
                    }
                    let mut conditions = vec![self.not_managed_by_scim(realm_id, &user_id)?];
                    conditions.extend(rows);
                    Ok(RowChange {
                        conditions,
                        ..RowChange::default()
                    })
                },
            )?
            .ok_or(IdentityError::EmailChangeTokenInvalid)?;

        let _ = self.storage.delete(realm_id, &key);

        self.record_audit(
            realm_id,
            None,
            AuditAction::EmailChangeConfirmed,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user)
    }
}

impl EmbeddedIdentityEngine {
    fn not_managed_by_scim(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Precondition, IdentityError> {
        let mapping = self.row_as_seen(realm_id, keys::encode_scim_ext_user_fwd_key(user_id))?;
        if mapping.expected.is_some() {
            return Err(IdentityError::InvalidInput {
                reason: "Your organization manages the email address of this account.".to_string(),
            });
        }
        Ok(mapping)
    }

    fn redeem_link_of(
        &self,
        realm_id: &RealmId,
        token: &str,
        named: &mut Option<UserId>,
    ) -> Result<MagicLinkSignIn, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let key = keys::encode_magic_link_token(&token_hash);

        let lock = self.token_redemption_lock(&token_hash);
        let _guard = lock.hold();

        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::MagicLinkTokenInvalid)?;

        let mut stored: StoredMagicLink =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        *named = stored
            .user_id
            .as_deref()
            .map(uuid::Uuid::parse_str)
            .transpose()
            .map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?
            .map(UserId::new);

        if stored.used {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        let expiry_micros = self.magic_link_expiry_micros(realm_id);
        let now = self.clock.now().as_micros();
        if now - stored.created_at_micros > expiry_micros {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        if let Some(user_id) = named.as_ref() {
            if self.access_generation(realm_id, user_id)? != stored.access_generation {
                return Err(IdentityError::MagicLinkTokenInvalid);
            }
        }

        if !self.claim_single_use(
            realm_id,
            &keys::encode_consumed_magic_link(&token_hash),
            Timestamp::from_micros(stored.created_at_micros.saturating_add(expiry_micros)),
        )? {
            return Err(IdentityError::MagicLinkTokenInvalid);
        }

        stored.used = true;
        let updated_bytes =
            serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        self.storage
            .put(realm_id, &key, &updated_bytes)
            .map_err(Self::storage_err)?;

        if let Some(user_id) = named {
            let user = self.get_user(realm_id, user_id)?;
            if user.is_none_or(|user| user.email() != stored.email)
                || self.link_mark(realm_id, user_id)? != stored.link_mark
            {
                return Err(IdentityError::MagicLinkTokenInvalid);
            }
            Ok(MagicLinkSignIn {
                user_id: user_id.clone(),
                access_generation: stored.access_generation,
            })
        } else {
            self.require_jit_registration_allowed(realm_id, &stored.email)?;
            let request = crate::identity::types::CreateUserRequest {
                email: stored.email.clone(),
                display_name: stored.email.clone(),
                ..Default::default()
            };
            let user = self.create_user(realm_id, &request)?;
            Ok(MagicLinkSignIn {
                access_generation: self.access_generation(realm_id, user.id())?,
                user_id: user.id().clone(),
            })
        }
    }
}
