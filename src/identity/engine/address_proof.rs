use crate::audit::{Actor, AuditAction};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::credentials::{self, CleartextPassword};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::StoredMagicLink;
use crate::identity::prelude::*;
use crate::identity::types::{User, UserStatus, VerificationOrigin};
use crate::identity::user_index::index_writes;
use crate::storage::Precondition;

use super::access_cut::{Ending, Made, RowChange};
use super::account_email::{StoredEmailVerification, EMAIL_VERIFY_EXPIRY_MICROS};
use super::single_use::single_use_marker;
use super::EmbeddedIdentityEngine;

const VERIFIED_ELSEWHERE: &str = "email_verified_outside_federated_login_browser";
const PROVIDER_VERIFIED: &str = "address_verified_through_provider";
const PASSWORD_REPLACED: &str = "registration_password_replaced";

pub(super) struct VerificationLink {
    row: Vec<u8>,
    consumed: Vec<u8>,
    user_id: UserId,
    stored: StoredEmailVerification,
}

pub(super) enum Proof {
    Opened(VerificationOrigin),
    RegisteredPassword(Precondition),
    NewPassword(Vec<u8>),
}

pub(super) const RESET_LINK_USED: &str = "password_reset_link_used";
const MAGIC_LINK_USED: &str = "magic_link_used";

fn never_proved(user: &User) -> bool {
    !user.email_verified() && user.status() != UserStatus::Active
}

#[cfg(test)]
impl VerificationLink {
    pub(super) fn consumed_row(&self) -> &[u8] {
        &self.consumed
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn open_verification_link(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<VerificationLink, IdentityError> {
        let token_hash = Self::sha256_hex(token.as_bytes());
        let row = keys::encode_email_verify_token(&token_hash);
        let bytes = self
            .storage
            .get(realm_id, &row)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::VerificationTokenInvalid)?;
        let stored: StoredEmailVerification =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if stored.used {
            return Err(IdentityError::VerificationTokenInvalid);
        }
        if self.clock.now().as_micros() - stored.created_at_micros > EMAIL_VERIFY_EXPIRY_MICROS {
            let _ = self.storage.delete(realm_id, &row);
            return Err(IdentityError::VerificationTokenInvalid);
        }
        let uuid =
            uuid::Uuid::parse_str(&stored.user_id).map_err(|e| IdentityError::Serialization {
                reason: format!("invalid stored user_id: {e}"),
            })?;
        let link = VerificationLink {
            row,
            consumed: keys::encode_consumed_email_verify(&token_hash),
            user_id: UserId::new(uuid),
            stored,
        };
        self.spending_rows(realm_id, &link)?;
        Ok(link)
    }

    fn spending_rows(
        &self,
        realm_id: &RealmId,
        link: &VerificationLink,
    ) -> Result<RowChange, IdentityError> {
        let marker = self.row_as_seen(realm_id, link.consumed.clone())?;
        let mark = self.row_as_seen(realm_id, keys::encode_link_mark(&link.user_id))?;
        if marker.expected.is_some()
            || Self::parse_link_mark(mark.expected.as_deref())? != link.stored.link_mark
        {
            return Err(IdentityError::VerificationTokenInvalid);
        }
        let expires_at = link
            .stored
            .created_at_micros
            .saturating_add(EMAIL_VERIFY_EXPIRY_MICROS);
        let spent = single_use_marker(Timestamp::from_micros(expires_at)).to_vec();
        Ok(RowChange {
            puts: vec![(marker.key.clone(), spent)],
            conditions: vec![marker, mark],
            deletes: vec![link.row.clone()],
            ..RowChange::default()
        })
    }

    pub(super) fn link_asks_for_password(
        &self,
        realm_id: &RealmId,
        link: &VerificationLink,
    ) -> Result<bool, IdentityError> {
        if link.stored.provider.is_some() || keys::is_system_realm(realm_id) {
            return Ok(false);
        }
        let waits = self
            .get_user(realm_id, &link.user_id)?
            .is_some_and(|user| never_proved(&user));
        Ok(waits
            && self
                .row_as_seen(realm_id, keys::encode_credential_key(&link.user_id))?
                .expected
                .is_some())
    }

    fn sign_in_rows(
        &self,
        realm_id: &RealmId,
        link: &VerificationLink,
        proof: &Proof,
        before: &User,
    ) -> Result<RowChange, IdentityError> {
        let user_id = &link.user_id;
        let removed = |keep, reason| {
            self.sign_in_removal_rows(realm_id, user_id, keep, reason, Actor::System)
        };
        if !never_proved(before) || keys::is_system_realm(realm_id) {
            return match proof {
                Proof::NewPassword(_) => Err(IdentityError::VerificationTokenInvalid),
                _ => Ok(RowChange::default()),
            };
        }
        if let Some(provider) = &link.stored.provider {
            return match proof {
                Proof::Opened(VerificationOrigin::SameBrowser) => {
                    removed(Some(provider), PROVIDER_VERIFIED)
                }
                _ => removed(None, VERIFIED_ELSEWHERE),
            };
        }
        let password = self.row_as_seen(realm_id, keys::encode_credential_key(user_id))?;
        match proof {
            Proof::Opened(VerificationOrigin::SameBrowser) => Ok(RowChange::default()),
            Proof::Opened(VerificationOrigin::Elsewhere) => {
                if password.expected.is_some() {
                    return Err(IdentityError::RegistrationPasswordRequired);
                }
                let mut rows = removed(None, VERIFIED_ELSEWHERE)?;
                rows.conditions.push(password);
                Ok(rows)
            }
            Proof::RegisteredPassword(checked) => {
                if password != *checked {
                    return Err(IdentityError::RegistrationPasswordRequired);
                }
                Ok(RowChange {
                    conditions: vec![password],
                    ..RowChange::default()
                })
            }
            Proof::NewPassword(chosen) => {
                let mut rows = removed(None, PASSWORD_REPLACED)?;
                rows.deletes.retain(|key| *key != password.key);
                rows.puts.push((password.key, chosen.clone()));
                rows.puts.push(Self::new_link_mark(user_id));
                Ok(rows)
            }
        }
    }

    pub(super) fn activate_through_link(
        &self,
        realm_id: &RealmId,
        link: VerificationLink,
        proof: &Proof,
    ) -> Result<Made<UserId>, IdentityError> {
        let activate = |user: &mut User| {
            link.stored.check_address(user)?;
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
        let changed = self
            .modify_user_and(realm_id, &link.user_id, activate, |before, _| {
                let mut rows = self.spending_rows(realm_id, &link)?;
                let sign_in = self.sign_in_rows(realm_id, &link, proof, before)?;
                rows.conditions.extend(sign_in.conditions);
                rows.puts.extend(sign_in.puts);
                rows.deletes.extend(sign_in.deletes);
                rows.ends_access = sign_in.ends_access;
                Ok(rows)
            })?
            .ok_or(IdentityError::VerificationTokenInvalid)?;
        Ok(changed
            .and(self.record_removed_sign_in(realm_id, &link.user_id))
            .map(|_| link.user_id))
    }

    pub(super) fn waiting_account_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        reason: &str,
    ) -> Result<Option<RowChange>, IdentityError> {
        let Some((before, unchanged)) = self.load_user_row(realm_id, user_id)? else {
            return Ok(None);
        };
        if before.status() != UserStatus::PendingVerification {
            return Ok(None);
        }
        let mut after = before.clone();
        after.set_status(UserStatus::Active);
        after.set_email_verified(true);
        after.set_updated_at(self.clock.now());

        let mut rows = if never_proved(&before) && !keys::is_system_realm(realm_id) {
            self.sign_in_removal_rows(realm_id, user_id, None, reason, Actor::System)?
        } else {
            RowChange::default()
        };
        let (puts, deletes) = index_writes(Some(&before), Some(&after));
        rows.conditions.push(unchanged);
        rows.puts.extend(puts);
        rows.deletes.extend(deletes);
        rows.puts.extend([
            (keys::encode_user_id(user_id), Self::serialize_user(&after)?),
            Self::new_link_mark(user_id),
        ]);
        Ok(Some(rows))
    }

    pub(super) fn sign_in_through_magic_link(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored: &StoredMagicLink,
    ) -> Result<uuid::Uuid, IdentityError> {
        loop {
            let (generation, access) = self.access_generation_rows(realm_id, user_id)?;
            let mark = self.row_as_seen(realm_id, keys::encode_link_mark(user_id))?;
            let rows = self.waiting_account_rows(realm_id, user_id, MAGIC_LINK_USED)?;
            let user = self.get_user(realm_id, user_id)?;
            if user.is_none_or(|user| user.email() != stored.email)
                || Self::parse_link_mark(mark.expected.as_deref())? != stored.link_mark
            {
                return Err(IdentityError::MagicLinkTokenInvalid);
            }
            let Some(mut rows) = rows else {
                return Ok(stored.access_generation);
            };
            if generation != stored.access_generation {
                return Err(IdentityError::MagicLinkTokenInvalid);
            }
            rows.conditions.push(mark);
            rows.conditions.extend(access);
            if let Some(ended) = self.write_and_end_access(realm_id, user_id, Ending::All, &rows)? {
                let ended = ended.and(self.record_removed_sign_in(realm_id, user_id));
                return Ok(ended.finish()?.access_generation);
            }
        }
    }

    pub(super) fn activate_with_registered_password(
        &self,
        realm_id: &RealmId,
        token: &str,
        password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        let link = self.open_verification_link(realm_id, token)?;
        if !self.link_asks_for_password(realm_id, &link)? {
            let elsewhere = Proof::Opened(VerificationOrigin::Elsewhere);
            return self
                .activate_through_link(realm_id, link, &elsewhere)?
                .finish();
        }
        let key = keys::encode_credential_key(&link.user_id);
        loop {
            let checked = self.row_as_seen(realm_id, key.clone())?;
            if !self.verify_password(realm_id, &link.user_id, password)? {
                return Err(IdentityError::InvalidCredential {
                    reason: "verification failed".to_string(),
                });
            }
            if self.row_as_seen(realm_id, key.clone())? == checked {
                let proof = Proof::RegisteredPassword(checked);
                return self.activate_through_link(realm_id, link, &proof)?.finish();
            }
        }
    }

    pub(super) fn activate_with_new_password(
        &self,
        realm_id: &RealmId,
        token: &str,
        password: &CleartextPassword,
    ) -> Result<UserId, IdentityError> {
        let link = self.open_verification_link(realm_id, token)?;
        if !self.link_asks_for_password(realm_id, &link)? {
            return Err(IdentityError::VerificationTokenInvalid);
        }
        self.check_password_rules(realm_id, &link.user_id, password)?;
        let hashed = credentials::hash_password(
            password,
            &self.credential_config_for_realm(realm_id)?,
            self.clock.now().as_micros(),
        )?;
        let proof = Proof::NewPassword(Self::serialize_credential(&hashed)?);
        let activated = self.activate_through_link(realm_id, link, &proof)?;
        let audited = self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialSet,
            "credential",
            &activated.change.as_uuid().to_string(),
        );
        activated.and(audited).finish()
    }
}
