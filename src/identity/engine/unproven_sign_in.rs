use crate::audit::{AuditAction, AuditContext, AuditMetadata};
use crate::core::{IdpId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{User, UserStatus};
use crate::identity::webauthn::StoredWebAuthnCredential;

use super::scim_ids::LinkedRows;
use super::{audit_metadata, EmbeddedIdentityEngine};

const REASON: &str = "status_set_before_email_verified";

pub(super) struct SignInRows {
    pub(super) kinds: Vec<&'static str>,
    providers: Vec<IdpId>,
    keys: Vec<Vec<u8>>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn is_unproven(
        &self,
        realm_id: &RealmId,
        user: &User,
    ) -> Result<bool, IdentityError> {
        Ok(user.status() == UserStatus::PendingVerification
            && !user.email_verified()
            && self.left_waiting_micros(realm_id, user.id())?.is_none())
    }

    pub(super) fn waiting_change_rows(
        &self,
        realm_id: &RealmId,
        before: &User,
        after: &User,
    ) -> Result<(LinkedRows, Option<SignInRows>), IdentityError> {
        let waited = before.status() == UserStatus::PendingVerification;
        let waits = after.status() == UserStatus::PendingVerification;
        if waited == waits {
            return Ok((LinkedRows::default(), None));
        }
        let mut rows = LinkedRows {
            puts: vec![(
                keys::encode_left_waiting(after.id()),
                self.clock.now().as_micros().to_le_bytes().to_vec(),
            )],
            ..LinkedRows::default()
        };
        if !self.is_unproven(realm_id, before)? {
            return Ok((rows, None));
        }
        self.revoke_all_user_sessions(realm_id, after.id(), None)?;
        let mut found = self.collect_sign_in(realm_id, after.id())?;
        rows.deletes = std::mem::take(&mut found.keys);
        Ok((rows, Some(found)))
    }

    pub(super) fn collect_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<SignInRows, IdentityError> {
        let mut found = SignInRows {
            kinds: Vec::new(),
            providers: Vec::new(),
            keys: vec![keys::encode_credential_history_key(user_id)],
        };
        for (kind, key) in [
            ("password", keys::encode_credential_key(user_id)),
            ("totp", keys::encode_mfa_totp_key(user_id)),
        ] {
            let row = self.storage.get(realm_id, &key);
            if row.map_err(Self::storage_err)?.is_some() {
                found.kinds.push(kind);
                found.keys.push(key);
            }
        }

        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let passkeys = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        if !passkeys.is_empty() {
            found.kinds.push("passkey");
        }
        for entry in passkeys {
            if let Ok(stored) = serde_json::from_slice::<StoredWebAuthnCredential>(&entry.value) {
                if stored.discoverable {
                    found.keys.push(keys::encode_webauthn_discoverable(
                        &stored.credential_id_b64,
                    ));
                }
            }
            found.keys.push(entry.key);
        }

        for (idp_id, external_sub) in self.list_external_identities_for_user(realm_id, user_id)? {
            found
                .keys
                .push(keys::encode_federation_ext_key(&idp_id, &external_sub));
            found
                .keys
                .push(keys::encode_federation_ext_fwd_key(user_id, &idp_id));
            found.providers.push(idp_id);
        }
        if !found.providers.is_empty() {
            found.kinds.push("provider_link");
        }
        Ok(found)
    }

    pub(super) fn record_removed_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        removed: &SignInRows,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<(), IdentityError> {
        for idp_id in &removed.providers {
            self.record_federated_unlink(realm_id, user_id, idp_id, REASON)?;
        }
        if removed.kinds.is_empty() {
            return Ok(());
        }
        let user = user_id.as_uuid().to_string();
        let ctx = AuditContext {
            actor: audit_ctx.map_or(crate::audit::Actor::System, |ctx| ctx.actor.clone()),
            metadata: Some(AuditMetadata::of(&audit_metadata::SignInMethodsRemoved {
                user_id: user.clone(),
                reason: REASON,
                removed: &removed.kinds,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::CredentialChanged,
            "credential",
            &user,
        )?;
        Ok(())
    }

    pub(super) fn link_ended(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        issued_at_micros: i64,
    ) -> Result<bool, IdentityError> {
        Ok(self
            .left_waiting_micros(realm_id, user_id)?
            .is_some_and(|left| issued_at_micros < left))
    }

    fn left_waiting_micros(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<i64>, IdentityError> {
        self.storage
            .get(realm_id, &keys::encode_left_waiting(user_id))
            .map_err(Self::storage_err)?
            .map(|bytes| {
                <[u8; 8]>::try_from(bytes.as_ref())
                    .map(i64::from_le_bytes)
                    .map_err(|e| IdentityError::Serialization {
                        reason: format!("left-waiting time: {e}"),
                    })
            })
            .transpose()
    }
}
