use std::collections::HashSet;
use std::ops::ControlFlow;

use serde::{Deserialize, Serialize};

use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{IdpId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{User, UserStatus};
use crate::identity::webauthn::StoredWebAuthnCredential;
use crate::storage::Precondition;

use super::user_write::LinkedRows;
use super::{audit_metadata, EmbeddedIdentityEngine};

const SET_BEFORE_VERIFIED: &str = "status_set_before_email_verified";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ProviderSubject {
    pub(super) idp_id: IdpId,
    pub(super) external_sub: String,
}

#[derive(Serialize, Deserialize)]
struct SignInRemoval {
    kinds: Vec<String>,
    providers: Vec<IdpId>,
    reason: String,
    actor: Actor,
}

#[derive(Default)]
struct SignInRows {
    kinds: Vec<&'static str>,
    providers: Vec<IdpId>,
    conditions: Vec<Precondition>,
    keys: Vec<Vec<u8>>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn sign_in_removal_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&ProviderSubject>,
        reason: &str,
        actor: Actor,
    ) -> Result<LinkedRows, IdentityError> {
        self.revoke_all_user_sessions(realm_id, user_id, None)?;
        let found = self.collect_sign_in(realm_id, user_id, keep)?;
        let mut rows = LinkedRows {
            conditions: found.conditions,
            deletes: found.keys,
            ..LinkedRows::default()
        };
        if !found.kinds.is_empty() {
            let removal = SignInRemoval {
                kinds: found.kinds.iter().map(ToString::to_string).collect(),
                providers: found.providers,
                reason: reason.to_string(),
                actor,
            };
            let bytes = serde_json::to_vec(&removal).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            rows.puts
                .push((keys::encode_sign_in_removal(user_id), bytes));
        }
        Ok(rows)
    }

    pub(super) fn is_unproven(
        &self,
        realm_id: &RealmId,
        user: &User,
    ) -> Result<bool, IdentityError> {
        if user.status() != UserStatus::PendingVerification || user.email_verified() {
            return Ok(false);
        }
        let left = self
            .storage
            .get(realm_id, &keys::encode_left_waiting(user.id()));
        Ok(left.map_err(Self::storage_err)?.is_none())
    }

    pub(super) fn waiting_change_rows(
        &self,
        realm_id: &RealmId,
        before: &User,
        after: &User,
        actor: Actor,
    ) -> Result<LinkedRows, IdentityError> {
        let waited = before.status() == UserStatus::PendingVerification;
        let waits = after.status() == UserStatus::PendingVerification;
        if waited == waits {
            return Ok(LinkedRows::default());
        }
        let mut rows = if self.is_unproven(realm_id, before)? {
            self.sign_in_removal_rows(realm_id, after.id(), None, SET_BEFORE_VERIFIED, actor)?
        } else {
            LinkedRows::default()
        };
        rows.puts.extend([
            (keys::encode_left_waiting(after.id()), Vec::new()),
            Self::new_link_mark(after.id()),
        ]);
        Ok(rows)
    }

    pub(super) fn sign_in_kinds(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<&'static str>, IdentityError> {
        Ok(self.collect_sign_in(realm_id, user_id, None)?.kinds)
    }

    fn collect_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&ProviderSubject>,
    ) -> Result<SignInRows, IdentityError> {
        let mut found = SignInRows::default();
        self.collect_credentials(realm_id, user_id, &mut found)?;
        self.collect_provider_links(realm_id, user_id, keep, &mut found)?;
        Ok(found)
    }

    fn collect_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        found: &mut SignInRows,
    ) -> Result<(), IdentityError> {
        found
            .keys
            .push(keys::encode_credential_history_key(user_id));
        for (kind, key) in [
            ("password", keys::encode_credential_key(user_id)),
            ("totp", keys::encode_mfa_totp_key(user_id)),
        ] {
            let row = self.row_as_seen(realm_id, key.clone())?;
            if row.expected.is_some() {
                found.kinds.push(kind);
                found.keys.push(key);
            }
            found.conditions.push(row);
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
                let by_id = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
                let owner = self.row_as_seen(realm_id, by_id.clone())?.expected;
                if owner.as_deref() == Some(user_id.as_uuid().to_string().as_bytes()) {
                    found.keys.push(by_id);
                }
            }
            found.keys.push(entry.key);
        }
        Ok(())
    }

    fn collect_provider_links(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep: Option<&ProviderSubject>,
        found: &mut SignInRows,
    ) -> Result<(), IdentityError> {
        let known = self.list_idps(realm_id)?.into_iter().map(|idp| idp.id);
        let linked = self.list_external_identities_for_user(realm_id, user_id)?;
        let providers: HashSet<IdpId> = known.chain(linked.into_iter().map(|(id, _)| id)).collect();
        for idp_id in providers {
            let kept = keep
                .filter(|keep| keep.idp_id == idp_id)
                .map(|keep| keep.external_sub.as_str());
            let forward = keys::encode_federation_ext_fwd_key(user_id, &idp_id);
            let row = self.row_as_seen(realm_id, forward.clone())?;
            let linked = row.expected.as_deref();
            let mut removed = linked.is_some() && linked != kept.map(str::as_bytes);
            if removed {
                found.keys.push(forward);
            }
            found.conditions.push(row);

            let kept_key = kept.map(|sub| keys::encode_federation_ext_key(&idp_id, sub));
            let prefix = keys::encode_federation_ext_prefix_for_idp(&idp_id);
            self.storage
                .visit_entries(
                    realm_id,
                    &prefix,
                    &keys::prefix_end(&prefix),
                    &mut |key, value| {
                        if value == user_id.as_uuid().as_bytes() && Some(key) != kept_key.as_deref()
                        {
                            removed = true;
                            found.keys.push(key.to_vec());
                        }
                        ControlFlow::Continue(())
                    },
                )
                .map_err(Self::storage_err)?;
            if removed {
                found.providers.push(idp_id);
            }
        }
        if !found.providers.is_empty() {
            found.kinds.push("provider_link");
        }
        Ok(())
    }

    pub(super) fn record_removed_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let marker = self.row_as_seen(realm_id, keys::encode_sign_in_removal(user_id))?;
        let Some(bytes) = &marker.expected else {
            return Ok(());
        };
        let removal: SignInRemoval =
            serde_json::from_slice(bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        for idp_id in &removal.providers {
            self.record_federated_unlink(realm_id, user_id, idp_id, &removal.reason)?;
        }
        let user = user_id.as_uuid().to_string();
        let ctx = AuditContext {
            actor: removal.actor,
            metadata: Some(AuditMetadata::of(&audit_metadata::SignInMethodsRemoved {
                user_id: user.clone(),
                reason: &removal.reason,
                removed: &removal.kinds,
            })),
        };
        self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::CredentialChanged,
            "credential",
            &user,
        )?;
        let recorded = marker.key.clone();
        self.write_if(realm_id, &[marker], &[], &[recorded])?;
        Ok(())
    }

    pub(super) fn end_earlier_links(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let (key, mark) = Self::new_link_mark(user_id);
        self.storage
            .put(realm_id, &key, &mark)
            .map_err(Self::storage_err)
    }

    pub(super) fn new_link_mark(user_id: &UserId) -> (Vec<u8>, Vec<u8>) {
        let mark = uuid::Uuid::new_v4().as_bytes().to_vec();
        (keys::encode_link_mark(user_id), mark)
    }

    pub(super) fn link_mark(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<uuid::Uuid>, IdentityError> {
        let row = self
            .storage
            .get(realm_id, &keys::encode_link_mark(user_id))
            .map_err(Self::storage_err)?;
        Self::parse_link_mark(row.as_deref())
    }

    pub(super) fn parse_link_mark(row: Option<&[u8]>) -> Result<Option<uuid::Uuid>, IdentityError> {
        row.map(uuid::Uuid::from_slice)
            .transpose()
            .map_err(|e| IdentityError::Serialization {
                reason: format!("link mark: {e}"),
            })
    }
}
