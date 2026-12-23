use crate::audit::{AuditAction, AuditContext, AuditMetadata};
use crate::core::{IdpId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::webauthn::StoredWebAuthnCredential;

use super::{audit_metadata, EmbeddedIdentityEngine};

pub(super) struct SignInRows {
    kinds: Vec<&'static str>,
    providers: Vec<IdpId>,
    pub(super) keys: Vec<Vec<u8>>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn collect_sign_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        keep_provider: Option<&IdpId>,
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
                let by_id = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
                let row = self.storage.get(realm_id, &by_id);
                let owner = row.map_err(Self::storage_err)?;
                if owner.as_deref() == Some(user_id.as_uuid().to_string().as_bytes()) {
                    found.keys.push(by_id);
                }
            }
            found.keys.push(entry.key);
        }

        for (idp_id, external_sub) in self.list_external_identities_for_user(realm_id, user_id)? {
            if keep_provider == Some(&idp_id) {
                continue;
            }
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
        reason: &'static str,
    ) -> Result<(), IdentityError> {
        for idp_id in &removed.providers {
            self.record_federated_unlink(realm_id, user_id, idp_id, reason)?;
        }
        if removed.kinds.is_empty() {
            return Ok(());
        }
        let user = user_id.as_uuid().to_string();
        let ctx = AuditContext {
            actor: crate::audit::Actor::System,
            metadata: Some(AuditMetadata::of(&audit_metadata::SignInMethodsRemoved {
                user_id: user.clone(),
                reason,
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
}
