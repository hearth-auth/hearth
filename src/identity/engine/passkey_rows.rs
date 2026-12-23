use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::webauthn::StoredWebAuthnCredential;
use crate::storage::Precondition;

use super::access_cut::RowChange;
use super::EmbeddedIdentityEngine;

fn index_owner(user_id: &UserId) -> Vec<u8> {
    user_id.as_uuid().to_string().into_bytes()
}

impl EmbeddedIdentityEngine {
    pub(super) fn insert_passkey(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        stored: &StoredWebAuthnCredential,
    ) -> Result<(), IdentityError> {
        let cred_key = keys::encode_webauthn_credential(user_id, &stored.credential_id_b64);
        let mut unregistered = vec![cred_key.clone()];
        let mut rows = vec![(cred_key, Self::serialize_passkey(stored)?)];
        if stored.discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
            unregistered.push(disc_key.clone());
            rows.push((disc_key, index_owner(user_id)));
        }
        loop {
            let mut conditions = vec![self.user_still_exists(realm_id, user_id)?];
            for key in &unregistered {
                conditions.push(self.row_as_seen(realm_id, key.clone())?);
            }
            if conditions[1..].iter().any(|row| row.expected.is_some()) {
                return Err(IdentityError::WebAuthnRegistrationFailed {
                    reason: "credential is already registered".to_string(),
                });
            }
            if self.write_if(realm_id, &conditions, &rows, &[])? {
                return Ok(());
            }
        }
    }

    pub(super) fn modify_passkey<T>(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cred_id_b64: &str,
        change: impl Fn(&mut StoredWebAuthnCredential) -> Result<T, IdentityError>,
    ) -> Result<T, IdentityError> {
        let cred_key = keys::encode_webauthn_credential(user_id, cred_id_b64);
        loop {
            let seen = self
                .storage
                .get(realm_id, &cred_key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
            let mut stored: StoredWebAuthnCredential =
                serde_json::from_slice(&seen).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let outcome = change(&mut stored)?;
            let row = (cred_key.clone(), Self::serialize_passkey(&stored)?);
            if self.write_if(
                realm_id,
                &[Precondition::unchanged(cred_key.clone(), seen)],
                &[row],
                &[],
            )? {
                return Ok(outcome);
            }
        }
    }

    pub(super) fn passkey_removal(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cred_id_b64: &str,
    ) -> Result<RowChange, IdentityError> {
        let mut rows = vec![self.row_as_seen(
            realm_id,
            keys::encode_webauthn_credential(user_id, cred_id_b64),
        )?];
        if rows[0].expected.is_none() {
            return Err(IdentityError::WebAuthnCredentialNotFound);
        }
        let index = self.row_as_seen(realm_id, keys::encode_webauthn_discoverable(cred_id_b64))?;
        if index.expected.as_ref() == Some(&index_owner(user_id)) {
            rows.push(index);
        }
        Ok(RowChange {
            deletes: rows.iter().map(|row| row.key.clone()).collect(),
            conditions: rows,
            ..RowChange::default()
        })
    }

    fn owned_passkey_index(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cred_id_b64: &str,
    ) -> Result<Option<Vec<u8>>, IdentityError> {
        let disc_key = keys::encode_webauthn_discoverable(cred_id_b64);
        let indexed = self
            .storage
            .get(realm_id, &disc_key)
            .map_err(Self::storage_err)?;
        Ok(indexed
            .is_some_and(|indexed| indexed == index_owner(user_id))
            .then_some(disc_key))
    }

    pub(super) fn delete_passkey_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cred_id_b64: &str,
    ) -> Result<(), IdentityError> {
        let cred_key = keys::encode_webauthn_credential(user_id, cred_id_b64);
        if let Some(disc_key) = self.owned_passkey_index(realm_id, user_id, cred_id_b64)? {
            let owned = Precondition::unchanged(disc_key.clone(), index_owner(user_id));
            if self.write_if(realm_id, &[owned], &[], &[cred_key.clone(), disc_key])? {
                return Ok(());
            }
        }
        self.storage
            .delete(realm_id, &cred_key)
            .map_err(Self::storage_err)
    }

    pub(super) fn second_factor_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(Vec<Precondition>, Vec<Vec<u8>>), IdentityError> {
        let mut unchanged = Vec::new();
        let mut doomed = Vec::new();
        let totp = self.row_as_seen(realm_id, keys::encode_mfa_totp_key(user_id))?;
        if totp.expected.is_some() {
            doomed.push(totp.key);
        }
        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let passkeys = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        for row in passkeys {
            if let Ok(stored) = serde_json::from_slice::<StoredWebAuthnCredential>(&row.value) {
                let index = self.row_as_seen(
                    realm_id,
                    keys::encode_webauthn_discoverable(&stored.credential_id_b64),
                )?;
                if index.expected == Some(index_owner(user_id)) {
                    doomed.push(index.key.clone());
                    unchanged.push(index);
                }
            }
            doomed.push(row.key);
        }
        Ok((unchanged, doomed))
    }

    pub(super) fn delete_second_factors(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        loop {
            let (unchanged, factors) = self.second_factor_rows(realm_id, user_id)?;
            if factors.is_empty() {
                return Ok(false);
            }
            if self.write_if(realm_id, &unchanged, &[], &factors)? {
                return Ok(true);
            }
        }
    }

    fn serialize_passkey(stored: &StoredWebAuthnCredential) -> Result<Vec<u8>, IdentityError> {
        serde_json::to_vec(stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }
}
