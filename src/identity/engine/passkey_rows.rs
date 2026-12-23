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
        let mut conditions = vec![Precondition::absent(cred_key.clone())];
        let mut rows = vec![(cred_key, Self::serialize_passkey(stored)?)];
        if stored.discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&stored.credential_id_b64);
            conditions.push(Precondition::absent(disc_key.clone()));
            rows.push((disc_key, index_owner(user_id)));
        }
        if self
            .storage
            .write_batch_if(realm_id, &conditions, &rows, &[])
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "credential is already registered".to_string(),
            })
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
            if self
                .storage
                .write_batch_if(
                    realm_id,
                    &[Precondition::unchanged(cred_key.clone(), seen)],
                    &[row],
                    &[],
                )
                .map_err(Self::storage_err)?
            {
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
        let mut rows = vec![self.row_as_read(
            realm_id,
            keys::encode_webauthn_credential(user_id, cred_id_b64),
        )?];
        if rows[0].expected.is_none() {
            return Err(IdentityError::WebAuthnCredentialNotFound);
        }
        let index = self.row_as_read(realm_id, keys::encode_webauthn_discoverable(cred_id_b64))?;
        if index.expected.as_ref() == Some(&index_owner(user_id)) {
            rows.push(index);
        }
        Ok(RowChange {
            deletes: rows.iter().map(|row| row.key.clone()).collect(),
            conditions: rows,
            ..RowChange::default()
        })
    }

    pub(super) fn delete_passkey_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        cred_id_b64: &str,
    ) -> Result<(), IdentityError> {
        let cred_key = keys::encode_webauthn_credential(user_id, cred_id_b64);
        let disc_key = keys::encode_webauthn_discoverable(cred_id_b64);
        let owner = index_owner(user_id);
        let owns_index = self
            .storage
            .get(realm_id, &disc_key)
            .map_err(Self::storage_err)?
            .is_some_and(|indexed| indexed == owner);
        if owns_index
            && self
                .storage
                .write_batch_if(
                    realm_id,
                    &[Precondition::unchanged(disc_key.clone(), owner)],
                    &[],
                    &[cred_key.clone(), disc_key],
                )
                .map_err(Self::storage_err)?
        {
            return Ok(());
        }
        self.storage
            .delete(realm_id, &cred_key)
            .map_err(Self::storage_err)
    }

    fn serialize_passkey(stored: &StoredWebAuthnCredential) -> Result<Vec<u8>, IdentityError> {
        serde_json::to_vec(stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }
}
