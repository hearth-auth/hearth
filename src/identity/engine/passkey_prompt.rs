use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::passkey_prompt::prompt_due;
use crate::identity::prelude::*;
use crate::identity::{keys, PasskeyPrompt, SignedIn};

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn is_passkey_prompt_due(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        signed_in: SignedIn,
    ) -> Result<bool, IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if matches!(
            realm.config().passkey_prompt,
            None | Some(PasskeyPrompt::Off)
        ) {
            return Ok(false);
        }
        let dismissed = self
            .storage
            .get(realm_id, &keys::encode_passkey_prompt_dismissal(user_id))
            .map_err(Self::storage_err)?
            .and_then(|row| <[u8; 8]>::try_from(row.as_slice()).ok())
            .map(|micros| Timestamp::from_micros(i64::from_le_bytes(micros)));
        let factors = self.second_factors(realm_id, user_id)?;
        let has_password = self.has_password_credential(realm_id, user_id)?;
        let now = self.clock.now();
        Ok(prompt_due(
            realm.config(),
            factors,
            has_password,
            signed_in,
            dismissed,
            now,
        ))
    }

    pub(super) fn keep_passkey_prompt_dismissal(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let realm = self
            .get_realm(realm_id)?
            .ok_or(IdentityError::RealmNotFound)?;
        if !matches!(
            realm.config().passkey_prompt,
            Some(PasskeyPrompt::Interval { .. })
        ) {
            return Ok(());
        }
        let now = self.clock.now().as_micros().to_le_bytes().to_vec();
        let row = (keys::encode_passkey_prompt_dismissal(user_id), now);
        loop {
            let still_a_user = self.user_still_exists(realm_id, user_id)?;
            if self.write_if(realm_id, &[still_a_user], std::slice::from_ref(&row), &[])? {
                return Ok(());
            }
        }
    }
}
