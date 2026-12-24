use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::storage::Precondition;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(crate) fn ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<u64, IdentityError> {
        let row = self.row_as_seen(realm_id, keys::encode_ra_generation(user_id))?;
        Ok(generation_in(&row))
    }

    pub(crate) fn bump_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        loop {
            let still_a_user = match self.user_still_exists(realm_id, user_id) {
                Err(IdentityError::UserNotFound) => return Ok(()),
                user => user?,
            };
            let current = self.row_as_seen(realm_id, keys::encode_ra_generation(user_id))?;
            let next = generation_in(&current).wrapping_add(1);
            let puts = [(current.key.clone(), next.to_le_bytes().to_vec())];
            if self.write_if(realm_id, &[still_a_user, current], &puts, &[])? {
                return Ok(());
            }
        }
    }

    pub(super) fn delete_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let key = keys::encode_ra_generation(user_id);
        let existed = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .is_some();
        if existed {
            self.storage
                .delete(realm_id, &key)
                .map_err(Self::storage_err)?;
        }
        Ok(existed)
    }
}

fn generation_in(row: &Precondition) -> u64 {
    let stored = row.expected.as_deref();
    stored
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map_or(0, u64::from_le_bytes)
}
