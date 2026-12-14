use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(crate) fn ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<u64, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, &keys::encode_ra_generation(user_id))
            .map_err(Self::storage_err)?;
        Ok(bytes
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_le_bytes))
    }

    pub(crate) fn bump_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let lock = self.token_redemption_lock(&format!(
            "ra-gen:{}:{}",
            realm_id.as_uuid(),
            user_id.as_uuid()
        ));
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.get_user(realm_id, user_id)?.is_none() {
            return Ok(());
        }
        let next = self.ra_generation(realm_id, user_id)?.wrapping_add(1);
        self.storage
            .put(
                realm_id,
                &keys::encode_ra_generation(user_id),
                &next.to_le_bytes(),
            )
            .map_err(Self::storage_err)
    }

    pub(super) fn delete_ra_generation(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let lock = self.token_redemption_lock(&format!(
            "ra-gen:{}:{}",
            realm_id.as_uuid(),
            user_id.as_uuid()
        ));
        let _guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
