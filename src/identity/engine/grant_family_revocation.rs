use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::StoredGrantFamily;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn mark_grant_family_revoked(
        &self,
        realm_id: &RealmId,
        family: &StoredGrantFamily,
    ) -> Result<(), IdentityError> {
        self.storage
            .put_if_absent(
                realm_id,
                &keys::encode_grant_family_revoked(&family.family_id),
                &[],
            )
            .map_err(Self::storage_err)?;
        self.claim_single_use(
            realm_id,
            &keys::encode_consumed_refresh(&family.current_refresh_hash),
            family.expires_at,
        )?;
        Ok(())
    }

    pub(super) fn grant_family_is_revoked(
        &self,
        realm_id: &RealmId,
        family: &StoredGrantFamily,
    ) -> Result<bool, IdentityError> {
        if family.revoked {
            return Ok(true);
        }
        Ok(self
            .storage
            .get(
                realm_id,
                &keys::encode_grant_family_revoked(&family.family_id),
            )
            .map_err(Self::storage_err)?
            .is_some())
    }
}
