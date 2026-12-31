use crate::core::{RealmId, SessionId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::StoredGrantFamily;
use crate::storage::Precondition;

use super::oauth::stored_row;
use super::single_use::single_use_marker;
use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn revoke_family(
        &self,
        realm_id: &RealmId,
        family_id: &str,
    ) -> Result<bool, IdentityError> {
        loop {
            let key = keys::encode_grant_family(family_id);
            let row = self.row_or_agreed_absence(realm_id, key)?;
            if let Some(ended) = self.revoke_family_as_seen(realm_id, family_id, row)? {
                return Ok(ended);
            }
        }
    }

    pub(super) fn revoke_family_as_seen(
        &self,
        realm_id: &RealmId,
        family_id: &str,
        row: Precondition,
    ) -> Result<Option<bool>, IdentityError> {
        let _ending = crate::storage::ending_access();
        let Some(bytes) = &row.expected else {
            return Ok(Some(false));
        };
        let mut family: StoredGrantFamily = stored_row(bytes)?;
        if family.revoked {
            return Ok(Some(false));
        }
        let was_live = !self.grant_family_is_revoked(realm_id, &family)?;
        family.revoked = true;
        let revoked = serde_json::to_vec(&family).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let puts = [
            (keys::encode_grant_family_revoked(family_id), Vec::new()),
            (
                keys::encode_consumed_refresh(&family.current_refresh_hash),
                single_use_marker(family.expires_at).to_vec(),
            ),
            (row.key.clone(), revoked),
        ];
        let written = self.write_if(realm_id, &[row], &puts, &[])?;
        Ok(written.then_some(was_live))
    }

    pub(super) fn families_of_session(
        &self,
        realm_id: &RealmId,
        session_id: &SessionId,
    ) -> Result<Vec<String>, IdentityError> {
        let prefix = keys::encode_session_grant_family_prefix(session_id);
        let rows = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        Ok(rows
            .iter()
            .filter_map(|row| keys::decode_session_grant_family_id(&row.key))
            .map(str::to_string)
            .collect())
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
