use crate::core::{OrganizationId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::Organization;
use crate::storage::Precondition;

use super::scim_ids::LinkedRows;
use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn modify_organization(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        change: impl Fn(&mut Organization) -> Result<(), IdentityError>,
        mut linked: impl FnMut(&Organization) -> Result<LinkedRows, IdentityError>,
    ) -> Result<(Organization, Organization), IdentityError> {
        let key = keys::encode_org_id(org_id);
        loop {
            let bytes = self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::OrganizationNotFound)?;
            let before: Organization =
                serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let mut org = before.clone();
            change(&mut org)?;
            org.set_updated_at(self.clock.now().max(before.updated_at().add_micros(1)));

            let mut rows = linked(&org)?;
            let org_bytes = serde_json::to_vec(&org).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
            rows.puts.push((key.clone(), org_bytes));
            rows.conditions
                .push(Precondition::unchanged(key.clone(), bytes));
            if self
                .storage
                .write_batch_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)
                .map_err(Self::storage_err)?
            {
                return Ok((before, org));
            }
        }
    }
}
