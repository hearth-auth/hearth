use crate::core::{OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::User;
use crate::identity::IdentityEngine as _;

use super::EmbeddedIdentityEngine;

impl EmbeddedIdentityEngine {
    pub(super) fn set_scim_external_id_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_user_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = UserId::new(uuid::Uuid::from_bytes(b));
                if &existing != user_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_user_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, user_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    pub(super) fn clear_scim_external_id_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_user_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    pub(super) fn get_scim_external_id_inner(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    pub(super) fn find_user_by_scim_external_id_inner(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<User>, IdentityError> {
        let key = keys::encode_scim_ext_user_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let user_id = UserId::new(uuid::Uuid::from_bytes(b));
        self.get_user(realm_id, &user_id)
    }

    pub(super) fn set_scim_group_external_id_inner(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
        external_id: &str,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        if external_id.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "externalId must not be empty".to_string(),
            });
        }
        let reverse_key = keys::encode_scim_ext_group_key(external_id);
        if let Some(bytes) = self
            .storage
            .get(realm_id, &reverse_key)
            .map_err(Self::storage_err)?
        {
            if bytes.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&bytes);
                let existing = OrganizationId::new(uuid::Uuid::from_bytes(b));
                if &existing != org_id {
                    return Err(IdentityError::DuplicateScimExternalId);
                }
            }
        }
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        if let Some(old_ext) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        {
            if let Ok(old_ext_str) = std::str::from_utf8(&old_ext) {
                if old_ext_str != external_id {
                    let old_reverse = keys::encode_scim_ext_group_key(old_ext_str);
                    self.storage
                        .delete(realm_id, &old_reverse)
                        .map_err(Self::storage_err)?;
                }
            }
        }
        self.storage
            .put(realm_id, &reverse_key, org_id.as_uuid().as_bytes())
            .map_err(Self::storage_err)?;
        self.storage
            .put(realm_id, &fwd_key, external_id.as_bytes())
            .map_err(Self::storage_err)
    }

    pub(super) fn clear_scim_group_external_id_inner(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<(), IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(ext_bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        let ext_str =
            std::str::from_utf8(&ext_bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let reverse_key = keys::encode_scim_ext_group_key(ext_str);
        self.storage
            .delete(realm_id, &reverse_key)
            .map_err(Self::storage_err)?;
        self.storage
            .delete(realm_id, &fwd_key)
            .map_err(Self::storage_err)
    }

    pub(super) fn get_scim_group_external_id_inner(
        &self,
        realm_id: &RealmId,
        org_id: &OrganizationId,
    ) -> Result<Option<String>, IdentityError> {
        let fwd_key = keys::encode_scim_ext_group_fwd_key(org_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &fwd_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let s = std::str::from_utf8(&bytes).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok(Some(s.to_string()))
    }

    pub(super) fn find_group_by_scim_external_id_inner(
        &self,
        realm_id: &RealmId,
        external_id: &str,
    ) -> Result<Option<crate::identity::Organization>, IdentityError> {
        let key = keys::encode_scim_ext_group_key(external_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        if bytes.len() != 16 {
            return Err(IdentityError::Serialization {
                reason: "SCIM group reverse index has wrong length".to_string(),
            });
        }
        let mut b = [0u8; 16];
        b.copy_from_slice(&bytes);
        let org_id = OrganizationId::new(uuid::Uuid::from_bytes(b));
        self.get_organization(realm_id, &org_id)
    }
}
