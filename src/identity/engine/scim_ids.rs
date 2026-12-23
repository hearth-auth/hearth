use crate::core::{OrganizationId, RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{ExternalIdChange, User};
use crate::storage::Precondition;

use super::EmbeddedIdentityEngine;

#[derive(Default)]
pub(super) struct LinkedRows {
    pub(super) conditions: Vec<Precondition>,
    pub(super) puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) deletes: Vec<Vec<u8>>,
}

impl LinkedRows {
    pub(super) fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.deletes.is_empty()
    }
}

#[derive(Clone, Copy)]
pub(super) enum ScimSubject<'a> {
    User(&'a UserId),
    Group(&'a OrganizationId),
}

impl ScimSubject<'_> {
    fn id(&self) -> &[u8] {
        match self {
            Self::User(id) => id.as_uuid().as_bytes(),
            Self::Group(id) => id.as_uuid().as_bytes(),
        }
    }

    fn forward_key(&self) -> Vec<u8> {
        match self {
            Self::User(id) => keys::encode_scim_ext_user_fwd_key(id),
            Self::Group(id) => keys::encode_scim_ext_group_fwd_key(id),
        }
    }

    fn reverse_key(&self, external_id: &str) -> Vec<u8> {
        match self {
            Self::User(_) => keys::encode_scim_ext_user_key(external_id),
            Self::Group(_) => keys::encode_scim_ext_group_key(external_id),
        }
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn external_id_rows(
        &self,
        realm_id: &RealmId,
        subject: ScimSubject<'_>,
        change: &ExternalIdChange,
    ) -> Result<LinkedRows, IdentityError> {
        let wanted = match change {
            ExternalIdChange::Keep => return Ok(LinkedRows::default()),
            ExternalIdChange::Set(external_id) if external_id.is_empty() => {
                return Err(IdentityError::InvalidInput {
                    reason: "externalId must not be empty".to_string(),
                })
            }
            ExternalIdChange::Set(external_id) => Some(external_id.as_str()),
            ExternalIdChange::Clear => None,
        };
        let read = |key: &[u8]| self.storage.get(realm_id, key).map_err(Self::storage_err);
        let id = subject.id();
        let forward_key = subject.forward_key();
        let stored = read(&forward_key)?;

        let mut rows = LinkedRows::default();
        if let Some(external_id) = wanted {
            let key = subject.reverse_key(external_id);
            let owner = read(&key)?;
            if owner.as_deref().is_some_and(|owner| owner != id) {
                return Err(IdentityError::DuplicateScimExternalId);
            }
            if owner.is_some() && stored.as_deref() == Some(external_id.as_bytes()) {
                return Ok(rows);
            }
            rows.puts.push((key.clone(), id.to_vec()));
            rows.puts
                .push((forward_key.clone(), external_id.as_bytes().to_vec()));
            rows.conditions.push(Precondition {
                key,
                expected: owner,
            });
        } else if stored.is_some() {
            rows.deletes.push(forward_key.clone());
        } else {
            return Ok(rows);
        }
        if let Some(old) = stored.as_deref().and_then(|v| std::str::from_utf8(v).ok()) {
            let key = subject.reverse_key(old);
            if wanted != Some(old) && read(&key)?.as_deref() == Some(id) {
                rows.deletes.push(key);
            }
        }
        rows.conditions.push(Precondition {
            key: forward_key,
            expected: stored,
        });
        Ok(rows)
    }

    pub(super) fn write_external_id(
        &self,
        realm_id: &RealmId,
        subject: ScimSubject<'_>,
        change: &ExternalIdChange,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        loop {
            let rows = self.external_id_rows(realm_id, subject, change)?;
            if rows.is_empty()
                || self
                    .storage
                    .write_batch_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)
                    .map_err(Self::storage_err)?
            {
                return Ok(());
            }
        }
    }

    pub(super) fn load_scim_external_id(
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

    pub(super) fn lookup_user_by_scim_external_id(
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

    pub(super) fn load_scim_group_external_id(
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

    pub(super) fn lookup_group_by_scim_external_id(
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
