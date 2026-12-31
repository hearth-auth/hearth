use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::storage::{Precondition, StorageError};

use super::EmbeddedIdentityEngine;

pub(super) const ATTEMPTS_ON_UNCHANGED_ROWS: usize = 3;

impl EmbeddedIdentityEngine {
    pub(super) fn write_if(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
        puts: &[(Vec<u8>, Vec<u8>)],
        deletes: &[Vec<u8>],
    ) -> Result<bool, IdentityError> {
        for _ in 0..ATTEMPTS_ON_UNCHANGED_ROWS {
            if self
                .storage
                .write_batch_if(realm_id, conditions, puts, deletes)
                .map_err(Self::storage_err)?
            {
                return Ok(true);
            }
            if !self.still_hold(realm_id, conditions)? {
                return Ok(false);
            }
        }
        Err(Self::rows_differ_from_leader())
    }

    pub(super) fn rows_differ_from_leader() -> IdentityError {
        Self::storage_err(StorageError::Io(std::io::Error::other(
            "the rows on this node differ from the leader's",
        )))
    }

    pub(super) fn still_hold(
        &self,
        realm_id: &RealmId,
        conditions: &[Precondition],
    ) -> Result<bool, IdentityError> {
        for condition in conditions {
            if self.row_as_seen(realm_id, condition.key.clone())? != *condition {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn row_as_seen(
        &self,
        realm_id: &RealmId,
        key: Vec<u8>,
    ) -> Result<Precondition, IdentityError> {
        let expected = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        Ok(Precondition { key, expected })
    }

    pub(super) fn row_or_agreed_absence(
        &self,
        realm_id: &RealmId,
        key: Vec<u8>,
    ) -> Result<Precondition, IdentityError> {
        let row = self.row_as_seen(realm_id, key)?;
        if row.expected.is_some()
            || self.write_if(realm_id, std::slice::from_ref(&row), &[], &[])?
        {
            return Ok(row);
        }
        self.row_as_seen(realm_id, row.key)
    }

    pub(super) fn modify_row<T: Serialize + DeserializeOwned>(
        &self,
        realm_id: &RealmId,
        key: &[u8],
        change: impl Fn(&mut T) -> Result<(), IdentityError>,
    ) -> Result<Option<(T, T)>, IdentityError> {
        let unreadable = |e: serde_json::Error| IdentityError::Serialization {
            reason: e.to_string(),
        };
        loop {
            let unchanged = self.row_as_seen(realm_id, key.to_vec())?;
            let Some(stored) = unchanged.expected.as_deref() else {
                return Ok(None);
            };
            let before: T = serde_json::from_slice(stored).map_err(unreadable)?;
            let mut after: T = serde_json::from_slice(stored).map_err(unreadable)?;
            change(&mut after)?;
            let bytes = serde_json::to_vec(&after).map_err(unreadable)?;
            if bytes == stored {
                self.storage
                    .await_writes_so_far()
                    .map_err(Self::storage_err)?;
                return Ok(Some((before, after)));
            }
            if self.write_if(realm_id, &[unchanged], &[(key.to_vec(), bytes)], &[])? {
                return Ok(Some((before, after)));
            }
        }
    }

    pub(super) fn user_still_exists(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Precondition, IdentityError> {
        let user = self.row_as_seen(realm_id, keys::encode_user_id(user_id))?;
        if user.expected.is_none() {
            return Err(IdentityError::UserNotFound);
        }
        Ok(user)
    }
}
