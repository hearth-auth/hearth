use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::types::User;
use crate::identity::user_index::index_writes;
use crate::storage::Precondition;

use super::scim_ids::LinkedRows;
use super::{EmbeddedIdentityEngine, StoredEmailReservation};

impl EmbeddedIdentityEngine {
    pub(super) fn load_user_row(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<(User, Precondition)>, IdentityError> {
        let key = keys::encode_user_id(user_id);
        let Some(bytes) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let user = Self::deserialize_user(&bytes)?;
        Ok(Some((user, Precondition::unchanged(key, bytes))))
    }

    fn email_index_row(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<(Precondition, Option<UserId>), IdentityError> {
        let key = keys::encode_user_email(email);
        let expected = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        let owner = expected.as_deref().and_then(keys::decode_user_id_value);
        Ok((Precondition { key, expected }, owner))
    }

    pub(super) fn modify_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
    ) -> Result<Option<(User, User)>, IdentityError> {
        self.modify_user_and(realm_id, user_id, change, || Ok(LinkedRows::default()))
    }

    pub(super) fn modify_user_and(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
        linked: impl Fn() -> Result<LinkedRows, IdentityError>,
    ) -> Result<Option<(User, User)>, IdentityError> {
        loop {
            let Some((before, unchanged)) = self.load_user_row(realm_id, user_id)? else {
                return Ok(None);
            };
            let mut user = before.clone();
            change(&mut user)?;
            let linked = linked()?;
            if user == before && linked.is_empty() {
                return Ok(Some((before, user)));
            }

            let mut conditions = vec![unchanged];
            let (mut puts, mut deletes) = index_writes(Some(&before), Some(&user));
            conditions.extend(linked.conditions);
            puts.extend(linked.puts);
            deletes.extend(linked.deletes);
            puts.push((keys::encode_user_id(user_id), Self::serialize_user(&user)?));
            if user.email() != before.email() {
                let (new_row, owner) = self.email_index_row(realm_id, user.email())?;
                if new_row.expected.is_some() && owner.as_ref() != Some(user_id) {
                    return Err(IdentityError::DuplicateEmail);
                }
                puts.push((new_row.key.clone(), keys::encode_user_id_value(user_id)));
                conditions.push(new_row);
                let (old_row, owner) = self.email_index_row(realm_id, before.email())?;
                if owner.as_ref() == Some(user_id) {
                    deletes.push(old_row.key);
                }
            }
            if self
                .storage
                .write_batch_if(realm_id, &conditions, &puts, &deletes)
                .map_err(Self::storage_err)?
            {
                return Ok(Some((before, user)));
            }
        }
    }

    pub(super) fn remove_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        loop {
            let Some((user, unchanged)) = self.load_user_row(realm_id, user_id)? else {
                return Ok(false);
            };
            self.cascade_user_rows(realm_id, user_id)?;

            let (mut puts, mut deletes) = index_writes(Some(&user), None);
            deletes.extend([
                keys::encode_user_id(user_id),
                keys::encode_ra_generation(user_id),
            ]);
            let (email_row, owner) = self.email_index_row(realm_id, user.email())?;
            if owner.as_ref() == Some(user_id) {
                deletes.push(email_row.key);
                let reservation = StoredEmailReservation {
                    reserved_at_micros: self.clock.now().as_micros(),
                };
                puts.push((
                    keys::encode_email_reserved(user.email()),
                    serde_json::to_vec(&reservation).map_err(|e| IdentityError::Serialization {
                        reason: e.to_string(),
                    })?,
                ));
            }
            if self
                .storage
                .write_batch_if(realm_id, &[unchanged], &puts, &deletes)
                .map_err(Self::storage_err)?
            {
                self.cascade_user_sessions_and_memberships(realm_id, user_id)?;
                return Ok(true);
            }
        }
    }
}
