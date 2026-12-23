use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::User;
use crate::identity::user_index::index_writes;
use crate::rbac::OperatorTurn;
use crate::storage::Precondition;

use super::{EmbeddedIdentityEngine, StoredEmailReservation, EMAIL_RESERVED_MICROS};

pub(super) type Row = (Vec<u8>, Vec<u8>);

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

    fn unreserved_email(
        &self,
        realm_id: &RealmId,
        email: &str,
        reuse: bool,
    ) -> Result<Precondition, IdentityError> {
        let key = keys::encode_email_reserved(email);
        let expected = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;
        let reserved = expected
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<StoredEmailReservation>(bytes).ok())
            .is_some_and(|r| {
                self.clock.now().as_micros() - r.reserved_at_micros < EMAIL_RESERVED_MICROS
            });
        if reserved && !reuse {
            return Err(IdentityError::EmailReserved);
        }
        Ok(Precondition { key, expected })
    }

    pub(super) fn insert_user(
        &self,
        realm_id: &RealmId,
        user: &User,
        reuse_reserved_email: bool,
        linked: impl Fn() -> Result<LinkedRows, IdentityError>,
    ) -> Result<(), IdentityError> {
        let email_key = keys::encode_user_email(user.email());
        let mut puts = index_writes(None, Some(user)).0;
        puts.extend([
            (email_key.clone(), keys::encode_user_id_value(user.id())),
            (keys::encode_user_id(user.id()), Self::serialize_user(user)?),
        ]);
        loop {
            if self
                .email_index_row(realm_id, user.email())?
                .0
                .expected
                .is_some()
            {
                return Err(IdentityError::DuplicateEmail);
            }
            let reservation =
                self.unreserved_email(realm_id, user.email(), reuse_reserved_email)?;
            let mut rows = linked()?;
            rows.deletes.push(reservation.key.clone());
            rows.conditions
                .extend([Precondition::absent(email_key.clone()), reservation]);
            rows.puts.extend(puts.clone());
            if self.write_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)? {
                return Ok(());
            }
        }
    }

    pub(super) fn end_sessions_of_changed_address(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_address_change_sessions(user_id);
        let Some(pending) = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
        else {
            return Ok(());
        };
        self.revoke_all_user_sessions(realm_id, user_id, None)?;
        self.write_if(
            realm_id,
            &[Precondition::unchanged(key.clone(), pending)],
            &[],
            &[key],
        )?;
        Ok(())
    }

    pub(super) fn modify_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
    ) -> Result<Option<(User, User)>, IdentityError> {
        self.modify_user_and(realm_id, user_id, change, |_, _| Ok(LinkedRows::default()))
    }

    pub(super) fn modify_user_and(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
        linked: impl Fn(&User, &User) -> Result<LinkedRows, IdentityError>,
    ) -> Result<Option<(User, User)>, IdentityError> {
        loop {
            let Some((before, unchanged)) = self.load_user_row(realm_id, user_id)? else {
                return Ok(None);
            };
            let mut user = before.clone();
            change(&mut user)?;
            let mut conditions = vec![unchanged];
            let (mut puts, mut deletes) = index_writes(Some(&before), Some(&user));
            puts.push((keys::encode_user_id(user_id), Self::serialize_user(&user)?));
            if user.email() != before.email() {
                let (new_row, owner) = self.email_index_row(realm_id, user.email())?;
                if new_row.expected.is_some() && owner.as_ref() != Some(user_id) {
                    return Err(IdentityError::DuplicateEmail);
                }
                puts.push((new_row.key.clone(), keys::encode_user_id_value(user_id)));
                conditions.push(new_row);
                let reservation = self.unreserved_email(realm_id, user.email(), false)?;
                deletes.push(reservation.key.clone());
                conditions.push(reservation);
                puts.push((
                    keys::encode_address_change_sessions(user_id),
                    uuid::Uuid::new_v4().as_bytes().to_vec(),
                ));
                let (old_row, owner) = self.email_index_row(realm_id, before.email())?;
                if owner.as_ref() == Some(user_id) {
                    deletes.push(old_row.key);
                }
            }
            let linked = linked(&before, &user)?;
            if user == before && linked.is_empty() {
                return Ok(Some((before, user)));
            }
            conditions.extend(linked.conditions);
            puts.extend(linked.puts);
            deletes.extend(linked.deletes);
            if self.write_if(realm_id, &conditions, &puts, &deletes)? {
                return Ok(Some((before, user)));
            }
        }
    }

    pub(super) fn rows_of_the_turn(
        &self,
        realm_id: &RealmId,
        turn: Option<&OperatorTurn>,
    ) -> Result<LinkedRows, IdentityError> {
        let Some(turn) = turn else {
            return Ok(LinkedRows::default());
        };
        if self.row_as_seen(realm_id, turn.row().key.clone())? != *turn.row() {
            return Err(IdentityError::OperatorTurnTaken);
        }
        Ok(LinkedRows {
            conditions: vec![turn.row().clone()],
            puts: vec![turn.next_row()],
            deletes: Vec::new(),
        })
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
            let (mut conditions, factors) = self.second_factor_rows(realm_id, user_id)?;
            conditions.push(unchanged);
            deletes.extend(factors);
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
            if self.write_if(realm_id, &conditions, &puts, &deletes)? {
                self.cascade_user_rows(realm_id, user_id)?;
                self.delete_second_factors(realm_id, user_id)?;
                return Ok(true);
            }
        }
    }
}
