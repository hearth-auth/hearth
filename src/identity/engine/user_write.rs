use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::{User, UserStatus};
use crate::identity::user_index::index_writes;
use crate::identity::validation;
use crate::rbac::OperatorTurn;
use crate::storage::Precondition;

use super::access_cut::{Ending, Made, RowChange};
use super::{EmbeddedIdentityEngine, StoredEmailReservation};

pub(super) type Row = (Vec<u8>, Vec<u8>);

fn reservation_in(row: &Precondition) -> Option<StoredEmailReservation> {
    serde_json::from_slice(row.expected.as_deref()?).ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AddressOfRemoved {
    Reserved,
    AsBefore,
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

    pub(super) fn unreserved_email(
        &self,
        realm_id: &RealmId,
        email: &str,
        user_id: &UserId,
        reuse: bool,
    ) -> Result<Precondition, IdentityError> {
        let row = self.row_as_seen(realm_id, keys::encode_email_reserved(email))?;
        let reserved = reservation_in(&row)
            .is_some_and(|r| r.user_id.as_ref() != Some(user_id) && !r.is_over(self.clock.now()));
        if reserved && !reuse {
            return Err(IdentityError::EmailReserved);
        }
        Ok(row)
    }

    fn reserve_email(&self, email: &str, user_id: Option<&UserId>) -> Result<Row, IdentityError> {
        let reservation = StoredEmailReservation {
            reserved_at_micros: self.clock.now().as_micros(),
            user_id: user_id.cloned(),
        };
        let bytes = serde_json::to_vec(&reservation).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        Ok((keys::encode_email_reserved(email), bytes))
    }

    pub(super) fn user_by_former_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError> {
        let email = validation::validate_email(email)?;
        let row = self.row_as_seen(realm_id, keys::encode_email_reserved(&email))?;
        match reservation_in(&row).and_then(|r| r.user_id) {
            Some(user_id) => self.get_user(realm_id, &user_id),
            None => Ok(None),
        }
    }

    fn release_former_emails(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<RowChange, IdentityError> {
        let mut change = RowChange::default();
        let prefix = keys::former_email_prefix(user_id);
        let former = self
            .storage
            .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
            .map_err(Self::storage_err)?;
        for entry in former {
            let email = String::from_utf8_lossy(&entry.key[prefix.len()..]).into_owned();
            let row = self.row_as_seen(realm_id, keys::encode_email_reserved(&email))?;
            if reservation_in(&row).is_some_and(|r| r.user_id.as_ref() == Some(user_id)) {
                change.puts.push(self.reserve_email(&email, None)?);
                change.conditions.push(row);
            }
            change.deletes.push(entry.key);
        }
        Ok(change)
    }

    pub(super) fn new_user_rows(
        &self,
        realm_id: &RealmId,
        user: &User,
        reuse_reserved_email: bool,
    ) -> Result<RowChange, IdentityError> {
        let (address, _) = self.email_index_row(realm_id, user.email())?;
        if address.expected.is_some() {
            return Err(IdentityError::DuplicateEmail);
        }
        let reservation =
            self.unreserved_email(realm_id, user.email(), user.id(), reuse_reserved_email)?;
        self.check_user_quota(realm_id)?;
        let mut puts = index_writes(None, Some(user)).0;
        puts.extend([
            (address.key.clone(), keys::encode_user_id_value(user.id())),
            (keys::encode_user_id(user.id()), Self::serialize_user(user)?),
        ]);
        Ok(RowChange {
            deletes: vec![reservation.key.clone()],
            conditions: vec![address, reservation],
            puts,
            ..RowChange::default()
        })
    }

    pub(super) fn insert_user(
        &self,
        realm_id: &RealmId,
        user: &User,
        reuse_reserved_email: bool,
        linked: impl Fn() -> Result<RowChange, IdentityError>,
    ) -> Result<(), IdentityError> {
        loop {
            let mut rows = self.new_user_rows(realm_id, user, reuse_reserved_email)?;
            let linked = linked()?;
            rows.conditions.extend(linked.conditions);
            rows.puts.extend(linked.puts);
            rows.deletes.extend(linked.deletes);
            if self.write_if(realm_id, &rows.conditions, &rows.puts, &rows.deletes)? {
                return Ok(());
            }
        }
    }

    pub(super) fn modify_user_and(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
        linked: impl Fn(&User, &User) -> Result<RowChange, IdentityError>,
    ) -> Result<Option<Made<(User, User)>>, IdentityError> {
        loop {
            let Some((before, unchanged)) = self.load_user_row(realm_id, user_id)? else {
                return Ok(None);
            };
            let mut user = before.clone();
            change(&mut user)?;
            let left_open = user.status() != UserStatus::Active
                && !self
                    .live_sessions_of(realm_id, user_id, Ending::All)?
                    .is_empty();
            let linked = linked(&before, &user)?;
            if user == before && !left_open && linked.changes_nothing() {
                return Ok(Some(Made::new((before, user))));
            }

            let ends_access = linked.ends_access
                || user.email() != before.email()
                || user.status() != UserStatus::Active;
            let mut write = linked;
            write.conditions.push(unchanged);
            let (puts, deletes) = index_writes(Some(&before), Some(&user));
            write.puts.extend(puts);
            write.deletes.extend(deletes);
            write
                .puts
                .push((keys::encode_user_id(user_id), Self::serialize_user(&user)?));
            if user.email() != before.email() {
                let (new_row, owner) = self.email_index_row(realm_id, user.email())?;
                if new_row.expected.is_some() && owner.as_ref() != Some(user_id) {
                    return Err(IdentityError::DuplicateEmail);
                }
                write
                    .puts
                    .push((new_row.key.clone(), keys::encode_user_id_value(user_id)));
                write.conditions.push(new_row);
                let reservation = self.unreserved_email(realm_id, user.email(), user_id, false)?;
                write.deletes.extend([
                    reservation.key.clone(),
                    keys::encode_former_email(user_id, user.email()),
                ]);
                write.conditions.push(reservation);
                let (old_row, owner) = self.email_index_row(realm_id, before.email())?;
                if owner.as_ref() == Some(user_id) {
                    write.deletes.push(old_row.key);
                    write.puts.extend([
                        self.reserve_email(before.email(), Some(user_id))?,
                        (
                            keys::encode_former_email(user_id, before.email()),
                            Vec::new(),
                        ),
                    ]);
                }
            }
            let written = if ends_access {
                self.write_and_end_access(realm_id, user_id, Ending::All, &write)?
                    .map(|ended| ended.map(drop))
            } else {
                self.write_if(realm_id, &write.conditions, &write.puts, &write.deletes)?
                    .then(|| Made::new(()))
            };
            if let Some(written) = written {
                return Ok(Some(written.map(|()| (before, user))));
            }
        }
    }

    pub(super) fn rows_of_the_turn(
        &self,
        realm_id: &RealmId,
        turn: Option<&OperatorTurn>,
    ) -> Result<RowChange, IdentityError> {
        let Some(turn) = turn else {
            return Ok(RowChange::default());
        };
        if self.row_as_seen(realm_id, turn.row().key.clone())? != *turn.row() {
            return Err(IdentityError::OperatorTurnTaken);
        }
        Ok(RowChange {
            conditions: vec![turn.row().clone()],
            puts: vec![turn.next_row()],
            ..RowChange::default()
        })
    }

    fn delete_links_to(&self, realm_id: &RealmId, user: &User) -> Result<(), IdentityError> {
        #[derive(serde::Deserialize)]
        struct Holder {
            user_id: Option<String>,
            email: Option<String>,
        }
        let id = user.id().as_uuid().to_string();
        let mut doomed = vec![keys::encode_newest_magic_link(user.email())];
        for prefix in [
            keys::magic_link_token_scan_prefix(),
            keys::password_reset_scan_prefix(),
            keys::email_verify_scan_prefix(),
            keys::email_change_scan_prefix(),
        ] {
            self.walk_prefix(realm_id, &prefix, &mut |key, value| {
                let theirs = serde_json::from_slice::<Holder>(value).is_ok_and(|link| {
                    link.user_id.as_ref() == Some(&id)
                        || link.email.as_deref() == Some(user.email())
                });
                if theirs {
                    doomed.push(key.to_vec());
                }
                std::ops::ControlFlow::Continue(())
            })?;
        }
        self.storage
            .write_batch(realm_id, &[], &doomed)
            .map_err(Self::storage_err)
    }

    fn clear_rows_of(&self, realm_id: &RealmId, user: &User) -> Result<Made<()>, IdentityError> {
        let cascaded = self.cascade_user_rows(realm_id, user.id())?;
        let withdrawn = self.withdraw_invitations_to(realm_id, user.email())?;
        self.delete_invitations_to(realm_id, user.email())?;
        self.delete_links_to(realm_id, user)?;
        Ok(cascaded.map(drop).and(withdrawn.finish()))
    }

    pub(super) fn remove_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        address: AddressOfRemoved,
    ) -> Result<Option<Made<()>>, IdentityError> {
        let mut removed = Made::new(());
        loop {
            let Some((user, unchanged)) = self.load_user_row(realm_id, user_id)? else {
                return Ok(None);
            };
            removed = removed.and(self.clear_rows_of(realm_id, &user)?.finish());

            let (mut puts, mut deletes) = index_writes(Some(&user), None);
            deletes.extend([
                keys::encode_user_id(user_id),
                keys::encode_ra_generation(user_id),
                keys::encode_access_generation(user_id),
                keys::realm_move_copy_key(user_id),
            ]);
            let (mut conditions, factors) = self.second_factor_rows(realm_id, user_id)?;
            conditions.push(unchanged);
            deletes.extend(factors);
            let (email_row, owner) = self.email_index_row(realm_id, user.email())?;
            if owner.as_ref() == Some(user_id) {
                deletes.push(email_row.key);
                if address == AddressOfRemoved::Reserved {
                    puts.push(self.reserve_email(user.email(), None)?);
                }
            }
            let former = self.release_former_emails(realm_id, user_id)?;
            conditions.extend(former.conditions);
            puts.extend(former.puts);
            deletes.extend(former.deletes);
            if self.write_if(realm_id, &conditions, &puts, &deletes)? {
                let cleared = self.clear_rows_of(realm_id, &user).and_then(|cleared| {
                    self.delete_second_factors(realm_id, user_id)?;
                    cleared.finish()
                });
                return Ok(Some(removed.and(cleared)));
            }
        }
    }
}
