use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::Realm;
use crate::storage::Precondition;

use super::{EmbeddedIdentityEngine, StoredSlugReservation};

fn name_owner(realm_id: &RealmId) -> Vec<u8> {
    realm_id.as_uuid().as_bytes().to_vec()
}

impl EmbeddedIdentityEngine {
    pub(super) fn load_realm_row(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<(Realm, Precondition)>, IdentityError> {
        let realm_key = keys::encode_realm_id(realm_id);
        let Some(bytes) = self
            .storage
            .get(&keys::system_realm_id(), &realm_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let realm = Self::deserialize_realm(&bytes)?;
        Ok(Some((realm, Precondition::unchanged(realm_key, bytes))))
    }

    pub(super) fn drop_old_approval_webhook(
        &self,
        realm_id: &RealmId,
    ) -> Result<(), IdentityError> {
        const FIELD: &[u8] = b"\"approval_webhook\":";
        let Some((realm, row)) = self.load_realm_row(realm_id)? else {
            return Ok(());
        };
        let stored = row.expected.as_deref().unwrap_or_default();
        if stored.windows(FIELD.len()).any(|part| part == FIELD) {
            let without = (row.key.clone(), Self::serialize_realm(&realm)?);
            self.write_if(&keys::system_realm_id(), &[row], &[without], &[])?;
        }
        Ok(())
    }

    fn free_realm_name(
        &self,
        name: &str,
        realm_id: &RealmId,
    ) -> Result<Precondition, IdentityError> {
        let key = keys::encode_realm_name(name);
        let expected = self
            .storage
            .get(&keys::system_realm_id(), &key)
            .map_err(Self::storage_err)?;
        if self
            .get_realm_by_name(name)?
            .is_some_and(|holder| holder.id() != realm_id)
        {
            return Err(IdentityError::DuplicateRealmName);
        }
        Ok(Precondition { key, expected })
    }

    pub(super) fn insert_realm(
        &self,
        realm: &Realm,
        wrapped_signing_key: Vec<u8>,
        cooldown_applies: bool,
    ) -> Result<(), IdentityError> {
        let sys_realm = keys::system_realm_id();
        let realm_key = keys::encode_realm_id(realm.id());
        let rows = [
            (realm_key.clone(), Self::serialize_realm(realm)?),
            (
                keys::encode_realm_signing_key(realm.id()),
                wrapped_signing_key,
            ),
            (
                keys::encode_realm_name(realm.name()),
                name_owner(realm.id()),
            ),
        ];
        loop {
            let mut conditions = vec![
                self.free_realm_name(realm.name(), realm.id())?,
                Precondition::absent(realm_key.clone()),
            ];
            if self.load_realm_row(realm.id())?.is_some() {
                return Err(IdentityError::DuplicateRealmName);
            }
            let mut expired = Vec::new();
            if cooldown_applies {
                let cooldown_key = keys::encode_realm_slug_reservation(realm.name());
                let reserved = self
                    .storage
                    .get(&sys_realm, &cooldown_key)
                    .map_err(Self::storage_err)?;
                if self.slug_in_cooldown(reserved.as_deref()) {
                    return Err(IdentityError::SlugInCooldown {
                        slug: realm.name().to_string(),
                    });
                }
                if reserved.is_some() {
                    expired.push(cooldown_key.clone());
                }
                conditions.push(Precondition {
                    key: cooldown_key,
                    expected: reserved,
                });
            }
            if self.write_if(&sys_realm, &conditions, &rows, &expired)? {
                return Ok(());
            }
        }
    }

    pub(super) fn slug_in_cooldown(&self, reservation: Option<&[u8]>) -> bool {
        reservation
            .and_then(|bytes| serde_json::from_slice::<StoredSlugReservation>(bytes).ok())
            .is_some_and(|r| self.clock.now().as_micros() < r.expires_at_micros)
    }

    pub(super) fn modify_realm(
        &self,
        realm_id: &RealmId,
        change: impl Fn(&mut Realm) -> Result<(), IdentityError>,
    ) -> Result<Option<(Realm, Realm)>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        loop {
            let Some((before, unchanged)) = self.load_realm_row(realm_id)? else {
                return Ok(None);
            };
            let mut after = before.clone();
            change(&mut after)?;
            let row = Self::serialize_realm(&after)?;
            if unchanged.expected.as_ref() == Some(&row) {
                return Ok(Some((before, after)));
            }
            let mut rows = vec![(unchanged.key.clone(), row)];
            let mut conditions = vec![unchanged];
            let mut deletes = Vec::new();
            if after.name() != before.name() {
                let new_name = self.free_realm_name(after.name(), realm_id)?;
                rows.push((new_name.key.clone(), name_owner(realm_id)));
                conditions.push(new_name);
                let old_name = keys::encode_realm_name(before.name());
                if self.owns_realm_name(&old_name, realm_id)? {
                    deletes.push(old_name);
                }
            }
            if self.write_if(&sys_realm, &conditions, &rows, &deletes)? {
                return Ok(Some((before, after)));
            }
        }
    }

    fn owns_realm_name(&self, name_key: &[u8], realm_id: &RealmId) -> Result<bool, IdentityError> {
        Ok(self
            .storage
            .get(&keys::system_realm_id(), name_key)
            .map_err(Self::storage_err)?
            .is_some_and(|holder| holder == name_owner(realm_id)))
    }

    pub(super) fn remove_realm_record(
        storage: &dyn crate::storage::StorageEngine,
        realm: &Realm,
    ) -> Result<(), IdentityError> {
        let sys_realm = keys::system_realm_id();
        let name_key = keys::encode_realm_name(realm.name());
        loop {
            let holder = storage
                .get(&sys_realm, &name_key)
                .map_err(Self::storage_err)?;
            let mut deletes = vec![keys::encode_realm_id(realm.id())];
            if holder.as_deref() == Some(name_owner(realm.id()).as_slice()) {
                deletes.push(name_key.clone());
            }
            let unchanged = Precondition {
                key: name_key.clone(),
                expected: holder,
            };
            if storage
                .write_batch_if(&sys_realm, &[unchanged], &[], &deletes)
                .map_err(Self::storage_err)?
            {
                return Ok(());
            }
        }
    }
}
