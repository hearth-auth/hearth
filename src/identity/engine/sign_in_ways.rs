use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::webauthn::StoredWebAuthnCredential;
use crate::identity::FederationEngine as _;
use crate::storage::Precondition;

use super::EmbeddedIdentityEngine;

struct Way {
    key: Vec<u8>,
    value: Vec<u8>,
}

impl EmbeddedIdentityEngine {
    fn is_live_passkey(row: &[u8]) -> bool {
        serde_json::from_slice::<StoredWebAuthnCredential>(row).is_ok_and(|p| p.discoverable)
    }

    fn sign_in_ways(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<Way>, IdentityError> {
        let mut ways = Vec::new();
        let allows = |method| self.check_allowed_auth_method(realm_id, method).is_ok();
        if allows("password") {
            let key = keys::encode_credential_key(user_id);
            let row = self.storage.get(realm_id, &key);
            if let Some(value) = row.map_err(Self::storage_err)? {
                ways.push(Way { key, value });
            }
        }
        if allows("passkey") {
            let prefix = keys::encode_webauthn_credentials_prefix(user_id);
            let rows = self
                .storage
                .scan(realm_id, &prefix, &keys::prefix_end(&prefix))
                .map_err(Self::storage_err)?;
            ways.extend(
                rows.into_iter()
                    .filter(|row| Self::is_live_passkey(&row.value))
                    .map(|row| Way {
                        key: row.key,
                        value: row.value,
                    }),
            );
        }
        for (idp_id, external_sub) in self.list_external_identities_for_user(realm_id, user_id)? {
            if self.get_idp(realm_id, &idp_id)?.is_some() {
                ways.push(Way {
                    key: keys::encode_federation_ext_fwd_key(user_id, &idp_id),
                    value: external_sub.into_bytes(),
                });
            }
        }
        Ok(ways)
    }

    pub(super) fn remove_sign_in_way(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        row: &[u8],
        also: impl Fn(&[u8]) -> Result<Vec<Vec<u8>>, IdentityError>,
        missing: impl Fn() -> IdentityError,
    ) -> Result<(), IdentityError> {
        loop {
            let seen = self
                .storage
                .get(realm_id, row)
                .map_err(Self::storage_err)?
                .ok_or_else(&missing)?;
            let ways = self.sign_in_ways(realm_id, user_id)?;
            let mut conditions = vec![Precondition::unchanged(row.to_vec(), seen.clone())];
            if ways.iter().any(|way| way.key == row) {
                let other = ways
                    .into_iter()
                    .find(|way| way.key != row)
                    .ok_or(IdentityError::LastSignInMethod)?;
                conditions.push(Precondition::unchanged(other.key, other.value));
            }
            let mut deletes = also(&seen)?;
            deletes.push(row.to_vec());
            if self
                .storage
                .write_batch_if(realm_id, &conditions, &[], &deletes)
                .map_err(Self::storage_err)?
            {
                return Ok(());
            }
        }
    }
}
