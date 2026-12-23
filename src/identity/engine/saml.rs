use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::identity::keys;

use super::EmbeddedIdentityEngine;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SamlStoredKey {
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) cert: Vec<u8>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn load_realm_saml_key_plaintext(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        let Some(raw) = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let plaintext = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
        Ok(Some(plaintext))
    }

    pub(super) fn store_realm_saml_key_plaintext(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_realm_saml_key",
            });
        }
        let stored: SamlStoredKey =
            serde_json::from_slice(plaintext_json).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let _usable = crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
            &stored.pkcs8,
            &stored.cert,
        )?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let body = crate::identity::key_encryption::wrap_key(plaintext_json, kek)?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_saml_keys
            .lock()
            .expect("saml key cache")
            .remove(&realm_id.as_uuid().to_string());
        Ok(())
    }

    fn load_saml_signing_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Arc<crate::identity::tokens::RsaSigningKey>>, IdentityError> {
        let cache_key = realm_id.as_uuid().to_string();
        if let Some(key) = self
            .realm_saml_keys
            .lock()
            .expect("saml key cache")
            .get(&cache_key)
        {
            return Ok(Some(Arc::clone(key)));
        }
        let Some(raw) = self
            .storage
            .get(
                &keys::system_realm_id(),
                &keys::encode_realm_saml_key(realm_id),
            )
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let json = crate::identity::key_encryption::unwrap_key_strict(&raw, kek)?;
        let stored: SamlStoredKey =
            serde_json::from_slice(&json).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        let key = Arc::new(crate::identity::tokens::RsaSigningKey::from_pkcs8_and_cert(
            &stored.pkcs8,
            &stored.cert,
        )?);
        self.realm_saml_keys
            .lock()
            .expect("saml key cache")
            .insert(cache_key, Arc::clone(&key));
        Ok(Some(key))
    }

    pub(super) fn load_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Arc<crate::identity::tokens::RsaSigningKey>, IdentityError> {
        if let Some(key) = self.load_saml_signing_key(realm_id)? {
            return Ok(key);
        }
        let candidate =
            crate::identity::tokens::RsaSigningKey::generate(issuer_cn, 3650, self.clock.now())?;
        let json = serde_json::to_vec(&SamlStoredKey {
            pkcs8: candidate.pkcs8_bytes().to_vec(),
            cert: candidate.cert_der().to_vec(),
        })
        .map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        let wrapped = crate::identity::key_encryption::wrap_key(&json, kek)?;
        self.storage
            .put_if_absent(
                &keys::system_realm_id(),
                &keys::encode_realm_saml_key(realm_id),
                &wrapped,
            )
            .map_err(Self::storage_err)?;
        self.load_saml_signing_key(realm_id)?
            .ok_or_else(|| IdentityError::Internal {
                reason: "the realm's SAML key is missing right after it was stored".to_string(),
            })
    }

    pub(super) fn store_saml_state(
        &self,
        bag: &crate::identity::federation::saml::SamlStateBag,
    ) -> Result<(), IdentityError> {
        let now_secs = self.clock.now().as_micros() / 1_000_000;
        let live = crate::identity::cleanup::sweep_saml_states(
            &bag.realm_id,
            self.storage.as_ref(),
            now_secs,
        )
        .map(|_| ())
        .and_then(|()| {
            let prefix = keys::saml_state_scan_prefix();
            let end = keys::prefix_end(&prefix);
            self.storage
                .scan(&bag.realm_id, &prefix, &end)
                .map(|e| e.len())
        })
        .map_err(Self::storage_err)?;
        if live >= crate::identity::federation::saml::SAML_STATE_MAX_PER_REALM {
            tracing::warn!(
                realm = %bag.realm_id,
                live,
                "SAML request-state capacity reached; refusing new SP-initiated login"
            );
            return Err(IdentityError::RateLimited);
        }

        let key = keys::encode_saml_state_key(&bag.token);
        let bytes = serde_json::to_vec(bag).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(&bag.realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }

    pub(super) fn redeem_saml_state(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<crate::identity::federation::saml::SamlStateBag, IdentityError> {
        let bag: crate::identity::federation::saml::SamlStateBag = self.take_single_use_row(
            realm_id,
            &keys::encode_saml_state_key(token),
            &keys::encode_consumed_saml_state(&Self::sha256_hex(token.as_bytes())),
            || IdentityError::FederationInvalidState,
            |bag: &crate::identity::federation::saml::SamlStateBag| {
                bag.created_at
                    .add_micros(crate::identity::federation::saml::SAML_STATE_TTL_SECS * 1_000_000)
            },
        )?;
        let age_secs = (self.clock.now().as_micros() - bag.created_at.as_micros()) / 1_000_000;
        if age_secs > crate::identity::federation::saml::SAML_STATE_TTL_SECS {
            return Err(IdentityError::FederationInvalidState);
        }
        Ok(bag)
    }

    pub(super) fn claim_saml_assertion_id(
        &self,
        realm_id: &RealmId,
        idp_id: &crate::core::IdpId,
        assertion_id: &str,
        expires_at_secs: i64,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_saml_assertion_id(idp_id, assertion_id);
        if self
            .storage
            .put_if_absent(realm_id, &key, &expires_at_secs.to_le_bytes())
            .map_err(Self::storage_err)?
        {
            Ok(())
        } else {
            Err(IdentityError::Saml(SamlError::Replay))
        }
    }
}
