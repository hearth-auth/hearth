use std::sync::Arc;

use zeroize::{Zeroize, Zeroizing};

use crate::core::{RealmId, Timestamp};
use crate::identity::error::IdentityError;
use crate::identity::federation::saml::SamlError;
use crate::identity::keys;
use crate::identity::tokens::RsaSigningKey;
use crate::identity::types::SamlKeyStep;

use super::EmbeddedIdentityEngine;

const CERTIFICATE_DAYS: u32 = 3650;

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SamlStoredKey {
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) cert: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) next: Option<Box<SamlStoredKey>>,
}

impl Drop for SamlStoredKey {
    fn drop(&mut self) {
        self.pkcs8.zeroize();
    }
}

impl SamlStoredKey {
    fn generate(subject_cn: &str, now: Timestamp) -> Result<Self, IdentityError> {
        let key = RsaSigningKey::generate(subject_cn, CERTIFICATE_DAYS, now)?;
        Ok(Self {
            pkcs8: key.pkcs8_bytes().to_vec(),
            cert: key.cert_der().to_vec(),
            next: None,
        })
    }

    fn parse(json: &[u8]) -> Result<Self, IdentityError> {
        serde_json::from_slice(json).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })
    }

    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, IdentityError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })
    }

    fn signing_key(&self) -> Result<RsaSigningKey, IdentityError> {
        RsaSigningKey::from_pkcs8_and_cert(&self.pkcs8, &self.cert)
    }

    fn subject_cn(&self) -> Option<String> {
        let (_, certificate) = x509_parser::parse_x509_certificate(&self.cert).ok()?;
        let name = certificate.subject().iter_common_name().next()?;
        name.as_str().ok().map(str::to_string)
    }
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
        let stored: SamlStoredKey = SamlStoredKey::parse(plaintext_json)?;
        stored.signing_key()?;
        if let Some(next) = &stored.next {
            next.signing_key()?;
        }
        let body = self.sealed_saml_key(plaintext_json)?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_saml_key(realm_id);
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        Ok(())
    }

    fn sealed_saml_key(&self, plaintext_json: &[u8]) -> Result<Vec<u8>, IdentityError> {
        let kek = self
            .config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes);
        Ok(crate::identity::key_encryption::wrap_key(
            plaintext_json,
            kek,
        )?)
    }

    fn load_saml_key(&self, realm_id: &RealmId) -> Result<Option<SamlStoredKey>, IdentityError> {
        let json = self.load_realm_saml_key_plaintext(realm_id)?;
        json.map(|json| SamlStoredKey::parse(&json)).transpose()
    }

    fn load_or_create_saml_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<SamlStoredKey, IdentityError> {
        if let Some(key) = self.load_saml_key(realm_id)? {
            return Ok(key);
        }
        let candidate = SamlStoredKey::generate(issuer_cn, self.clock.now())?;
        let wrapped = self.sealed_saml_key(&candidate.to_json()?)?;
        self.storage
            .put_if_absent(
                &keys::system_realm_id(),
                &keys::encode_realm_saml_key(realm_id),
                &wrapped,
            )
            .map_err(Self::storage_err)?;
        self.load_saml_key(realm_id)?
            .ok_or_else(|| IdentityError::Internal {
                reason: "the realm's SAML key is missing right after it was stored".to_string(),
            })
    }

    pub(super) fn load_or_create_saml_signing_key(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Arc<RsaSigningKey>, IdentityError> {
        let key = self.load_or_create_saml_key(realm_id, issuer_cn)?;
        key.signing_key().map(Arc::new)
    }

    pub(super) fn saml_certificates(
        &self,
        realm_id: &RealmId,
        issuer_cn: &str,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        let mut key = self.load_or_create_saml_key(realm_id, issuer_cn)?;
        let mut certificates = vec![std::mem::take(&mut key.cert)];
        if let Some(next) = &mut key.next {
            certificates.push(std::mem::take(&mut next.cert));
        }
        Ok(certificates)
    }

    pub(super) fn replace_saml_key(
        &self,
        realm_id: &RealmId,
        step: SamlKeyStep,
    ) -> Result<Vec<u8>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        loop {
            let seen = self.row_as_seen(&sys_realm, keys::encode_realm_saml_key(realm_id))?;
            let mut held = self
                .load_saml_key(realm_id)?
                .ok_or(IdentityError::Saml(SamlError::NoSigningKey))?;
            let fresh = |held: &SamlStoredKey| {
                let name = held
                    .subject_cn()
                    .unwrap_or_else(|| realm_id.as_uuid().to_string());
                SamlStoredKey::generate(&name, self.clock.now())
            };
            let (stored, new_certificate) = match (step, held.next.take()) {
                (SamlKeyStep::Publish, Some(_)) => {
                    return Err(IdentityError::Saml(SamlError::KeyWaiting));
                }
                (SamlKeyStep::Switch, None) => {
                    return Err(IdentityError::Saml(SamlError::NoKeyWaiting));
                }
                (SamlKeyStep::Publish, None) => {
                    let next = fresh(&held)?;
                    let certificate = next.cert.clone();
                    held.next = Some(Box::new(next));
                    (held, certificate)
                }
                (SamlKeyStep::Switch, Some(next)) => {
                    let certificate = next.cert.clone();
                    (*next, certificate)
                }
                (SamlKeyStep::Now, _) => {
                    let new = fresh(&held)?;
                    let certificate = new.cert.clone();
                    (new, certificate)
                }
            };
            let row = (seen.key.clone(), self.sealed_saml_key(&stored.to_json()?)?);
            if self.write_if(&sys_realm, &[seen], &[row], &[])? {
                return Ok(new_certificate);
            }
        }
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
