use std::sync::Arc;

use zeroize::Zeroizing;

use crate::core::{ImportOutcome, LockUnpoisoned, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::oidc::{IdTokenSigningAlg, OAuthClient};
use crate::identity::tokens::{
    self, Jwk, LogoutTokenClaims, RsaIdTokenSigningKey, SigningKey, TokenClaims,
};
use crate::identity::types::RetiringSigningKeyExport;
use crate::storage::{StorageEngine, WriteTrace};

use super::retired_keys::KeyFamily;
use super::EmbeddedIdentityEngine;

#[derive(Clone)]
pub(super) struct RetiringRsaIdTokenKey {
    pub(super) deadline_secs: u64,
    pub(super) key: Arc<RsaIdTokenSigningKey>,
}

pub(super) enum IdTokenSigner {
    EdDsa(Arc<SigningKey>),
    Rs256(Arc<RsaIdTokenSigningKey>),
}

impl IdTokenSigner {
    pub(super) fn sign(&self, claims: &TokenClaims) -> Result<String, IdentityError> {
        match self {
            Self::EdDsa(key) => key.issue_token(claims),
            Self::Rs256(key) => key.issue_id_token(claims),
        }
    }

    pub(super) fn sign_logout(&self, claims: &LogoutTokenClaims) -> Result<String, IdentityError> {
        match self {
            Self::EdDsa(key) => key.issue_logout_token(claims),
            Self::Rs256(key) => key.issue_logout_token(claims),
        }
    }
}

impl EmbeddedIdentityEngine {
    fn id_token_kek(&self) -> Option<&[u8; 32]> {
        self.config
            .key_encryption_key
            .as_ref()
            .map(crate::storage::kek::StorageKek::as_bytes)
    }

    pub(super) fn parse_client_id_token_alg(
        requested: Option<&str>,
    ) -> Result<IdTokenSigningAlg, IdentityError> {
        requested.map_or(Ok(IdTokenSigningAlg::EdDsa), IdTokenSigningAlg::parse)
    }

    pub(super) fn resolve_client_id_token_alg(
        &self,
        realm_id: &RealmId,
        requested: Option<&str>,
    ) -> Result<IdTokenSigningAlg, IdentityError> {
        let alg = Self::parse_client_id_token_alg(requested)?;
        if alg == IdTokenSigningAlg::Rs256 {
            self.ensure_realm_id_token_rsa_key(realm_id)?;
        }
        Ok(alg)
    }

    pub(super) fn id_token_signer(
        &self,
        realm_id: &RealmId,
        client: Option<&OAuthClient>,
        ed_key: Arc<SigningKey>,
    ) -> Result<IdTokenSigner, IdentityError> {
        match client {
            Some(client) if client.id_token_signed_response_alg() == IdTokenSigningAlg::Rs256 => {
                Ok(IdTokenSigner::Rs256(
                    self.ensure_realm_id_token_rsa_key(realm_id)?,
                ))
            }
            Some(_) | None => Ok(IdTokenSigner::EdDsa(ed_key)),
        }
    }

    pub(super) fn load_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Arc<RsaIdTokenSigningKey>>, IdentityError> {
        if let Some(key) = self.realm_id_token_rsa_keys.get(realm_id) {
            return Ok(Some(key));
        }
        let epoch_before = self.realm_key_epoch.get(realm_id).unwrap_or(0);
        let sys_realm = keys::system_realm_id();
        let Some(raw) = self
            .storage
            .get(&sys_realm, &keys::encode_realm_id_token_rsa_key(realm_id))
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        let pkcs8 = crate::identity::key_encryption::unwrap_key_strict(&raw, self.id_token_kek())?;
        let key = Arc::new(RsaIdTokenSigningKey::from_pkcs8(&pkcs8)?);
        self.realm_id_token_rsa_keys
            .insert(realm_id, Arc::clone(&key));
        if self.realm_key_epoch.get(realm_id).unwrap_or(0) != epoch_before {
            self.realm_id_token_rsa_keys.remove(realm_id);
        }
        Ok(Some(key))
    }

    pub(super) fn ensure_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Arc<RsaIdTokenSigningKey>, IdentityError> {
        if let Some(key) = self.load_realm_id_token_rsa_key(realm_id)? {
            return Ok(key);
        }
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "provision_id_token_rsa_key",
            });
        }
        let candidate = RsaIdTokenSigningKey::generate()?;
        let wrapped = crate::identity::key_encryption::wrap_key(
            candidate.pkcs8_bytes(),
            self.id_token_kek(),
        )?;
        let created = {
            // INVARIANT: guard held only across the sync put_if_absent; no I/O
            // beyond the storage call it serialises, no .await in scope.
            let _ops_guard = self.realm_ops_lock.lock_unpoisoned();
            let key = keys::encode_realm_id_token_rsa_key(realm_id);
            WriteTrace::beside_the_change(|| {
                self.storage
                    .put_if_absent(&keys::system_realm_id(), &key, &wrapped)
            })
            .map_err(Self::storage_err)?
        };
        if created {
            tracing::info!(
                realm = %realm_id.as_uuid(),
                kid = %candidate.key_id(),
                modulus_bits = candidate.modulus_bits(),
                "RS256 ID-token signing key provisioned"
            );
        }
        self.realm_id_token_rsa_keys.remove(realm_id);
        self.load_realm_id_token_rsa_key(realm_id)?
            .ok_or_else(|| IdentityError::Internal {
                reason: "RS256 ID-token key vanished immediately after provisioning".to_string(),
            })
    }

    pub(super) fn get_or_load_realm_id_token_rsa_retiring_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Arc<Vec<RetiringRsaIdTokenKey>>, IdentityError> {
        if let Some(entries) = self.realm_id_token_rsa_retiring_keys.get(realm_id) {
            return Ok(entries);
        }
        let epoch_before = self.realm_key_epoch.get(realm_id).unwrap_or(0);
        let loaded = Arc::new(self.load_realm_id_token_rsa_retiring_keys(realm_id)?);
        self.realm_id_token_rsa_retiring_keys
            .insert(realm_id, Arc::clone(&loaded));
        if self.realm_key_epoch.get(realm_id).unwrap_or(0) != epoch_before {
            self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        }
        Ok(loaded)
    }

    fn load_realm_id_token_rsa_retiring_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringRsaIdTokenKey>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_token_rsa_retiring_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let mut out = Vec::new();
        for entry in self.storage.scan(&sys_realm, &prefix, &end)? {
            let Some(deadline_secs) = keys::parse_id_token_rsa_retiring_deadline(&entry.key) else {
                continue;
            };
            match crate::identity::key_encryption::unwrap_key_strict(
                &entry.value,
                self.id_token_kek(),
            )
            .map_err(IdentityError::from)
            .and_then(|pkcs8| RsaIdTokenSigningKey::from_pkcs8(&pkcs8))
            {
                Ok(key) => out.push(RetiringRsaIdTokenKey {
                    deadline_secs,
                    key: Arc::new(key),
                }),
                Err(e) => tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "a retiring RS256 ID-token key could not be read; its tokens are refused"
                ),
            }
        }
        Ok(out)
    }

    pub(super) fn purge_realm_id_token_rsa_retiring_keys(
        storage: &Arc<dyn StorageEngine>,
        realm_id: &RealmId,
        cutoff_secs: Option<u64>,
    ) -> usize {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_token_rsa_retiring_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = match storage.scan(&sys_realm, &prefix, &end) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 retiring-key purge: scan failed"
                );
                return 0;
            }
        };
        let mut purged = 0usize;
        for entry in entries {
            if let Some(now_secs) = cutoff_secs {
                let live = keys::parse_id_token_rsa_retiring_deadline(&entry.key)
                    .is_some_and(|deadline| deadline > now_secs);
                if live {
                    continue;
                }
            }
            match storage.delete(&sys_realm, &entry.key) {
                Ok(()) => purged += 1,
                Err(e) => tracing::warn!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 retiring-key purge: delete failed"
                ),
            }
        }
        purged
    }

    pub(super) fn plan_realm_id_token_rsa_rotation(
        &self,
        realm_id: &RealmId,
        old_key: Option<&RsaIdTokenSigningKey>,
        new_key: Option<&RsaIdTokenSigningKey>,
        now_secs: u64,
        deadline_secs: u64,
        revoking: bool,
        puts: &mut Vec<(Vec<u8>, Vec<u8>)>,
        deletes: &mut Vec<Vec<u8>>,
    ) -> Result<Option<(Option<String>, String)>, IdentityError> {
        let cutoff = if revoking { None } else { Some(now_secs) };
        if new_key.is_none() && !revoking {
            return Ok(None);
        }
        let purge = self.retiring_rows_to_purge(realm_id, KeyFamily::IdTokenRs256, cutoff)?;
        deletes.extend(purge.rows);
        let mut retired = purge.kids;
        let Some(new_key) = new_key else {
            puts.extend(Self::retired_record_puts(
                realm_id,
                KeyFamily::IdTokenRs256,
                &retired,
                now_secs,
            ));
            return Ok(None);
        };
        puts.push((
            keys::encode_realm_id_token_rsa_key(realm_id),
            crate::identity::key_encryption::wrap_key(new_key.pkcs8_bytes(), self.id_token_kek())?,
        ));
        if let Some(old_key) = old_key {
            retired.push(old_key.key_id().to_string());
            if !revoking {
                puts.push((
                    keys::encode_realm_id_token_rsa_retiring_key(
                        realm_id,
                        deadline_secs,
                        old_key.key_id(),
                    ),
                    crate::identity::key_encryption::wrap_key(
                        old_key.pkcs8_bytes(),
                        self.id_token_kek(),
                    )?,
                ));
            }
        }
        puts.extend(Self::retired_record_puts(
            realm_id,
            KeyFamily::IdTokenRs256,
            &retired,
            now_secs,
        ));
        Ok(Some((
            old_key.map(|k| k.key_id().to_string()),
            new_key.key_id().to_string(),
        )))
    }

    pub(super) fn realm_id_token_rsa_jwks(&self, realm_id: &RealmId) -> Vec<Jwk> {
        let mut out = Vec::new();
        match self.load_realm_id_token_rsa_key(realm_id) {
            Ok(Some(key)) => match key.to_jwk() {
                Ok(jwk) => out.push(jwk),
                Err(e) => tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "RS256 ID-token key could not be rendered as a JWK"
                ),
            },
            Ok(None) => {}
            Err(e) => tracing::error!(
                realm = %realm_id.as_uuid(),
                error = %e,
                "RS256 ID-token key could not be loaded; omitted from the JWKS"
            ),
        }
        let now_secs = self.clock.now().as_unix_secs();
        let retiring = self
            .get_or_load_realm_id_token_rsa_retiring_keys(realm_id)
            .unwrap_or_else(|e| {
                tracing::error!(
                    realm = %realm_id.as_uuid(),
                    error = %e,
                    "the retiring RS256 ID-token keys could not be read; omitted from the JWKS"
                );
                Arc::default()
            });
        for entry in retiring.iter() {
            if entry.deadline_secs <= now_secs {
                continue;
            }
            if let Ok(jwk) = entry.key.to_jwk() {
                out.push(jwk);
            }
        }
        out
    }

    pub(super) fn verify_realm_rs256_id_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<TokenClaims, IdentityError> {
        if let Some(active) = self.load_realm_id_token_rsa_key(realm_id)? {
            if let Ok(claims) =
                tokens::verify_rs256_id_token_signature(token, active.public_key_der())
            {
                return Ok(claims);
            }
        }
        let now_secs = self.clock.now().as_unix_secs();
        for entry in self
            .get_or_load_realm_id_token_rsa_retiring_keys(realm_id)?
            .iter()
        {
            if entry.deadline_secs <= now_secs {
                continue;
            }
            if let Ok(claims) =
                tokens::verify_rs256_id_token_signature(token, entry.key.public_key_der())
            {
                return Ok(claims);
            }
        }
        Err(IdentityError::InvalidToken)
    }

    pub(super) fn verify_realm_issued_id_token(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<TokenClaims, IdentityError> {
        match self.verify_token_signature_for_realm(realm_id, token) {
            Ok(claims) => Ok(claims),
            Err(ed_err) => self
                .verify_realm_rs256_id_token(realm_id, token)
                .map_err(|_| ed_err),
        }
    }

    pub(super) fn load_realm_id_token_rsa_key_plaintext(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let Some(raw) = self
            .storage
            .get(
                &keys::system_realm_id(),
                &keys::encode_realm_id_token_rsa_key(realm_id),
            )
            .map_err(Self::storage_err)?
        else {
            return Ok(None);
        };
        Ok(Some(crate::identity::key_encryption::unwrap_key_strict(
            &raw,
            self.id_token_kek(),
        )?))
    }

    pub(super) fn store_realm_id_token_rsa_key_pkcs8(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "import_id_token_rsa_key",
            });
        }
        let archived = RsaIdTokenSigningKey::from_pkcs8(pkcs8)?;
        let sys_realm = keys::system_realm_id();
        let storage_key = keys::encode_realm_id_token_rsa_key(realm_id);
        let exists = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        self.refuse_rotated_away_active_key(realm_id, KeyFamily::IdTokenRs256, archived.key_id())?;
        let body = crate::identity::key_encryption::wrap_key(pkcs8, self.id_token_kek())?;
        let mut puts = vec![(storage_key, body)];
        if exists {
            if let Ok(Some(current)) = self.load_realm_id_token_rsa_key(realm_id) {
                if current.key_id() != archived.key_id() {
                    let now_secs = self.clock.now().as_unix_secs();
                    puts.extend(Self::retired_record_puts(
                        realm_id,
                        KeyFamily::IdTokenRs256,
                        &[current.key_id().to_string()],
                        now_secs,
                    ));
                }
            }
        }
        self.storage
            .put_batch(&sys_realm, &puts)
            .map_err(Self::storage_err)?;
        self.realm_id_token_rsa_keys.remove(realm_id);
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }

    pub(super) fn load_retiring_id_token_rsa_key_exports(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError> {
        let sys_realm = keys::system_realm_id();
        let prefix = keys::realm_id_token_rsa_retiring_scan_prefix(realm_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(&sys_realm, &prefix, &end)
            .map_err(Self::storage_err)?;
        let now_secs = self.clock.now().as_unix_secs();
        let mut out = Vec::new();
        for entry in entries {
            let Some(deadline_secs) = keys::parse_id_token_rsa_retiring_deadline(&entry.key) else {
                continue;
            };
            if deadline_secs <= now_secs {
                continue;
            }
            let Some(key_id) = keys::parse_id_token_rsa_retiring_key_id(&entry.key) else {
                continue;
            };
            let plaintext = crate::identity::key_encryption::unwrap_key_strict(
                &entry.value,
                self.id_token_kek(),
            )?;
            out.push(RetiringSigningKeyExport {
                key_id,
                deadline_secs,
                pkcs8: plaintext.to_vec(),
            });
        }
        Ok(out)
    }

    pub(super) fn store_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError> {
        let now_secs = self.clock.now().as_unix_secs();
        if key.deadline_secs <= now_secs {
            return Ok(ImportOutcome::Skipped);
        }
        let usable = RsaIdTokenSigningKey::from_pkcs8(&key.pkcs8)?;
        if usable.key_id() != key.key_id {
            return Err(IdentityError::InvalidInput {
                reason: "retiring ID-token signing key's key_id does not match its key material"
                    .to_string(),
            });
        }
        self.refuse_purged_retiring_key(realm_id, KeyFamily::IdTokenRs256, usable.key_id())?;
        let sys_realm = keys::system_realm_id();
        let storage_key =
            keys::encode_realm_id_token_rsa_retiring_key(realm_id, key.deadline_secs, &key.key_id);
        let exists = self
            .storage
            .get(&sys_realm, &storage_key)
            .map_err(Self::storage_err)?
            .is_some();
        if exists && !overwrite {
            return Ok(ImportOutcome::Skipped);
        }
        let body = crate::identity::key_encryption::wrap_key(&key.pkcs8, self.id_token_kek())?;
        self.storage
            .put(&sys_realm, &storage_key, &body)
            .map_err(Self::storage_err)?;
        self.realm_id_token_rsa_retiring_keys.remove(realm_id);
        Ok(if exists {
            ImportOutcome::Overwritten
        } else {
            ImportOutcome::Created
        })
    }
}
