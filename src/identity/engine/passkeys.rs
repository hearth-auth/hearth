use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::prelude::*;
use crate::identity::types::UserStatus;
use crate::identity::webauthn::{
    self, AuthenticationOptions, CeremonyType, ChallengeRedemptionError,
    CompleteAuthenticationParams, PendingWebAuthnChallenge, RegistrationOptions,
    StoredWebAuthnCredential, WebAuthnAuthResult, WebAuthnCredentialInfo,
};

use super::access_cut::Ending;
use super::failed_sign_ins::{Account, Step};
use super::EmbeddedIdentityEngine;

#[derive(Deserialize)]
pub(super) struct ClientDataChallenge {
    #[serde(default)]
    pub(super) challenge: Option<String>,
}

fn refused_challenge(ceremony: CeremonyType, refusal: ChallengeRedemptionError) -> IdentityError {
    let reason = refusal.reason().to_string();
    match ceremony {
        CeremonyType::Registration => IdentityError::WebAuthnRegistrationFailed { reason },
        CeremonyType::Authentication => IdentityError::WebAuthnAuthenticationFailed { reason },
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn realm_requires_user_verification(
        &self,
        realm_id: &RealmId,
    ) -> Result<bool, IdentityError> {
        Ok(self
            .get_realm(realm_id)?
            .and_then(|realm| realm.config().webauthn_user_verification.clone())
            .is_some_and(|policy| policy.eq_ignore_ascii_case("required")))
    }

    pub(super) fn register_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        client_data_json: &[u8],
        attestation_object: &[u8],
        origin: &str,
        discoverable: bool,
        client_extensions: &webauthn::ClientExtensionResults,
        require_uv: bool,
    ) -> Result<WebAuthnCredentialInfo, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.require_mfa_method(realm_id, "webauthn")?;
        let client_data: ClientDataChallenge =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnRegistrationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data.challenge.as_deref().ok_or_else(|| {
            IdentityError::WebAuthnRegistrationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
            }
        })?;

        let pending = self.open_challenge(challenge_b64, realm_id, CeremonyType::Registration)?;
        self.use_challenge(realm_id, &pending)?;

        if pending.user_id.as_ref() != Some(user_id) {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "challenge was issued to another user".to_string(),
            });
        }

        let attestation_policy = self
            .get_realm(realm_id)?
            .and_then(|r| r.config().webauthn_attestation.clone());

        if require_uv && !webauthn::registration_user_verified(attestation_object)? {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "realm policy requires user verification; the authenticator proved user \
                         presence only"
                    .to_string(),
            });
        }

        let (mut info, mut stored) = webauthn::complete_registration(
            &pending,
            client_data_json,
            attestation_object,
            origin,
            self.clock.now().as_micros(),
            attestation_policy.as_ref(),
            client_extensions,
        )?;

        info = WebAuthnCredentialInfo {
            credential_id: info.credential_id().to_vec(),
            algorithm: info.algorithm(),
            discoverable,
            name: None,
        };
        stored.discoverable = discoverable;

        self.insert_passkey(realm_id, user_id, &stored, pending.started_under)?;

        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialSet,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(info)
    }
}

impl EmbeddedIdentityEngine {
    pub(super) fn webauthn_registration_options(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        access_generation: uuid::Uuid,
        options: &RegistrationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        self.require_mfa_method(realm_id, "webauthn")?;
        self.get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;

        let now = self.clock.now().as_micros();
        let pending = PendingWebAuthnChallenge {
            challenge: Vec::new(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: Some(user_id.clone()),
            ceremony_type: CeremonyType::Registration,
            created_at: now,
            started_under: access_generation,
        };
        webauthn::seal_challenge(&self.web_cookie_secret()?, &pending)
    }

    pub(super) fn webauthn_authentication_options(
        &self,
        realm_id: &RealmId,
        user_id: Option<&UserId>,
        options: &AuthenticationOptions,
    ) -> Result<Vec<u8>, IdentityError> {
        if let Some(uid) = user_id {
            self.get_user(realm_id, uid)?
                .ok_or(IdentityError::UserNotFound)?;
        }

        let now = self.clock.now().as_micros();
        let pending = PendingWebAuthnChallenge {
            challenge: Vec::new(),
            realm_id: realm_id.clone(),
            rp_id: options.rp_id.clone(),
            user_id: user_id.cloned(),
            ceremony_type: CeremonyType::Authentication,
            created_at: now,
            started_under: uuid::Uuid::nil(),
        };
        webauthn::seal_challenge(&self.web_cookie_secret()?, &pending)
    }

    pub(super) fn verify_webauthn_assertion(
        &self,
        realm_id: &RealmId,
        params: &CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        let credential_id = params.credential_id;
        let client_data_json = params.client_data_json;
        let authenticator_data = params.authenticator_data;
        let signature = params.signature;
        let user_handle = params.user_handle;
        let origin = params.origin;

        let client_data: ClientDataChallenge =
            serde_json::from_slice(client_data_json).map_err(|e| {
                IdentityError::WebAuthnAuthenticationFailed {
                    reason: format!("invalid clientDataJSON: {e}"),
                }
            })?;
        let challenge_b64 = client_data.challenge.as_deref().ok_or_else(|| {
            IdentityError::WebAuthnAuthenticationFailed {
                reason: "missing challenge in clientDataJSON".to_string(),
            }
        })?;

        let pending = self.open_challenge(challenge_b64, realm_id, CeremonyType::Authentication)?;

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        let owner_user_id = if let Some(uid) = pending.user_id.as_ref() {
            uid.clone()
        } else {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            let user_uuid_bytes = self
                .storage
                .get(realm_id, &disc_key)
                .map_err(Self::storage_err)?
                .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
            let uuid_str = std::str::from_utf8(&user_uuid_bytes).map_err(|_| {
                IdentityError::Serialization {
                    reason: "invalid user UUID in discoverable index".to_string(),
                }
            })?;
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|_| IdentityError::Serialization {
                    reason: "invalid user UUID format in discoverable index".to_string(),
                })?;
            UserId::new(uuid)
        };

        let access_generation = self.access_generation(realm_id, &owner_user_id)?;
        let passkey = keys::encode_webauthn_credential(&owner_user_id, &cred_id_b64);
        self.storage
            .get(realm_id, &passkey)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::WebAuthnCredentialNotFound)?;
        self.use_challenge(realm_id, &pending)?;

        let require_uv = self.realm_requires_user_verification(realm_id)?;
        self.modify_passkey(realm_id, &owner_user_id, &cred_id_b64, |stored| {
            let result = webauthn::complete_authentication(
                &pending,
                stored,
                client_data_json,
                authenticator_data,
                signature,
                user_handle,
                origin,
            )?;

            if require_uv && !result.user_verified() {
                return Err(IdentityError::InvalidAssertion {
                    reason: "realm policy requires user verification; the authenticator proved \
                             user presence only"
                        .to_string(),
                });
            }

            if pending.user_id.is_none() && result.user_id() != &owner_user_id {
                return Err(IdentityError::InvalidAssertion {
                    reason: "userHandle does not match credential owner".into(),
                });
            }

            stored.sign_count = result.sign_count();
            Ok(result.with_access_generation(access_generation))
        })
    }

    fn open_challenge(
        &self,
        encoded: &str,
        realm_id: &RealmId,
        ceremony_type: CeremonyType,
    ) -> Result<PendingWebAuthnChallenge, IdentityError> {
        let secret = self.web_cookie_secret()?;
        webauthn::open_challenge(&secret, encoded, realm_id, ceremony_type)
            .and_then(|pending| {
                if self.clock.now().as_micros() > pending.expires_at() {
                    Err(ChallengeRedemptionError::NotFound)
                } else {
                    Ok(pending)
                }
            })
            .map_err(|refusal| refused_challenge(ceremony_type, refusal))
    }

    fn use_challenge(
        &self,
        realm_id: &RealmId,
        pending: &PendingWebAuthnChallenge,
    ) -> Result<(), IdentityError> {
        let marker = keys::encode_consumed_passkey_challenge(&Self::sha256_hex(&pending.challenge));
        let expires_at = Timestamp::from_micros(pending.expires_at());
        if self.claim_single_use(realm_id, &marker, expires_at)? {
            Ok(())
        } else {
            Err(refused_challenge(
                pending.ceremony_type,
                ChallengeRedemptionError::NotFound,
            ))
        }
    }

    pub(super) fn verify_passkey_sign_in(
        &self,
        realm_id: &RealmId,
        params: CompleteAuthenticationParams<'_>,
    ) -> Result<WebAuthnAuthResult, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.check_allowed_auth_method(realm_id, "passkey")?;
        let result = self.complete_webauthn_authentication(realm_id, params)?;
        let user = self.get_user(realm_id, result.user_id())?;
        if user.is_none_or(|user| user.status() != UserStatus::Active) {
            let refused = IdentityError::InvalidCredential {
                reason: "verification failed".to_string(),
            };
            let account = Account::Known(result.user_id());
            self.audit_if_refused(realm_id, account, Step::First("passkey"), &refused);
            return Err(refused);
        }
        Ok(result)
    }

    pub(super) fn load_webauthn_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<WebAuthnCredentialInfo>, IdentityError> {
        let prefix = keys::encode_webauthn_credentials_prefix(user_id);
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;

        let mut results = Vec::with_capacity(entries.len());
        for entry in &entries {
            let stored: StoredWebAuthnCredential =
                serde_json::from_slice(&entry.value).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            let cred_id = URL_SAFE_NO_PAD
                .decode(&stored.credential_id_b64)
                .map_err(|e| IdentityError::Serialization {
                    reason: format!("invalid credential ID: {e}"),
                })?;
            results.push(WebAuthnCredentialInfo {
                credential_id: cred_id,
                algorithm: stored.algorithm,
                discoverable: stored.discoverable,
                name: stored.name.clone(),
            });
        }

        Ok(results)
    }

    pub(super) fn remove_webauthn_credential(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);

        self.end_access_with(realm_id, user_id, Ending::All, || {
            self.passkey_removal(realm_id, user_id, &cred_id_b64)
        })?
        .and(self.audit_passkey_removal(realm_id, user_id))
        .finish()
        .map(drop)
    }

    pub(super) fn remove_passkey_but_not_the_last_way_in(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);
        let row = keys::encode_webauthn_credential(user_id, &cred_id_b64);
        self.end_access_with(realm_id, user_id, Ending::All, || {
            let mut removal = self.passkey_removal(realm_id, user_id, &cred_id_b64)?;
            let other = self.another_way_in(realm_id, user_id, &row)?;
            removal.conditions.extend(other);
            Ok(removal)
        })?
        .and(self.audit_passkey_removal(realm_id, user_id))
        .finish()
        .map(drop)
    }

    fn audit_passkey_removal(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        self.record_audit(
            realm_id,
            Some(&AuditContext {
                actor: Actor::User(user_id.clone()),
                metadata: None,
            }),
            AuditAction::CredentialChanged,
            "credential",
            &user_id.as_uuid().to_string(),
        )?;
        Ok(())
    }

    pub(super) fn store_webauthn_credential_name(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        credential_id: &[u8],
        name: &str,
    ) -> Result<(), IdentityError> {
        let cred_id_b64 = URL_SAFE_NO_PAD.encode(credential_id);
        let trimmed = name.trim();
        self.modify_passkey(realm_id, user_id, &cred_id_b64, |stored| {
            stored.name = (!trimmed.is_empty()).then(|| trimmed.to_string());
            Ok(())
        })
    }
}
