use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::webauthn::{self, CeremonyType, WebAuthnCredentialInfo};
use crate::identity::{keys, IdentityEngine};

use super::EmbeddedIdentityEngine;

#[derive(Deserialize)]
pub(super) struct ClientDataChallenge {
    #[serde(default)]
    pub(super) challenge: Option<String>,
}

impl EmbeddedIdentityEngine {
    pub(super) fn realm_requires_user_verification(&self, realm_id: &RealmId) -> bool {
        self.get_realm(realm_id)
            .ok()
            .flatten()
            .and_then(|realm| realm.config().webauthn_user_verification.clone())
            .is_some_and(|policy| policy.eq_ignore_ascii_case("required"))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn complete_webauthn_registration_inner(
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

        let pending = self
            .webauthn_challenges
            .redeem(challenge_b64, realm_id, CeremonyType::Registration)
            .map_err(|e| IdentityError::WebAuthnRegistrationFailed {
                reason: e.reason().to_string(),
            })?;

        if pending.user_id.as_ref() != Some(user_id) {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "challenge was issued to another user".to_string(),
            });
        }

        let now = self.clock.now().as_micros();
        if now - pending.created_at > 5 * 60 * 1_000_000 {
            return Err(IdentityError::WebAuthnRegistrationFailed {
                reason: "challenge expired".to_string(),
            });
        }

        let attestation_policy = self
            .get_realm(realm_id)
            .ok()
            .flatten()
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
            now,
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

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(info.credential_id());
        let key = keys::encode_webauthn_credential(user_id, &cred_id_b64);
        let bytes = serde_json::to_vec(&stored).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)?;

        if discoverable {
            let disc_key = keys::encode_webauthn_discoverable(&cred_id_b64);
            let user_uuid_bytes = user_id.as_uuid().to_string().into_bytes();
            self.storage
                .put(realm_id, &disc_key, &user_uuid_bytes)
                .map_err(Self::storage_err)?;
        }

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
