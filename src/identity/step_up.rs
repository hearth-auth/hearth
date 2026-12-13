use std::sync::Arc;

use crate::core::{RealmId, UserId};
use crate::identity::webauthn::CompleteAuthenticationParams;
use crate::identity::{
    CleartextPassword, IdentityEngine, IdentityError, IdentityFacade, KdfGateError,
};

#[derive(Debug)]
pub struct StepUpAssertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub origin: String,
}

#[non_exhaustive]
pub enum StepUpProof {
    Password(CleartextPassword),
    TotpCode(String),
    WebAuthnAssertion(Box<StepUpAssertion>),
    None,
}

impl std::fmt::Debug for StepUpProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Password(_) => "Password",
            Self::TotpCode(_) => "TotpCode",
            Self::WebAuthnAssertion(_) => "WebAuthnAssertion",
            Self::None => "None",
        };
        f.write_str(name)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum StepUpError {
    Required,
    Overloaded { retry_after: std::time::Duration },
    SecondFactorNotEnrolled,
    Locked { retry_after: std::time::Duration },
}

impl std::fmt::Display for StepUpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Required => f.write_str("step-up authentication required"),
            Self::Overloaded { .. } => f.write_str("step-up verification shed — overloaded"),
            Self::SecondFactorNotEnrolled => {
                f.write_str("step-up needs a second factor and the account holds none")
            }
            Self::Locked { .. } => f.write_str("step-up refused — too many failed attempts"),
        }
    }
}

impl std::error::Error for StepUpError {}

const MIN_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(1);

pub fn password_retry_after(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
) -> std::time::Duration {
    identity
        .engine
        .login_lockout_remaining(realm_id, user_id)
        .map_or(MIN_RETRY_AFTER, |d| d.max(MIN_RETRY_AFTER))
}

pub fn totp_retry_after(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
) -> std::time::Duration {
    identity
        .engine
        .mfa_lockout_remaining(realm_id, user_id)
        .max(MIN_RETRY_AFTER)
}

pub async fn verify_step_up(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    match proof {
        StepUpProof::Password(password) => {
            let kdf_gate = crate::identity::gate_for_realm(realm_id);
            let engine = Arc::clone(&identity.engine);
            let realm = realm_id.clone();
            let user = user_id.clone();
            match kdf_gate
                .run(move || engine.verify_password(&realm, &user, &password))
                .await
            {
                Ok(Ok(true)) => Ok(()),
                Ok(Err(IdentityError::RateLimited)) => Err(StepUpError::Locked {
                    retry_after: password_retry_after(identity, realm_id, user_id),
                }),
                Ok(Ok(false) | Err(_)) => Err(StepUpError::Required),
                Err(KdfGateError::Overloaded { retry_after }) => {
                    Err(StepUpError::Overloaded { retry_after })
                }
                Err(KdfGateError::Join(e)) => {
                    tracing::warn!(error = %e, "step-up password verify task failed");
                    Err(StepUpError::Required)
                }
            }
        }
        StepUpProof::TotpCode(code) => {
            match identity.engine.verify_totp(realm_id, user_id, &code) {
                Ok(()) => Ok(()),
                Err(IdentityError::RateLimited) => Err(StepUpError::Locked {
                    retry_after: totp_retry_after(identity, realm_id, user_id),
                }),
                Err(_) => Err(StepUpError::Required),
            }
        }
        StepUpProof::WebAuthnAssertion(assertion) => {
            let params = CompleteAuthenticationParams {
                credential_id: &assertion.credential_id,
                client_data_json: &assertion.client_data_json,
                authenticator_data: &assertion.authenticator_data,
                signature: &assertion.signature,
                user_handle: assertion.user_handle.as_deref(),
                origin: &assertion.origin,
            };
            match identity
                .engine
                .complete_webauthn_authentication(realm_id, params)
            {
                Ok(result) if result.user_id() == user_id => Ok(()),
                _ => Err(StepUpError::Required),
            }
        }
        StepUpProof::None => {
            if has_step_up_credential(identity.engine.as_ref(), realm_id, user_id) {
                Err(StepUpError::Required)
            } else {
                Ok(())
            }
        }
    }
}

#[non_exhaustive]
pub enum SecondFactorProof {
    TotpCode(String),
    WebAuthnAssertion(Box<StepUpAssertion>),
    None,
}

impl std::fmt::Debug for SecondFactorProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TotpCode(_) => "TotpCode",
            Self::WebAuthnAssertion(_) => "WebAuthnAssertion",
            Self::None => "None",
        })
    }
}

pub async fn verify_operator_step_up(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    password: Option<CleartextPassword>,
    second: SecondFactorProof,
) -> Result<(), StepUpError> {
    let engine = identity.engine.as_ref();
    let has_password = engine
        .has_password_credential(realm_id, user_id)
        .unwrap_or(true);
    let has_totp = engine.mfa_enabled(realm_id, user_id).unwrap_or(true);
    let has_passkey = engine
        .list_webauthn_credentials(realm_id, user_id)
        .map_or(true, |creds| !creds.is_empty());
    if !has_totp && !has_passkey {
        return Err(StepUpError::SecondFactorNotEnrolled);
    }
    if has_password {
        let Some(password) = password else {
            return Err(StepUpError::Required);
        };
        verify_step_up(identity, realm_id, user_id, StepUpProof::Password(password)).await?;
    }
    match second {
        SecondFactorProof::TotpCode(code) if has_totp => {
            verify_step_up(identity, realm_id, user_id, StepUpProof::TotpCode(code)).await
        }
        SecondFactorProof::WebAuthnAssertion(assertion) if has_passkey => {
            let params = CompleteAuthenticationParams {
                credential_id: &assertion.credential_id,
                client_data_json: &assertion.client_data_json,
                authenticator_data: &assertion.authenticator_data,
                signature: &assertion.signature,
                user_handle: assertion.user_handle.as_deref(),
                origin: &assertion.origin,
            };
            match identity
                .engine
                .complete_webauthn_authentication(realm_id, params)
            {
                Ok(result) if result.user_id() == user_id && result.user_verified() => Ok(()),
                _ => Err(StepUpError::Required),
            }
        }
        _ => Err(StepUpError::Required),
    }
}

#[must_use]
pub fn has_step_up_credential(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    user_id: &UserId,
) -> bool {
    let has_password = identity
        .has_password_credential(realm_id, user_id)
        .unwrap_or(true);
    let has_totp = identity.mfa_enabled(realm_id, user_id).unwrap_or(true);
    let has_passkey = identity
        .list_webauthn_credentials(realm_id, user_id)
        .map_or(true, |creds| !creds.is_empty());
    has_password || has_totp || has_passkey
}
