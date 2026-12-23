use std::sync::Arc;

use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::webauthn::CompleteAuthenticationParams;
use crate::identity::{
    CleartextPassword, IdentityEngine, IdentityError, IdentityFacade, KdfGateError, MfaProof,
    Session,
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
    SecondFactorRequired,
    SignInAgain,
    Overloaded { retry_after: std::time::Duration },
    SecondFactorNotEnrolled,
    Locked { retry_after: std::time::Duration },
}

impl std::fmt::Display for StepUpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Required => f.write_str(
                "Supply the account password, a current TOTP code, or an assertion from an \
                 enrolled passkey.",
            ),
            Self::SecondFactorRequired => f.write_str(
                "Supply a current TOTP code, or an assertion from an enrolled passkey that \
                 verifies you with a PIN or biometric. If you cannot, sign in again.",
            ),
            Self::SignInAgain => {
                f.write_str("Sign in again, then make this change within five minutes.")
            }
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

const RECENT_SIGN_IN_MICROS: i64 = 5 * 60 * 1_000_000;

#[derive(Debug, Clone, Copy)]
pub struct SignedIn {
    pub at: Timestamp,
    pub proof: MfaProof,
}

impl From<&Session> for SignedIn {
    fn from(session: &Session) -> Self {
        Self {
            at: session.created_at(),
            proof: session.mfa_proof(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpNeed {
    Nothing,
    Password,
    SecondFactor { totp: bool, passkey: bool },
    SignInAgain,
}

pub fn step_up_need(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<StepUpNeed, IdentityError> {
    let engine = identity.engine.as_ref();
    let age = now.as_micros().saturating_sub(signed_in.at.as_micros());
    let recent = age <= RECENT_SIGN_IN_MICROS;
    let factors = engine.second_factors(realm_id, user_id)?;
    let totp = factors.totp();
    let passkey = factors.passkey()
        || (!engine
            .list_webauthn_credentials(realm_id, user_id)?
            .is_empty()
            && passkeys_sign_in(engine, realm_id)?);
    if totp || passkey {
        let proved = match signed_in.proof {
            MfaProof::Proved | MfaProof::ProvedWebAuthn => true,
            MfaProof::PasskeyPossession => !totp,
            MfaProof::None | MfaProof::EmailOtp => false,
        };
        return Ok(if recent && proved {
            StepUpNeed::Nothing
        } else {
            StepUpNeed::SecondFactor { totp, passkey }
        });
    }
    Ok(if engine.has_password_credential(realm_id, user_id)? {
        StepUpNeed::Password
    } else if recent {
        StepUpNeed::Nothing
    } else {
        StepUpNeed::SignInAgain
    })
}

fn passkeys_sign_in(
    engine: &dyn IdentityEngine,
    realm_id: &RealmId,
) -> Result<bool, IdentityError> {
    let realm = engine
        .get_realm(realm_id)?
        .ok_or(IdentityError::RealmNotFound)?;
    Ok(realm
        .config()
        .allowed_auth_methods
        .as_ref()
        .is_none_or(|methods| methods.iter().any(|m| m == "passkey")))
}

pub async fn verify_step_up(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    let need = step_up_need(identity, realm_id, user_id, signed_in, now).map_err(|e| {
        tracing::warn!(error = %e, "step-up lookup failed");
        StepUpError::Required
    })?;
    match (need, proof) {
        (StepUpNeed::SignInAgain, _) => Err(StepUpError::SignInAgain),
        (_, StepUpProof::TotpCode(code)) => check_totp(identity, realm_id, user_id, &code),
        (_, StepUpProof::WebAuthnAssertion(assertion)) => {
            check_assertion(identity, realm_id, user_id, &assertion)
        }
        (StepUpNeed::SecondFactor { .. }, _) => Err(StepUpError::SecondFactorRequired),
        (_, StepUpProof::Password(password)) => {
            check_password(identity, realm_id, user_id, password).await
        }
        (StepUpNeed::Nothing, StepUpProof::None) => Ok(()),
        (StepUpNeed::Password, StepUpProof::None) => Err(StepUpError::Required),
    }
}

async fn check_password(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    password: CleartextPassword,
) -> Result<(), StepUpError> {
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

fn check_totp(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    code: &str,
) -> Result<(), StepUpError> {
    match identity.engine.verify_totp(realm_id, user_id, code) {
        Ok(()) => Ok(()),
        Err(IdentityError::RateLimited) => Err(StepUpError::Locked {
            retry_after: totp_retry_after(identity, realm_id, user_id),
        }),
        Err(_) => Err(StepUpError::Required),
    }
}

fn check_assertion(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    assertion: &StepUpAssertion,
) -> Result<(), StepUpError> {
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
        _ => Err(StepUpError::SecondFactorRequired),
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
        check_password(identity, realm_id, user_id, password).await?;
    }
    match second {
        SecondFactorProof::TotpCode(code) if has_totp => {
            check_totp(identity, realm_id, user_id, &code)
        }
        SecondFactorProof::WebAuthnAssertion(assertion) if has_passkey => {
            check_assertion(identity, realm_id, user_id, &assertion)
        }
        _ => Err(StepUpError::Required),
    }
}
