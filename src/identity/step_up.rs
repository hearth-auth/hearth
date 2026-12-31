use std::sync::Arc;

use crate::core::{RealmId, Timestamp, UserId};
use crate::identity::tokens::CLOCK_SKEW_SECS;
use crate::identity::webauthn::CompleteAuthenticationParams;
use crate::identity::{
    is_totp_code, AuthTime, CleartextPassword, IdentityError, IdentityFacade, KdfGateError,
    MfaProof, SecondFactors, Session, SignInMethod,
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
    PasswordRequired,
    WrongPassword,
    SecondFactorRequired,
    SignInAgain,
    MailedCodeRequired,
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
            Self::PasswordRequired => f.write_str("Supply the account password."),
            Self::WrongPassword => f.write_str("The password is not correct."),
            Self::SecondFactorRequired => f.write_str(
                "Supply a current TOTP code, or an assertion from an enrolled passkey that \
                 verifies you with a PIN or biometric. If you cannot, sign in again.",
            ),
            Self::SignInAgain => {
                f.write_str("Sign in again, then make this change within five minutes.")
            }
            Self::MailedCodeRequired => f.write_str(
                "The first second factor of this account needs a code sent by email. Open \
                 /ui/account/mailed-code, enter the code, then try again.",
            ),
            Self::Overloaded { .. } => f.write_str("step-up verification shed — overloaded"),
            Self::SecondFactorNotEnrolled => {
                f.write_str("step-up needs a second factor and the account holds none")
            }
            Self::Locked { .. } => f.write_str("step-up refused — too many failed attempts"),
        }
    }
}

impl std::error::Error for StepUpError {}

impl StepUpError {
    fn instead_of_required(self, other: Self) -> Self {
        match self {
            Self::Required => other,
            e => e,
        }
    }
}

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
    at: Timestamp,
    session_began_at: Timestamp,
    pub proof: MfaProof,
    pub sign_in: SignInMethod,
}

impl SignedIn {
    #[must_use]
    pub fn never() -> Self {
        Self {
            at: Timestamp::from_micros(0),
            session_began_at: Timestamp::from_micros(0),
            proof: MfaProof::None,
            sign_in: SignInMethod::Unknown,
        }
    }

    #[must_use]
    pub fn through(
        session_began_at: Timestamp,
        auth_time: AuthTime,
        proof: MfaProof,
        sign_in: SignInMethod,
    ) -> Self {
        let at = match auth_time {
            AuthTime::AtProvider(at) if proof == MfaProof::None => at,
            _ => session_began_at,
        };
        Self {
            at,
            session_began_at,
            proof,
            sign_in,
        }
    }

    #[must_use]
    fn on_the_providers_clock(self, leeway_seconds: u32) -> Self {
        let at = self.at.add_micros(i64::from(leeway_seconds) * 1_000_000);
        Self {
            at: at.min(self.session_began_at),
            ..self
        }
    }

    #[must_use]
    pub fn is_recent(self, now: Timestamp) -> bool {
        let age = now.as_micros().saturating_sub(self.at.as_micros());
        (-CLOCK_SKEW_SECS * 1_000_000..=RECENT_SIGN_IN_MICROS).contains(&age)
    }
}

impl From<&Session> for SignedIn {
    fn from(session: &Session) -> Self {
        Self::through(
            session.signed_in_at().unwrap_or(Timestamp::from_micros(0)),
            session.auth_time(),
            session.mfa_proof(),
            session.sign_in(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepUpNeed {
    Nothing,
    Password,
    SecondFactor { totp: bool, passkey: bool },
    SignInAgain,
}

struct Standing {
    factors: SecondFactors,
    recent: bool,
    proof: MfaProof,
}

impl Standing {
    fn proved(&self, beside_a_passkey: bool) -> bool {
        match self.proof {
            MfaProof::Proved | MfaProof::ProvedWebAuthn => true,
            MfaProof::PasskeyPossession => !beside_a_passkey,
            MfaProof::None | MfaProof::EmailOtp => false,
        }
    }
}

fn standing(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<Standing, IdentityError> {
    let factors = identity.engine.second_factors(realm_id, user_id)?;
    let connector = match signed_in.sign_in {
        SignInMethod::FederatedBy(provider) => {
            identity.engine.get_idp(realm_id, &provider.connector())?
        }
        _ => None,
    };
    let leeway_seconds = connector.map_or(0, |idp| idp.leeway_seconds);
    let signed_in = signed_in.on_the_providers_clock(leeway_seconds);
    Ok(Standing {
        factors,
        recent: signed_in.is_recent(now),
        proof: signed_in.proof,
    })
}

pub fn step_up_need(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<StepUpNeed, IdentityError> {
    let standing = standing(identity, realm_id, user_id, signed_in, now)?;
    let totp = standing.factors.holds_totp();
    let passkey = standing.factors.holds_passkey();
    if totp || passkey {
        return Ok(if standing.recent && standing.proved(totp) {
            StepUpNeed::Nothing
        } else {
            StepUpNeed::SecondFactor { totp, passkey }
        });
    }
    Ok(
        if identity.engine.has_password_credential(realm_id, user_id)? {
            StepUpNeed::Password
        } else if standing.recent {
            StepUpNeed::Nothing
        } else {
            StepUpNeed::SignInAgain
        },
    )
}

pub fn set_up_needs_new_sign_in(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<bool, IdentityError> {
    let standing = standing(identity, realm_id, user_id, signed_in, now)?;
    let totp = standing.factors.totp();
    let asked_at_sign_in = totp || standing.factors.passkey();
    Ok(!standing.recent || (asked_at_sign_in && !standing.proved(totp)))
}

pub fn step_up_takes_a_tap(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
) -> Result<bool, IdentityError> {
    let standing = standing(identity, realm_id, user_id, signed_in, now)?;
    Ok(standing.recent
        && signed_in.sign_in == SignInMethod::Password
        && !standing.factors.passkey())
}

pub async fn verify_step_up(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
    now: Timestamp,
    proof: StepUpProof,
) -> Result<(), StepUpError> {
    let failed = |e: IdentityError| {
        tracing::warn!(error = %e, "step-up lookup failed");
        StepUpError::Required
    };
    let need = step_up_need(identity, realm_id, user_id, signed_in, now).map_err(failed)?;
    match (need, proof) {
        (StepUpNeed::SignInAgain, _) => Err(StepUpError::SignInAgain),
        (_, StepUpProof::TotpCode(code)) => check_totp(identity, realm_id, user_id, &code)
            .map_err(|e| e.instead_of_required(StepUpError::SecondFactorRequired)),
        (_, StepUpProof::WebAuthnAssertion(assertion)) => {
            let tap =
                step_up_takes_a_tap(identity, realm_id, user_id, signed_in, now).map_err(failed)?;
            check_assertion(identity, realm_id, user_id, &assertion, tap)
        }
        (StepUpNeed::SecondFactor { .. }, _) => Err(StepUpError::SecondFactorRequired),
        (_, StepUpProof::Password(password)) => {
            check_password(identity, realm_id, user_id, password)
                .await
                .map_err(|e| e.instead_of_required(StepUpError::WrongPassword))
        }
        (StepUpNeed::Nothing, StepUpProof::None) => Ok(()),
        (StepUpNeed::Password, StepUpProof::None) => Err(StepUpError::PasswordRequired),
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
    let engine = identity.engine.as_ref();
    let withdrawn = engine
        .second_factors(realm_id, user_id)
        .is_ok_and(SecondFactors::withdrawn_totp);
    let checked = if withdrawn && is_totp_code(code) {
        engine.verify_withdrawn_totp(realm_id, user_id, code)
    } else {
        engine.verify_totp(realm_id, user_id, code)
    };
    match checked {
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
    tap: bool,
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
        .complete_webauthn_second_factor(realm_id, user_id, params)
    {
        Ok(result) if tap || result.user_verified() => Ok(()),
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
            check_assertion(identity, realm_id, user_id, &assertion, false)
        }
        _ => Err(StepUpError::Required),
    }
}
