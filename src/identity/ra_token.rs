use aws_lc_rs::signature;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::core::Timestamp;
use crate::identity::error::IdentityError;
use crate::identity::tokens::SigningKey;
use crate::identity::types::{MfaProof, RequiredAction, SignInMethod};

pub const RA_SESSION_COOKIE: &str = "hearth_ra_session";

pub const RA_TOKEN_TTL_SECS: i64 = 900;
const RA_COOKIE_SECS: i64 = 86_400;

const MICROS_PER_SEC: i64 = 1_000_000;
const JWT_ALGORITHM: &str = "EdDSA";

const RA_TOKEN_TYPE: &str = "ra+JWT";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcParams {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_jkt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub response_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prompt: String,
    #[serde(default)]
    pub mfa_proof: MfaProof,
    #[serde(default)]
    pub sign_in: SignInMethod,
    #[serde(default)]
    pub browser_session_revoked: bool,
    #[serde(default)]
    pub proof_added: bool,
    #[serde(default)]
    pub old_factor_proved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<crate::core::SessionId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaClaims {
    pub sub: String,
    pub realm: String,
    pub pending_actions: Vec<RequiredAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_params: Option<OidcParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_return_to: Option<String>,
    #[serde(default)]
    pub mfa_proof: MfaProof,
    #[serde(default)]
    pub inbox_first_factor: bool,
    #[serde(default)]
    pub sign_in: SignInMethod,
    #[serde(default)]
    pub old_factor_proved: bool,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub access_generation: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<(crate::core::SessionId, crate::core::RealmId)>,
    pub iat: i64,
    pub exp: i64,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RaTokenError {
    #[error("RA session token has expired")]
    Expired,
    #[error("RA session token signature is invalid")]
    InvalidSignature,
    #[error("RA session token claims are malformed")]
    MalformedClaims,
    #[error("RA session token subject does not match the expected user")]
    UserMismatch,
    #[error("RA session token was revoked")]
    Revoked,
    #[error("RA session token could not be checked")]
    Unchecked,
}

impl From<crate::identity::IdentityError> for RaTokenError {
    fn from(_: crate::identity::IdentityError) -> Self {
        Self::Unchecked
    }
}

#[must_use]
pub fn new_flow_id() -> String {
    crate::core::random_secret_hex()
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
}

pub fn generate(
    user_id: &str,
    realm_id: &str,
    pending_actions: Vec<RequiredAction>,
    oidc_params: OidcParams,
    flow: String,
    generation: u64,
    access_generation: uuid::Uuid,
    signing_key: &SigningKey,
    now: Timestamp,
) -> Result<String, IdentityError> {
    let iat = now.as_micros() / MICROS_PER_SEC;
    let exp = iat + RA_TOKEN_TTL_SECS;

    let claims = RaClaims {
        sub: user_id.to_string(),
        realm: realm_id.to_string(),
        pending_actions,
        oidc_params: Some(oidc_params),
        browser_return_to: None,
        mfa_proof: MfaProof::None,
        inbox_first_factor: false,
        sign_in: SignInMethod::Unknown,
        old_factor_proved: false,
        flow,
        generation,
        access_generation,
        replaces: None,
        iat,
        exp,
    };

    signing_key.sign_jwt(&claims, RA_TOKEN_TYPE)
}

pub fn generate_browser(
    user_id: &str,
    realm_id: &str,
    pending_actions: Vec<RequiredAction>,
    return_to: Option<String>,
    mfa_proof: MfaProof,
    inbox_first_factor: bool,
    sign_in: SignInMethod,
    old_factor_proved: bool,
    replaces: Option<(crate::core::SessionId, crate::core::RealmId)>,
    flow: String,
    generation: u64,
    access_generation: uuid::Uuid,
    signing_key: &SigningKey,
    now: Timestamp,
) -> Result<String, IdentityError> {
    let iat = now.as_micros() / MICROS_PER_SEC;
    let exp = iat + RA_TOKEN_TTL_SECS;

    let claims = RaClaims {
        sub: user_id.to_string(),
        realm: realm_id.to_string(),
        pending_actions,
        oidc_params: None,
        browser_return_to: return_to,
        mfa_proof,
        inbox_first_factor,
        sign_in,
        old_factor_proved,
        flow,
        generation,
        access_generation,
        replaces,
        iat,
        exp,
    };

    signing_key.sign_jwt(&claims, RA_TOKEN_TYPE)
}

impl RaClaims {
    #[must_use]
    pub fn proof(&self) -> MfaProof {
        self.oidc_params
            .as_ref()
            .map_or(self.mfa_proof, |oidc| oidc.mfa_proof)
    }

    #[must_use]
    pub fn opened_by(&self) -> SignInMethod {
        self.oidc_params
            .as_ref()
            .map_or(self.sign_in, |oidc| oidc.sign_in)
    }

    fn set_proof(&mut self, proof: MfaProof) {
        if proof == self.proof() {
            return;
        }
        match self.oidc_params.as_mut() {
            Some(oidc) => {
                oidc.mfa_proof = proof;
                oidc.proof_added = true;
            }
            None => self.mfa_proof = proof,
        }
    }

    #[must_use]
    pub fn old_factor_proved(&self) -> bool {
        self.oidc_params
            .as_ref()
            .map_or(self.old_factor_proved, |oidc| oidc.old_factor_proved)
    }

    pub fn record_old_factor(&mut self) {
        match self.oidc_params.as_mut() {
            Some(oidc) => oidc.old_factor_proved = true,
            None => self.old_factor_proved = true,
        }
    }

    pub fn record_verified_passkey(&mut self) {
        self.set_proof(MfaProof::ProvedWebAuthn);
    }

    pub fn record_enrolled_factor(&mut self) {
        self.set_proof(self.proof().with_proved_second_factor());
    }

    pub fn record_enrolled_email_otp(&mut self) {
        let from_inbox = self.inbox_first_factor || self.opened_by() == SignInMethod::Inbox;
        if !from_inbox && self.proof() == MfaProof::None {
            self.set_proof(MfaProof::EmailOtp);
        }
    }
}

pub fn validate(
    token: &str,
    public_key_bytes: &[u8],
    now: Timestamp,
) -> Result<RaClaims, RaTokenError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(RaTokenError::MalformedClaims);
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| RaTokenError::MalformedClaims)?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| RaTokenError::MalformedClaims)?;

    if header.alg != JWT_ALGORITHM || header.typ != RA_TOKEN_TYPE {
        return Err(RaTokenError::MalformedClaims);
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| RaTokenError::MalformedClaims)?;

    let public_key = signature::UnparsedPublicKey::new(&signature::ED25519, public_key_bytes);
    public_key
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| RaTokenError::InvalidSignature)?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| RaTokenError::MalformedClaims)?;
    let claims: RaClaims =
        serde_json::from_slice(&claims_bytes).map_err(|_| RaTokenError::MalformedClaims)?;

    let now_secs = now.as_micros() / MICROS_PER_SEC;
    if now_secs >= claims.exp {
        return Err(RaTokenError::Expired);
    }

    Ok(claims)
}

pub fn validate_for_user(
    token: &str,
    public_key_bytes: &[u8],
    now: Timestamp,
    expected_user_id: &str,
) -> Result<RaClaims, RaTokenError> {
    let claims = validate(token, public_key_bytes, now)?;
    if claims.sub != expected_user_id {
        return Err(RaTokenError::UserMismatch);
    }
    Ok(claims)
}

#[must_use]
pub fn extract_realm_unchecked(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    #[derive(Deserialize)]
    struct RealmClaim {
        #[serde(default)]
        realm: Option<String>,
    }
    serde_json::from_slice::<RealmClaim>(&claims_bytes)
        .ok()?
        .realm
}

#[must_use]
pub fn ra_session_cookie(value: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{RA_SESSION_COOKIE}={value}; HttpOnly; Path=/required-action; \
         SameSite=Lax; Max-Age={RA_COOKIE_SECS}{secure_attr}"
    )
}

#[must_use]
pub fn clear_ra_session_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{RA_SESSION_COOKIE}=; HttpOnly; Path=/required-action; \
         SameSite=Lax; Max-Age=0{secure_attr}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::tokens::SigningKey;

    fn test_oidc_params() -> OidcParams {
        OidcParams {
            session_id: None,
            dpop_jkt: None,
            organization: None,
            client_id: "test-client".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "openid profile".to_string(),
            code_challenge: "abc123".to_string(),
            code_challenge_method: "S256".to_string(),
            nonce: Some("nonce-xyz".to_string()),
            state: Some("state-abc".to_string()),
            response_type: "code".to_string(),
            response_mode: None,
            prompt: String::new(),
            mfa_proof: MfaProof::None,
            sign_in: SignInMethod::Unknown,
            browser_session_revoked: false,
            proof_added: false,
            old_factor_proved: false,
            resource: None,
        }
    }

    fn test_now() -> Timestamp {
        Timestamp::from_micros(1_700_000_000 * MICROS_PER_SEC)
    }

    #[test]
    fn round_trip_sign_and_verify() {
        let key = SigningKey::generate().expect("key generation");
        let now = test_now();

        let token = generate(
            "user_abc",
            "realm_xyz",
            vec![RequiredAction::VerifyEmail, RequiredAction::UpdatePassword],
            test_oidc_params(),
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &key,
            now,
        )
        .expect("generate");

        let claims = validate(&token, key.public_key_bytes(), now).expect("validate");

        assert_eq!(claims.sub, "user_abc");
        assert_eq!(claims.realm, "realm_xyz");
        assert_eq!(
            claims.pending_actions,
            vec![RequiredAction::VerifyEmail, RequiredAction::UpdatePassword]
        );
        assert_eq!(claims.oidc_params, Some(test_oidc_params()));
        assert_eq!(claims.exp, claims.iat + RA_TOKEN_TTL_SECS);
    }

    #[test]
    fn expired_token_is_rejected() {
        let key = SigningKey::generate().expect("key generation");
        let issue_time = test_now();

        let token = generate(
            "user_abc",
            "realm_xyz",
            vec![RequiredAction::VerifyEmail],
            test_oidc_params(),
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &key,
            issue_time,
        )
        .expect("generate");

        let later = Timestamp::from_micros(
            issue_time.as_micros() + (RA_TOKEN_TTL_SECS + 1) * MICROS_PER_SEC,
        );

        let err = validate(&token, key.public_key_bytes(), later).expect_err("should be expired");
        assert_eq!(err, RaTokenError::Expired);
    }

    #[test]
    fn token_signed_with_wrong_key_is_rejected() {
        let signing_key = SigningKey::generate().expect("signing key");
        let other_key = SigningKey::generate().expect("other key");
        let now = test_now();

        let token = generate(
            "user_abc",
            "realm_xyz",
            vec![RequiredAction::VerifyEmail],
            test_oidc_params(),
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &signing_key,
            now,
        )
        .expect("generate");

        let err = validate(&token, other_key.public_key_bytes(), now)
            .expect_err("should reject wrong key");
        assert_eq!(err, RaTokenError::InvalidSignature);
    }

    #[test]
    fn user_id_mismatch_is_rejected() {
        let key = SigningKey::generate().expect("key generation");
        let now = test_now();

        let token = generate(
            "user_alice",
            "realm_xyz",
            vec![RequiredAction::VerifyEmail],
            test_oidc_params(),
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &key,
            now,
        )
        .expect("generate");

        let err = validate_for_user(&token, key.public_key_bytes(), now, "user_bob")
            .expect_err("should reject mismatched user");
        assert_eq!(err, RaTokenError::UserMismatch);
    }

    #[test]
    fn validate_for_user_passes_when_subject_matches() {
        let key = SigningKey::generate().expect("key generation");
        let now = test_now();

        let token = generate(
            "user_alice",
            "realm_xyz",
            vec![],
            test_oidc_params(),
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &key,
            now,
        )
        .expect("generate");

        let claims = validate_for_user(&token, key.public_key_bytes(), now, "user_alice")
            .expect("validate_for_user");
        assert_eq!(claims.sub, "user_alice");
    }

    #[test]
    fn ra_session_cookie_format_with_secure() {
        let cookie = ra_session_cookie("tok123", true);
        assert!(cookie.starts_with("hearth_ra_session=tok123;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("Path=/required-action"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(
            cookie.contains("Max-Age=86400"),
            "the cookie outlives its token, so that an expired step still knows its realm"
        );
        assert!(cookie.contains("Secure"));
    }

    #[test]
    fn ra_session_cookie_format_without_secure() {
        let cookie = ra_session_cookie("tok123", false);
        assert!(!cookie.contains("Secure"));
    }

    #[test]
    fn clear_ra_session_cookie_sets_max_age_zero() {
        let cookie = clear_ra_session_cookie(true);
        assert!(cookie.contains("Max-Age=0"));
        assert!(cookie.contains("hearth_ra_session=;"));
        assert!(cookie.contains("Secure"));
    }

    #[test]
    fn malformed_token_is_rejected() {
        let key = SigningKey::generate().expect("key generation");
        let now = test_now();

        let err =
            validate("not.a.valid.jwt.at.all", key.public_key_bytes(), now).expect_err("malformed");
        assert_eq!(err, RaTokenError::MalformedClaims);
    }

    fn browser_claims(proof: MfaProof) -> RaClaims {
        let key = SigningKey::generate().expect("key generation");
        let now = test_now();
        let token = generate_browser(
            "user_abc",
            "realm_xyz",
            vec![RequiredAction::UpdatePassword],
            None,
            proof,
            false,
            SignInMethod::Password,
            false,
            None,
            "flow-1".to_string(),
            0,
            uuid::Uuid::nil(),
            &key,
            now,
        )
        .expect("generate");
        validate(&token, key.public_key_bytes(), now).expect("validate")
    }

    #[test]
    fn a_browser_token_carries_the_proof_of_the_login_that_minted_it() {
        for proof in [
            MfaProof::None,
            MfaProof::Proved,
            MfaProof::ProvedWebAuthn,
            MfaProof::PasskeyPossession,
        ] {
            assert_eq!(browser_claims(proof).mfa_proof, proof);
        }
    }

    #[test]
    fn an_enrolled_factor_raises_every_login_below_mfa() {
        for (before, after) in [
            (MfaProof::None, MfaProof::Proved),
            (MfaProof::EmailOtp, MfaProof::Proved),
            (MfaProof::Proved, MfaProof::Proved),
            (MfaProof::ProvedWebAuthn, MfaProof::ProvedWebAuthn),
            (MfaProof::PasskeyPossession, MfaProof::Proved),
        ] {
            let mut claims = browser_claims(before);
            claims.record_enrolled_factor();
            assert_eq!(claims.mfa_proof, after, "from {before:?}");
        }
    }

    #[test]
    fn a_verified_passkey_registration_proves_webauthn() {
        let mut claims = browser_claims(MfaProof::Proved);
        claims.record_verified_passkey();
        assert_eq!(claims.mfa_proof, MfaProof::ProvedWebAuthn);
    }

    #[test]
    fn an_enrolled_email_otp_proves_the_inbox_and_never_mfa() {
        let mut after_link = browser_claims(MfaProof::None);
        after_link.inbox_first_factor = true;
        after_link.record_enrolled_email_otp();
        assert_eq!(after_link.mfa_proof, MfaProof::None, "the same inbox twice");

        let mut after_password = browser_claims(MfaProof::None);
        after_password.record_enrolled_email_otp();
        assert_eq!(
            after_password.mfa_proof,
            MfaProof::EmailOtp,
            "an inbox, not MFA"
        );
        assert!(!after_password.mfa_proof.satisfies_mfa_required());

        let mut after_totp = browser_claims(MfaProof::Proved);
        after_totp.record_enrolled_email_otp();
        assert_eq!(after_totp.mfa_proof, MfaProof::Proved, "never lowered");

        let mut totp_after_link = browser_claims(MfaProof::None);
        totp_after_link.inbox_first_factor = true;
        totp_after_link.record_enrolled_factor();
        assert_eq!(totp_after_link.mfa_proof, MfaProof::Proved);
    }
}
