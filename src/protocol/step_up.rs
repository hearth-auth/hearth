use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;

use crate::core::{FormSecret, RealmId, UserId};
use crate::identity::federation::is_placeholder_address;
use crate::identity::{
    CleartextPassword, EmailService, IdentityError, IdentityFacade, MfaProof, SignInMethod,
    SignedIn, StepUpAssertion, StepUpError, StepUpProof,
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpProofBody {
    #[serde(default)]
    pub password: Option<FormSecret>,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub assertion: Option<StepUpAssertionBody>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpAssertionBody {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default)]
    pub user_handle: Option<String>,
}

pub(crate) async fn needs_mailed_code(
    identity: &IdentityFacade,
    email: Option<&Arc<EmailService>>,
    realm_id: &RealmId,
    user_id: &UserId,
    sign_in: SignInMethod,
    proof: MfaProof,
) -> Result<bool, IdentityError> {
    if !email.is_some_and(|service| service.delivers()) {
        return Ok(false);
    }
    let factors = identity.second_factors(realm_id, user_id).await?;
    if !factors.mailed_code_before_set_up(sign_in, proof) {
        return Ok(false);
    }
    let user = identity.get_user(realm_id, user_id)?;
    Ok(user.is_some_and(|user| !is_placeholder_address(user.email())))
}

pub(crate) async fn require_mailed_code(
    identity: &IdentityFacade,
    email: Option<&Arc<EmailService>>,
    realm_id: &RealmId,
    user_id: &UserId,
    signed_in: SignedIn,
) -> Result<(), StepUpError> {
    let SignedIn { sign_in, proof, .. } = signed_in;
    match needs_mailed_code(identity, email, realm_id, user_id, sign_in, proof).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(StepUpError::MailedCodeRequired),
        Err(e) => {
            tracing::warn!(error = %e, "step-up: factor lookup failed");
            Err(StepUpError::Required)
        }
    }
}

fn decode(value: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value).unwrap_or_default()
}

impl StepUpProofBody {
    #[must_use]
    pub fn into_proof(self, origin: &str) -> StepUpProof {
        if let Some(password) = self.password.filter(|p| !p.trim().is_empty()) {
            return StepUpProof::Password(CleartextPassword::new(password.as_bytes().to_vec()));
        }
        if let Some(code) = self.totp_code.filter(|c| !c.trim().is_empty()) {
            return StepUpProof::TotpCode(code.trim().to_string());
        }
        if let Some(assertion) = self.assertion {
            return StepUpProof::WebAuthnAssertion(Box::new(StepUpAssertion {
                credential_id: decode(&assertion.credential_id),
                client_data_json: decode(&assertion.client_data_json),
                authenticator_data: decode(&assertion.authenticator_data),
                signature: decode(&assertion.signature),
                user_handle: assertion.user_handle.as_deref().map(decode),
                origin: origin.to_string(),
            }));
        }
        StepUpProof::None
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;

    #[test]
    fn step_up_proof_password_is_zeroized() {
        let body: StepUpProofBody =
            serde_json::from_str(r#"{"password":"CANARY-pw"}"#).expect("json parses");
        crate::core::secrets::assert_zeroize_on_drop(&body.password);
        assert_eq!(
            body.password.as_ref().map(crate::core::FormSecret::expose),
            Some("CANARY-pw")
        );
    }
}

pub const STEP_UP_LOCKED_ERROR: &str = "too_many_attempts";

pub(crate) fn set_retry_after(
    response: &mut axum::response::Response,
    retry_after: std::time::Duration,
) {
    let secs = retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
        .max(1);
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(secs),
    );
}

pub(crate) fn step_up_error_response(error: &StepUpError) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse as _;
    match error {
        StepUpError::Overloaded { retry_after } => (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, retry_after.as_secs().to_string())],
            axum::Json(serde_json::json!({
                "error": "temporarily_unavailable",
                "error_description": "step-up verification is shedding load; retry shortly",
            })),
        )
            .into_response(),
        StepUpError::Locked { retry_after } => locked_json_response(*retry_after),
        _ => (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "error": "step_up_required",
                "error_description": error.to_string(),
            })),
        )
            .into_response(),
    }
}

pub(crate) fn locked_json_response(retry_after: std::time::Duration) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let mut response = (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        axum::Json(serde_json::json!({
            "error": STEP_UP_LOCKED_ERROR,
            "error_description":
                "too many failed attempts; the account is locked — retry after the \
                 Retry-After interval",
            "error_code": crate::protocol::error_codes::RATE_LIMITED,
        })),
    )
        .into_response();
    set_retry_after(&mut response, retry_after);
    response
}

#[cfg(test)]
mod locked_response_tests {
    use super::*;

    #[test]
    fn retry_after_rounds_up_to_whole_seconds_and_is_never_zero() {
        for (given, expected) in [
            (std::time::Duration::from_millis(1), "1"),
            (std::time::Duration::ZERO, "1"),
            (std::time::Duration::from_millis(1_500), "2"),
            (std::time::Duration::from_secs(300), "300"),
        ] {
            let response = locked_json_response(given);
            assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()),
                Some(expected),
                "from {given:?}"
            );
        }
    }
}
