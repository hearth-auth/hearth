use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::identity::Realm;
use crate::identity::{
    AuthenticationOptions, CompleteAuthenticationParams, IdentityError, SessionContext,
};
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::auth::{
    issue_auth_cookies, revoke_prior_session_cookie, sanitize_return_to, IssuedCookies,
};
use super::{
    account, auth, handlers_common, required_action, second_factor, security, templates, WebState,
};

pub(super) use dashboard::append_cookie;
pub(crate) use dashboard::is_admin;
pub use dashboard::{dashboard, logout_submit, LogoutForm};
pub use device::{
    device_approve_form, device_approve_submit, DeviceApproveForm, DeviceApproveParams,
    DeviceApproveTemplate, DevicePendingView,
};
pub use invitation::{
    accept_invitation_page, accept_invitation_page_scoped, accept_invitation_submit,
    accept_invitation_submit_scoped,
};
pub(crate) use login::kdf_shed_html_response;
pub use login::{
    admin_login_form, admin_login_submit, login_form, login_form_scoped, login_submit,
    login_submit_scoped, LoginForm, LoginQuery,
};
pub use magic_link::{
    magic_link_page, magic_link_page_scoped, magic_link_redeem, magic_link_redeem_scoped,
};
pub use mfa::{
    mfa_challenge_form, mfa_challenge_submit, mfa_enroll_required_form, mfa_enroll_required_submit,
    MfaChallengeForm, MfaEnrollRequiredForm,
};
pub use mfa_otp::{
    mfa_otp_challenge_form, mfa_otp_challenge_submit, MfaOtpChallengeForm, MfaOtpChallengeQuery,
};
pub(super) use mfa_otp::{otp_factor_for, OtpFactor};
pub use password_reset::{
    admin_forgot_password_form, admin_forgot_password_sent, admin_forgot_password_submit,
    admin_reset_password_form, admin_reset_password_submit, forgot_password_form,
    forgot_password_form_scoped, forgot_password_sent, forgot_password_sent_scoped,
    forgot_password_submit, forgot_password_submit_scoped, reset_password_form,
    reset_password_form_scoped, reset_password_submit, reset_password_submit_scoped,
    ForgotPasswordForm, ResetPasswordFormData,
};
pub(super) use realm_resolution::{resolve_admin_realm, resolve_pre_auth_realm, PreAuthRealm};
pub(super) use register::send_verification_email_off_path;
pub use register::{
    register_form, register_form_scoped, register_sent, register_sent_scoped, register_submit,
    register_submit_scoped, RegisterForm,
};
pub use setup::{setup_form, setup_sent, setup_submit, SetupForm};
pub use verify_email::{
    admin_verify_email, admin_verify_email_submit, verify_email, verify_email_scoped,
    verify_email_submit, verify_email_submit_scoped, LinkConfirmForm,
};
pub(super) use verify_email::{render_link_confirm, LinkConfirmCopy};

mod dashboard;
mod device;
mod invitation;
mod login;
mod magic_link;
mod mfa;
mod mfa_otp;
mod password_reset;
mod realm_resolution;
mod register;
mod setup;
mod verify_email;

pub async fn passkey_login_begin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    passkey_login_begin_impl(state, headers, None).await
}

pub async fn passkey_login_begin_scoped(
    State(state): State<Arc<WebState>>,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    passkey_login_begin_impl(state, headers, Some(realm_name)).await
}

pub async fn passkey_login_begin_admin(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let realm = match resolve_admin_realm(&state).await {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "System realm unavailable").into_response();
        }
    };
    passkey_login_begin_with_realm(state, headers, realm).await
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_begin_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    path_realm: Option<String>,
) -> Response {
    let realm = match resolve_pre_auth_realm(&state, path_realm, false).await {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "Realm not resolvable").into_response();
        }
    };
    passkey_login_begin_with_realm(state, headers, realm).await
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_begin_with_realm(
    state: Arc<WebState>,
    headers: HeaderMap,
    realm: Realm,
) -> Response {
    use base64::Engine as _;

    let origin = state.public_origin_str(&headers);
    let rp_id = origin
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_string();

    let options = AuthenticationOptions {
        rp_id: rp_id.clone(),
    };

    let challenge = match state
        .identity
        .start_webauthn_authentication(realm.id(), None, &options)
        .await
    {
        Ok(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&c),
        Err(e) => {
            tracing::error!(error = %e, "passkey-login-begin: start failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Unavailable").into_response();
        }
    };

    let user_verification = realm
        .config()
        .webauthn_user_verification
        .as_deref()
        .unwrap_or("preferred");

    let body = serde_json::json!({
        "challenge": challenge,
        "rpId": rp_id,
        "userVerification": user_verification,
        "timeout": 300_000,
    });
    axum::Json(body).into_response()
}

#[derive(Debug, Deserialize)]
pub struct PasskeyLoginCompleteBody {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default)]
    pub user_handle: Option<String>,
    #[serde(default)]
    pub captcha_token: Option<String>,
    #[serde(default)]
    pub return_to: Option<String>,
}

pub async fn passkey_login_complete(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    passkey_login_complete_impl(state, headers, body, None, peer_addr).await
}

pub async fn passkey_login_complete_scoped(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    axum::extract::Path(realm_name): axum::extract::Path<String>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    passkey_login_complete_impl(state, headers, body, Some(realm_name), peer_addr).await
}

pub async fn passkey_login_complete_admin(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    axum::Json(body): axum::Json<PasskeyLoginCompleteBody>,
) -> Response {
    let realm = match resolve_admin_realm(&state).await {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "System realm unavailable").into_response();
        }
    };
    passkey_login_complete_with_realm(state, headers, body, realm, peer_addr).await
}

fn guard_ip_of(session_ctx: &SessionContext) -> Option<std::net::IpAddr> {
    session_ctx
        .ip_address
        .as_deref()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_complete_impl(
    state: Arc<WebState>,
    headers: HeaderMap,
    body: PasskeyLoginCompleteBody,
    path_realm: Option<String>,
    peer_addr: SocketAddr,
) -> Response {
    let realm = match resolve_pre_auth_realm(&state, path_realm, true).await {
        PreAuthRealm::Ok { realm, .. } => realm,
        PreAuthRealm::Handled(_) => {
            return (StatusCode::BAD_REQUEST, "Realm not resolvable").into_response();
        }
    };
    passkey_login_complete_with_realm(state, headers, body, realm, peer_addr).await
}

#[allow(clippy::needless_pass_by_value)]
async fn passkey_login_complete_with_realm(
    state: Arc<WebState>,
    headers: HeaderMap,
    body: PasskeyLoginCompleteBody,
    realm: Realm,
    peer_addr: SocketAddr,
) -> Response {
    use base64::Engine as _;
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);

    let guard_ip = guard_ip_of(&session_ctx);
    if let Err(response) = crate::protocol::abuse_challenge::gate_api_sign_in(
        &state.abuse_guards,
        state.audit.as_ref(),
        &crate::protocol::abuse_challenge::ChallengedAttempt {
            realm_id: realm.id(),
            ip: guard_ip,
            username: None,
            surface: crate::protocol::abuse_challenge::Surface::Ui,
        },
        state.abuse_guards.pre_auth_passkey(guard_ip),
        body.captcha_token.as_deref(),
    )
    .await
    {
        return response;
    }
    let failed = || {
        state.abuse_guards.record_login_failure(guard_ip);
        (StatusCode::UNAUTHORIZED, "Authentication failed").into_response()
    };

    let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let Ok(credential_id) = b64.decode(&body.credential_id) else {
        return (StatusCode::BAD_REQUEST, "Invalid credential_id").into_response();
    };
    let Ok(client_data_json) = b64.decode(&body.client_data_json) else {
        return (StatusCode::BAD_REQUEST, "Invalid client_data_json").into_response();
    };
    let Ok(authenticator_data) = b64.decode(&body.authenticator_data) else {
        return (StatusCode::BAD_REQUEST, "Invalid authenticator_data").into_response();
    };
    let Ok(signature) = b64.decode(&body.signature) else {
        return (StatusCode::BAD_REQUEST, "Invalid signature").into_response();
    };
    let user_handle_bytes = body.user_handle.as_deref().and_then(|h| b64.decode(h).ok());

    let origin = state.public_origin_str(&headers);

    let Some(ref uh_bytes) = user_handle_bytes else {
        tracing::warn!("passkey-login-complete: no user_handle in assertion");
        return failed();
    };
    let user_id_result = std::str::from_utf8(uh_bytes)
        .ok()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .or_else(|| uuid::Uuid::from_slice(uh_bytes).ok());
    let Some(uuid) = user_id_result else {
        tracing::warn!("passkey-login-complete: cannot parse user_handle as UUID");
        return failed();
    };
    let user_id = crate::core::UserId::new(uuid);

    let exists = state
        .identity
        .get_user(realm.id(), &user_id)
        .ok()
        .flatten()
        .is_some();
    if !exists {
        tracing::warn!(user_id = %user_id, "passkey-login-complete: user not in resolved realm");
        return failed();
    }

    passkey_complete_for_user(
        &state,
        &realm,
        &user_id,
        &credential_id,
        &client_data_json,
        &authenticator_data,
        &signature,
        user_handle_bytes.as_ref(),
        &origin,
        &session_ctx,
        &headers,
        state.is_secure_request(&headers),
        body.return_to
            .as_deref()
            .and_then(sanitize_return_to)
            .as_deref(),
    )
    .await
}

async fn passkey_second_factor_gate(
    state: &Arc<WebState>,
    realm: &Realm,
    user_id: &crate::core::UserId,
    user_verified: bool,
    secure: bool,
    return_to: Option<&str>,
) -> Option<Response> {
    let require_mfa_after_passkey = realm.config().passkey_requires_mfa.unwrap_or(false);

    if user_verified && !require_mfa_after_passkey {
        return None;
    }

    let refuse = || (StatusCode::UNAUTHORIZED, "Authentication failed").into_response();
    let user = match state.identity.get_user(realm.id(), user_id) {
        Ok(Some(u)) => u,
        Ok(None) => return Some(refuse()),
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: user lookup failed");
            return Some(refuse());
        }
    };
    let mfa_required = match state
        .identity
        .effective_mfa_requirement(realm.id(), user_id, None)
        .await
    {
        Ok(required) => required,
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: MFA-requirement lookup failed");
            return Some(refuse());
        }
    };
    let first = if user_verified {
        super::auth::FirstFactor::VerifiedPasskey
    } else {
        super::auth::FirstFactor::Passkey
    };
    let owed = match super::second_factor::non_passkey_factor_step(state, realm, &user, first).await
    {
        Ok(Some(super::second_factor::SecondFactorStep::Otp(_)))
            if !user_verified && mfa_required =>
        {
            None
        }
        Ok(step) => step,
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: second-factor lookup failed");
            return Some(refuse());
        }
    };

    if let Some(step) = owed {
        let redirect = super::second_factor::redirect_to_second_factor(
            state,
            realm.id(),
            user_id,
            step,
            first,
            return_to,
            secure,
        );
        let mut response =
            axum::Json(serde_json::json!({ "redirect": step.path() })).into_response();
        for cookie in redirect
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            append_cookie(&mut response, cookie);
        }
        return Some(response);
    }

    if !user_verified && mfa_required {
        return Some(
            (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "This sign-in needs your passkey to verify you with a PIN or \
                              biometric. Try again and complete the verification step."
                })),
            )
                .into_response(),
        );
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn passkey_complete_for_user(
    state: &Arc<WebState>,
    realm: &Realm,
    user_id: &crate::core::UserId,
    credential_id: &[u8],
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
    user_handle_bytes: Option<&Vec<u8>>,
    origin: &str,
    session_ctx: &SessionContext,
    headers: &HeaderMap,
    secure: bool,
    return_to: Option<&str>,
) -> Response {
    let _ = user_id;

    if let Some(ref methods) = realm.config().allowed_auth_methods {
        if !methods.iter().any(|m| m == "passkey") {
            tracing::warn!(realm = %realm.id(), "passkey-login: blocked by realm policy");
            return (StatusCode::FORBIDDEN, "Authentication method not permitted").into_response();
        }
    }

    let params = CompleteAuthenticationParams {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle: user_handle_bytes.map(Vec::as_slice),
        origin,
    };

    let guard_ip = guard_ip_of(session_ctx);
    let auth_result = match state
        .identity
        .complete_webauthn_authentication(realm.id(), params)
        .await
    {
        Ok(r) => {
            state.abuse_guards.record_login_success(guard_ip);
            r
        }
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login-complete: authentication failed");
            state.abuse_guards.record_login_failure(guard_ip);
            return (StatusCode::UNAUTHORIZED, "Authentication failed").into_response();
        }
    };

    let user_verified = auth_result.user_verified();

    let user = auth_result.user_id();
    if let Some(response) =
        passkey_second_factor_gate(state, realm, user, user_verified, secure, return_to).await
    {
        return response;
    }

    let mfa_proof = if user_verified {
        crate::identity::MfaProof::ProvedWebAuthn
    } else {
        crate::identity::MfaProof::PasskeyPossession
    };

    let now = state.clock.now();
    let mut session_ctx = session_ctx.clone();
    session_ctx.mfa_proof = mfa_proof;
    session_ctx.sign_in = crate::identity::SignInMethod::Passkey;
    if let Some(ra) = super::required_action::required_action_check_browser(
        state,
        realm.id(),
        auth_result.user_id(),
        return_to,
        &session_ctx,
        super::auth::FirstFactor::Passkey,
        headers,
        now,
    )
    .await
    {
        state.set_current_realm(realm.id().clone());
        return super::second_factor::redirect_as_json(&ra);
    }

    revoke_prior_session_cookie(&state.identity, headers, &state.cookie_secret).await;

    match state
        .identity
        .create_session(realm.id(), auth_result.user_id(), &session_ctx)
        .await
    {
        Ok(session) => {
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(&state.cookie_secret, realm.id(), session.id(), secure);

            state.set_current_realm(realm.id().clone());

            let mut response = axum::Json(serde_json::json!({
                "redirect": return_to.unwrap_or("/ui"),
            }))
            .into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, realm.id()).await,
                    secure,
                ),
            );
            response
        }
        Err(IdentityError::UserNotVerified) => axum::Json(serde_json::json!({
            "error": "Email not verified. Check your inbox for the verification link."
        }))
        .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "passkey-login: create_session failed");
            (StatusCode::UNAUTHORIZED, "Authentication failed").into_response()
        }
    }
}
