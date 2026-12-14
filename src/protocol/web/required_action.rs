mod passkey;

use passkey::render_enroll_passkey_page;
pub use passkey::{passkey_begin, passkey_complete, PasskeyRegistrationBody};

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{AuditAction, CreateAuditEvent};
use crate::core::{ClientId, FormSecret, RealmId, Timestamp, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token::{self, OidcParams};
use crate::identity::RequiredAction;
use crate::identity::{
    CleartextPassword, MfaProof, SessionContext, SignInMethod, UpdateUserRequest,
};
use crate::protocol::client_info::PeerAddr;
use crate::protocol::web::auth::{issue_auth_cookies, FirstFactor, IssuedCookies};

use super::authorize_gate::{refuse_if_silent, run_authorize_gates, AuthorizeParams, Gate};
use super::handlers::append_cookie;
use super::handlers_common;
use super::templates::render;
use super::WebState;

#[derive(Template)]
#[template(path = "ui/required_action/update_password.html")]
struct UpdatePasswordPageTemplate {
    error: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePasswordForm {
    #[serde(default)]
    pub current_password: FormSecret,
    #[serde(default)]
    pub new_password: FormSecret,
    #[serde(default)]
    pub confirm_password: FormSecret,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub(super) async fn required_action_intercept(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    params: &AuthorizeParams,
    secure: bool,
    now: Timestamp,
) -> Option<Response> {
    let client_id = params.client_id.as_uuid().to_string();
    let mut actions = match pending_required_actions(state, realm, user_id, Some(&client_id)).await
    {
        Ok(Some(actions)) => actions,
        Ok(None) => return None,
        Err(resp) => return Some(resp),
    };
    if actions.is_empty() {
        return None;
    }
    if let Some(refusal) = refuse_if_silent(
        state,
        realm,
        user_id,
        params,
        "interaction_required",
        "user interaction required",
    )
    .await
    {
        return Some(refusal);
    }

    actions.sort_by_key(|a| a.priority());
    let first = actions[0];

    let token = match state
        .identity
        .generate_ra_token(realm, user_id, actions, params.to_oidc_params(), None, now)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "required_action_intercept: generate_ra_token failed");
            return Some(handlers_common::server_error());
        }
    };

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", first.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    Some(response)
}

async fn pending_required_actions(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id: Option<&str>,
) -> Result<Option<Vec<RequiredAction>>, Response> {
    let user = match state.identity.get_user(realm, user_id) {
        Ok(Some(u)) if u.status() == crate::identity::UserStatus::Active => u,
        Ok(_) => return Ok(None),
        Err(e) => {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "required actions: user lookup failed; refusing"
            );
            return Err(handlers_common::server_error());
        }
    };
    let realm_config = match state.identity.get_realm(realm).await {
        Ok(r) => r.map(|r| r.config().clone()),
        Err(e) => {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "required actions: realm lookup failed; refusing"
            );
            return Err(handlers_common::server_error());
        }
    };

    let mut actions: Vec<RequiredAction> = user.required_actions().to_vec();
    inject_enroll_email_otp_if_needed(
        state,
        realm,
        user_id,
        &user,
        realm_config.as_ref(),
        &mut actions,
    )
    .await;
    inject_enroll_mfa_if_needed(
        state,
        realm,
        user_id,
        realm_config.as_ref(),
        client_id,
        &mut actions,
    )
    .await
    .map_err(|()| handlers_common::server_error())?;
    Ok(Some(actions))
}

#[allow(clippy::too_many_arguments)]
pub async fn required_action_check_browser(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    ctx: &SessionContext,
    first_factor: FirstFactor,
    headers: &HeaderMap,
    now: Timestamp,
) -> Option<Response> {
    let inbox_first_factor = !first_factor.allows_email_otp();
    let mut actions = match pending_required_actions(state, realm, user_id, None).await {
        Ok(Some(actions)) => actions,
        Ok(None) => return None,
        Err(resp) => return Some(resp),
    };

    if actions.is_empty() {
        return None;
    }

    let secure = state.is_secure_request(headers);
    if let Err(e) = state
        .identity
        .check_realm_network_policy(realm, ctx.ip_address.as_deref())
        .await
    {
        tracing::info!(
            error = %e,
            realm_id = %realm.as_uuid(),
            "required actions: the realm's network policy refuses this login"
        );
        return Some(forbidden_page());
    }
    let mfa_proof = ctx.mfa_proof;
    let realm_config = match state.identity.get_realm(realm).await {
        Ok(r) => r.map(|r| r.config().clone()),
        Err(e) => {
            tracing::warn!(error = %e, "required_action_check_browser: realm lookup failed");
            return Some(handlers_common::server_error());
        }
    };
    if let Some(config) = realm_config.as_ref() {
        let reachable = best_reachable_proof(mfa_proof, &actions, config);
        let Ok(mfa_required) = mfa_requirement_for(state, realm, user_id, None).await else {
            return Some(handlers_common::server_error());
        };
        if !realm_policy_admits(config, mfa_required, reachable) {
            tracing::info!(
                realm_id = %realm.as_uuid(),
                "required actions: this login cannot meet the realm's second-factor policy; \
                 not starting the flow"
            );
            return Some(owed_factor_or_refusal(state, realm, user_id, return_to, secure).await);
        }
    }

    actions.sort_by_key(|a| a.priority());
    let first = actions[0];

    let token = match state
        .identity
        .generate_browser_ra_token(
            realm,
            user_id,
            actions,
            return_to.map(str::to_string),
            mfa_proof,
            inbox_first_factor,
            ctx.sign_in,
            None,
            now,
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "required_action_check_browser: generate_browser_ra_token failed");
            return Some(handlers_common::server_error());
        }
    };

    super::auth::revoke_prior_session_cookie(&state.identity, headers, &state.cookie_secret).await;

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", first.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    Some(response)
}

fn best_reachable_proof(
    proof: MfaProof,
    actions: &[RequiredAction],
    config: &crate::identity::RealmConfig,
) -> MfaProof {
    let offers_passkeys = config
        .mfa_methods
        .as_ref()
        .is_none_or(|m| m.iter().any(|x| x == "webauthn"));
    if offers_passkeys && actions.contains(&RequiredAction::EnrollMfa) {
        return MfaProof::ProvedWebAuthn;
    }
    if actions.contains(&RequiredAction::EnrollMfa)
        && matches!(proof, MfaProof::None | MfaProof::EmailOtp)
    {
        return MfaProof::Proved;
    }
    if actions.contains(&RequiredAction::EnrollEmailOtp) && proof == MfaProof::None {
        return MfaProof::EmailOtp;
    }
    proof
}

fn realm_policy_admits(
    config: &crate::identity::RealmConfig,
    mfa_required: bool,
    proof: MfaProof,
) -> bool {
    let mfa_ok = !mfa_required || proof.satisfies_mfa_required();
    let webauthn_ok =
        !config.webauthn_required.unwrap_or(false) || proof.satisfies_webauthn_required();
    mfa_ok && webauthn_ok
}

async fn owed_factor_or_refusal(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    return_to: Option<&str>,
    secure: bool,
) -> Response {
    let (Ok(Some(realm_record)), Ok(Some(user))) = (
        state.identity.get_realm(realm).await,
        state.identity.get_user(realm, user_id),
    ) else {
        return handlers_common::server_error();
    };
    let first = super::auth::FirstFactor::Inbox;
    match super::second_factor::second_factor_step(state, &realm_record, &user, first).await {
        Ok(Some(step @ super::second_factor::SecondFactorStep::Passkey)) => {
            super::second_factor::redirect_to_second_factor(
                state, realm, user_id, step, first, return_to, secure,
            )
        }
        Ok(_) => forbidden_page(),
        Err(e) => {
            tracing::warn!(error = %e, "required actions: second-factor lookup failed");
            handlers_common::server_error()
        }
    }
}

pub(super) fn client_context(
    state: &WebState,
    headers: &HeaderMap,
    peer_addr: std::net::SocketAddr,
) -> SessionContext {
    crate::protocol::client_info::build_session_context(headers, peer_addr, &state.trusted_proxies)
}

fn forbidden_page() -> Response {
    let mut page = handlers_common::ForbiddenTemplate::new(None);
    page.chrome = false;
    super::templates::render_status(&page, StatusCode::FORBIDDEN)
}

pub async fn resume_browser_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_sub: &str,
    return_to: Option<String>,
    mfa_proof: MfaProof,
    sign_in: SignInMethod,
    client: &SessionContext,
    secure: bool,
) -> Response {
    let clear_cookie = ra_token::clear_ra_session_cookie(secure);

    let Ok(user_uuid) = uuid::Uuid::parse_str(user_sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let ctx = SessionContext {
        mfa_proof,
        sign_in,
        ..client.clone()
    };
    let session = match state.identity.create_session(realm, &user_id, &ctx).await {
        Ok(s) => s,
        Err(IdentityError::MfaRequired) => {
            let mut response =
                owed_factor_or_refusal(state, realm, &user_id, return_to.as_deref(), secure).await;
            append_cookie(&mut response, &clear_cookie);
            return response;
        }
        Err(e) => {
            tracing::warn!(error = %e, "resume_browser_flow: create_session failed");
            return handlers_common::server_error();
        }
    };

    let IssuedCookies {
        session_cookie,
        csrf_cookie,
    } = issue_auth_cookies(&state.cookie_secret, realm, session.id(), secure);

    let last_realm_cookie = super::auth::last_realm_cookie(
        &super::auth::last_realm_value(&state.identity, realm).await,
        secure,
    );

    let location = return_to
        .as_deref()
        .and_then(super::auth::sanitize_return_to)
        .unwrap_or_else(|| "/ui".to_string());

    let mut response = Redirect::to(&location).into_response();
    append_cookie(&mut response, &clear_cookie);
    append_cookie(&mut response, &session_cookie);
    append_cookie(&mut response, &csrf_cookie);
    append_cookie(&mut response, &last_realm_cookie);
    response
}

pub async fn resume_oidc_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_sub: &str,
    oidc_params: OidcParams,
    client: &SessionContext,
    secure: bool,
) -> Response {
    let clear_cookie = ra_token::clear_ra_session_cookie(secure);

    let Ok(user_uuid) = uuid::Uuid::parse_str(user_sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let Some(params) = AuthorizeParams::from_oidc_params(&oidc_params) else {
        tracing::warn!("resume_oidc_flow: RA session carries unparseable OIDC params");
        return handlers_common::server_error();
    };

    let new_session_cookies = if oidc_params.browser_session_revoked {
        let ctx = SessionContext {
            mfa_proof: oidc_params.mfa_proof,
            sign_in: oidc_params.sign_in,
            ..client.clone()
        };
        match state.identity.create_session(realm, &user_id, &ctx).await {
            Ok(session) => Some(issue_auth_cookies(
                &state.cookie_secret,
                realm,
                session.id(),
                secure,
            )),
            Err(e) => {
                tracing::warn!(error = %e, "resume_oidc_flow: create_session failed");
                let mut response = handlers_common::server_error();
                append_cookie(&mut response, &clear_cookie);
                return response;
            }
        }
    } else {
        None
    };

    let mut response = run_authorize_gates(
        state,
        realm,
        &user_id,
        &params,
        Gate::Consent,
        params.amr_values(),
        secure,
        state.clock.now(),
    )
    .await;
    append_cookie(&mut response, &clear_cookie);
    if let Some(IssuedCookies {
        session_cookie,
        csrf_cookie,
    }) = new_session_cookies
    {
        append_cookie(&mut response, &session_cookie);
        append_cookie(&mut response, &csrf_cookie);
    }
    response
}

#[allow(clippy::too_many_arguments)]
pub async fn next_required_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_sub: &str,
    mut remaining: Vec<RequiredAction>,
    oidc_params: Option<OidcParams>,
    browser_return_to: Option<String>,
    mfa_proof: MfaProof,
    inbox_first_factor: bool,
    sign_in: SignInMethod,
    flow: &str,
    secure: bool,
    now: Timestamp,
) -> Response {
    remaining.sort_by_key(|a| a.priority());
    let next = remaining[0];

    let Ok(user_uuid) = uuid::Uuid::parse_str(user_sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let token = if let Some(oidc) = oidc_params {
        match state
            .identity
            .generate_ra_token(realm, &user_id, remaining, oidc, Some(flow), now)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "next_required_action: generate_ra_token failed");
                return handlers_common::server_error();
            }
        }
    } else {
        match state
            .identity
            .generate_browser_ra_token(
                realm,
                &user_id,
                remaining,
                browser_return_to,
                mfa_proof,
                inbox_first_factor,
                sign_in,
                Some(flow),
                now,
            )
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "next_required_action: generate_browser_ra_token failed");
                return handlers_common::server_error();
            }
        }
    };

    let cookie = ra_token::ra_session_cookie(&token, secure);
    let path = format!("/required-action/{}", next.as_path_segment());
    let mut response = Redirect::to(&path).into_response();
    append_cookie(&mut response, &cookie);
    response
}

async fn inject_enroll_email_otp_if_needed(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    user: &crate::identity::User,
    realm_config: Option<&crate::identity::RealmConfig>,
    actions: &mut Vec<RequiredAction>,
) {
    if user.email_otp_enabled() {
        return;
    }
    if actions.contains(&RequiredAction::EnrollEmailOtp) {
        return;
    }
    let email_otp_required = realm_config
        .and_then(|c| c.mfa_methods.as_ref())
        .is_some_and(|methods| methods.iter().any(|m| m == "email_otp"));

    if !email_otp_required {
        return;
    }

    actions.push(RequiredAction::EnrollEmailOtp);

    let mut persisted = user.required_actions().to_vec();
    if !persisted.contains(&RequiredAction::EnrollEmailOtp) {
        persisted.push(RequiredAction::EnrollEmailOtp);
        if let Err(e) = state
            .identity
            .update_user(
                realm,
                user_id,
                &UpdateUserRequest {
                    required_actions: Some(persisted),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "inject_enroll_email_otp_if_needed: failed to persist ENROLL_EMAIL_OTP"
            );
        }
    }
}

const fn enroll_mfa_needed(realm_requires_passkey: bool, has_passkeys: bool) -> bool {
    realm_requires_passkey && !has_passkeys
}

async fn inject_enroll_mfa_if_needed(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    realm_config: Option<&crate::identity::RealmConfig>,
    client_id_str: Option<&str>,
    actions: &mut Vec<RequiredAction>,
) -> Result<(), ()> {
    if actions.contains(&RequiredAction::EnrollMfa) {
        return Ok(());
    }
    let refuse = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(
            error = %e,
            realm_id = %realm.as_uuid(),
            lookup = what,
            "required actions: MFA-requirement lookup failed; refusing"
        );
    };

    let has_totp = state
        .identity
        .mfa_enabled(realm, user_id)
        .await
        .map_err(|e| refuse("totp", &e))?;
    let has_passkeys = !state
        .identity
        .list_webauthn_credentials(realm, user_id)
        .await
        .map_err(|e| refuse("passkeys", &e))?
        .is_empty();

    let realm_requires_passkey = realm_config
        .and_then(|c| c.webauthn_required)
        .unwrap_or(false);
    if enroll_mfa_needed(realm_requires_passkey, has_passkeys) {
        actions.push(RequiredAction::EnrollMfa);
        return Ok(());
    }

    if has_totp || has_passkeys {
        return Ok(());
    }

    if mfa_requirement_for(state, realm, user_id, client_id_str).await? {
        actions.push(RequiredAction::EnrollMfa);
    }
    Ok(())
}

pub(super) async fn mfa_requirement_for(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    client_id_str: Option<&str>,
) -> Result<bool, ()> {
    let client_id = client_id_str
        .and_then(|cid| uuid::Uuid::parse_str(cid).ok())
        .map(ClientId::new);
    state
        .identity
        .effective_mfa_requirement(realm, user_id, client_id.as_ref())
        .await
        .map_err(|e| {
            tracing::warn!(
                error = %e,
                realm_id = %realm.as_uuid(),
                "MFA-requirement lookup failed; refusing"
            );
        })
}

#[derive(Template)]
#[template(path = "ui/required_action/verify_email.html")]
struct VerifyEmailPageTemplate {
    user_email: Option<String>,
    chrome: bool,
    active: &'static str,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/required_action/verify_email_expired.html")]
struct VerifyEmailExpiredTemplate {
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[allow(clippy::too_many_lines)]
pub async fn verify_email_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(token) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state.identity.validate_ra_token(&realm, &token, now).await {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return Redirect::to("/").into_response();
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let secure = state.is_secure_request(&headers);

    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };

    if user.email_verified() {
        if let Err(e) = state
            .identity
            .update_user(
                &realm,
                &user_id,
                &UpdateUserRequest {
                    required_actions: Some(
                        user.required_actions()
                            .iter()
                            .filter(|&&a| a != RequiredAction::VerifyEmail)
                            .copied()
                            .collect(),
                    ),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "verify_email_page: auto-clear failed to update required_actions"
            );
        }

        if let Err(e) = state.audit.append(&CreateAuditEvent {
            realm_id: realm.clone(),
            actor: user_id.as_uuid().to_string(),
            action: AuditAction::RequiredActionAutoCleared,
            resource_type: "user".to_string(),
            resource_id: user_id.as_uuid().to_string(),
            metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
                "action_type": "VERIFY_EMAIL",
                "reason": "email_already_verified"
            }))),
        }) {
            tracing::warn!(error = %e, "verify_email_page: auto-clear audit append failed");
        }

        return advance_flow(
            &state,
            &realm,
            claims,
            RequiredAction::VerifyEmail,
            &client_context(&state, &headers, peer_addr),
            secure,
            now,
        )
        .await;
    }

    match state
        .identity
        .issue_email_verification_token(&realm, &user_id)
        .await
    {
        Ok(verify_token) => {
            if let Some(email_svc) = state.email.as_ref() {
                let base = state
                    .config
                    .as_ref()
                    .and_then(|c| c.onboarding.base_url.as_deref())
                    .unwrap_or("http://localhost")
                    .trim_end_matches('/');
                let verify_url = format!(
                    "{base}/required-action/VERIFY_EMAIL/confirm?token={}",
                    percent_encode_string(&verify_token)
                );
                if let Err(e) =
                    email_svc.send_verification_email(user.email(), &verify_url, None, None, None)
                {
                    tracing::warn!(
                        error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                        "verify_email_page: failed to send verification email"
                    );
                }
            } else {
                tracing::warn!("verify_email_page: no email transport configured");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "verify_email_page: issue_email_verification_token failed");
        }
    }

    let tmpl = VerifyEmailPageTemplate {
        user_email: Some(user.email().to_string()),
        chrome: false,
        active: "",
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: None,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

pub async fn verify_email_confirm(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(token) = super::link_token::read(&headers) else {
        return render_verify_email_expired(&state);
    };
    super::handlers::render_link_confirm(
        &state,
        &headers,
        &token,
        super::handlers::LinkConfirmCopy {
            heading: "Confirm your email address",
            message: "Confirm that this address is yours to continue signing in.",
            button_label: "Verify email",
        },
        "/required-action/VERIFY_EMAIL/confirm".to_string(),
        state.realm_theme_url(),
        false,
    )
}

#[allow(clippy::too_many_lines)]
pub async fn verify_email_confirm_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<super::handlers::LinkConfirmForm>,
) -> Response {
    let Some(ra_cookie) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&ra_cookie) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state
        .identity
        .validate_ra_token(&realm, &ra_cookie, now)
        .await
    {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return Redirect::to("/").into_response();
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let secure = state.is_secure_request(&headers);

    let Some(verify_token) =
        super::link_token::confirmed_token(&state, &headers, &form.link_binding, "", false)
    else {
        return render_verify_email_expired(&state);
    };

    super::link_token::mark_spent(
        match state
            .identity
            .verify_email_token(&realm, &verify_token)
            .await
        {
            Ok(verified_user_id) => {
                if verified_user_id != user_id {
                    return handlers_common::bad_request(
                        "Verification token does not match session",
                    );
                }
                if let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) {
                    let updated: Vec<RequiredAction> = user
                        .required_actions()
                        .iter()
                        .filter(|&&a| a != RequiredAction::VerifyEmail)
                        .copied()
                        .collect();
                    if let Err(e) = state
                        .identity
                        .update_user(
                            &realm,
                            &user_id,
                            &UpdateUserRequest {
                                required_actions: Some(updated),
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        tracing::warn!(
                            error = %e,
                            "verify_email_confirm: failed to clear VERIFY_EMAIL from user record"
                        );
                    }
                }

                if let Err(e) = state.audit.append(&CreateAuditEvent {
                    realm_id: realm.clone(),
                    actor: user_id.as_uuid().to_string(),
                    action: AuditAction::RequiredActionCompleted,
                    resource_type: "user".to_string(),
                    resource_id: user_id.as_uuid().to_string(),
                    metadata: Some(crate::audit::AuditMetadata::of(
                        &serde_json::json!({ "action_type": "VERIFY_EMAIL" }),
                    )),
                }) {
                    tracing::warn!(error = %e, "verify_email_confirm: audit append failed");
                }

                advance_flow(
                    &state,
                    &realm,
                    claims,
                    RequiredAction::VerifyEmail,
                    &client_context(&state, &headers, peer_addr),
                    secure,
                    now,
                )
                .await
            }
            Err(IdentityError::VerificationTokenInvalid) => render_verify_email_expired(&state),
            Err(e) => {
                tracing::warn!(error = %e, "verify_email_confirm: unexpected error");
                handlers_common::server_error()
            }
        },
    )
}

#[allow(clippy::needless_pass_by_value)]
async fn advance_flow(
    state: &Arc<WebState>,
    realm: &RealmId,
    claims: ra_token::RaClaims,
    done: RequiredAction,
    client: &SessionContext,
    secure: bool,
    now: Timestamp,
) -> Response {
    let remaining: Vec<RequiredAction> = claims
        .pending_actions
        .iter()
        .copied()
        .filter(|a| *a != done)
        .collect();
    if !remaining.is_empty() {
        return next_required_action(
            state,
            realm,
            &claims.sub,
            remaining,
            claims.oidc_params,
            claims.browser_return_to,
            claims.mfa_proof,
            claims.inbox_first_factor,
            claims.sign_in,
            &claims.flow,
            secure,
            now,
        )
        .await;
    }
    if let Err(e) = state
        .identity
        .consume_required_action_flow(realm, &claims)
        .await
    {
        tracing::info!(error = %e, "required actions: this flow has already ended");
        let mut response = forbidden_page();
        append_cookie(&mut response, &ra_token::clear_ra_session_cookie(secure));
        return response;
    }
    if claims.browser_return_to.is_some() {
        resume_browser_flow(
            state,
            realm,
            &claims.sub,
            claims.browser_return_to,
            claims.mfa_proof,
            claims.sign_in,
            client,
            secure,
        )
        .await
    } else if let Some(oidc_params) = claims.oidc_params {
        resume_oidc_flow(state, realm, &claims.sub, oidc_params, client, secure).await
    } else {
        resume_browser_flow(
            state,
            realm,
            &claims.sub,
            None,
            claims.mfa_proof,
            claims.sign_in,
            client,
            secure,
        )
        .await
    }
}

async fn clear_persisted_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    action: RequiredAction,
) {
    let Ok(Some(user)) = state.identity.get_user(realm, user_id) else {
        tracing::warn!("clear_persisted_action: user lookup failed");
        return;
    };
    if !user.required_actions().contains(&action) {
        return;
    }
    let remaining: Vec<RequiredAction> = user
        .required_actions()
        .iter()
        .copied()
        .filter(|a| *a != action)
        .collect();
    if let Err(e) = state
        .identity
        .update_user(
            realm,
            user_id,
            &UpdateUserRequest {
                required_actions: Some(remaining),
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(error = %e, "clear_persisted_action: update_user failed");
    }
}

#[allow(clippy::too_many_arguments)]
async fn skip_satisfied_action(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: ra_token::RaClaims,
    action: RequiredAction,
    reason: &'static str,
    client: &SessionContext,
    secure: bool,
    now: Timestamp,
) -> Response {
    clear_persisted_action(state, realm, user_id, action).await;
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionAutoCleared,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(&serde_json::json!({
            "action_type": crate::protocol::convert::identity::required_action_to_wire(action),
            "reason": reason,
        }))),
    }) {
        tracing::warn!(error = %e, "skip_satisfied_action: audit append failed");
    }
    advance_flow(state, realm, claims, action, client, secure, now).await
}

fn render_verify_email_expired(state: &Arc<WebState>) -> Response {
    let tmpl = VerifyEmailExpiredTemplate {
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: None,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

fn percent_encode_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    percent_encode_into(value, &mut out);
    out
}

pub async fn update_password_page(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    if read_ra_cookie(&headers).is_none() {
        return handlers_common::bad_request("No active required-action session");
    }
    render_update_password_form(&state, None, ra_form_token(&state, &headers))
}

#[allow(clippy::too_many_lines)]
pub async fn update_password_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<UpdatePasswordForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return update_password_csrf_failure(&state, &headers);
    }
    let secure = state.is_secure_request(&headers);

    let Some(token) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state.identity.validate_ra_token(&realm, &token, now).await {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return Redirect::to("/").into_response();
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let csrf_echo = ra_form_token(&state, &headers);

    if *form.new_password != *form.confirm_password {
        return render_update_password_form(
            &state,
            Some("New password and confirmation do not match."),
            csrf_echo,
        );
    }

    let current = CleartextPassword::new(form.current_password.as_bytes().to_vec());
    let new_pw = CleartextPassword::new(form.new_password.as_bytes().to_vec());
    let identity = state.identity.clone();
    let realm_for_kdf = realm.clone();
    let user_for_kdf = user_id.clone();
    let ra_session_token = token.clone();
    let ra_expires_at = Timestamp::from_micros(claims.exp.saturating_mul(1_000_000));
    let change_result = match crate::identity::gate()
        .admitted(identity.complete_required_password_update(
            &realm_for_kdf,
            &user_for_kdf,
            &ra_session_token,
            ra_expires_at,
            current,
            new_pw,
        ))
        .await
    {
        Ok(r) => r,
        Err(crate::identity::KdfGateError::Overloaded { retry_after }) => {
            return super::handlers::kdf_shed_html_response(
                &state,
                &headers,
                retry_after,
                None,
                None,
                None,
            );
        }
        Err(crate::identity::KdfGateError::Join(e)) => {
            tracing::warn!(error = %e, "update_password_submit: KDF task panicked");
            return render_update_password_form(
                &state,
                Some("Unable to update password. Please try again."),
                csrf_echo,
            );
        }
    };

    match change_result {
        Ok(()) => {}
        Err(IdentityError::InvalidToken) => {
            return handlers_common::bad_request(
                "This required-action session was already used. Sign in again.",
            );
        }
        Err(IdentityError::InvalidCredential { .. }) => {
            return render_update_password_form(
                &state,
                Some("Current password is incorrect."),
                csrf_echo,
            );
        }
        Err(IdentityError::InvalidInput { reason }) => {
            return render_update_password_form(&state, Some(&reason), csrf_echo);
        }
        Err(IdentityError::PasswordReused) => {
            return render_update_password_form(
                &state,
                Some("That password was used recently — choose a different one."),
                csrf_echo,
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "update_password_submit: change_password failed");
            return render_update_password_form(
                &state,
                Some("Unable to update password. Please try again."),
                csrf_echo,
            );
        }
    }

    if let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) {
        let updated_actions: Vec<RequiredAction> = user
            .required_actions()
            .iter()
            .filter(|&&a| a != RequiredAction::UpdatePassword)
            .copied()
            .collect();
        if let Err(e) = state
            .identity
            .update_user(
                &realm,
                &user_id,
                &UpdateUserRequest {
                    required_actions: Some(updated_actions),
                    ..Default::default()
                },
            )
            .await
        {
            tracing::warn!(
                error = %e,
                "update_password_submit: failed to clear UPDATE_PASSWORD from user record"
            );
        }
    }

    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "UPDATE_PASSWORD" }),
        )),
    }) {
        tracing::warn!(error = %e, "update_password_submit: audit append failed");
    }

    let mut claims = claims;
    if let Some(oidc) = claims.oidc_params.as_mut() {
        oidc.browser_session_revoked = true;
    }

    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::UpdatePassword,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await
}

fn update_password_template(
    state: &Arc<WebState>,
    error: Option<&str>,
    csrf: Option<String>,
) -> UpdatePasswordPageTemplate {
    UpdatePasswordPageTemplate {
        error: error.map(str::to_string),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf,
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    }
}

fn render_update_password_form(
    state: &Arc<WebState>,
    error: Option<&str>,
    csrf: Option<String>,
) -> Response {
    render(&update_password_template(state, error, csrf))
}

fn update_password_csrf_failure(state: &Arc<WebState>, headers: &HeaderMap) -> Response {
    let tmpl = update_password_template(
        state,
        Some("Your session expired. Please try again."),
        ra_form_token(state, headers),
    );
    super::templates::render_status(&tmpl, StatusCode::FORBIDDEN)
}

async fn validated_ra_session(
    state: &Arc<WebState>,
    headers: &HeaderMap,
) -> Result<(RealmId, ra_token::RaClaims), Response> {
    let Some(token) = read_ra_cookie(headers) else {
        return Err(handlers_common::bad_request(
            "No active required-action session",
        ));
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return Err(handlers_common::bad_request("Malformed RA session token"));
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return Err(handlers_common::bad_request(
            "Malformed realm in RA session token",
        ));
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    match state.identity.validate_ra_token(&realm, &token, now).await {
        Ok(claims) => Ok((realm, claims)),
        Err(ra_token::RaTokenError::Expired) => Err(Redirect::to("/").into_response()),
        Err(_) => Err(handlers_common::bad_request(
            "Invalid required-action session token",
        )),
    }
}

const RA_FORM_PURPOSE: &str = "hearth-ra-form";

fn ra_form_token(state: &WebState, headers: &HeaderMap) -> Option<String> {
    read_ra_cookie(headers).map(|token| ra_form_token_for(&state.cookie_secret, &token))
}

#[must_use]
pub fn ra_form_token_for(secret: &super::auth::CookieSecret, ra_session_token: &str) -> String {
    super::link_token::keyed_binding(secret, RA_FORM_PURPOSE, ra_session_token)
}

fn ra_form_ok(state: &WebState, headers: &HeaderMap, submitted: &str) -> bool {
    ra_form_token(state, headers)
        .is_some_and(|expected| crate::core::ct_eq_secret_str(&expected, submitted))
}

fn ra_form_refused() -> Response {
    (
        StatusCode::FORBIDDEN,
        "This form has expired. Go back, reload the page and try again.",
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RaFormToken {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

fn read_ra_cookie(headers: &HeaderMap) -> Option<String> {
    super::auth::cookie_value_from_headers(headers, ra_token::RA_SESSION_COOKIE).map(str::to_string)
}

fn percent_encode_into(value: &str, out: &mut String) {
    use std::fmt::Write as _;
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
}

#[derive(Template)]
#[template(path = "ui/required_action/enroll_email_otp.html")]
struct EnrollEmailOtpPageTemplate {
    masked_email: String,
    error: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Template)]
#[template(path = "ui/required_action/enroll_email_otp_verify.html")]
struct EnrollEmailOtpVerifyTemplate {
    masked_email: String,
    nonce: Option<String>,
    error: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EnrollEmailOtpVerifyForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub code: String,
}

pub async fn enroll_email_otp_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(token) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    let Ok(claims) = state.identity.validate_ra_token(&realm, &token, now).await else {
        return Redirect::to("/").into_response();
    };
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let user = match state.identity.get_user(&realm, &user_id) {
        Ok(Some(user)) => user,
        _ => return handlers_common::server_error(),
    };
    if user.email_otp_enabled() {
        let secure = state.is_secure_request(&headers);
        return skip_satisfied_action(
            &state,
            &realm,
            &user_id,
            claims,
            RequiredAction::EnrollEmailOtp,
            "email_otp_already_enabled",
            &client_context(&state, &headers, peer_addr),
            secure,
            now,
        )
        .await;
    }
    render_enroll_email_otp_page(&state, &headers, user.email(), None)
}

pub async fn enroll_email_otp_send(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
    Form(form): Form<RaFormToken>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let Some(token) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    let Ok(claims) = state.identity.validate_ra_token(&realm, &token, now).await else {
        return Redirect::to("/").into_response();
    };
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let email = match state.identity.get_user(&realm, &user_id) {
        Ok(Some(u)) => u.email().to_string(),
        _ => {
            return handlers_common::server_error();
        }
    };

    let Some(email_service) = state.email.as_ref() else {
        tracing::warn!("enroll_email_otp_send: email transport not configured");
        return render_enroll_email_otp_page(
            &state,
            &headers,
            &email,
            Some("Email delivery is not configured. Contact your administrator."),
        );
    };

    let hmac_key = email_otp_hmac_key_bytes(&state);
    let now_ts = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();

    match state
        .identity
        .issue_email_otp(&realm, &email, &hmac_key, email_service, None, now_ts)
        .await
    {
        Ok(nonce) => render_enroll_email_otp_verify(&state, &headers, &email, Some(&nonce), None),
        Err(e) => {
            tracing::warn!(
                error = %crate::protocol::redact::sanitize_log_text(&e.to_string()),
                "enroll_email_otp_send: issue_email_otp failed"
            );
            render_enroll_email_otp_page(
                &state,
                &headers,
                &email,
                Some("Failed to send verification code. Please try again."),
            )
        }
    }
}

#[allow(clippy::too_many_lines)]
pub async fn enroll_email_otp_verify_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<EnrollEmailOtpVerifyForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let Some(token) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };
    let Some(realm_str) = ra_token::extract_realm_unchecked(&token) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);
    let now = state.clock.now();
    let claims = match state.identity.validate_ra_token(&realm, &token, now).await {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return Redirect::to("/").into_response();
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };
    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let secure = state.is_secure_request(&headers);

    let email = match state.identity.get_user(&realm, &user_id) {
        Ok(Some(u)) => u.email().to_string(),
        _ => return handlers_common::server_error(),
    };

    if form.nonce.is_empty() || form.code.is_empty() {
        return render_enroll_email_otp_verify(
            &state,
            &headers,
            &email,
            Some(&form.nonce),
            Some("Invalid submission."),
        );
    }

    let hmac_key = email_otp_hmac_key_bytes(&state);
    let now_ts = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();

    match state
        .identity
        .verify_email_otp(&realm, &form.nonce, &email, &form.code, &hmac_key, now_ts)
        .await
    {
        Ok(()) => {}
        Err(_) => {
            return render_enroll_email_otp_verify(
                &state,
                &headers,
                &email,
                Some(&form.nonce),
                Some("That code is incorrect or has expired. Try again or request a new code."),
            );
        }
    }

    let updated_actions: Vec<RequiredAction> = claims
        .pending_actions
        .iter()
        .filter(|&&a| a != RequiredAction::EnrollEmailOtp)
        .copied()
        .collect();

    if let Err(e) = state
        .identity
        .update_user(
            &realm,
            &user_id,
            &UpdateUserRequest {
                email_otp_enabled: Some(true),
                required_actions: Some(updated_actions.clone()),
                ..Default::default()
            },
        )
        .await
    {
        tracing::warn!(error = %e, "enroll_email_otp_verify_submit: update_user failed");
        return handlers_common::server_error();
    }

    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "ENROLL_EMAIL_OTP" }),
        )),
    }) {
        tracing::warn!(error = %e, "enroll_email_otp_verify_submit: audit append failed");
    }

    let mut claims = claims;
    claims.record_enrolled_email_otp();
    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::EnrollEmailOtp,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await
}

fn render_enroll_email_otp_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    email: &str,
    error: Option<&str>,
) -> Response {
    let tmpl = EnrollEmailOtpPageTemplate {
        masked_email: crate::identity::email::mask_email_address(email),
        error: error.map(str::to_string),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

fn render_enroll_email_otp_verify(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    email: &str,
    nonce: Option<&str>,
    error: Option<&str>,
) -> Response {
    let tmpl = EnrollEmailOtpVerifyTemplate {
        masked_email: crate::identity::email::mask_email_address(email),
        nonce: nonce.map(str::to_string),
        error: error.map(str::to_string),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    render(&tmpl)
}

pub(super) fn email_otp_hmac_key_bytes(state: &Arc<WebState>) -> Vec<u8> {
    derive_email_otp_hmac_key(super::auth::cookie_secret_bytes(&state.cookie_secret))
}

const EMAIL_OTP_KEY_LABEL: &[u8] = b"hearth/email-otp-hmac-key/v1";

fn derive_email_otp_hmac_key(cookie_secret: &[u8]) -> Vec<u8> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, cookie_secret);
    ring::hmac::sign(&key, EMAIL_OTP_KEY_LABEL)
        .as_ref()
        .to_vec()
}

#[derive(Template)]
#[template(path = "ui/required_action/enroll_mfa.html")]
struct EnrollMfaPageTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    narrow: bool,
    flash: Option<super::templates::Flash>,
    csrf: Option<String>,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EnrollMfaForm {
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
    #[serde(default)]
    pub code: String,
}

enum EnrollMfaStatus {
    Satisfied,
    NeedsPasskey,
    NeedsTotp,
}

async fn enroll_mfa_status(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
) -> Result<EnrollMfaStatus, ()> {
    let log = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, lookup = what, "enroll_mfa_status: lookup failed");
    };
    let has_totp = state
        .identity
        .mfa_enabled(realm, user_id)
        .await
        .map_err(|e| log("totp", &e))?;
    let has_passkeys = !state
        .identity
        .list_webauthn_credentials(realm, user_id)
        .await
        .map_err(|e| log("passkeys", &e))?
        .is_empty();
    let realm_requires_passkey = state
        .identity
        .get_realm(realm)
        .await
        .map_err(|e| log("realm", &e))?
        .and_then(|r| r.config().webauthn_required)
        .unwrap_or(false);
    Ok(if has_passkeys || (has_totp && !realm_requires_passkey) {
        EnrollMfaStatus::Satisfied
    } else if realm_requires_passkey {
        EnrollMfaStatus::NeedsPasskey
    } else {
        EnrollMfaStatus::NeedsTotp
    })
}

fn passkey_required_page(state: &Arc<WebState>, headers: &HeaderMap) -> Response {
    enroll_mfa_error_page(
        state,
        headers,
        "This sign-in requires a passkey, but this realm does not offer passkey \
         registration. Ask your administrator to enable passkeys for the realm.",
        StatusCode::CONFLICT,
    )
}

async fn realm_offers_passkeys(state: &Arc<WebState>, realm: &RealmId) -> bool {
    match state.identity.get_realm(realm).await {
        Ok(Some(r)) => r
            .config()
            .mfa_methods
            .as_ref()
            .is_none_or(|m| m.iter().any(|x| x == "webauthn")),
        _ => false,
    }
}

fn enroll_mfa_error_page(
    state: &Arc<WebState>,
    headers: &HeaderMap,
    message: &str,
    status: StatusCode,
) -> Response {
    let tmpl = EnrollMfaPageTemplate {
        error: Some(message.to_string()),
        secret_base32: String::new(),
        provisioning_uri: String::new(),
        qr_svg: String::new(),
        recovery_codes: Vec::new(),
        chrome: false,
        active: "",
        user_email: None,
        is_admin: false,
        narrow: true,
        flash: None,
        csrf: ra_form_token(state, headers),
        product_name: state.product_name.clone(),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    };
    super::templates::render_status(&tmpl, status)
}

async fn enroll_mfa_gate(
    state: &Arc<WebState>,
    realm: &RealmId,
    user_id: &UserId,
    claims: ra_token::RaClaims,
    headers: &HeaderMap,
    client: &SessionContext,
    now: Timestamp,
) -> Option<Response> {
    match enroll_mfa_status(state, realm, user_id).await {
        Err(()) => Some(handlers_common::server_error()),
        Ok(EnrollMfaStatus::Satisfied) => Some(
            skip_satisfied_action(
                state,
                realm,
                user_id,
                claims,
                RequiredAction::EnrollMfa,
                "mfa_already_enrolled",
                client,
                state.is_secure_request(headers),
                now,
            )
            .await,
        ),
        Ok(EnrollMfaStatus::NeedsPasskey) => Some(if realm_offers_passkeys(state, realm).await {
            render_enroll_passkey_page(state, headers)
        } else {
            passkey_required_page(state, headers)
        }),
        Ok(EnrollMfaStatus::NeedsTotp) => None,
    }
}

pub async fn enroll_mfa_page(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let Some(token_str) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&token_str) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state
        .identity
        .validate_ra_token(&realm, &token_str, now)
        .await
    {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return handlers_common::bad_request("Required-action session has expired");
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);

    let client = client_context(&state, &headers, peer_addr);
    if let Some(resp) = enroll_mfa_gate(
        &state,
        &realm,
        &user_id,
        claims.clone(),
        &headers,
        &client,
        now,
    )
    .await
    {
        return resp;
    }

    let identity = state.identity.clone();
    let enroll_realm = realm.clone();
    let enroll_user = user_id.clone();
    let enroll_result = identity.enroll_totp(&enroll_realm, &enroll_user).await;

    match enroll_result {
        Ok(enrollment) => {
            let qr_svg = super::account::generate_qr_svg(&enrollment.provisioning_uri);
            let tmpl = EnrollMfaPageTemplate {
                error: None,
                secret_base32: enrollment.secret_base32,
                provisioning_uri: enrollment.provisioning_uri,
                qr_svg,
                recovery_codes: enrollment.recovery_codes.as_slice().to_vec(),
                chrome: false,
                active: "",
                user_email: None,
                is_admin: false,
                narrow: true,
                flash: None,
                csrf: ra_form_token(&state, &headers),
                product_name: state.product_name.clone(),
                logo_url: state.logo_url.clone(),
                realm_theme_url: state.realm_theme_url(),
                inline_theme_css: state.inline_theme_css(),
            };
            super::templates::render(&tmpl)
        }
        Err(IdentityError::MfaAlreadyEnabled) => {
            let secure = state.is_secure_request(&headers);
            skip_satisfied_action(
                &state,
                &realm,
                &user_id,
                claims,
                RequiredAction::EnrollMfa,
                "mfa_already_enrolled",
                &client_context(&state, &headers, peer_addr),
                secure,
                now,
            )
            .await
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_page: enroll_totp failed");
            enroll_mfa_error_page(
                &state,
                &headers,
                "Unable to start MFA enrollment. Please try again.",
                StatusCode::INTERNAL_SERVER_ERROR,
            )
        }
    }
}

#[allow(clippy::too_many_lines)]
pub async fn enroll_mfa_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<EnrollMfaForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let Some(token_str) = read_ra_cookie(&headers) else {
        return handlers_common::bad_request("No active required-action session");
    };

    let Some(realm_str) = ra_token::extract_realm_unchecked(&token_str) else {
        return handlers_common::bad_request("Malformed RA session token");
    };
    let Ok(realm_uuid) = uuid::Uuid::parse_str(&realm_str) else {
        return handlers_common::bad_request("Malformed realm in RA session token");
    };
    let realm = RealmId::new(realm_uuid);

    let now = state.clock.now();
    let claims = match state
        .identity
        .validate_ra_token(&realm, &token_str, now)
        .await
    {
        Ok(c) => c,
        Err(ra_token::RaTokenError::Expired) => {
            return handlers_common::bad_request("Required-action session has expired");
        }
        Err(_) => {
            return handlers_common::bad_request("Invalid required-action session token");
        }
    };

    let Ok(user_uuid) = uuid::Uuid::parse_str(&claims.sub) else {
        return handlers_common::server_error();
    };
    let user_id = UserId::new(user_uuid);
    let realm_clone = realm.clone();
    let user_id_clone = user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();

    let verify_result = identity
        .verify_totp_enrollment(&realm_clone, &user_id_clone, &code)
        .await;

    let render_error = |msg: &str| {
        let tmpl = EnrollMfaPageTemplate {
            error: Some(msg.to_string()),
            secret_base32: String::new(),
            provisioning_uri: String::new(),
            qr_svg: String::new(),
            recovery_codes: Vec::new(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            narrow: true,
            flash: None,
            csrf: ra_form_token(&state, &headers),
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        };
        super::templates::render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY)
    };

    match verify_result {
        Err(IdentityError::InvalidMfaCode) => {
            return render_error("Invalid code. Please re-scan the QR code and try again.");
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/required-action/enroll-mfa").into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "enroll_mfa_submit: verify_totp_enrollment failed");
            return render_error("Unable to verify the code. Please try again.");
        }
        Ok(()) => {}
    }

    clear_persisted_action(&state, &realm, &user_id, RequiredAction::EnrollMfa).await;
    if let Err(e) = state.audit.append(&CreateAuditEvent {
        realm_id: realm.clone(),
        actor: user_id.as_uuid().to_string(),
        action: AuditAction::RequiredActionCompleted,
        resource_type: "user".to_string(),
        resource_id: user_id.as_uuid().to_string(),
        metadata: Some(crate::audit::AuditMetadata::of(
            &serde_json::json!({ "action_type": "ENROLL_MFA" }),
        )),
    }) {
        tracing::warn!(error = %e, "enroll_mfa_submit: audit append failed");
    }
    let mut claims = claims;
    claims.record_enrolled_factor();
    let secure = state.is_secure_request(&headers);
    advance_flow(
        &state,
        &realm,
        claims,
        RequiredAction::EnrollMfa,
        &client_context(&state, &headers, peer_addr),
        secure,
        now,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_redirect_location(base: &str, params: &[(&str, &str)]) -> String {
        use std::fmt::Write as _;
        let mut out = base.to_string();
        let mut first = true;
        for (k, v) in params {
            if v.is_empty() {
                continue;
            }
            out.push(if first { '?' } else { '&' });
            first = false;
            for b in k.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        out.push(b as char);
                    }
                    _ => {
                        let _ = write!(out, "%{b:02X}");
                    }
                }
            }
            out.push('=');
            for b in v.bytes() {
                match b {
                    b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                        out.push(b as char);
                    }
                    _ => {
                        let _ = write!(out, "%{b:02X}");
                    }
                }
            }
        }
        out
    }

    #[test]
    fn webauthn_required_realm_injects_enroll_mfa_when_no_passkey() {
        assert!(
            enroll_mfa_needed(true, false),
            "webauthn_required with no registered passkey must force enrolment"
        );
    }

    #[test]
    fn webauthn_required_realm_is_satisfied_by_a_passkey() {
        assert!(!enroll_mfa_needed(true, true));
    }

    #[test]
    fn webauthn_not_required_never_forces_enrolment_on_its_own() {
        assert!(!enroll_mfa_needed(false, false));
        assert!(!enroll_mfa_needed(false, true));
    }

    #[test]
    fn build_redirect_location_appends_params() {
        let loc = build_redirect_location(
            "https://app/cb",
            &[("code", "abc"), ("state", "xyz"), ("iss", "https://hearth")],
        );
        assert!(loc.starts_with("https://app/cb?code=abc&state=xyz&iss="));
    }

    #[test]
    fn build_redirect_location_skips_empty_values() {
        let loc = build_redirect_location("https://app/cb", &[("code", "abc"), ("state", "")]);
        assert_eq!(loc, "https://app/cb?code=abc");
    }
}

#[cfg(test)]
mod email_otp_key_tests {
    use super::derive_email_otp_hmac_key;

    const OLD_PUBLIC_KEY: &[u8] = b"hearth-dev-email-otp-key-not-for-production";

    #[test]
    fn derives_from_the_process_secret_not_a_public_constant() {
        let a = derive_email_otp_hmac_key(&[1u8; 32]);
        let b = derive_email_otp_hmac_key(&[2u8; 32]);
        assert_ne!(a.as_slice(), OLD_PUBLIC_KEY);
        assert_eq!(a.len(), 32, "a full HMAC-SHA256 key");
        assert_ne!(a, b, "the key must depend on the secret, not be a constant");
        assert_eq!(
            a,
            derive_email_otp_hmac_key(&[1u8; 32]),
            "deterministic for one secret, so issue and verify agree"
        );
    }
}

#[cfg(test)]
mod secret_field_tests {
    use super::*;
    use crate::core::secrets::assert_zeroize_on_drop;

    #[test]
    fn update_password_form_is_zeroized_and_redacted() {
        let form: UpdatePasswordForm = serde_urlencoded::from_str(
            "current_password=CANARY-cur&new_password=CANARY-new&confirm_password=CANARY-cfm",
        )
        .expect("form parses");
        assert_zeroize_on_drop(&form.current_password);
        assert_zeroize_on_drop(&form.new_password);
        assert_zeroize_on_drop(&form.confirm_password);
        assert_eq!(form.confirm_password.expose(), "CANARY-cfm");
        let dbg = format!("{form:?}");
        assert!(!dbg.contains("CANARY"), "Debug leaked a secret: {dbg}");
    }
}
