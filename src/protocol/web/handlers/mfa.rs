use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Form;
use serde::Deserialize;

use crate::identity::{gate, IdentityError, KdfGateError, MfaProof, SessionContext};
use crate::protocol::client_info::{build_session_context, PeerAddr};

use super::super::auth::{
    clear_mfa_pending_cookie, cookie_value_from_headers, issue_auth_cookies,
    parse_mfa_pending_cookie, revoke_prior_session_cookie, IssuedCookies, MFA_PENDING_COOKIE,
};
use super::super::templates::{render, render_status, Flash};
use super::super::WebState;
use super::dashboard::append_cookie;
use super::login::kdf_shed_html_response;
use super::realm_resolution::internal_error_response;

#[derive(Template)]
#[template(path = "ui/mfa_enroll_required.html")]
struct MfaEnrollRequiredTemplate {
    error: Option<String>,
    secret_base32: String,
    provisioning_uri: String,
    qr_svg: String,
    recovery_codes: Vec<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl MfaEnrollRequiredTemplate {
    fn new(
        error: Option<String>,
        secret_base32: String,
        provisioning_uri: String,
        qr_svg: String,
        recovery_codes: Vec<String>,
        product_name: String,
        logo_url: String,
    ) -> Self {
        Self {
            error,
            secret_base32,
            provisioning_uri,
            qr_svg,
            recovery_codes,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/mfa_challenge.html")]
struct MfaChallengeTemplate {
    error: Option<String>,
    form_action: String,
    recovery_code_url: String,
    return_to: Option<String>,
    reload_url: Option<String>,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

impl MfaChallengeTemplate {
    fn new(
        error: Option<String>,
        product_name: String,
        logo_url: String,
        return_to: Option<String>,
    ) -> Self {
        Self {
            error,
            form_action: "/ui/mfa-challenge".to_string(),
            recovery_code_url: "/ui/mfa-recovery".to_string(),
            return_to,
            reload_url: None,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name,
            logo_url,
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MfaChallengeForm {
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

pub async fn mfa_challenge_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw, state.clock.now())
    else {
        return Redirect::to("/ui/login").into_response();
    };

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_cookie) = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(existing) => (existing.to_string(), None),
        None => {
            let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
            (val, Some(cookie))
        }
    };

    let mut tmpl = MfaChallengeTemplate::new(
        None,
        state.product_name.clone(),
        state.logo_url.clone(),
        pending.return_to,
    );
    tmpl.csrf = Some(csrf_value);

    let mut resp = render(&tmpl);
    if let Some(cookie) = fresh_cookie {
        append_cookie(&mut resp, &cookie);
    }
    resp
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_challenge_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaChallengeForm>,
) -> Response {
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw, state.clock.now())
    else {
        return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
    };

    let csrf_ok = match super::auth::csrf_cookie_value_from_headers(&headers) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(&headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = MfaChallengeTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            state.product_name.clone(),
            state.logo_url.clone(),
            pending.return_to.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        tmpl.reload_url = Some(tmpl.form_action.clone());
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        return resp;
    }

    let code = form.code.trim();

    let is_totp = code.len() == 6 && code.chars().all(|c| c.is_ascii_digit());
    let verify_result = if is_totp {
        state
            .identity
            .verify_totp(&pending.realm_id, &pending.user_id, code)
            .await
    } else {
        let identity = state.identity.clone();
        let realm_id = pending.realm_id.clone();
        let user_id = pending.user_id.clone();
        let candidate = code.to_string();
        match gate()
            .admitted(identity.verify_recovery_code(&realm_id, &user_id, &candidate))
            .await
        {
            Ok(result) => result,
            Err(KdfGateError::Overloaded { retry_after }) => {
                return kdf_shed_html_response(
                    &state,
                    &headers,
                    retry_after,
                    None,
                    pending.return_to.clone(),
                    Some("/ui/mfa-challenge".to_string()),
                );
            }
            Err(KdfGateError::Join(e)) => {
                tracing::warn!(error = %e, "mfa-challenge: recovery-code task failed");
                return internal_error_response();
            }
        }
    };

    let product_name = state.product_name.clone();
    let logo_url = state.logo_url.clone();
    let return_to = pending.return_to.clone();
    let mfa_err = |msg: String, status: StatusCode| {
        let tmpl = MfaChallengeTemplate::new(
            Some(msg),
            product_name.clone(),
            logo_url.clone(),
            return_to.clone(),
        );
        render_status(&tmpl, status)
    };

    match verify_result {
        Ok(()) => {}
        Err(IdentityError::RateLimited) => {
            return mfa_err(
                "Too many failed attempts. Please wait a few minutes and try again.".to_string(),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(IdentityError::InvalidMfaCode | IdentityError::MfaNotEnabled) => {
            return mfa_err(
                "Invalid code. Please try again.".to_string(),
                StatusCode::UNAUTHORIZED,
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "mfa-challenge: verification failed");
            return mfa_err(
                "Invalid code. Please try again.".to_string(),
                StatusCode::UNAUTHORIZED,
            );
        }
    }

    {
        let nonce = &pending.nonce;
        let exp_secs = u64::try_from(state.clock.now().as_secs())
            .unwrap_or_default()
            .saturating_add(super::auth::MFA_PENDING_TTL_SECS);
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, nonce, exp_secs)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
            Err(e) => {
                tracing::warn!(error = %e, "mfa-challenge: nonce redemption failed");
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
        }
    }

    let now_ra = state.clock.now();
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: MfaProof::Proved,
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.first_factor,
        &headers,
        now_ra,
    )
    .await
    {
        state.set_current_realm(pending.realm_id.clone());
        return ra_response;
    }

    revoke_prior_session_cookie(&state.identity, &headers, &state.cookie_secret).await;

    let session_ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .create_session(&pending.realm_id, &pending.user_id, &session_ctx)
        .await
    {
        Ok(session) => {
            let secure = state.is_secure_request(&headers);
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(
                &state.cookie_secret,
                &pending.realm_id,
                session.id(),
                secure,
            );

            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, &pending.realm_id).await,
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "mfa-challenge: create_session failed");
            internal_error_response()
        }
    }
}

pub(super) fn mfa_expired_response(product_name: String, logo_url: String) -> Response {
    let tmpl = MfaChallengeTemplate::new(
        Some("Your session has expired. Please sign in again.".to_string()),
        product_name,
        logo_url,
        None,
    );
    render_status(&tmpl, StatusCode::UNAUTHORIZED)
}

async fn forced_enrolment_refusal(
    state: &Arc<WebState>,
    pending: &super::auth::MfaPending,
) -> Option<Response> {
    let (Ok(Some(realm)), Ok(Some(user))) = (
        state.identity.get_realm(&pending.realm_id).await,
        state.identity.get_user(&pending.realm_id, &pending.user_id),
    ) else {
        return Some(Redirect::to("/ui/login").into_response());
    };
    match super::second_factor::second_factor_step(state, &realm, &user, pending.first_factor).await
    {
        Ok(Some(super::second_factor::SecondFactorStep::EnrolTotp)) => None,
        Ok(Some(step)) => Some(Redirect::to(step.path()).into_response()),
        Ok(None) => Some(Redirect::to("/ui/login").into_response()),
        Err(e) => {
            tracing::warn!(error = %e, "forced enrolment: factor lookup failed");
            Some(internal_error_response())
        }
    }
}

pub async fn mfa_enroll_required_form(
    State(state): State<Arc<WebState>>,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw, state.clock.now())
    else {
        return Redirect::to("/ui/login").into_response();
    };
    if let Some(refusal) = forced_enrolment_refusal(&state, &pending).await {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let identity = state.identity.clone();
    let enroll_result = identity.enroll_totp(&realm_id, &user_id).await;

    let secure = state.is_secure_request(&headers);
    let (csrf_value, fresh_csrf_cookie) =
        match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
            Some(existing) => (existing.to_string(), None),
            None => {
                let (val, cookie) = super::auth::fresh_csrf_cookie(secure);
                (val, Some(cookie))
            }
        };

    match enroll_result {
        Ok(enrollment) => {
            use super::account::generate_qr_svg;
            let qr_svg = generate_qr_svg(&enrollment.provisioning_uri);
            let mut tmpl = MfaEnrollRequiredTemplate::new(
                None,
                enrollment.secret_base32,
                enrollment.provisioning_uri,
                qr_svg,
                enrollment.recovery_codes.as_slice().to_vec(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            tmpl.csrf = Some(csrf_value);
            let mut resp = render(&tmpl);
            if let Some(cookie) = fresh_csrf_cookie {
                append_cookie(&mut resp, &cookie);
            }
            resp
        }
        Err(IdentityError::MfaAlreadyEnabled) => Redirect::to("/ui/mfa-challenge").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "forced enroll_totp failed");
            let tmpl = MfaEnrollRequiredTemplate::new(
                Some("Unable to start MFA enrollment. Please try signing in again.".to_string()),
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
                state.product_name.clone(),
                state.logo_url.clone(),
            );
            render_status(&tmpl, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct MfaEnrollRequiredForm {
    #[serde(default)]
    pub code: String,
    #[serde(rename = "_csrf", default)]
    pub csrf: String,
}

#[allow(clippy::too_many_lines)]
pub async fn mfa_enroll_required_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<MfaEnrollRequiredForm>,
) -> Response {
    let session_ctx = build_session_context(&headers, peer_addr, &state.trusted_proxies);
    let Some(raw) = cookie_value_from_headers(&headers, MFA_PENDING_COOKIE) else {
        return Redirect::to("/ui/login").into_response();
    };
    let Some(pending) = parse_mfa_pending_cookie(&state.cookie_secret, raw, state.clock.now())
    else {
        return Redirect::to("/ui/login").into_response();
    };

    let csrf_ok = match cookie_value_from_headers(&headers, super::auth::CSRF_COOKIE) {
        Some(cookie_val) => super::auth::csrf_token_eq(cookie_val, &form.csrf),
        None => state.dev_mode,
    };
    if !csrf_ok {
        let secure = state.is_secure_request(&headers);
        let (csrf_value, csrf_cookie) = super::auth::fresh_csrf_cookie(secure);
        let mut tmpl = MfaEnrollRequiredTemplate::new(
            Some("Your session has expired. Please reload the page and try again.".to_string()),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        tmpl.csrf = Some(csrf_value);
        let mut resp = render_status(&tmpl, StatusCode::UNPROCESSABLE_ENTITY);
        append_cookie(&mut resp, &csrf_cookie);
        return resp;
    }

    if let Some(refusal) = forced_enrolment_refusal(&state, &pending).await {
        return refusal;
    }

    let realm_id = pending.realm_id.clone();
    let user_id = pending.user_id.clone();
    let code = form.code.trim().to_string();
    let identity = state.identity.clone();
    let verify_result = identity
        .verify_totp_enrollment(&realm_id, &user_id, &code)
        .await;

    let err_status = |msg: &str, status: StatusCode| {
        let tmpl = MfaEnrollRequiredTemplate::new(
            Some(msg.to_string()),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
            state.product_name.clone(),
            state.logo_url.clone(),
        );
        render_status(&tmpl, status)
    };
    let err_response = |msg: &str| err_status(msg, StatusCode::UNPROCESSABLE_ENTITY);

    match verify_result {
        Ok(()) => {}
        Err(IdentityError::RateLimited) => {
            return err_status(
                "Too many failed attempts. Please wait a few minutes and try again.",
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(IdentityError::InvalidMfaCode) => {
            return err_response("Invalid code. Please re-scan the QR code and try again.");
        }
        Err(IdentityError::MfaNotEnabled) => {
            return Redirect::to("/ui/mfa-enroll-required").into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "forced verify_totp_enrollment failed");
            return err_response("Unable to activate MFA right now. Please try again.");
        }
    }

    let secure = state.is_secure_request(&headers);

    {
        let exp_secs = u64::try_from(state.clock.now().as_secs())
            .unwrap_or_default()
            .saturating_add(super::auth::MFA_PENDING_TTL_SECS);
        match state
            .identity
            .redeem_mfa_nonce(&pending.realm_id, &pending.nonce, exp_secs)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
            Err(e) => {
                tracing::warn!(error = %e, "forced enrol: nonce redemption failed");
                return mfa_expired_response(state.product_name.clone(), state.logo_url.clone());
            }
        }
    }

    let now_ra = state.clock.now();
    if let Some(ra_response) = super::required_action::required_action_check_browser(
        &state,
        &pending.realm_id,
        &pending.user_id,
        pending.return_to.as_deref(),
        &SessionContext {
            mfa_proof: MfaProof::Proved,
            sign_in: pending.first_factor.sign_in_method(),
            ..session_ctx.clone()
        },
        pending.first_factor,
        &headers,
        now_ra,
    )
    .await
    {
        state.set_current_realm(pending.realm_id.clone());
        return ra_response;
    }

    revoke_prior_session_cookie(&state.identity, &headers, &state.cookie_secret).await;

    let session_ctx = SessionContext {
        mfa_proof: MfaProof::Proved,
        sign_in: pending.first_factor.sign_in_method(),
        ..session_ctx
    };

    match state
        .identity
        .create_session(&pending.realm_id, &pending.user_id, &session_ctx)
        .await
    {
        Ok(session) => {
            let IssuedCookies {
                session_cookie,
                csrf_cookie,
            } = issue_auth_cookies(
                &state.cookie_secret,
                &pending.realm_id,
                session.id(),
                secure,
            );

            let location = pending.return_to.as_deref().unwrap_or("/ui");
            let mut response = Redirect::to(location).into_response();
            append_cookie(&mut response, &session_cookie);
            append_cookie(&mut response, &csrf_cookie);
            append_cookie(&mut response, &clear_mfa_pending_cookie(secure));
            append_cookie(
                &mut response,
                &super::auth::last_realm_cookie(
                    &super::auth::last_realm_value(&state.identity, &pending.realm_id).await,
                    secure,
                ),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "forced enrollment: create_session failed");
            internal_error_response()
        }
    }
}
