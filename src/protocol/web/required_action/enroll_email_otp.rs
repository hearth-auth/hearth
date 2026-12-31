use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::Actor;
use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::ra_token;
use crate::identity::RequiredAction;
use crate::protocol::audit_log::signing_in;
use crate::protocol::client_info::PeerAddr;

use super::super::handlers_common;
use super::super::templates::render;
use super::super::WebState;

use super::email_otp;
use super::{
    advance_flow, client_context, email_otp_hmac_key_bytes, no_open_sign_in, ra_claims_user_id,
    ra_form_ok, ra_form_refused, ra_form_token, read_ra_cookie, skip_satisfied_action,
    unless_pending, validated_ra_session_at, RaFormToken,
};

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
        return no_open_sign_in();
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
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }
    let Ok(Some(user)) = state.identity.get_user(&realm, &user_id) else {
        return handlers_common::server_error();
    };
    let offered = match state.identity.second_factors(&realm, &user_id).await {
        Ok(factors) => factors.email_otp_offered(),
        Err(e) => {
            tracing::warn!(error = %e, "enroll_email_otp_page: factor lookup failed");
            return handlers_common::server_error();
        }
    };
    if user.email_otp_enabled() || !offered {
        let secure = state.is_secure_request(&headers);
        return skip_satisfied_action(
            &state,
            &realm,
            &user_id,
            claims,
            RequiredAction::EnrollEmailOtp,
            if offered {
                "email_otp_already_enabled"
            } else {
                "method_not_offered"
            },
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
        return no_open_sign_in();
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
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }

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

pub async fn enroll_email_otp_verify_submit(
    State(state): State<Arc<WebState>>,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Form(form): Form<EnrollEmailOtpVerifyForm>,
) -> Response {
    if read_ra_cookie(&headers).is_some() && !ra_form_ok(&state, &headers, &form.csrf) {
        return ra_form_refused();
    }
    let now = state.clock.now();
    let (realm, claims, _) = match validated_ra_session_at(&state, &headers, now).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let user_id = match ra_claims_user_id(&claims) {
        Ok(user_id) => user_id,
        Err(response) => return response,
    };
    if let Some(next) = unless_pending(&claims, RequiredAction::EnrollEmailOtp) {
        return next;
    }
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

    if state
        .identity
        .claim_second_factor_guess(&realm, &user_id)
        .await
        .is_err()
    {
        let mut page = render_enroll_email_otp_verify(
            &state,
            &headers,
            &email,
            Some(&form.nonce),
            Some("Too many failed attempts. Please wait a few minutes and try again."),
        );
        *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        return page;
    }

    let hmac_key = email_otp_hmac_key_bytes(&state);
    let now_ts = u64::try_from(state.clock.now().as_secs()).unwrap_or_default();

    let verified = state
        .identity
        .verify_email_otp(&realm, &form.nonce, &email, &form.code, &hmac_key, now_ts)
        .await;
    if let Err(e) = verified {
        let client = client_context(&state, &headers, peer_addr);
        state
            .identity
            .acting_as(signing_in(
                Actor::User(user_id.clone()),
                client.ip_address.as_deref(),
            ))
            .record_second_factor_failure(&realm, &user_id)
            .await;
        return render_enroll_email_otp_verify(
            &state,
            &headers,
            &email,
            Some(&form.nonce),
            Some(match e {
                IdentityError::EmailOtpSpent => handlers_common::EMAIL_CODE_SPENT,
                _ => "This code is not correct. Try again.",
            }),
        );
    }
    state
        .identity
        .clear_second_factor_failures(&realm, &user_id)
        .await;

    if let Err(response) = email_otp::record_email_otp_enrolled(&state, &realm, &user_id).await {
        return response;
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
